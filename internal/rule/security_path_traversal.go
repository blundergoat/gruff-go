// Package rule defines gruff-go's rule registry and analysers.
//
// This file implements a parser-only path-traversal check that traces request-controlled values into filesystem and file-serving sinks.
// A handler that hands r.FormValue output to os.Open or http.ServeFile with no containment check gets an advisory finding at that call.
package rule

import (
	"go/ast"
	"go/token"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// filepathContainmentFuncs are the path/filepath functions that reduce a path to one name or prove it cannot leave its base.
//
// filepath.Clean is not listed: normalising a path does not prove it stayed under the intended base directory.
// From the path package only Base counts, because path has no IsLocal, Localize or Rel.
var filepathContainmentFuncs = map[string]bool{"Base": true, "IsLocal": true, "Localize": true, "Rel": true}

// PathTraversalFileAccessRule flags request-derived values used as a filesystem path without nearby containment evidence.
//
// It only looks inside request functions in files that import net/http, and skips files outside production code paths.
//
// Evidence is a filepath.Base, IsLocal, Localize or Rel call, or a path.Base call, on the value,
// made beside the sink or inside a same-package helper.
// A helper's name proves nothing, so each finding is a candidate for review, not proof of traversal.
type PathTraversalFileAccessRule struct{}

// Definition declares the security.path-traversal-file-access rule for bounded same-function path-traversal evidence.
//
// It returns a fixed Definition with advisory severity, medium confidence and DefaultEnabled true; it sets no Options.
func (PathTraversalFileAccessRule) Definition() Definition {
	return Definition{
		ID:             "security.path-traversal-file-access",
		Title:          "Path traversal in file access",
		Description:    "Flags request-derived values passed to filesystem or file-serving sinks unless filepath.Base, IsLocal, Localize or Rel is applied to the value beside the sink or inside a same-package helper (possible path traversal). A helper's name alone is not evidence. Candidate wording.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"filesystem", "security", "path-traversal"},
		Remediation:    "Constrain request-derived paths with filepath.Clean plus a containment check (filepath.Rel/IsLocal) or reduce them to a basename before opening files.",
	}
}

// AnalyzeUnit emits findings for request-controlled filesystem paths without containment.
//
// Inside each request function body in unit it flags sink calls whose path argument carries request data and lacks sanitizer evidence.
// ctx supplies the sibling files whose same-package helpers may prove containment.
//
// It returns one finding per flagged call with sink and source metadata, and an empty slice when no call is flagged.
// It returns nil for a non-production path, a unit without AST or file set, or a file that imports net/http only as dot or blank, or not at all.
func (PathTraversalFileAccessRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil || !isProductionCodePath(unit.File.Path) {
		return nil
	}
	httpPackages := packageImportNames(unit.AST, "net/http", "http")
	// Files that do not import net/http under a usable name are skipped, so a helper file that only receives a path string is never checked.
	if len(httpPackages) == 0 {
		return nil
	}
	osPackages := packageImportNames(unit.AST, "os", "os")
	ioutilPackages := packageImportNames(unit.AST, "io/ioutil", "ioutil")
	containment := newPathContainment(unit, ctx)
	findings := []finding.Finding{}
	forEachRequestFunc(unit.AST, httpPackages, func(scope *requestTaintScope, body *ast.BlockStmt) {
		ast.Inspect(body, func(node ast.Node) bool {
			if _, nested := node.(*ast.FuncLit); nested {
				return false
			}
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			pathIndex, sink, ok := filePathSinkArg(call, osPackages, ioutilPackages, httpPackages)
			// A sink call missing its path argument, such as os.Open() with no argument, is skipped so the scan does not read past the argument list.
			if !ok || pathIndex >= len(call.Args) {
				return true
			}
			pathArg := call.Args[pathIndex]
			source, ok := scope.exprHasRequest(pathArg, call.Pos())
			if !ok {
				return true
			}
			// A containment call on the path, inline or earlier in this body, suppresses the finding; a reassuring helper name does not.
			if containment.wrapsRequest(scope, pathArg) || containment.hasEarlierCheck(scope, pathArg, call.Pos()) {
				return true
			}
			position := unit.FileSet.Position(call.Pos())
			findings = append(findings, finding.Finding{
				Message:  "request-controlled value used as filesystem path without containment check (possible path traversal)",
				File:     unit.File.Path,
				Location: &finding.Location{Line: position.Line, Column: position.Column},
				Metadata: map[string]any{"sink": sink, "source": source},
			})
			return true
		})
	})
	return findings
}

// filePathSinkArg reports the path argument index and sink label for a filesystem or file-serving call.
//
// The index is 0 for the os and io/ioutil sinks and 2 for ServeFile, whose third argument is the path.
// The maps osPackages, ioutilPackages and httpPackages hold the names under which the file imports os, io/ioutil and net/http.
// The sink label joins that import name and the function name with a dot; any other call gives 0, an empty label and false.
func filePathSinkArg(call *ast.CallExpr, osPackages, ioutilPackages, httpPackages map[string]bool) (int, string, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return 0, "", false
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok {
		return 0, "", false
	}
	if osPackages[receiver.Name] && osFileSinkNames[selector.Sel.Name] {
		return 0, receiver.Name + "." + selector.Sel.Name, true
	}
	if ioutilPackages[receiver.Name] && ioutilFileSinkNames[selector.Sel.Name] {
		return 0, receiver.Name + "." + selector.Sel.Name, true
	}
	if httpPackages[receiver.Name] && selector.Sel.Name == "ServeFile" {
		return 2, receiver.Name + ".ServeFile", true
	}
	return 0, "", false
}

// osFileSinkNames are os package functions whose first argument is a filesystem path that path traversal can abuse.
//
// A request-controlled first argument to any of them, such as os.Remove or os.MkdirAll, raises a finding without containment evidence.
// Other os calls that take paths, such as Rename, Chmod or Symlink, are not listed, so this rule never flags them.
var osFileSinkNames = map[string]bool{
	"Open": true, "OpenFile": true, "ReadFile": true, "Create": true,
	"WriteFile": true, "Stat": true, "Lstat": true, "Remove": true,
	"RemoveAll": true, "Mkdir": true, "MkdirAll": true, "ReadDir": true,
	"Truncate": true, "Readlink": true,
}

// ioutilFileSinkNames are io/ioutil functions whose first argument is a path.
//
// Older code calling ioutil.ReadFile, WriteFile or ReadDir with a request-controlled path is flagged the same way as the os versions.
var ioutilFileSinkNames = map[string]bool{
	"ReadFile": true, "WriteFile": true, "ReadDir": true,
}

// pathContainment recognises, for one scanned file, the calls that prove a request path stays inside its base.
//
// filepathNames and pathNames hold the file's import names for path/filepath and path.
// helpers caches each same-package helper's verdict by function name, so a helper body is inspected once per file.
type pathContainment struct {
	unit          parser.Unit
	ctx           Context
	filepathNames map[string]bool
	pathNames     map[string]bool
	helpers       map[string][]int
}

// newPathContainment prepares the containment checks for unit, reading same-package helpers from unit and ctx.ProjectUnits.
// It returns a ready checker with an empty helper cache.
func newPathContainment(unit parser.Unit, ctx Context) *pathContainment {
	return &pathContainment{
		unit:          unit,
		ctx:           ctx,
		filepathNames: packageImportNames(unit.AST, "path/filepath", "filepath"),
		pathNames:     packageImportNames(unit.AST, "path", "path"),
		helpers:       map[string][]int{},
	}
}

// checkedArguments returns the arguments of call that a direct check or same-package helper constrains.
func (c *pathContainment) checkedArguments(call *ast.CallExpr) []ast.Expr {
	if subject := pathContainmentSubject(call, c.filepathNames, c.pathNames); subject != nil {
		return []ast.Expr{subject}
	}
	return checkedHelperArguments(c.unit, c.ctx, call, c.helpers, func(helper samePackageFunc) []int {
		filepathNames := packageImportNames(helper.file, "path/filepath", "filepath")
		pathNames := packageImportNames(helper.file, "path", "path")
		return checkedParamIndexes(helper.decl, func(inner *ast.CallExpr) ast.Expr {
			return pathContainmentSubject(inner, filepathNames, pathNames)
		})
	})
}

// wrapsRequest reports whether a containment call in arg constrains an argument scope marks as request-controlled.
func (c *pathContainment) wrapsRequest(scope *requestTaintScope, arg ast.Expr) bool {
	found := false
	ast.Inspect(arg, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok && !found {
			for _, subject := range c.checkedArguments(call) {
				if _, tainted := scope.exprHasRequest(subject, call.Pos()); tainted {
					found = true
					break
				}
			}
		}
		return !found
	})
	return found
}

// hasEarlierCheck reports whether a call before the sink checks a request-derived binding in pathArg, as tracked by scope.
func (c *pathContainment) hasEarlierCheck(scope *requestTaintScope, pathArg ast.Expr, before token.Pos) bool {
	bindings := map[*ast.Object]bool{}
	ast.Inspect(pathArg, func(node ast.Node) bool {
		if identifier, ok := node.(*ast.Ident); ok && identifier.Obj != nil {
			if _, tainted := scope.exprHasRequest(identifier, before); tainted {
				bindings[identifier.Obj] = true
			}
		}
		return true
	})
	if len(bindings) == 0 {
		return false
	}
	return bodyHasSanitizingCall(scope.body, before, func(call *ast.CallExpr) bool {
		for _, subject := range c.checkedArguments(call) {
			if exprUsesPathBinding(subject, bindings) {
				return true
			}
		}
		return false
	})
}

// pathContainmentSubject returns the path operand of call if it uses filepathNames or pathNames to call a recognised check, or nil.
func pathContainmentSubject(call *ast.CallExpr, filepathNames, pathNames map[string]bool) ast.Expr {
	if !isPathContainmentAPI(call, filepathNames, pathNames) {
		return nil
	}
	return containmentOperand(call)
}

// isPathContainmentAPI reports whether call is filepath.Base, IsLocal, Localize or Rel, or path.Base, through the given import names.
func isPathContainmentAPI(call *ast.CallExpr, filepathNames, pathNames map[string]bool) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok {
		return false
	}
	if filepathNames[receiver.Name] {
		return filepathContainmentFuncs[selector.Sel.Name]
	}
	return pathNames[receiver.Name] && selector.Sel.Name == "Base"
}

// containmentOperand returns the path checked by call. Rel and OpenInRoot take a base first.
func containmentOperand(call *ast.CallExpr) ast.Expr {
	index := 0
	switch callName(call) {
	case "Rel", "OpenInRoot":
		index = 1
	}
	if index >= len(call.Args) {
		return nil
	}
	return call.Args[index]
}

// checkedHelperArguments resolves the checked parameters of a same-package helper to arguments at this call.
// unit and ctx supply the package files. proves identifies the checked parameter positions and cache remembers them by helper name.
// It returns the arguments at those positions, or nil if the helper proves no argument is checked.
func checkedHelperArguments(unit parser.Unit, ctx Context, call *ast.CallExpr, cache map[string][]int, proves func(samePackageFunc) []int) []ast.Expr {
	identifier, ok := call.Fun.(*ast.Ident)
	if !ok || (identifier.Obj != nil && identifier.Obj.Kind != ast.Fun) {
		return nil
	}
	positions, seen := cache[identifier.Name]
	if !seen {
		if helper, found := findSamePackageFunc(unit, ctx, identifier.Name); found {
			positions = proves(helper)
		}
		cache[identifier.Name] = positions
	}
	var results []ast.Expr
	for _, position := range positions {
		if position < len(call.Args) {
			results = append(results, call.Args[position])
		}
	}
	return results
}

// checkedParamIndexes returns the parameter positions of fn constrained by a check whose result is used.
// subject identifies the path operand of an accepted check. Locals derived from parameters keep their provenance.
func checkedParamIndexes(fn *ast.FuncDecl, subject func(*ast.CallExpr) ast.Expr) []int {
	positions := []int{}
	index := 0
	for _, field := range fn.Type.Params.List {
		if len(field.Names) == 0 {
			index++
		}
		for _, name := range field.Names {
			if name.Obj != nil && helperChecksParam(fn.Body, name.Obj, subject) {
				positions = append(positions, index)
			}
			index++
		}
	}
	return positions
}

// helperChecksParam reports whether body uses the result of a check whose subject derives from parameter.
func helperChecksParam(body *ast.BlockStmt, parameter *ast.Object, subject func(*ast.CallExpr) ast.Expr) bool {
	derived := map[*ast.Object]bool{parameter: true}
	parents := astParentMap(body)
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		if found {
			return false
		}
		switch typed := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			for index, target := range typed.Lhs {
				if name, ok := target.(*ast.Ident); ok && name.Obj != nil {
					derived[name.Obj] = index < len(typed.Rhs) && exprUsesPathBinding(typed.Rhs[index], derived)
				}
			}
		case *ast.ValueSpec:
			for index, name := range typed.Names {
				if name.Obj != nil && index < len(typed.Values) {
					derived[name.Obj] = exprUsesPathBinding(typed.Values[index], derived)
				}
			}
		case *ast.CallExpr:
			if operand := subject(typed); operand != nil && exprUsesPathBinding(operand, derived) {
				found = helperUsesCheckResult(body, typed, parents)
			}
		}
		return !found
	})
	return found
}

// helperUsesCheckResult reports whether body tests or returns the result of call.
// parents connects call to the statement that consumes it.
func helperUsesCheckResult(body *ast.BlockStmt, call *ast.CallExpr, parents map[ast.Node]ast.Node) bool {
	for parent := parents[call]; parent != nil; parent = parents[parent] {
		switch node := parent.(type) {
		case *ast.ReturnStmt, *ast.IfStmt, *ast.SwitchStmt:
			return true
		case *ast.AssignStmt:
			names, _ := nonBlankIdents(node.Lhs)
			return anyIdentCheckedInControlFlow(body, names)
		case *ast.ValueSpec:
			return anyIdentCheckedInControlFlow(body, node.Names)
		case *ast.ExprStmt, *ast.DeferStmt, *ast.GoStmt, *ast.BlockStmt:
			return false
		}
	}
	return false
}

// exprUsesPathBinding reports whether expr mentions any of the tracked lexical bindings.
func exprUsesPathBinding(expr ast.Expr, bindings map[*ast.Object]bool) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if identifier, ok := node.(*ast.Ident); ok && bindings[identifier.Obj] {
			found = true
		}
		return !found
	})
	return found
}
