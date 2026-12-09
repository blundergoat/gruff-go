// Package rule defines gruff-go's rule registry and analysers.
//
// This file checks whether an archive extraction guards its entry or joined path with a checked containment call such as Rel, HasPrefix, or IsLocal.
// Matching is parser-only by call name and identifier spelling; a helper's name proves nothing, but a same-package helper's inspected body can.
package rule

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// archiveScan holds what one scanned file's archive check needs: its import names and its cached same-package helper verdicts.
//
// pathPackages, tarNames and zipNames are the file's import names for path or path/filepath, archive/tar and archive/zip.
// tarReaderFields names the struct fields the file declares as *tar.Reader, and tarReaderFuncs its receiver-less functions whose first result is one.
// targetHelpers and entryHelpers cache which parameters each helper checks as a joined target or entry name.
type archiveScan struct {
	unit            parser.Unit
	ctx             Context
	pathPackages    map[string]bool
	tarNames        map[string]bool
	zipNames        map[string]bool
	tarReaderFields map[string]bool
	tarReaderFuncs  map[string]bool
	targetHelpers   map[string][]int
	entryHelpers    map[string][]int
}

// newArchiveScan prepares the archive checks for unit, reading same-package helpers from unit and ctx.ProjectUnits.
// It returns a scan with the file's import names, its tar reader fields and functions, and empty helper caches.
func newArchiveScan(unit parser.Unit, ctx Context) *archiveScan {
	pathPackages := packageImportNames(unit.AST, "path/filepath", "filepath")
	for name := range packageImportNames(unit.AST, "path", "path") {
		pathPackages[name] = true
	}
	scan := &archiveScan{
		unit:            unit,
		ctx:             ctx,
		pathPackages:    pathPackages,
		tarNames:        packageImportNames(unit.AST, "archive/tar", "tar"),
		zipNames:        packageImportNames(unit.AST, "archive/zip", "zip"),
		tarReaderFields: map[string]bool{},
		tarReaderFuncs:  map[string]bool{},
		targetHelpers:   map[string][]int{},
		entryHelpers:    map[string][]int{},
	}
	scan.recordFileTarReaders()
	return scan
}

// recordFileTarReaders fills tarReaderFields with the struct fields the file declares as *tar.Reader,
// and tarReaderFuncs with its receiver-less functions whose first result is *tar.Reader. It returns no value.
func (s *archiveScan) recordFileTarReaders() {
	ast.Inspect(s.unit.AST, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.StructType:
			for _, field := range typed.Fields.List {
				if s.isArchiveType(field.Type, s.tarNames, "Reader") {
					for _, name := range field.Names {
						recordIdent(name, s.tarReaderFields)
					}
				}
			}
		case *ast.FuncDecl:
			results := typed.Type.Results
			if typed.Recv == nil && results != nil && len(results.List) > 0 && s.isArchiveType(results.List[0].Type, s.tarNames, "Reader") {
				s.tarReaderFuncs[typed.Name.Name] = true
			}
		}
		return true
	})
}

// joinIsContained reports whether a containment check in any of scopes protects joinCall or its entry name.
// scopes lists the join's own body first and then each enclosing body, so a guard written outside a callback still counts.
// entryExpr is the entry name the join reads, and archiveNameVars maps entry-name locals to the Name selectors they copy.
func (s *archiveScan) joinIsContained(scopes []*ast.BlockStmt, joinCall *ast.CallExpr, entryExpr ast.Expr, archiveNameVars map[string]ast.Expr) bool {
	separatorBases := map[string]bool{}
	for _, scope := range scopes {
		collectSeparatorBases(scope, separatorBases)
	}
	for _, scope := range scopes {
		if s.archiveJoinHasContainmentEvidence(scope, joinCall, entryExpr, archiveNameVars, separatorBases) {
			return true
		}
	}
	return false
}

// archiveJoinHasContainmentEvidence reports whether body uses a check on joinCall, entryExpr, or an alias in archiveNameVars.
// It skips nested closures. A saved result counts when an if, switch or return reads it.
// separatorBases supplies the separator-ended bases that qualify for a prefix check.
func (s *archiveScan) archiveJoinHasContainmentEvidence(body *ast.BlockStmt, joinCall *ast.CallExpr, entryExpr ast.Expr, archiveNameVars map[string]ast.Expr, separatorBases map[string]bool) bool {
	assignedNames := archiveJoinAssignedNames(body, joinCall)
	entryText := formatExpr(entryExpr)
	entryNames := archiveEntryAliases(archiveNameVars, entryText)
	found := false
	walkArchiveContainment(body, func(call *ast.CallExpr, boundIdents []*ast.Ident, isDiscarded bool) bool {
		// A discarded call, such as a bare filepath.Rel(dest, target) whose answer nobody reads, cannot protect the extraction.
		if found || isDiscarded {
			return !found
		}
		matchesTarget := archiveCheckReadsTarget(s.checkedTargets(call, separatorBases), joinCall, assignedNames)
		matchesEntry := archiveArgumentsInspectEntry(s.checkedEntries(call), entryText, entryNames)
		// A helper can check a different entry or the base directory while leaving this target unchecked.
		if !matchesTarget && !matchesEntry {
			return true
		}
		// A result stored in a variable counts only once an if, switch or return reads it.
		if len(boundIdents) > 0 && !anyIdentCheckedInControlFlow(body, boundIdents) {
			return true
		}
		found = true
		return false
	})
	return found
}

// walkArchiveContainment visits call expressions in body (skipping nested FuncLits) while noting bare discarded calls and LHS bindings.
// Returns no value.
func walkArchiveContainment(body *ast.BlockStmt, visit func(call *ast.CallExpr, boundIdents []*ast.Ident, isDiscarded bool) bool) {
	var walk func(node ast.Node, bound []*ast.Ident, discarded bool) bool
	walk = func(node ast.Node, bound []*ast.Ident, discarded bool) bool {
		if node == nil {
			return true
		}
		// A check inside a closure, such as a deferred func, may never run before the file is written, so it is not evidence.
		if _, nested := node.(*ast.FuncLit); nested {
			return true
		}
		switch typed := node.(type) {
		case *ast.ExprStmt:
			// A call used as a whole statement throws its result away.
			if call, ok := typed.X.(*ast.CallExpr); ok {
				return visit(call, nil, true)
			}
		case *ast.AssignStmt:
			return walkArchiveAssign(typed, walk)
		case *ast.ValueSpec:
			return walkArchiveValueSpec(typed, walk)
		case *ast.CallExpr:
			if !visit(typed, bound, discarded) {
				return false
			}
			for _, arg := range typed.Args {
				if !walk(arg, nil, false) {
					return false
				}
			}
			return true
		}
		keepGoing := true
		ast.Inspect(node, func(child ast.Node) bool {
			if !keepGoing {
				return false
			}
			if child == node {
				return true
			}
			if _, nested := child.(*ast.FuncLit); nested {
				return false
			}
			switch child.(type) {
			case *ast.ExprStmt, *ast.AssignStmt, *ast.ValueSpec, *ast.CallExpr:
				keepGoing = walk(child, nil, false)
				return false
			}
			return true
		})
		return keepGoing
	}
	walk(body, nil, false)
}

// walkArchiveAssign passes each right-hand expression of stmt to walk with its non-blank LHS identifiers attached.
// It returns true to continue traversal, or false as soon as walk returns false.
func walkArchiveAssign(stmt *ast.AssignStmt, walk func(ast.Node, []*ast.Ident, bool) bool) bool {
	// One call can fill several names, as in rel, err := filepath.Rel(dest, target), so every name is tied to that call.
	if len(stmt.Rhs) == 1 {
		bound, allBlank := nonBlankIdents(stmt.Lhs)
		return walk(stmt.Rhs[0], bound, allBlank)
	}
	// With several values, each name is tied only to the value in its own position.
	for i, rhs := range stmt.Rhs {
		var bound []*ast.Ident
		allBlank := false
		if i < len(stmt.Lhs) {
			bound, allBlank = nonBlankIdents([]ast.Expr{stmt.Lhs[i]})
		}
		if !walk(rhs, bound, allBlank) {
			return false
		}
	}
	return true
}

// walkArchiveValueSpec passes each value expression of spec to walk with its non-blank LHS identifiers attached.
// It returns true to continue traversal, or false as soon as walk returns false.
func walkArchiveValueSpec(spec *ast.ValueSpec, walk func(ast.Node, []*ast.Ident, bool) bool) bool {
	// One call in a var declaration can fill several names, so every declared name is tied to that call.
	if len(spec.Values) == 1 {
		exprs := make([]ast.Expr, len(spec.Names))
		for i, name := range spec.Names {
			exprs[i] = name
		}
		bound, allBlank := nonBlankIdents(exprs)
		return walk(spec.Values[0], bound, allBlank)
	}
	for i, val := range spec.Values {
		var bound []*ast.Ident
		allBlank := false
		if i < len(spec.Names) {
			bound, allBlank = nonBlankIdents([]ast.Expr{spec.Names[i]})
		}
		if !walk(val, bound, allBlank) {
			return false
		}
	}
	return true
}

// nonBlankIdents collects non-blank identifier targets from exprs and reports whether every target was the blank identifier _.
func nonBlankIdents(exprs []ast.Expr) ([]*ast.Ident, bool) {
	if len(exprs) == 0 {
		return nil, false
	}
	bound := make([]*ast.Ident, 0, len(exprs))
	allBlank := true
	// A field or index target, such as cfg.ok, keeps the result, so the call is not treated as discarded.
	for _, expr := range exprs {
		ident, ok := expr.(*ast.Ident)
		if !ok {
			allBlank = false
			continue
		}
		// A blank target discards that part of the result.
		if ident.Name == "_" {
			continue
		}
		allBlank = false
		bound = append(bound, ident)
	}
	return bound, allBlank
}

// anyIdentCheckedInControlFlow reports whether any identifier in idents is referenced inside an if/switch/return condition or expression in body.
func anyIdentCheckedInControlFlow(body *ast.BlockStmt, idents []*ast.Ident) bool {
	names := make(map[string]bool, len(idents))
	// Names are matched by spelling, so a check of an unrelated variable with the same name also counts.
	for _, ident := range idents {
		if ident != nil && ident.Name != "" && ident.Name != "_" {
			names[ident.Name] = true
		}
	}
	// With only blank targets there is nothing a later check could read.
	if len(names) == 0 {
		return false
	}
	checked := false
	ast.Inspect(body, func(node ast.Node) bool {
		if checked {
			return false
		}
		if _, nested := node.(*ast.FuncLit); nested {
			return false
		}
		switch stmt := node.(type) {
		case *ast.IfStmt:
			if nodeUsesAnyIdent(stmt.Cond, names) {
				checked = true
				return false
			}
		case *ast.SwitchStmt:
			if nodeUsesAnyIdent(stmt.Tag, names) {
				checked = true
				return false
			}
		case *ast.ReturnStmt:
			for _, result := range stmt.Results {
				if nodeUsesAnyIdent(result, names) {
					checked = true
					return false
				}
			}
		}
		return true
	})
	return checked
}

// archiveEntryAliases returns the locals in archiveNames whose entry expression matches entryText.
func archiveEntryAliases(archiveNames map[string]ast.Expr, entryText string) map[string]bool {
	aliases := map[string]bool{}
	for name, entry := range archiveNames {
		if formatExpr(entry) == entryText {
			aliases[name] = true
		}
	}
	return aliases
}

// checkedEntries returns the arguments of call that a direct check or same-package helper validates as entry names.
func (s *archiveScan) checkedEntries(call *ast.CallExpr) []ast.Expr {
	if subject := archiveEntrySubject(call); subject != nil {
		return []ast.Expr{subject}
	}
	return checkedHelperArguments(s.unit, s.ctx, call, s.entryHelpers, func(helper samePackageFunc) []int {
		return checkedParamIndexes(helper.decl, archiveEntrySubject)
	})
}

// archiveEntrySubject returns the entry operand of call when it is a recognised check, or nil.
func archiveEntrySubject(call *ast.CallExpr) ast.Expr {
	if !isEntryGuardAPI(call) {
		return nil
	}
	return containmentOperand(call)
}

// isEntryGuardAPI reports whether call is IsLocal, Localize, OpenInRoot, OpenRoot, or a Contains test for "..".
// The strings and bytes Contains functions count only when they look for "..", so a filter such as strings.Contains(f.Name, "__MACOSX") is no guard.
func isEntryGuardAPI(call *ast.CallExpr) bool {
	switch callName(call) {
	case "IsLocal", "Localize", "OpenInRoot", "OpenRoot":
		return true
	case "Contains", "ContainsAny", "ContainsRune", "ContainsFunc":
		// A plain substring test protects the user's extraction folder only when it rejects parent-directory segments.
		return callHasDotDotLiteral(call)
	}
	return false
}

// checkedTargets returns the arguments of call validated as extraction targets by a direct check or same-package helper.
// separatorBases identifies local bases known to end in a path separator for a prefix check.
func (s *archiveScan) checkedTargets(call *ast.CallExpr, separatorBases map[string]bool) []ast.Expr {
	if isTargetCheckAPI(call, separatorBases) {
		if subject := containmentOperand(call); subject != nil {
			return []ast.Expr{subject}
		}
	}
	return checkedHelperArguments(s.unit, s.ctx, call, s.targetHelpers, func(helper samePackageFunc) []int {
		helperBases := map[string]bool{}
		collectSeparatorBases(helper.decl.Body, helperBases)
		return checkedParamIndexes(helper.decl, func(inner *ast.CallExpr) ast.Expr {
			if !isTargetCheckAPI(inner, helperBases) {
				return nil
			}
			return containmentOperand(inner)
		})
	})
}

// isTargetCheckAPI reports whether call is Rel, IsLocal, Localize, OpenInRoot, OpenRoot, or HasPrefix against a separator-ended base.
//
// A bare filepath.Clean or path.Clean is not containment, since cleaning does not enforce a root.
// HasPrefix(target, dest) without a trailing separator is not either, because a sibling such as /dest-evil passes it.
func isTargetCheckAPI(call *ast.CallExpr, separatorBases map[string]bool) bool {
	switch callName(call) {
	case "Rel", "IsLocal", "Localize", "OpenInRoot", "OpenRoot":
		return true
	case "HasPrefix":
		return len(call.Args) == 2 && isSeparatorEndedBase(call.Args[1], separatorBases)
	}
	return false
}

// archiveCheckReadsTarget reports whether any of subjects contains joinCall or refers to a path alias in assignedNames.
func archiveCheckReadsTarget(subjects []ast.Expr, joinCall *ast.CallExpr, assignedNames map[string]bool) bool {
	for _, subject := range subjects {
		if nodeContainsTarget(subject, joinCall) || nodeUsesAnyIdent(subject, assignedNames) {
			return true
		}
	}
	return false
}

// collectSeparatorBases adds to bases each local in body assigned a separator-ended path,
// as in check := filepath.Clean(dest) + string(os.PathSeparator).
// An append such as check += "/" counts too; nested function literals are skipped. It returns no value.
func collectSeparatorBases(body *ast.BlockStmt, bases map[string]bool) {
	ast.Inspect(body, func(node ast.Node) bool {
		switch stmt := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			for i, lhs := range stmt.Lhs {
				if i >= len(stmt.Rhs) {
					break
				}
				if isSeparatorEndedBase(stmt.Rhs[i], bases) || (stmt.Tok == token.ADD_ASSIGN && isPathSeparatorExpr(stmt.Rhs[i])) {
					recordIdent(lhs, bases)
				}
			}
		case *ast.ValueSpec:
			for i, name := range stmt.Names {
				if i < len(stmt.Values) && isSeparatorEndedBase(stmt.Values[i], bases) {
					recordIdent(name, bases)
				}
			}
		}
		return true
	})
}

// isSeparatorEndedBase reports whether expr is a base path that ends in a path separator.
// That is a local in bases, a string literal ending in / or a backslash, or a concatenation whose last part is a separator.
func isSeparatorEndedBase(expr ast.Expr, bases map[string]bool) bool {
	switch node := expr.(type) {
	case *ast.ParenExpr:
		return isSeparatorEndedBase(node.X, bases)
	case *ast.Ident:
		return bases[node.Name]
	case *ast.BasicLit:
		return isPathSeparatorExpr(node)
	case *ast.BinaryExpr:
		return node.Op == token.ADD && isPathSeparatorExpr(node.Y)
	}
	return false
}

// isPathSeparatorExpr reports whether expr is a string ending in a path separator, as in "/" or string(os.PathSeparator).
func isPathSeparatorExpr(expr ast.Expr) bool {
	switch node := expr.(type) {
	case *ast.ParenExpr:
		return isPathSeparatorExpr(node.X)
	case *ast.BasicLit:
		value, err := strconv.Unquote(node.Value)
		return node.Kind == token.STRING && err == nil && (strings.HasSuffix(value, "/") || strings.HasSuffix(value, `\`))
	case *ast.CallExpr:
		conversion, ok := node.Fun.(*ast.Ident)
		if !ok || conversion.Name != "string" || len(node.Args) != 1 {
			return false
		}
		separator, ok := node.Args[0].(*ast.SelectorExpr)
		return ok && (separator.Sel.Name == "PathSeparator" || separator.Sel.Name == "Separator")
	}
	return false
}

// callHasDotDotLiteral reports whether any argument of call is a string literal containing "..", such as strings.Contains(f.Name, "..").
func callHasDotDotLiteral(call *ast.CallExpr) bool {
	for _, arg := range call.Args {
		// Only a literal such as ".." or "../" shows the call is looking for an entry that climbs out of the destination.
		if literal, ok := arg.(*ast.BasicLit); ok && literal.Kind == token.STRING && strings.Contains(literal.Value, "..") {
			return true
		}
	}
	return false
}

// archiveArgumentsInspectEntry reports whether arguments refer to entryText or to an alias in entryNames.
func archiveArgumentsInspectEntry(arguments []ast.Expr, entryText string, entryNames map[string]bool) bool {
	for _, arg := range arguments {
		// An argument that uses a local copy of the entry name, such as name := f.Name, inspects the entry.
		if nodeUsesAnyIdent(arg, entryNames) {
			return true
		}
		// An argument that spells the entry expression itself, such as f.Name, inspects it too.
		if entryText != "" && strings.Contains(formatExpr(arg), entryText) {
			return true
		}
	}
	return false
}

// archiveJoinAssignedNames records local names in body assigned from joinCall or derived from them via path-producing operations.
//
// It scans body, skipping closures, to a fixed point so alias chains like target := filepath.Join(...); clean := filepath.Clean(target)
// reach containment checks without following non-path calls such as os.MkdirAll; returns an empty map when body or joinCall is nil.
func archiveJoinAssignedNames(body *ast.BlockStmt, joinCall *ast.CallExpr) map[string]bool {
	names := map[string]bool{}
	// Without a function body or a join call there are no path names to track.
	if body == nil || joinCall == nil {
		return names
	}
	// Repeat until no new name is added, so a chain such as target -> clean -> final is followed to its end.
	for {
		added := false
		ast.Inspect(body, func(node ast.Node) bool {
			if _, nested := node.(*ast.FuncLit); nested {
				return false
			}
			switch stmt := node.(type) {
			case *ast.ValueSpec:
				for i, name := range stmt.Names {
					// Skip blank names, names already tracked, and names without a value of their own.
					if name.Name == "_" || names[name.Name] || i >= len(stmt.Values) {
						continue
					}
					// A name set from the joined path, or from a path built on it, now holds the extraction target.
					if nodeContainsTarget(stmt.Values[i], joinCall) || isArchiveDerivedPathExpr(stmt.Values[i], names) {
						names[name.Name] = true
						added = true
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range stmt.Lhs {
					name, ok := lhs.(*ast.Ident)
					// Skip non-name targets, blank names, names already tracked, and names without a value of their own.
					if !ok || name.Name == "_" || names[name.Name] || i >= len(stmt.Rhs) {
						continue
					}
					// A name assigned from the joined path, or from a path built on it, now holds the extraction target.
					if nodeContainsTarget(stmt.Rhs[i], joinCall) || isArchiveDerivedPathExpr(stmt.Rhs[i], names) {
						names[name.Name] = true
						added = true
					}
				}
			}
			return true
		})
		// A pass that adds no name means every alias has been found.
		if !added {
			break
		}
	}
	return names
}

// isArchiveDerivedPathExpr reports whether expr derives a path value from a tracked archive path identifier in names.
// Arbitrary non-path calls such as os.MkdirAll or os.Create return false so their error or file results never alias the target path.
func isArchiveDerivedPathExpr(expr ast.Expr, names map[string]bool) bool {
	if expr == nil || len(names) == 0 {
		return false
	}
	switch node := expr.(type) {
	case *ast.Ident:
		return names[node.Name]
	case *ast.ParenExpr:
		return isArchiveDerivedPathExpr(node.X, names)
	case *ast.CallExpr:
		switch callName(node) {
		// Only path-shaping calls carry the target forward; os.MkdirAll(filepath.Dir(target), 0o755) returns an error, not a path.
		case "Clean", "Abs", "EvalSymlinks", "ToSlash", "FromSlash", "Join", "Dir":
			return nodeUsesAnyIdent(node, names)
		}
	}
	return false
}

// nodeContainsTarget reports whether root contains the exact AST node target, root itself included.
// It reports false when root or target is nil; a different node with the same text never matches.
func nodeContainsTarget(root ast.Node, target ast.Node) bool {
	if root == nil || target == nil {
		return false
	}
	found := false
	ast.Inspect(root, func(node ast.Node) bool {
		if found {
			return false
		}
		found = node == target
		return !found
	})
	return found
}

// nodeUsesAnyIdent reports whether root references any name in names.
// It reports false when root is nil or names is empty; any identifier with a matching spelling counts, selector field names included.
func nodeUsesAnyIdent(root ast.Node, names map[string]bool) bool {
	if root == nil || len(names) == 0 {
		return false
	}
	found := false
	ast.Inspect(root, func(node ast.Node) bool {
		if found {
			return false
		}
		ident, ok := node.(*ast.Ident)
		found = ok && names[ident.Name]
		return !found
	})
	return found
}
