// Package rule checks command exits that skip a deferred temporary-file removal.
package rule

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// ExitBeforeDeferredCleanupRule checks a command's direct error exits while a local temporary file awaits removal.
type ExitBeforeDeferredCleanupRule struct{}

// Definition returns the opt-in warning and advice for preserving the failure status.
func (ExitBeforeDeferredCleanupRule) Definition() Definition {
	return Definition{
		ID: "maintainability.exit-before-deferred-cleanup", Title: "Exit skips deferred temporary file removal",
		Description: "Flags a nonzero os.Exit in package main that skips a deferred os.Remove of a local temporary file.",
		Pillar:      finding.PillarMaintain, Severity: finding.SeverityWarning, Confidence: finding.ConfidenceMedium,
		Capability: CapabilityParser, DefaultEnabled: false, Tags: []string{"errors", "lifecycle"},
		Remediation: "Return an error or status from the function that owns the file. Let the caller exit with the same nonzero status after deferred cleanup runs.",
		FalsePositiveShapes: []FalsePositiveShape{{
			Shape:      "A helper can remove the file through a path saved elsewhere.",
			Mitigation: "Check who owns the path and whether the helper already attempted removal before changing the exit.",
		}},
	}
}

// AnalyzeUnit checks named command functions using the file's os import names and local bindings.
// unit supplies syntax and locations. ctx controls generated files.
// It returns warnings at direct failure exits, or none for library, test and example files.
func (ExitBeforeDeferredCleanupRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil || unit.AST.Name.Name != "main" || !isProductionCodePath(unit.File.Path) || shouldSkipGeneratedUnit(unit, ctx) {
		return nil
	}
	osNames := packageImportNames(unit.AST, "os", "os")
	if len(osNames) == 0 {
		return nil
	}
	scan := cleanupScan{unit: unit, osNames: osNames}
	for _, decl := range unit.AST.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			scan.function = functionName(fn)
			scan.walk(fn.Body.List, pendingRemoval{})
		}
	}
	return scan.findings
}

// cleanupScan holds the common file and position data for each command function.
type cleanupScan struct {
	unit     parser.Unit
	osNames  map[string]bool
	function string
	findings []finding.Finding
}

// pendingRemoval follows one local binding. A new temporary file replaces the one being followed.
type pendingRemoval struct {
	file     *ast.Ident
	deferred bool
}

// walk checks statements in execution order. Each arm gets its own copy of pending
// because a defer registered on one branch cannot establish cleanup on the other.
// It appends warnings to the scan and returns no value.
func (scan *cleanupScan) walk(statements []ast.Stmt, pending pendingRemoval) {
	for _, stmt := range statements {
		switch current := stmt.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt:
			return
		case *ast.AssignStmt:
			if file := scan.createdTemp(current); file != nil {
				pending = pendingRemoval{file: file}
				continue
			}
		case *ast.DeferStmt:
			if pending.file != nil && scan.removesTemp(current.Call, pending.file) {
				pending.deferred = true
				continue
			}
		case *ast.ExprStmt:
			if exit := scan.osCall(current.X, "Exit"); exit != nil {
				if pending.deferred && literalFailure(exit) {
					scan.report(exit, pending.file)
				}
				return
			}
		case *ast.IfStmt:
			scan.branches(current, pending)
		case *ast.BlockStmt:
			scan.walk(current.List, pending)
		}
		if pending.file != nil && cleanupUncertain(stmt, pending.file) {
			pending = pendingRemoval{}
		}
	}
}

// branches checks both arms of branch after its initializer and condition have run.
// pending comes from before the if. A possible cleanup in the condition invalidates it for both arms.
// Returns no value.
func (scan *cleanupScan) branches(branch *ast.IfStmt, pending pendingRemoval) {
	if pending.file != nil && (cleanupUncertain(branch.Init, pending.file) || cleanupUncertain(branch.Cond, pending.file)) {
		pending = pendingRemoval{}
	}
	scan.walk(branch.Body.List, pending)
	if branch.Else != nil {
		scan.walk([]ast.Stmt{branch.Else}, pending)
	}
}

// osCall returns the direct call to the named os function in expr, or nil.
// Imported names have no local object. A parameter named like the package has one even if declared in an outer block.
func (scan *cleanupScan) osCall(expr ast.Expr, name string) *ast.CallExpr {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return nil
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != name {
		return nil
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok || receiver.Obj != nil || !scan.osNames[receiver.Name] {
		return nil
	}
	return call
}

// createdTemp returns the file identifier newly declared by assignment, or nil for any other binding or constructor.
func (scan *cleanupScan) createdTemp(assignment *ast.AssignStmt) *ast.Ident {
	if assignment.Tok != token.DEFINE || len(assignment.Lhs) != 2 || len(assignment.Rhs) != 1 {
		return nil
	}
	file, ok := assignment.Lhs[0].(*ast.Ident)
	if !ok || file.Obj == nil || file.Obj.Decl != assignment {
		return nil
	}
	call := scan.osCall(assignment.Rhs[0], "CreateTemp")
	if call == nil || len(call.Args) != 2 {
		return nil
	}
	return file
}

// removesTemp reports whether call directly removes the result of Name on the original file binding.
func (scan *cleanupScan) removesTemp(call *ast.CallExpr, file *ast.Ident) bool {
	if scan.osCall(call, "Remove") == nil || len(call.Args) != 1 {
		return false
	}
	name, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(name.Args) != 0 {
		return false
	}
	method, ok := name.Fun.(*ast.SelectorExpr)
	if !ok || method.Sel.Name != "Name" {
		return false
	}
	receiver, ok := method.X.(*ast.Ident)
	return ok && receiver.Obj == file.Obj
}

// cleanupUncertain reports whether node can change the tracked file binding, attempt cleanup or hand work to a child.
// A call to Close alone leaves the path on disk. A possible removal in one arm stops proof after the branches join.
func cleanupUncertain(node ast.Node, file *ast.Ident) bool {
	if node == nil {
		return false
	}
	unclear := false
	ast.Inspect(node, func(child ast.Node) bool {
		if unclear {
			return false
		}
		switch expr := child.(type) {
		case *ast.AssignStmt:
			for _, target := range expr.Lhs {
				if ident, ok := ast.Unparen(target).(*ast.Ident); ok && ident.Obj == file.Obj {
					unclear = true
				}
			}
		case *ast.UnaryExpr:
			ident, ok := ast.Unparen(expr.X).(*ast.Ident)
			unclear = expr.Op == token.AND && ok && ident.Obj == file.Obj
		case *ast.CallExpr:
			if method, ok := expr.Fun.(*ast.SelectorExpr); ok {
				switch method.Sel.Name {
				case "Start", "StartProcess", "Remove", "RemoveAll", "Rename":
					unclear = true
				}
			}
		case *ast.RangeStmt, *ast.GoStmt, *ast.FuncLit, *ast.BranchStmt, *ast.LabeledStmt:
			unclear = true
		}
		return !unclear
	})
	return unclear
}

// literalFailure reports whether exit has one nonzero integer literal argument in any Go integer base.
func literalFailure(exit *ast.CallExpr) bool {
	if len(exit.Args) != 1 {
		return false
	}
	literal, ok := ast.Unparen(exit.Args[0]).(*ast.BasicLit)
	if !ok || literal.Kind != token.INT {
		return false
	}
	status, err := strconv.ParseInt(literal.Value, 0, 64)
	return err == nil && status != 0
}

// report records the exit location and names the deferred removal of file. Returns no value.
func (scan *cleanupScan) report(exit *ast.CallExpr, file *ast.Ident) {
	position := scan.unit.FileSet.Position(exit.Pos())
	scan.findings = append(scan.findings, finding.Finding{
		File: scan.unit.File.Path, Symbol: scan.function,
		Location: &finding.Location{Line: position.Line, Column: position.Column},
		Message:  fmt.Sprintf("os.Exit skips deferred os.Remove(%s.Name()). Return the failure to a caller that exits after cleanup.", file.Name),
	})
}
