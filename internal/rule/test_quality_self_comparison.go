// Package rule implements parser-only checks for Go source.
//
// This file locates Testify equality checks whose actual and expected operands read the same value.
package rule

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// SelfComparisonRule reports reflexive equality checks on the same binding in runnable Go tests.
type SelfComparisonRule struct{}

// Definition returns this opt-in parser rule's catalogue entry and remediation for independent expectations.
func (SelfComparisonRule) Definition() Definition {
	return Definition{
		ID: "test-quality.self-comparison", Title: "Testify equality compares a value with itself",
		Description: "Flags Testify Equal or Equalf calls comparing the same variable or constant whose type is inferred from a string, integer or rune literal in this file.",
		Pillar:      finding.PillarTestQuality, Severity: finding.SeverityWarning, Confidence: finding.ConfidenceHigh,
		Capability: CapabilityParser, DefaultEnabled: false, Tags: []string{"tests"},
		Remediation: "Preserve the expected value before reading the actual result, and compare the two.",
	}
}

// AnalyzeUnit checks Testify's assert and require imports in runnable tests, including their subtests.
// unit supplies the AST and source positions, and ctx governs generated-file inclusion.
// Returns one finding per self-comparison with the location and enclosing test.
func (SelfComparisonRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil || !isGoTestFile(unit.File.Path) || shouldSkipGeneratedUnit(unit, ctx) {
		return nil
	}
	assertNames := packageImportNames(unit.AST, "github.com/stretchr/testify/assert", "assert")
	requireNames := packageImportNames(unit.AST, "github.com/stretchr/testify/require", "require")
	if len(assertNames)+len(requireNames) == 0 {
		return nil
	}
	testingNames := testingPackageNames(unit.AST)
	var findings []finding.Finding
	for _, decl := range unit.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || !isRunnableTestFunction(fn, testingNames) {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || !isTestifyEquality(call, assertNames, requireNames) {
				return true
			}
			expected, ok := ast.Unparen(call.Args[1]).(*ast.Ident)
			actual, same := ast.Unparen(call.Args[2]).(*ast.Ident)
			if !ok || !same || expected.Obj == nil || expected.Obj != actual.Obj || !hasReflexiveLiteralType(expected) {
				return true
			}
			position := unit.FileSet.Position(call.Pos())
			findings = append(findings, finding.Finding{
				Message: fmt.Sprintf("Testify compares %s with itself; the equality cannot detect a wrong result", expected.Name),
				File:    unit.File.Path, Location: &finding.Location{Line: position.Line, Column: position.Column}, Symbol: functionName(fn),
			})
			return true
		})
	}
	return findings
}

// isTestifyEquality resolves a qualified Equal or Equalf call against the import names from this source file.
// assertNames and requireNames identify local names of those imports. Go's parser binds local shadows to their declarations.
// Returns true when call invokes a supported package function with both operands present.
func isTestifyEquality(call *ast.CallExpr, assertNames, requireNames map[string]bool) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) < 3 || (sel.Sel.Name != "Equal" && sel.Sel.Name != "Equalf") {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Obj == nil && (assertNames[pkg.Name] || requireNames[pkg.Name])
}

// hasReflexiveLiteralType checks the binding's inferred type at declaration, which later assignments preserve.
// Returns true when operand has a string, integer or rune literal initializer and an inferred type.
func hasReflexiveLiteralType(operand *ast.Ident) bool {
	var value ast.Expr
	switch decl := operand.Obj.Decl.(type) {
	case *ast.AssignStmt:
		if decl.Tok != token.DEFINE || len(decl.Lhs) != len(decl.Rhs) {
			return false
		}
		for i, expr := range decl.Lhs {
			if id, ok := expr.(*ast.Ident); ok && id.Obj == operand.Obj {
				value = decl.Rhs[i]
			}
		}
	case *ast.ValueSpec:
		if decl.Type != nil || len(decl.Names) != len(decl.Values) {
			return false
		}
		for i, id := range decl.Names {
			if id.Obj == operand.Obj {
				value = decl.Values[i]
			}
		}
	}
	literal, ok := ast.Unparen(value).(*ast.BasicLit)
	return ok && (literal.Kind == token.STRING || literal.Kind == token.INT || literal.Kind == token.CHAR)
}
