// Package rule checks whether Go table tests use the fields they vary.
package rule

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/format"
	"go/token"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// UnreadCaseFieldRule reports varying fields never selected from a test's range variable.
type UnreadCaseFieldRule struct{}

// Definition returns the opt-in check and advice for intentionally unused values.
func (UnreadCaseFieldRule) Definition() Definition {
	return Definition{
		ID: "test-quality.unread-case-field", Title: "Test cases vary an unread field",
		Description: "Flags fields with different supplied values that a local table-driven Go test never reads from its case variable.",
		Pillar:      finding.PillarTestQuality, Severity: finding.SeverityWarning, Confidence: finding.ConfidenceMedium,
		Capability: CapabilityParser, DefaultEnabled: false, Tags: []string{"tests"},
		Remediation: "Use the field in the test setup or assertion, or remove it if it is obsolete.",
		FalsePositiveShapes: []FalsePositiveShape{{
			Shape:      "A table can carry values for a person to check by hand.",
			Mitigation: "Mark the field with a comment explaining the manual check.",
		}},
	}
}

// AnalyzeUnit inspects local slice and array literals in runnable tests.
// unit supplies Go bindings and source positions. ctx controls whether generated files participate.
// It returns one finding at each unread field declaration, or none for ambiguous row uses.
func (UnreadCaseFieldRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil || !isGoTestFile(unit.File.Path) || shouldSkipGeneratedUnit(unit, ctx) {
		return nil
	}
	testingNames := testingPackageNames(unit.AST)
	var findings []finding.Finding
	for _, decl := range unit.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || !isRunnableTestFunction(fn, testingNames) {
			continue
		}
		for _, field := range unreadCaseFields(fn.Body) {
			pos := unit.FileSet.Position(field.Pos())
			findings = append(findings, finding.Finding{
				File: unit.File.Path, Symbol: functionName(fn),
				Location: &finding.Location{Line: pos.Line, Column: pos.Column},
				Message:  fmt.Sprintf("Test cases vary %s but the test never reads it. Use %s in setup or an assertion, or remove it if obsolete.", field.Name, field.Name),
			})
		}
	}
	return findings
}

// unreadCaseFields returns unread declarations from single-use tables in body, including inline tables.
// A named table must occur exactly twice, at its declaration and its sole range expression.
func unreadCaseFields(body *ast.BlockStmt) []*ast.Ident {
	uses := make(map[*ast.Object]int)
	var loops []*ast.RangeStmt
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			if node.Obj != nil {
				uses[node.Obj]++
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE {
				loops = append(loops, node)
			}
		}
		return true
	})
	var unread []*ast.Ident
	for _, loop := range loops {
		row, ok := loop.Value.(*ast.Ident)
		if !ok || row.Obj == nil {
			continue
		}
		table := localCaseTable(loop.X, body, uses)
		if table == nil || len(table.Elts) < 2 {
			continue
		}
		used, clear := caseFieldReads(loop.Body, row.Obj)
		if clear {
			unread = append(unread, varyingCaseFields(table, used)...)
		}
	}
	return unread
}

// localCaseTable resolves expr when the declaration lies inside body and uses rules out other consumers.
// It returns nil for shared tables, reassignments and declarations with several results.
func localCaseTable(expr ast.Expr, body *ast.BlockStmt, uses map[*ast.Object]int) *ast.CompositeLit {
	expr = ast.Unparen(expr)
	if id, ok := expr.(*ast.Ident); ok {
		if id.Obj == nil || id.Obj.Pos() <= body.Pos() || id.Obj.Pos() >= body.End() || uses[id.Obj] != 2 {
			return nil
		}
		switch decl := id.Obj.Decl.(type) {
		case *ast.AssignStmt:
			if decl.Tok != token.DEFINE || len(decl.Lhs) != 1 || len(decl.Rhs) != 1 {
				return nil
			}
			expr = decl.Rhs[0]
		case *ast.ValueSpec:
			if len(decl.Names) != 1 || len(decl.Values) != 1 {
				return nil
			}
			expr = decl.Values[0]
		default:
			return nil
		}
	}
	table, _ := ast.Unparen(expr).(*ast.CompositeLit)
	return table
}

// caseFieldReads follows row into closures in body by binding, so a shadowing name cannot hide a gap.
// A bare reference can expose every field to another reader. In that case the second result is false.
func caseFieldReads(body *ast.BlockStmt, row *ast.Object) (map[string]bool, bool) {
	used := make(map[string]bool)
	writes := make(map[ast.Expr]bool)
	clear := true
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			// Only a plain assignment replaces the value without reading it first.
			if node.Tok == token.ASSIGN {
				for _, target := range node.Lhs {
					writes[ast.Unparen(target)] = true
				}
			}
		case *ast.SelectorExpr:
			if base, ok := ast.Unparen(node.X).(*ast.Ident); ok && base.Obj == row {
				if !writes[node] {
					used[node.Sel.Name] = true
				}
				return false
			}
		case *ast.Ident:
			if node.Obj == row {
				clear = false
			}
		}
		return clear
	})
	return used, clear
}

// caseTableFields returns the fields of an anonymous struct table in positional order.
// It adds manual fields and labels to used so that skipping them preserves the other offsets.
func caseTableFields(table *ast.CompositeLit, used map[string]bool) []*ast.Ident {
	array, ok := table.Type.(*ast.ArrayType)
	if !ok {
		return nil
	}
	record, ok := array.Elt.(*ast.StructType)
	if !ok {
		return nil
	}
	var fields []*ast.Ident
	for _, field := range record.Fields.List {
		if len(field.Names) == 0 {
			return nil
		}
		fields = append(fields, field.Names...)
		manual := strings.Contains(strings.ToLower(field.Doc.Text()+field.Comment.Text()), "manual")
		for _, name := range field.Names {
			if manual || caseLabel(name.Name, field.Type) {
				used[name.Name] = true
			}
		}
	}
	return fields
}

// varyingCaseFields maps keyed and positional rows in table to declarations in source order.
// It returns only varying fields absent from used. Omitted keys supply no evidence of variation.
func varyingCaseFields(table *ast.CompositeLit, used map[string]bool) []*ast.Ident {
	fields := caseTableFields(table, used)
	if len(fields) == 0 {
		return nil
	}
	first := make(map[string]string)
	varies := make(map[string]bool)
	for _, element := range table.Elts {
		row, ok := element.(*ast.CompositeLit)
		if !ok || row.Type != nil {
			return nil
		}
		for index, supplied := range row.Elts {
			if index >= len(fields) {
				return nil
			}
			name := fields[index].Name
			if pair, ok := supplied.(*ast.KeyValueExpr); ok {
				key, ok := pair.Key.(*ast.Ident)
				if !ok {
					return nil
				}
				name, supplied = key.Name, pair.Value
			}
			if used[name] || varies[name] {
				continue
			}
			text := caseValueText(supplied)
			if previous, seen := first[name]; seen {
				varies[name] = previous != text
			} else {
				first[name] = text
			}
		}
	}
	var unread []*ast.Ident
	for _, field := range fields {
		if varies[field.Name] {
			unread = append(unread, field)
		}
	}
	return unread
}

// caseLabel returns whether name and fieldType suggest a label for the reader.
func caseLabel(name string, fieldType ast.Expr) bool {
	switch strings.ToLower(name) {
	case "_", "name", "testname", "casename", "label", "title", "description", "desc":
		return true
	case "test", "testcase", "doc":
		id, ok := fieldType.(*ast.Ident)
		return ok && id.Name == "string"
	}
	return false
}

// caseValueText normalises the spelling of value for comparison across rows.
// It returns the visible expression for non-literals without evaluating any test code.
func caseValueText(value ast.Expr) string {
	value = ast.Unparen(value)
	if literal, ok := value.(*ast.BasicLit); ok {
		parsed := constant.MakeFromLiteral(literal.Value, literal.Kind, 0)
		return literal.Kind.String() + ":" + parsed.ExactString()
	}
	var text strings.Builder
	if err := format.Node(&text, token.NewFileSet(), value); err != nil {
		return ""
	}
	return text.String()
}
