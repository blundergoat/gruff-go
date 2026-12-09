// Package rule defines gruff-go's rule registry and analysers.
//
// This file provides AST context helpers for the cryptography checks.
package rule

import "go/ast"

// astParentMap records parent links for AST nodes under root.
// It returns a map from each node under root to its direct parent, with no entry for root itself, so a childless root gives an empty map.
func astParentMap(root ast.Node) map[ast.Node]ast.Node {
	parents := map[ast.Node]ast.Node{}
	stack := []ast.Node{}
	ast.Inspect(root, func(node ast.Node) bool {
		if node == nil {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			return true
		}
		if len(stack) > 0 {
			parents[node] = stack[len(stack)-1]
		}
		stack = append(stack, node)
		return true
	})
	return parents
}

// enclosingAssignmentContext returns the target-name context for a call nested in an assignment or value spec.
//
// It walks parents up from call and lets classify judge the target receiving it in the first enclosing assignment or value spec.
// A return statement or closure reached first, or no such ancestor at all, ends the walk with an empty word and false.
func enclosingAssignmentContext(call *ast.CallExpr, parents map[ast.Node]ast.Node, classify func(string) (string, bool)) (string, bool) {
	for parent := parents[call]; parent != nil; parent = parents[parent] {
		switch stmt := parent.(type) {
		case *ast.AssignStmt:
			return assignStmtContext(stmt, call, classify)
		case *ast.ValueSpec:
			return valueSpecContext(stmt, call, classify)
		// A value returned straight out has no receiving name, so only the function name or the call arguments can still mark it.
		case *ast.ReturnStmt:
			return "", false
		case *ast.FuncLit:
			return "", false
		}
	}
	return "", false
}

// assignStmtContext finds a security word on the assignment target receiving call's expression.
//
// Each value in stmt that contains call is paired with its same-position target, which exprTextContext searches using classify.
// It returns the first word classify accepts and true, or an empty word and false when no such target matches.
func assignStmtContext(stmt *ast.AssignStmt, call *ast.CallExpr, classify func(string) (string, bool)) (string, bool) {
	for index, expr := range stmt.Rhs {
		if !exprContainsNode(expr, call) || index >= len(stmt.Lhs) {
			continue
		}
		if word, ok := exprTextContext(stmt.Lhs[index], classify); ok {
			return word, true
		}
	}
	return "", false
}

// valueSpecContext finds a security word on the value-spec name receiving call's expression.
//
// Each value in spec that contains call is paired with its same-position name, and classify judges that name alone.
// It returns the first word classify accepts and true, or an empty word and false when no such name matches.
func valueSpecContext(spec *ast.ValueSpec, call *ast.CallExpr, classify func(string) (string, bool)) (string, bool) {
	for index, expr := range spec.Values {
		if !exprContainsNode(expr, call) || index >= len(spec.Names) {
			continue
		}
		if word, ok := classify(spec.Names[index].Name); ok {
			return word, true
		}
	}
	return "", false
}

// callArgumentContext finds a security word in any call argument expression.
//
// Each argument of call is searched in order by exprTextContext, with classify judging its identifiers, selectors, and string literals.
// It returns the first word found and true, or an empty word and false when no argument carries one.
func callArgumentContext(call *ast.CallExpr, classify func(string) (string, bool)) (string, bool) {
	for _, arg := range call.Args {
		if word, ok := exprTextContext(arg, classify); ok {
			return word, true
		}
	}
	return "", false
}

// exprTextContext scans identifiers, selectors, and string literals inside expr for a context word.
// It returns the first word classify accepts, in walk order, with true, or an empty word and false when nothing inside expr matches.
func exprTextContext(expr ast.Expr, classify func(string) (string, bool)) (string, bool) {
	var matched string
	ast.Inspect(expr, func(node ast.Node) bool {
		if matched != "" {
			return false
		}
		switch value := node.(type) {
		case *ast.Ident:
			if word, ok := classify(value.Name); ok {
				matched = word
				return false
			}
		case *ast.SelectorExpr:
			if word, ok := classify(value.Sel.Name); ok {
				matched = word
				return false
			}
		case *ast.BasicLit:
			if literal, ok := stringLiteral(value); ok {
				if word, matchedOK := classify(literal); matchedOK {
					matched = word
					return false
				}
			}
		}
		return true
	})
	return matched, matched != ""
}

// exprContainsNode reports whether target is expr itself or appears anywhere under it.
func exprContainsNode(expr ast.Expr, target ast.Node) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if found {
			return false
		}
		if node == target {
			found = true
			return false
		}
		return true
	})
	return found
}

// firstContextWord returns the first configured word present as a token in text.
//
// The earliest token of text equal to any entry in words decides, so token order rather than list order picks the word.
// It returns an empty word and false when no token of text matches.
func firstContextWord(text string, words []string) (string, bool) {
	tokens := tokenizeForMisspelling(text)
	for _, token := range tokens {
		for _, word := range words {
			if token == word {
				return word, true
			}
		}
	}
	return "", false
}
