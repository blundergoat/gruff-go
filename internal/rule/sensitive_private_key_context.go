// Package rule checks source evidence before deciding whether a PEM header is a credential warning.
//
// It recognises a masked, empty or placeholder body in any file, and Go syntax that defines a parser pattern, looks for a delimiter, or wraps a caller's key.
// Only the exact matched literal can be exempted; a literal holding a second header or key body beside the marker keeps its finding.
// If parsing is unavailable, the developer keeps the warning for review.
package rule

import (
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// maskedPrivateKeyBody matches the text after a header for as long as it holds only mask characters, line breaks, indentation and comment marks.
var maskedPrivateKeyBody = regexp.MustCompile(`^(?:[ \t\r\n#/*.X]|\\[nrt])*`)

// keylessPrivateKeyBody matches what stands between two markers without a key: line breaks, indentation and comment marks, and at most one
// placeholder in angle brackets, such as <your key here>.
//
// The placeholder is at most 60 plain characters. A key is longer, and most of its lines hold a plus sign, a slash or an equals sign.
var keylessPrivateKeyBody = regexp.MustCompile(`^(?:[ \t\r#/]|\\(?:[nrt]|\r?\n)|\n(?:[ \t]*\*)?)*` +
	`(?:<[A-Za-z0-9 _.,'-]{1,60}>(?:[ \t\r#/]|\\(?:[nrt]|\r?\n)|\n(?:[ \t]*\*)?)*)?`)

// privateKeyBodyPattern matches the part of a regexp that describes a key: character classes, escapes, wildcards, groups and repeats.
var privateKeyBodyPattern = regexp.MustCompile(`^(?:\[(?:\\.|[^\]\\]){1,40}\]|\\.|\{[0-9,]+\}|[.*+?():|\s])+$`)

// isMaskedPrivateKey reports whether a mask stands where the key should be: a run of three or more dots, asterisks or capital X.
//
// source is the whole file, marker the header and bodyStart the offset right after it. FAMILY-CONTRACT.md section 5 defines the mask.
// It returns false for an empty body, for other text such as the first letters of a key, and when the matching footer does not follow.
func isMaskedPrivateKey(source string, marker string, bodyStart int) bool {
	body := maskedPrivateKeyBody.FindString(source[bodyStart:])
	if !strings.HasPrefix(source[bodyStart+len(body):], closingPrivateKeyMarker(marker)) {
		return false
	}
	return strings.Contains(body, "...") || strings.Contains(body, "***") || strings.Contains(body, "XXX")
}

// isPrivateKeyBlockWithoutKey reports whether nothing, or only a placeholder in angle brackets, stands between a header and its footer.
//
// source is the whole file, marker the header and bodyStart the offset right after it. FAMILY-CONTRACT.md section 5 defines both forms.
// It returns false for any other text and when the matching footer does not follow, so a bare header keeps its finding.
func isPrivateKeyBlockWithoutKey(source string, marker string, bodyStart int) bool {
	body := keylessPrivateKeyBody.FindString(source[bodyStart:])
	return strings.HasPrefix(source[bodyStart+len(body):], closingPrivateKeyMarker(marker))
}

// closingPrivateKeyMarker returns the footer that ends a PEM block opened by marker.
func closingPrivateKeyMarker(marker string) string {
	return strings.Replace(marker, "-----BEGIN ", "-----END ", 1)
}

// privateKeyMarkerCandidate identifies one PEM header found in a developer's Go source.
//
// Its byte span ties a possible exemption to one parsed literal, even when a line contains other headers.
// The source unit supplies the AST and file positions; without them, the rule keeps the warning.
type privateKeyMarkerCandidate struct {
	unit   parser.Unit
	marker string
	start  int
	end    int
	// callerParameters holds the file's function parameters, and stringsImports its local names for the strings package.
	callerParameters map[*ast.Object]bool
	stringsImports   map[string]bool
}

// isGoPrivateKeyParserMarker accepts a matched header only when parsed Go code uses that exact literal as a native pattern or delimiter.
//
// The scan keeps warning when a file has no AST, as happens when a Go file exceeds the configured deep-scan budget.
//
// unit supplies the AST and FileSet, marker is the matched header text, and matchStart and matchEnd are its byte offsets in the file.
// It returns true when a native regexp, strings or bytes call, or a PEM re-wrap of a function parameter, uses that exact literal span.
// It returns false when unit lacks an AST or FileSet, or when nothing in the file qualifies, which keeps the finding.
func isGoPrivateKeyParserMarker(unit parser.Unit, marker string, matchStart int, matchEnd int) bool {
	// Without parsed syntax, a header may be embedded key material that the developer needs to inspect.
	if unit.AST == nil || unit.FileSet == nil {
		return false
	}
	regexpImports := packageImportNames(unit.AST, "regexp", "regexp")
	// go-re2 has the same functions as regexp, so a project can switch by changing the import.
	maps.Copy(regexpImports, packageImportNames(unit.AST, "github.com/wasilibs/go-re2", "re2"))
	stringsImports := packageImportNames(unit.AST, "strings", "strings")
	searchImports := packageImportNames(unit.AST, "bytes", "bytes")
	maps.Copy(searchImports, stringsImports)
	candidate := privateKeyMarkerCandidate{
		unit: unit, marker: marker, start: matchStart, end: matchEnd,
		callerParameters: functionParameterObjects(unit.AST), stringsImports: stringsImports,
	}
	matchedParserMarker := false
	ast.Inspect(unit.AST, func(node ast.Node) bool {
		// Once this header qualifies for an exemption, other source nodes do not change its classification.
		if matchedParserMarker {
			return false
		}
		// Only the expression that owns the matched literal can explain why this header appears in source.
		switch typed := node.(type) {
		case *ast.CallExpr:
			matchedParserMarker = isNativePrivateKeyMarkerCall(candidate, typed, regexpImports, searchImports)
		case *ast.BinaryExpr:
			matchedParserMarker = isCallerProvidedPrivateKeyRewrap(candidate, lastThreePieces(typed))
		case *ast.CompositeLit:
			for first := 0; first+2 < len(typed.Elts) && !matchedParserMarker; first++ {
				matchedParserMarker = isCallerProvidedPrivateKeyRewrap(candidate, typed.Elts[first:first+3])
			}
		}
		return !matchedParserMarker
	})
	return matchedParserMarker
}

// isNativePrivateKeyMarkerCall recognizes a regexp pattern, or the text that a strings or bytes call looks for, when it holds no key.
//
// A similarly named local value or a marker in another argument leaves the warning visible.
//
// candidate is the matched header span, and call is the call expression under inspection.
// regexpImports holds the file's names for the regexp package, and searchImports those for the strings and bytes packages.
// It returns true when that argument is exactly the marker or a pattern for a key, and false for any other call, receiver or argument.
func isNativePrivateKeyMarkerCall(candidate privateKeyMarkerCandidate, call *ast.CallExpr,
	regexpImports map[string]bool, searchImports map[string]bool) bool {
	selector, isSelector := call.Fun.(*ast.SelectorExpr)
	// An unqualified or computed call does not prove which parser operation uses the header.
	if !isSelector {
		return false
	}
	packageName, isPackageName := selector.X.(*ast.Ident)
	// A local receiver can have the same method name as the standard library.
	if !isPackageName || packageName.Obj != nil {
		return false
	}
	// A regexp pattern names a format and contains no private-key body.
	if regexpImports[packageName.Name] && len(call.Args) == 1 &&
		(selector.Sel.Name == "Compile" || selector.Sel.Name == "MustCompile") {
		return isExactPrivateKeyMarkerLiteral(candidate, call.Args[0]) || isPrivateKeyBlockPattern(candidate, call.Args[0])
	}
	// A search such as HasPrefix or ReplaceAll takes the text it looks for second. The header may not be the value it works on.
	return searchImports[packageName.Name] && len(call.Args) > 1 && isExactPrivateKeyMarkerLiteral(candidate, searchedText(call.Args[1]))
}

// searchedText returns the literal behind an argument that is a []byte conversion, a constant of the same file, or both.
// Any other argument comes back without its conversion.
func searchedText(argument ast.Expr) ast.Expr {
	if conversion, isCall := argument.(*ast.CallExpr); isCall && len(conversion.Args) == 1 {
		if _, isSlice := conversion.Fun.(*ast.ArrayType); isSlice {
			argument = conversion.Args[0]
		}
	}
	name, isName := argument.(*ast.Ident)
	if !isName || name.Obj == nil || name.Obj.Kind != ast.Con {
		return argument
	}
	if declaration, isDeclared := name.Obj.Decl.(*ast.ValueSpec); isDeclared {
		for index, declared := range declaration.Names {
			if declared.Obj == name.Obj && index < len(declaration.Values) {
				return declaration.Values[index]
			}
		}
	}
	return argument
}

// isPrivateKeyBlockPattern reports whether a regexp pattern describes keys, as in `(BEGIN…-----\s[A-Za-z0-9+/\s]*\s-----END…)`.
//
// Only regexp syntax may follow each header up to its footer or the end, so key text there keeps the warning.
// The pattern may be joined to text before it. The candidate header must then be in the last piece.
func isPrivateKeyBlockPattern(candidate privateKeyMarkerCandidate, pattern ast.Expr) bool {
	value, holdsMarker := literalHoldingMarker(candidate, lastPiece(pattern))
	if !holdsMarker {
		return false
	}
	for _, block := range strings.Split(value, candidate.marker)[1:] {
		body, _, _ := strings.Cut(block, closingPrivateKeyMarker(candidate.marker))
		if !privateKeyBodyPattern.MatchString(body) {
			return false
		}
	}
	return true
}

// isExactPrivateKeyMarkerLiteral requires the candidate's source span to fall inside one complete string literal with no authored body.
//
// A developer who places a second header or key bytes beside the marker still receives a finding for that source.
//
// candidate supplies the marker and its byte span, and expression is the argument or operand that may hold it.
// It returns true when the decoded literal is the marker alone, or the marker followed by a newline or by a backslash and n.
// It returns false for a non-string expression, a span outside the literal's quotes, an undecodable value, or any other text.
func isExactPrivateKeyMarkerLiteral(candidate privateKeyMarkerCandidate, expression ast.Expr) bool {
	value, holdsMarker := literalHoldingMarker(candidate, expression)
	return holdsMarker && (value == candidate.marker || value == candidate.marker+"\n" || value == candidate.marker+`\n`)
}

// literalHoldingMarker returns the decoded text of expression when it is the string literal that holds the candidate's source span.
// It returns false for a non-string expression, a span outside the literal's quotes and an undecodable value.
func literalHoldingMarker(candidate privateKeyMarkerCandidate, expression ast.Expr) (string, bool) {
	literal, isLiteral := expression.(*ast.BasicLit)
	// Joined strings or non-string expressions can hide body text, so they keep the warning.
	if !isLiteral || literal.Kind != token.STRING {
		return "", false
	}
	literalStart := candidate.unit.FileSet.Position(literal.Pos()).Offset
	literalEnd := candidate.unit.FileSet.Position(literal.End()).Offset
	// The exact header being judged must belong to this literal, even when another header shares its source line.
	if candidate.start < literalStart+1 || candidate.end > literalEnd-1 {
		return "", false
	}
	// An undecodable literal cannot prove that it contains only a delimiter.
	return stringLiteral(literal)
}

// lastPiece returns the last piece of a joined string, and any other expression unchanged.
func lastPiece(expression ast.Expr) ast.Expr {
	if join, isJoin := expression.(*ast.BinaryExpr); isJoin && join.Op == token.ADD {
		return join.Y
	}
	return expression
}

// lastThreePieces returns the last three pieces of a joined string, or nil when join has fewer.
// Go can only join or compare strings, and comparing a marker is harmless too, so the operators need no check.
func lastThreePieces(join *ast.BinaryExpr) []ast.Expr {
	before, isJoin := join.X.(*ast.BinaryExpr)
	if !isJoin {
		return nil
	}
	return []ast.Expr{lastPiece(before.X), before.Y, join.Y}
}

// isCallerProvidedPrivateKeyRewrap keeps a header quiet when code wraps a function parameter in the matching PEM header and footer.
//
// The payload check is bounded syntax over direct parameter writes and address-of expressions; it does not prove the payload's origin.
//
// candidate is the matched header span, and parts are three pieces of a joined string or three neighbours in a list, or nil.
// It returns true for that header, then the caller's text, then the matching END footer, and false otherwise.
func isCallerProvidedPrivateKeyRewrap(candidate privateKeyMarkerCandidate, parts []ast.Expr) bool {
	// The source must put the isolated opening marker immediately before the caller's payload.
	if len(parts) != 3 || !isExactPrivateKeyMarkerLiteral(candidate, parts[0]) {
		return false
	}
	footer, isFooter := stringLiteral(parts[2])
	// A different or absent closing marker leaves the source ambiguous for the developer.
	if !isFooter || strings.TrimSpace(footer) != closingPrivateKeyMarker(candidate.marker) {
		return false
	}
	return isCallerText(candidate, parts[0], parts[1]) || isCallerTextBuilder(candidate, parts[0], parts[1])
}

// isCallerText reports whether text is a function parameter, or a slice of one, that holds only what the caller passed in.
//
// A literal or unrelated local value could contain authored key material, and so could a parameter after a direct write.
// Before rewrap, the header of the candidate's wrapper, code may only strip the markers and line breaks from the parameter.
func isCallerText(candidate privateKeyMarkerCandidate, rewrap ast.Node, text ast.Expr) bool {
	if slice, isSlice := text.(*ast.SliceExpr); isSlice {
		text = slice.X
	}
	name, isName := text.(*ast.Ident)
	return isName && candidate.callerParameters[name.Obj] && isCallerDerivedPrivateKeyPayload(candidate, rewrap, name)
}

// isCallerTextBuilder reports whether text is builder.String() for a strings.Builder that receives only the caller's text and line breaks.
//
// The builder must be declared as in `var b strings.Builder`, and all its other uses must be method calls, so assigning it or passing it on
// keeps the warning.
// candidate supplies the parsed file, and rewrap is the header of its wrapper, before which the parameter may not be rewritten.
func isCallerTextBuilder(candidate privateKeyMarkerCandidate, rewrap ast.Node, text ast.Expr) bool {
	builder, _ := flattenChain(text)
	if builder == nil || builder.Obj == nil {
		return false
	}
	declaration, isDeclared := builder.Obj.Decl.(*ast.ValueSpec)
	if !isDeclared {
		return false
	}
	typePackage, typeName := flattenChain(declaration.Type)
	if typePackage == nil || !candidate.stringsImports[typePackage.Name] || !slices.Equal(typeName, []string{"Builder"}) {
		return false
	}
	unexplainedUses := -1 // the declaration itself
	ast.Inspect(candidate.unit.AST, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.Ident:
			if typed.Obj == builder.Obj {
				unexplainedUses++
			}
		case *ast.CallExpr:
			method, isMethod := typed.Fun.(*ast.SelectorExpr)
			if isMethod && isPrivateKeyPayloadName(method.X, builder.Obj) && !slices.ContainsFunc(typed.Args, func(argument ast.Expr) bool {
				piece, isLiteral := stringLiteral(argument)
				return !(isLiteral && strings.TrimSpace(piece) == "") && !isCallerText(candidate, rewrap, argument)
			}) {
				unexplainedUses--
			}
		}
		return true
	})
	return unexplainedUses == 0
}

// isCallerDerivedPrivateKeyPayload allows only a prior strings strip of the same marker among direct writes to the wrapped parameter.
//
// The exemption uses exact marker spans and a bounded syntax check of direct parameter writes and address-of expressions.
// A parenthesized target such as (payload) = text, or a write after the wrapper in source order, is not seen and leaves the exemption.
//
// candidate supplies the parsed file and marker, rewrap is the wrapper's header, and payload is the parameter identifier it wraps.
// It returns false after a disallowed direct write, range target or address-of of payload earlier in source than rewrap, and true otherwise.
func isCallerDerivedPrivateKeyPayload(candidate privateKeyMarkerCandidate, rewrap ast.Node, payload *ast.Ident) bool {
	callerDerived := true
	ast.Inspect(candidate.unit.AST, func(node ast.Node) bool {
		// Once the payload origin is uncertain, later source cannot restore this match's exemption.
		if !callerDerived {
			return false
		}
		switch change := node.(type) {
		case *ast.AssignStmt:
			// An assignment before the wrapper can replace the caller's bytes with authored source text.
			if change.Pos() >= rewrap.Pos() {
				return true
			}
			for _, left := range change.Lhs {
				name, isName := left.(*ast.Ident)
				// Only a bare identifier bound to this parameter counts; a parenthesized target is skipped and leaves the exemption in place.
				if !isName || name.Obj != payload.Obj {
					continue
				}
				// Each direct write before the wrapper must be a lone = assignment of a strip of this marker; := or multi-target writes keep the finding.
				callerDerived = change.Tok == token.ASSIGN && len(change.Lhs) == 1 && len(change.Rhs) == 1 &&
					isCallerMarkerStrip(change.Rhs[0], payload.Obj, candidate.marker, candidate.stringsImports)
				return callerDerived
			}
		case *ast.RangeStmt:
			// A range target can overwrite the same name without an ordinary assignment statement.
			if change.Pos() < rewrap.Pos() && (isPrivateKeyPayloadName(change.Key, payload.Obj) ||
				isPrivateKeyPayloadName(change.Value, payload.Obj)) {
				callerDerived = false
				return false
			}
		case *ast.UnaryExpr:
			// Passing the parameter's address away before wrapping makes its value impossible to prove with parser-only evidence.
			if change.Op == token.AND && change.Pos() < rewrap.Pos() && isPrivateKeyPayloadName(change.X, payload.Obj) {
				callerDerived = false
				return false
			}
		}
		return true
	})
	return callerDerived
}

// isPrivateKeyPayloadName checks whether an expression names the same caller parameter used by the PEM wrapper.
//
// binding is the parameter object the wrapper's payload resolves to, and expression may be nil, as an absent range key or value is.
// It returns true only when expression is an identifier resolved to binding, and false for anything else, including a parenthesized name.
func isPrivateKeyPayloadName(expression ast.Expr, binding *ast.Object) bool {
	name, isName := expression.(*ast.Ident)
	return isName && name.Obj == binding
}

// isCallerMarkerStrip recognizes a native string operation that only removes PEM delimiters or line breaks from the wrapped parameter.
//
// An unrelated replacement or a shadowed package may introduce authored data and keeps the warning.
//
// expression is the right-hand side assigned to the payload, binding is that parameter's object, and marker is the header it may remove.
// stringsImports holds the file's local names for the strings package, so a shadowed or unrelated package name never qualifies.
// It returns true for TrimSpace, or for ReplaceAll with an empty replacement, TrimPrefix, or TrimSuffix of binding by marker,
// its matching END footer, or newline/whitespace literals, and false otherwise.
func isCallerMarkerStrip(expression ast.Expr, binding *ast.Object, marker string, stringsImports map[string]bool) bool {
	call, isCall := expression.(*ast.CallExpr)
	// Only a direct native string call establishes that the parameter remains caller-derived.
	if !isCall {
		return false
	}
	selector, isSelector := call.Fun.(*ast.SelectorExpr)
	// A method on an unrelated object is not a standard-library delimiter operation.
	if !isSelector {
		return false
	}
	packageName, isPackageName := selector.X.(*ast.Ident)
	// A shadowed or absent import cannot prove what the operation does to the payload.
	if !isPackageName || packageName.Obj != nil || !stringsImports[packageName.Name] || len(call.Args) == 0 ||
		!isPrivateKeyPayloadName(call.Args[0], binding) {
		return false
	}
	if selector.Sel.Name == "TrimSpace" && len(call.Args) == 1 {
		return true
	}
	if len(call.Args) < 2 {
		return false
	}
	delimiter, isDelimiter := stringLiteral(call.Args[1])
	// The strip must remove only this marker, its matching footer, or line-break whitespace, never arbitrary text.
	if !isDelimiter || !isPrivateKeyNormalizationDelimiter(delimiter, marker) {
		return false
	}
	// ReplaceAll is safe only with an empty replacement; the trim calls have no replacement argument.
	if selector.Sel.Name == "ReplaceAll" && len(call.Args) == 3 {
		replacement, isReplacement := stringLiteral(call.Args[2])
		return isReplacement && replacement == ""
	}
	return len(call.Args) == 2 && (selector.Sel.Name == "TrimPrefix" || selector.Sel.Name == "TrimSuffix")
}

// isPrivateKeyNormalizationDelimiter reports whether delimiter is marker, its matching END footer, or line-break/space normalization text.
// Only these fixed cleanup strings are accepted when stripping a caller-supplied PEM payload with an empty replacement.
func isPrivateKeyNormalizationDelimiter(delimiter string, marker string) bool {
	if delimiter == marker || delimiter == closingPrivateKeyMarker(marker) {
		return true
	}
	switch delimiter {
	case "\r", "\n", "\r\n", `\n`, `\r`, `\r\n`, " ":
		return true
	default:
		return false
	}
}

// functionParameterObjects collects the named parameters of every function in the file for the bounded PEM re-wrap check.
//
// Being in this set is not enough: isCallerDerivedPrivateKeyPayload also checks direct writes before the wrapper.
//
// file is the parsed source; every function signature in it, including function literals and function types, is walked for named parameters.
// It returns a set mapping each resolved parameter object to true, and an empty non-nil map when file has no named parameter.
func functionParameterObjects(file *ast.File) map[*ast.Object]bool {
	parameters := map[*ast.Object]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		functionType, isFunction := node.(*ast.FuncType)
		// A type or expression outside a function cannot supply a caller's key bytes.
		if !isFunction || functionType.Params == nil {
			return true
		}
		for _, field := range functionType.Params.List {
			for _, name := range field.Names {
				// The parser's object identity separates a parameter from a same-named local value.
				if name.Obj != nil {
					parameters[name.Obj] = true
				}
			}
		}
		return true
	})
	return parameters
}
