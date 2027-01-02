// Package rule defines gruff-go's rule registry and analysers.
//
// This file holds the docs.missing-param-doc and docs.missing-return-doc rules, which read a callable's doc comment as natural prose.
//
// They ask it to name each named, non-blank parameter other than context, HTTP, and testing handles.
// They also ask it to explain the return, including when there is no value, and to say when an error is returned.
//
// Both ship with DefaultEnabled true; a project turns one off with `rules.<id>.enabled: false`.
package rule

import (
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// MissingParamDocRule flags documented callables whose doc comment leaves a named, non-blank parameter unmentioned.
//
// A parameter counts when its full name or every meaningful camelCase or snake_case token appears, in any letter case,
// in plain prose, backticks, or brackets, so no tag format is needed.
//
// Context, HTTP request and response, and testing handles are exempt, as are local closures.
// Callables whose doc comment fails hasUsefulDeclarationComment are skipped.
type MissingParamDocRule struct{}

// Definition declares the docs.missing-param-doc rule.
// It returns the fixed definition: documentation pillar, advisory severity, medium confidence, and DefaultEnabled true.
func (MissingParamDocRule) Definition() Definition {
	return Definition{
		ID:             "docs.missing-param-doc",
		Title:          "Missing parameter doc",
		Description:    "Flags documented functions, methods (including those of exported interfaces), and package-level function variables whose comments omit a parameter. Context, HTTP and testing handles are skipped.",
		Pillar:         finding.PillarDocumentation,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Remediation:    "Name each listed parameter in plain prose. Explain what it controls and when a limit, nil or an empty input changes the result.",
	}
}

// AnalyzeUnit emits one finding per documented callable whose doc comment leaves a parameter unnamed.
// It returns the findings in declaration order, nil when unit has no parsed AST or file set, and an empty slice when nothing is missing.
func (MissingParamDocRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil {
		return nil
	}
	findings := []finding.Finding{}
	handles := handleParameterImports(unit.AST)
	for _, callable := range documentedCallables(unit.AST) {
		missing := undocumentedParameters(callable.fnType, callable.doc, handles)
		if len(missing) == 0 {
			continue
		}
		findings = append(findings, missingParamFinding(unit, callable, missing))
	}
	return findings
}

// documentedCallable is a top-level callable paired with the doc comment that describes it.
type documentedCallable struct {
	// kind is the callable's label in findings, including "interface method".
	kind string
	// symbol is the reported name; methods use Type.Method.
	symbol string
	// pos anchors the finding line.
	pos token.Pos
	// doc supplies parameter and return descriptions.
	doc *ast.CommentGroup
	// fnType is the callable's signature.
	fnType *ast.FuncType
	// body is nil for signatures without an implementation, including interface methods.
	body *ast.BlockStmt
}

// documentedCallables returns the documented callables of file in declaration order, as an empty slice when there are none.
//
// It keeps functions, receiver methods, methods declared in exported interfaces, and package-level function variables with useful comments.
// Local closures are out of scope, so a function literal inside a function body is never checked.
func documentedCallables(file *ast.File) []documentedCallable {
	documented := []documentedCallable{}
	for _, decl := range file.Decls {
		candidates := []documentedCallable{}
		switch d := decl.(type) {
		case *ast.FuncDecl:
			candidates = append(candidates, documentedCallable{kind: funcKind(d), symbol: functionName(d), pos: d.Pos(), doc: d.Doc, fnType: d.Type, body: d.Body})
		case *ast.GenDecl:
			candidates = funcLiteralVars(d)
			for _, spec := range d.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					candidates = append(candidates, interfaceMethods(ts)...)
				}
			}
		}
		for _, candidate := range candidates {
			if hasUsefulDeclarationComment(candidate.doc, candidate.symbol, 0) {
				documented = append(documented, candidate)
			}
		}
	}
	return documented
}

// interfaceMethods returns the explicitly declared methods of an exported interface in spec.
// Embedded interfaces and type constraints have no method declaration at this site.
func interfaceMethods(spec *ast.TypeSpec) []documentedCallable {
	iface, ok := ast.Unparen(spec.Type).(*ast.InterfaceType)
	if !ok || !spec.Name.IsExported() {
		return nil
	}
	var methods []documentedCallable
	for _, field := range iface.Methods.List {
		signature, ok := field.Type.(*ast.FuncType)
		if !ok || len(field.Names) == 0 {
			continue
		}
		name := field.Names[0]
		methods = append(methods, documentedCallable{
			kind: "interface method", symbol: spec.Name.Name + "." + name.Name,
			pos: name.Pos(), doc: field.Doc, fnType: signature,
		})
	}
	return methods
}

// funcLiteralVars returns the package-level vars in decl bound to a function literal, in source order, or an empty slice when none are.
//
// Each is read through its own doc comment, or through the declaration's doc comment when the var is not in a parenthesised group.
// It returns nil when decl is not a var declaration; specs whose value count differs from the name count, and blank names, are skipped.
func funcLiteralVars(decl *ast.GenDecl) []documentedCallable {
	if decl.Tok != token.VAR {
		return nil
	}
	callables := []documentedCallable{}
	for _, spec := range decl.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		// A var set from one multi-value call, such as var get, set = accessors(), has fewer values than names and is never checked.
		if !ok || len(valueSpec.Values) != len(valueSpec.Names) {
			continue
		}
		doc := valueSpec.Doc
		// Inside a parenthesised var group only each var's own comment is read, so a comment on the group alone leaves its function vars unchecked.
		if doc == nil && !decl.Lparen.IsValid() {
			doc = decl.Doc
		}
		for index, name := range valueSpec.Names {
			literal, isLiteral := valueSpec.Values[index].(*ast.FuncLit)
			if !isLiteral || name.Name == "_" {
				continue
			}
			callables = append(callables, documentedCallable{kind: "function variable", symbol: name.Name, pos: name.Pos(), doc: doc, fnType: literal.Type, body: literal.Body})
		}
	}
	return callables
}

// undocumentedParameters returns, in signature order, the named parameters the doc comment never mentions.
//
// Blank and unnamed parameters and context, HTTP request and response, and testing handles are skipped.
// A parameter counts as covered when its full name appears as a word, or when every meaningful camelCase or
// snake_case token appears in singular or plural form after ignoring trailing boilerplate suffixes such as Val or List.
//
// fnType supplies the parameter list; a nil fnType or nil Params yields nil, else a non-nil slice that is empty when none are missing.
// A nil doc mentions nothing. handles maps local standard-library import names to their package names.
func undocumentedParameters(fnType *ast.FuncType, doc *ast.CommentGroup, handles map[string]string) []string {
	if fnType == nil || fnType.Params == nil {
		return nil
	}
	words := docWordSet(doc)
	missing := []string{}
	for _, field := range fnType.Params.List {
		// Callers already know how standard handles are passed. Require prose for the callable's own inputs.
		if isHandleParameter(field.Type, handles) {
			continue
		}
		for _, name := range field.Names {
			// A parameter counts as named when its full name or every meaningful identifier token appears in doc.
			if name.Name == "_" || parameterMentioned(name.Name, words) {
				continue
			}
			missing = append(missing, name.Name)
		}
	}
	return missing
}

// boilerplateParamSuffixes are trailing type or container words dropped when a parameter name has a preceding stem.
// Standalone parameter names such as val or list keep their single token and stay required.
var boilerplateParamSuffixes = map[string]bool{
	"val": true, "str": true, "list": true, "slice": true, "map": true,
}

// parameterMentioned reports whether doc word set words covers parameter name by full name or meaningful tokens.
//
// name is split into camelCase and snake_case tokens, trailing boilerplateParamSuffixes entries are dropped only
// when a stem precedes them, and every remaining token must match words in singular or simple plural form.
// A conventional short token such as dir or req also matches its full word.
func parameterMentioned(name string, words map[string]bool) bool {
	if len(words) == 0 {
		return false
	}
	lower := strings.ToLower(name)
	if words[lower] {
		return true
	}
	tokens := meaningfulParamTokens(name)
	if len(tokens) == 0 {
		return false
	}
	for _, token := range tokens {
		if !wordMatchesDoc(token, words) && !abbreviationMatchesDoc(token, words) {
			return false
		}
	}
	return true
}

// meaningfulParamTokens splits parameter name into lower-cased tokens and strips trailing boilerplate suffixes when a stem exists.
// It normalizes pluralized acronyms such as articleIDs or articleIDsList before calling identifierTokens, returning a non-empty slice
// for any identifier with letters or digits and an empty slice when name holds none.
func meaningfulParamTokens(name string) []string {
	tokens := identifierTokens(normalizePluralAcronyms(name))
	for len(tokens) > 1 && boilerplateParamSuffixes[tokens[len(tokens)-1]] {
		tokens = tokens[:len(tokens)-1]
	}
	return tokens
}

// normalizePluralAcronyms removes a lowercase s immediately following two or more uppercase letters when it ends the name
// or precedes a non-lowercase rune (such as articleIDs, articleIDsList, or IDs_map) so identifierTokens keeps the acronym intact.
// It preserves mixed words such as DNSsec and returns name unchanged when no plural acronym appears.
func normalizePluralAcronyms(name string) string {
	runes := []rune(name)
	out := make([]rune, 0, len(runes))
	for index, current := range runes {
		isPluralAcronymS := current == 's' &&
			index >= 2 && unicode.IsUpper(runes[index-1]) && unicode.IsUpper(runes[index-2]) &&
			(index+1 == len(runes) || !unicode.IsLower(runes[index+1]))
		if isPluralAcronymS {
			continue
		}
		out = append(out, current)
	}
	return string(out)
}

// wordMatchesDoc reports whether lower-cased token appears in doc word set words directly or as a simple singular or plural form.
// Short tokens stay exact on singular trimming so words such as "is" or "os" never reduce to unrelated prefixes.
func wordMatchesDoc(token string, words map[string]bool) bool {
	if words[token] || words[token+"s"] || words[token+"es"] {
		return true
	}
	if len(token) > 2 && strings.HasSuffix(token, "y") && words[token[:len(token)-1]+"ies"] {
		return true
	}
	if len(token) > 4 && strings.HasSuffix(token, "ies") && words[token[:len(token)-3]+"y"] {
		return true
	}
	if len(token) > 4 && strings.HasSuffix(token, "es") && words[token[:len(token)-2]] {
		return true
	}
	return len(token) > 3 && strings.HasSuffix(token, "s") && words[token[:len(token)-1]]
}

// docWordSet returns the lower-cased identifier-like words of doc as a set, so a parameter counts as named in prose, backticks, or brackets.
// A nil doc gives an empty, non-nil set, so every lookup reports false.
func docWordSet(doc *ast.CommentGroup) map[string]bool {
	words := map[string]bool{}
	for _, word := range proseWords(declarationProse(doc)) {
		words[strings.ToLower(word)] = true
	}
	return words
}

// proseWords splits comment text into identifier-like words, dropping punctuation, backticks, and brackets.
// It returns the maximal runs of letters, digits, and underscores in text, in order, and no words when text has none.
func proseWords(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' })
}

// handleParameterImports returns the names under which file imports standard handle packages.
func handleParameterImports(file *ast.File) map[string]string {
	names := map[string]string{}
	// Use standard package paths to recognize their usual handles even when developers import them under a different name.
	for _, pkg := range []struct{ path, name string }{{"context", "context"}, {"net/http", "http"}, {"testing", "testing"}} {
		// Record the local import name the signature actually spells.
		for alias := range packageImportNames(file, pkg.path, pkg.name) {
			names[alias] = pkg.name
		}
	}
	return names
}

// isHandleParameter reports whether expr names a context, HTTP or testing handle through one of handles' imports.
func isHandleParameter(expr ast.Expr, handles map[string]string) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	// A package-looking selector can name a local value. Keep its parameter in the documentation check.
	if !ok || pkg.Obj != nil {
		return false
	}
	switch handles[pkg.Name] + "." + selector.Sel.Name {
	case "context.Context", "http.Request", "http.ResponseWriter",
		"testing.T", "testing.B", "testing.F", "testing.M", "testing.TB", "testing.PB":
		return true
	}
	return false
}

// missingParamFinding builds one finding that names every parameter the doc comment leaves out.
//
// unit supplies the file path and position lookup, callable the kind, symbol, and line, and missing the parameter names in order.
// It returns the finding with that message, the symbol, and metadata holding the kind and the comma-joined missing names.
//
// The user sees a message such as: doc comment on method "Store.Load" does not name parameter "key".
func missingParamFinding(unit parser.Unit, callable documentedCallable, missing []string) finding.Finding {
	position := unit.FileSet.Position(callable.pos)
	return finding.Finding{
		Message:  fmt.Sprintf("doc comment on %s %q does not name %s", callable.kind, callable.symbol, parameterPhrase(missing)),
		File:     unit.File.Path,
		Location: &finding.Location{Line: position.Line},
		Symbol:   callable.symbol,
		Metadata: map[string]any{"symbol": callable.symbol, "kind": callable.kind, "missingParameters": strings.Join(missing, ", ")},
	}
}

// parameterPhrase renders parameter names for a message, as parameter "a" or parameters "a", "b".
//
// It returns the singular form for one name and the plural form for several.
// An empty names slice gives just "parameter " with its trailing space.
func parameterPhrase(names []string) string {
	quoted := make([]string, 0, len(names))
	for _, name := range names {
		quoted = append(quoted, fmt.Sprintf("%q", name))
	}
	if len(names) > 1 {
		return "parameters " + strings.Join(quoted, ", ")
	}
	return "parameter " + strings.Join(quoted, ", ")
}

// MissingReturnDocRule flags documented callables whose doc comment does not explain what they return or when they return an error.
//
// A comment can name the results or describe what comes back. A grouped declaration such as (low, high int) needs both values explained,
// either one by one or together as in "returns the bounds". Error prose is checked separately. Callables without results need prose saying so.
//
// A single value is also explained by a summary whose verb hands it back, as in "constructs a new Sink" or "tests whether x is set",
// and an error by its Go name, as in "returns ErrNotFound if absent".
// A direct search that returns nil without error after exhausting its rows needs that outcome explained separately.
type MissingReturnDocRule struct{}

// Definition declares the docs.missing-return-doc rule.
// It returns the fixed definition: documentation pillar, advisory severity, medium confidence, and DefaultEnabled true.
func (MissingReturnDocRule) Definition() Definition {
	return Definition{
		ID:             "docs.missing-return-doc",
		Title:          "Missing return doc",
		Description:    "Flags documented functions, methods (including those of exported interfaces), and package-level function variables whose comments omit the returned value, no-value return, or error case.",
		Pillar:         finding.PillarDocumentation,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Remediation:    "Explain what each result means, including any special meaning of nil. If the call can fail, say when it returns an error. If it returns no value, say so and describe what it does.",
	}
}

// AnalyzeUnit emits one finding per documented callable whose doc comment leaves its return or error case unexplained.
// Findings follow declaration order; it returns nil when unit has no parsed AST or file set, and an empty slice when nothing is missing.
func (MissingReturnDocRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil {
		return nil
	}
	findings := []finding.Finding{}
	for _, callable := range documentedCallables(unit.AST) {
		gap := undocumentedReturns(callable.fnType, callable.doc)
		if directLookup(callable) {
			gap.miss, gap.failure = lookupGaps(callable.doc)
		}
		gap.failure = gap.failure && !returnsNamedError(callable.doc, callable.symbol[strings.LastIndex(callable.symbol, ".")+1:])
		gap.value = gap.value && !summaryNamesProducedValue(callable.fnType, callable.doc, callable.symbol)
		if !gap.value && !gap.failure && !gap.noValue && !gap.miss {
			continue
		}
		findings = append(findings, missingReturnFinding(unit, callable, gap))
	}
	return findings
}

// directLookup reports whether callable searches fetched rows and reserves nil, nil for exhaustion.
// Check the statements in order so a callback, early exit or unrelated nil cannot supply one of the three returns.
func directLookup(callable documentedCallable) bool {
	results := callable.fnType.Results
	if callable.body == nil || results.NumFields() != 2 || len(results.List) != 2 || !isErrorType(results.List[1].Type) {
		return false
	}
	if _, pointer := results.List[0].Type.(*ast.StarExpr); !pointer {
		return false
	}
	body := callable.body.List
	if len(body) < 2 || !lookupReturn(body[len(body)-1], nil, nil) {
		return false
	}
	body = body[:len(body)-1]
	if pages, ok := body[len(body)-1].(*ast.ForStmt); ok {
		return lookupSetup(body[:len(body)-1]) && pagedLookup(pages, callable.fnType.Params)
	}
	return len(body) >= 3 && lookupSetup(body[:len(body)-3]) && searchesRows(body[len(body)-3:], callable.fnType.Params)
}

// lookupSetup reports whether statements only prepare the request before the search begins.
func lookupSetup(statements []ast.Stmt) bool {
	for _, statement := range statements {
		switch statement.(type) {
		case *ast.ExprStmt, *ast.AssignStmt, *ast.DeclStmt:
		default:
			return false
		}
	}
	return true
}

// pagedLookup reports whether loop searches each page by params until the response runs out of pages.
func pagedLookup(loop *ast.ForStmt, params *ast.FieldList) bool {
	body := loop.Body.List
	if loop.Init != nil || loop.Cond != nil || loop.Post != nil || len(body) != 5 || !searchesRows(body[:3], params) {
		return false
	}
	fetch, assigned := body[0].(*ast.AssignStmt)
	end, ok := body[3].(*ast.IfStmt)
	if !ok || !assigned || len(fetch.Lhs) != 3 || !simpleLookupGuard(end) {
		return false
	}
	stop, ok := end.Body.List[0].(*ast.BranchStmt)
	if !ok || stop.Tok != token.BREAK || stop.Label != nil {
		return false
	}
	response, ok := fetch.Lhs[1].(*ast.Ident)
	advance, assigns := body[4].(*ast.AssignStmt)
	return ok && assigns && lastPage(end.Cond, response, advance)
}

// lastPage reports whether condition tests the same response field that advance uses to request the next page.
func lastPage(condition ast.Expr, response *ast.Ident, advance *ast.AssignStmt) bool {
	test, ok := condition.(*ast.BinaryExpr)
	if !ok || advance.Tok != token.ASSIGN || len(advance.Rhs) != 1 {
		return false
	}
	if test.Op == token.LOR {
		empty, ok := test.X.(*ast.BinaryExpr)
		if !ok || empty.Op != token.EQL || !identifierBinds(empty.X, response.Obj) || !isNilIdentifier(empty.Y) {
			return false
		}
		test, ok = test.Y.(*ast.BinaryExpr)
		if !ok {
			return false
		}
	}
	field, checks := test.X.(*ast.SelectorExpr)
	next, uses := advance.Rhs[0].(*ast.SelectorExpr)
	return checks && uses && test.Op == token.EQL && isZeroIndex(test.Y) && field.Sel.Name == next.Sel.Name &&
		identifierBinds(field.X, response.Obj) && identifierBinds(next.X, response.Obj)
}

// searchesRows reports whether steps fetch rows, propagate the fetch error and return the row matching one of params.
func searchesRows(steps []ast.Stmt, params *ast.FieldList) bool {
	fetch, ok := steps[0].(*ast.AssignStmt)
	if !ok || fetch.Tok != token.DEFINE || len(fetch.Rhs) != 1 || len(fetch.Lhs) < 2 {
		return false
	}
	_, call := fetch.Rhs[0].(*ast.CallExpr)
	rows, named := fetch.Lhs[0].(*ast.Ident)
	failure, bound := fetch.Lhs[len(fetch.Lhs)-1].(*ast.Ident)
	if !call || !named || !bound || !propagatesLookupError(steps[1], failure.Obj) {
		return false
	}
	search, ok := steps[2].(*ast.RangeStmt)
	if !ok || search.Tok != token.DEFINE || !identifierBinds(search.X, rows.Obj) || len(search.Body.List) != 1 {
		return false
	}
	row, named := search.Value.(*ast.Ident)
	match, ok := search.Body.List[0].(*ast.IfStmt)
	return named && ok && simpleLookupGuard(match) && matchesLookupKey(match.Cond, row.Obj, params) &&
		lookupReturn(match.Body.List[0], row.Obj, nil)
}

// simpleLookupGuard reports whether guard has one action and no side branches or shadowing declarations.
func simpleLookupGuard(guard *ast.IfStmt) bool {
	return guard.Init == nil && guard.Else == nil && len(guard.Body.List) == 1
}

// propagatesLookupError reports whether statement returns nil and failure exactly when failure is non-nil.
func propagatesLookupError(statement ast.Stmt, failure *ast.Object) bool {
	guard, ok := statement.(*ast.IfStmt)
	if !ok || !simpleLookupGuard(guard) {
		return false
	}
	test, ok := guard.Cond.(*ast.BinaryExpr)
	return ok && test.Op == token.NEQ && identifierBinds(test.X, failure) && isNilIdentifier(test.Y) &&
		lookupReturn(guard.Body.List[0], nil, failure)
}

// matchesLookupKey reports whether condition compares a field of row with one of params after optional nil checks.
func matchesLookupKey(condition ast.Expr, row *ast.Object, params *ast.FieldList) bool {
	test, ok := condition.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if test.Op == token.LAND {
		return lookupNilGuards(test.X, row) && matchesLookupKey(test.Y, row, params)
	}
	field := test.X
	if pointer, ok := field.(*ast.StarExpr); ok {
		field = pointer.X
	}
	member, ok := field.(*ast.SelectorExpr)
	if !ok || test.Op != token.EQL || !identifierBinds(member.X, row) {
		return false
	}
	for _, param := range params.List {
		for _, name := range param.Names {
			if identifierBinds(test.Y, name.Obj) {
				return true
			}
		}
	}
	return false
}

// lookupNilGuards reports whether condition only guards row or its fields against nil.
func lookupNilGuards(condition ast.Expr, row *ast.Object) bool {
	test, ok := condition.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if test.Op == token.LAND {
		return lookupNilGuards(test.X, row) && lookupNilGuards(test.Y, row)
	}
	value := test.X
	if member, ok := value.(*ast.SelectorExpr); ok {
		value = member.X
	}
	return test.Op == token.NEQ && identifierBinds(value, row) && isNilIdentifier(test.Y)
}

// lookupReturn reports whether statement returns exactly value and failure. A nil binding requires a literal nil.
func lookupReturn(statement ast.Stmt, value, failure *ast.Object) bool {
	result, ok := statement.(*ast.ReturnStmt)
	if !ok || len(result.Results) != 2 {
		return false
	}
	matches := func(expr ast.Expr, binding *ast.Object) bool {
		if binding == nil {
			return isNilIdentifier(expr)
		}
		return identifierBinds(expr, binding)
	}
	return matches(result.Results[0], value) && matches(result.Results[1], failure)
}

// returnDocGap records which parts of a callable's results its doc comment leaves unexplained.
type returnDocGap struct {
	// values counts the non-error results; it picks the singular or plural noun in messages.
	values int
	// value is true when the prose leaves a non-error result unexplained.
	value bool
	// noValue is true when a documented callable has no results and its prose does not say so.
	noValue bool
	// miss is true when the prose leaves the nil result of an unsuccessful search unexplained.
	miss bool
	// failure is true when the prose leaves the error result unexplained.
	failure bool
}

// returnWords refer explicitly to a callable's results, including passive phrases such as "the count is returned".
var returnWords = map[string]bool{
	"return": true, "returns": true, "returned": true, "returning": true, "result": true, "results": true,
}

// summaryVerbs can introduce the result in a Go summary. A verb alone leaves the value unspecified.
var summaryVerbs = map[string]bool{
	"reports": true, "yields": true, "gives": true,
	"creates": true, "builds": true, "checks": true, "parses": true,
	"fetches": true, "merges": true, "extracts": true, "loads": true,
}

// failureWords explain when a callable fails in natural prose.
//
// For direct lookups, lookupGaps first separates words such as "without error" from actual failures.
// After a return word they mark error prose, so "returns an error" does not describe the value.
var failureWords = map[string]bool{
	"error": true, "errors": true, "err": true, "fail": true, "fails": true, "failed": true, "failing": true,
	"failure": true, "failures": true,
}

// errorDetails are the nouns that turn a failure word into the name of a value, as in "returns the error message".
var errorDetails = map[string]bool{
	"category": true, "code": true, "description": true, "history": true, "message": true, "messages": true, "object": true, "response": true,
	"string": true, "text": true, "type": true,
}

// returnLeadWords are skipped between a return word and its object, so "returns a non-nil error" reads as error prose and "returns the count" reads
// as value prose.
var returnLeadWords = map[string]bool{"a": true, "an": true, "any": true, "the": true, "non": true, "nil": true}

// undocumentedReturns returns the gaps between the results in fnType and their descriptions in doc.
// A nil doc leaves declared results unexplained. Only an existing comment on a callable with no results needs to say it returns no value.
func undocumentedReturns(fnType *ast.FuncType, doc *ast.CommentGroup) returnDocGap {
	gap := returnDocGap{}
	if fnType == nil {
		return gap
	}
	if fnType.Results == nil || len(fnType.Results.List) == 0 {
		gap.noValue = doc != nil && !describesNoReturnValue(doc)
		return gap
	}
	words := docWordSet(doc)
	canFail, valueNamed, errorNamed := false, false, false
	groupedValueCount := 0
	mentionedResults := map[string]bool{}
	valueTypes := map[string]bool{}
	for _, field := range fnType.Results.List {
		named := 0
		for _, name := range field.Names {
			key := strings.ToLower(name.Name)
			if key != "_" && words[key] {
				named++
				if len(field.Names) > 1 && !isErrorType(field.Type) {
					mentionedResults[key] = true
				}
			}
		}
		if isErrorType(field.Type) {
			canFail = true
			errorNamed = errorNamed || named > 0
			continue
		}
		ast.Inspect(field.Type, func(node ast.Node) bool {
			if ident, ok := node.(*ast.Ident); ok {
				valueTypes[ident.Name] = true
			}
			return true
		})
		gap.values += max(1, len(field.Names))
		valueNamed = valueNamed || named > 0
		// Go represents (low, high int) as one field. Count both values even if the comment names only low.
		if len(field.Names) > 1 {
			groupedValueCount += len(field.Names)
		}
	}
	gap.value = gap.values > 0 && (!valueNamed || len(mentionedResults) < groupedValueCount) && !describesReturnedValue(doc, canFail, valueTypes, groupedValueCount, mentionedResults)
	gap.failure = canFail && !errorNamed && !mentionsFailure(words)
	return gap
}

// describesNoReturnValue checks whether doc explicitly describes a return without a value.
// It returns true for no-value prose or for a statement that the function never returns.
func describesNoReturnValue(doc *ast.CommentGroup) bool {
	prose := " " + strings.Join(proseWords(strings.ToLower(declarationProse(doc))), " ") + " "
	for _, phrase := range []string{
		"returns no value", "returns no values", "returns no result", "returns no results", "returns nothing",
		"does not return a value", "does not return anything", "no return value", "never returns",
		"no value is returned", "no values are returned", "no result is returned", "no results are returned",
	} {
		if strings.Contains(prose, " "+phrase+" ") {
			return true
		}
	}
	return false
}

// isErrorType reports whether a result type expression is the predeclared error interface.
// It matches expr only as the bare identifier error, so a qualified name, pointer, or other expression reports false.
func isErrorType(expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == "error"
}

// sentenceEnd matches the end of a sentence. A dot inside a name such as api.Variable does not end one.
var sentenceEnd = regexp.MustCompile(`[!?;]+|\.+(\s|$)`)

// describesReturnedValue reports whether doc explains the returned values across one or more sentences. A nil doc returns false.
// canFail is true when the function also returns an error. A name such as ErrNotFound then describes that error, not the value.
// valueTypes holds the type names of the non-error results. A named error type among them, such as SyntaxError, is the value itself.
// groupSize counts non-error results declared together, as in (low, high int). Zero allows a single summary.
// mentionedResults tracks names already credited, so "returns low" cannot cover both low and high.
func describesReturnedValue(doc *ast.CommentGroup, canFail bool, valueTypes map[string]bool, groupSize int, mentionedResults map[string]bool) bool {
	descriptions := map[string]bool{}
	described := len(mentionedResults)
	for _, sentence := range sentenceEnd.Split(declarationProse(doc), -1) {
		if canFail {
			sentence = qualifiedErrorName.ReplaceAllStringFunc(sentence, func(name string) string {
				if valueTypes[name[strings.LastIndex(name, ".")+1:]] {
					return name
				}
				return "error"
			})
		}
		if groupSize > 0 {
			sentence = strings.ReplaceAll(sentence, "/", " and ")
		}
		// In a pair, a comma can introduce a description of the first value. Longer lists can say "min, max and count".
		if groupSize > 2 {
			sentence = strings.ReplaceAll(sentence, ",", " and ")
		}
		words := proseWords(strings.ToLower(sentence))
		if groupSize > 0 {
			results, conversion := groupedResults(words)
			for _, result := range results {
				// Even "the value of low" refers to low, which already counts by name.
				if slices.ContainsFunc(result, func(word string) bool { return mentionedResults[word] }) {
					continue
				}
				key := strings.Join(result, " ")
				if descriptions[key] {
					continue
				}
				descriptions[key] = true
				// An explicit count contributes even in a list. An uncounted plural covers the group only on its own.
				size := groupSize
				if len(results) > 1 {
					size = 1
				}
				described += max(1, collectiveSize(result, size, conversion))
			}
			if described >= groupSize {
				return true
			}
			continue
		}
		for index, word := range words {
			if describesResultObject(word, words[index+1:]) {
				return true
			}
		}
	}
	return false
}

// groupedResults returns the longest result list in the sentence's words and whether it describes a conversion destination.
// Prefer an explicit return description on a tie. A conversion may describe the calculation before saying what comes back.
func groupedResults(words []string) ([][]string, bool) {
	var longest, converted [][]string
	for i, word := range words {
		var results [][]string
		if word == "returned" && i > 0 && (words[i-1] == "are" || words[i-1] == "is") {
			results = listedResults(words[:i-1])
		} else if returnWords[word] || summaryVerbs[word] {
			results = listedResults(words[i+1:])
		} else if destination := conversionDestination(word, words[i+1:]); destination != nil {
			if outputs := listedResults(destination); len(outputs) > len(converted) {
				converted = outputs
			}
		}
		if len(results) > len(longest) {
			longest = results
		}
	}
	if len(longest) >= len(converted) {
		return longest, false
	}
	// "Converts readings to display units" specifies a scale without describing either return value.
	if len(converted) == 1 && len(converted[0]) >= 2 && converted[0][1] == "units" {
		return nil, false
	}
	return converted, true
}

// describesResultObject reports whether word and the rest of its sentence describe a non-error value.
func describesResultObject(word string, rest []string) bool {
	if returnWords[word] || summaryVerbs[word] && len(rest) > 0 {
		return !leadsToError(rest)
	}
	return conversionDestination(word, rest) != nil
}

// conversionDestination checks a verb and the rest of its sentence for a conversion output.
// It returns the words after "to" or "into", or nil when the comment leaves the output unspecified.
func conversionDestination(verb string, rest []string) []string {
	if verb != "converts" && verb != "transforms" {
		return nil
	}
	for i, part := range rest {
		if (part != "to" && part != "into") || i+1 == len(rest) {
			continue
		}
		// "To avoid rounding drift" explains why the conversion runs.
		if part == "to" && (rest[i+1] == "avoid" || rest[i+1] == "prevent") {
			return nil
		}
		if !leadsToError(rest[i+1:]) {
			return rest[i+1:]
		}
	}
	return nil
}

// listedResults returns the non-error phrases in words, stopping at a condition or alternative.
// In "returns low and reports an error", only low describes a value.
func listedResults(words []string) [][]string {
	var results [][]string
	start := 0
	for i, word := range words {
		switch word {
		case "if", "when", "unless", "while", "because", "or":
			return appendResultPhrase(results, words[start:i])
		case "and":
			results = appendResultPhrase(results, words[start:i])
			start = i + 1
		}
	}
	return appendResultPhrase(results, words[start:])
}

// appendResultPhrase strips leading articles and verbs from phrase and returns results with any value description appended.
func appendResultPhrase(results [][]string, phrase []string) [][]string {
	for len(phrase) > 0 && (returnLeadWords[phrase[0]] || summaryVerbs[phrase[0]] || phrase[0] == "returns") {
		phrase = phrase[1:]
	}
	if len(phrase) == 0 || failureWords[phrase[0]] {
		return results
	}
	return append(results, phrase)
}

// resultQuantities are counts that describe several results at once, as in "returns both readings".
var resultQuantities = map[string]int{"both": 2, "two": 2, "three": 3, "four": 4}

// collectiveSize returns how many results a non-empty phrase describes together, or 0 if it describes no group.
// An explicit pair covers two results. An uncounted plural such as "coordinates" covers the full groupSize.
// A conversion can qualify its output noun, as in "Cartesian coordinates in metres".
func collectiveSize(phrase []string, groupSize int, conversion bool) int {
	if size, ok := resultQuantities[phrase[0]]; ok {
		return size
	}
	if len(phrase) > 2 && phrase[0] == "pair" && phrase[1] == "of" && !leadsToError(phrase[2:]) {
		return 2
	}
	if phrase[0] == "all" || pluralResult(phrase[0]) {
		return groupSize
	}
	if conversion && len(phrase) >= 2 && !failureWords[phrase[1]] && pluralResult(phrase[1]) {
		return groupSize
	}
	return 0
}

// pluralResult reports whether word looks plural, excluding singular endings such as those in "process", "status" and "analysis".
func pluralResult(word string) bool {
	return len(word) > 3 && strings.HasSuffix(word, "s") &&
		!strings.HasSuffix(word, "ss") && !strings.HasSuffix(word, "us") && !strings.HasSuffix(word, "is")
}

// leadsToError reports whether the first word after a return word names an error, skipping returnLeadWords.
//
// The skipped words are articles, "any", and the halves of "non-nil", so "returns a non-nil error" reads as error prose.
// "Returns the error message" names a value about an error, so it does not count.
// rest holds the lower-cased words after the return word; it reports false when rest is empty or holds only lead words.
func leadsToError(rest []string) bool {
	for index, word := range rest {
		if returnLeadWords[word] {
			continue
		}
		return failureWords[word] && (index+1 == len(rest) || !errorDetails[rest[index+1]])
	}
	return false
}

// mentionsFailure reports whether the doc comment uses a word that explains a failure, such as "error" or "fails".
// words holds the comment's lower-cased words as set keys; it reports true when any failureWords entry is among them.
func mentionsFailure(words map[string]bool) bool {
	for word := range failureWords {
		if words[word] {
			return true
		}
	}
	return false
}

// missingReturnFinding groups missing value details (including a lookup miss) and error advice in one finding.
//
// gap picks the asks and the value noun, unit supplies the file path and line lookup, and the metadata records value, error, or both.
// It returns the finding at the callable's line, with its symbol and kind in metadata.
//
// The user sees, for example: doc comment on function "Parse" does not describe the returned value or say when an error is returned.
func missingReturnFinding(unit parser.Unit, callable documentedCallable, gap returnDocGap) finding.Finding {
	asks := []string{}
	missing := []string{}
	if gap.noValue {
		asks = append(asks, "say that it returns no value")
	}
	if gap.value {
		asks = append(asks, "describe "+returnedValuePhrase(gap.values))
	}
	if gap.miss {
		asks = append(asks, "say that no match returns nil without error")
	}
	if gap.noValue || gap.value || gap.miss {
		missing = append(missing, "value")
	}
	if gap.failure {
		asks = append(asks, "say when an error is returned")
		missing = append(missing, "error")
	}
	position := unit.FileSet.Position(callable.pos)
	return finding.Finding{
		Message:  fmt.Sprintf("doc comment on %s %q does not %s", callable.kind, callable.symbol, strings.Join(asks, " or ")),
		File:     unit.File.Path,
		Location: &finding.Location{Line: position.Line},
		Symbol:   callable.symbol,
		Metadata: map[string]any{"symbol": callable.symbol, "kind": callable.kind, "missingReturnDoc": strings.Join(missing, ", ")},
	}
}

// returnedValuePhrase gives the returned-value noun for a docs.missing-return-doc message.
//
// values is the count of non-error results; it returns "the returned values" when values is above one, else "the returned value".
func returnedValuePhrase(values int) string {
	if values > 1 {
		return "the returned values"
	}
	return "the returned value"
}
