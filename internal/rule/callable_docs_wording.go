// Package rule defines gruff-go's rule registry and analysers.
//
// This file recognises doc-comment wording that explains a parameter or result without the exact words callable_docs.go looks for.
package rule

import (
	"go/ast"
	"go/types"
	"regexp"
	"slices"
	"strings"
)

// paramAbbreviations maps a conventional short parameter name to the full words a doc comment uses for it.
var paramAbbreviations = map[string][]string{
	"acc": {"account", "accumulator"}, "addr": {"address"}, "arg": {"argument"}, "args": {"argument"}, "attr": {"attribute"},
	"attrs": {"attribute"}, "auth": {"authentication"}, "buf": {"buffer"}, "cb": {"callback"}, "cert": {"certificate"},
	"certs": {"certificate"}, "cfg": {"config", "configuration"}, "ch": {"channel"}, "cmd": {"command"}, "col": {"column"},
	"conf": {"config", "configuration"}, "config": {"configuration"}, "conn": {"connection"}, "ctx": {"context"}, "curr": {"current"},
	"db": {"database"}, "desc": {"description"}, "dir": {"directory"}, "dst": {"destination"}, "elem": {"element"},
	"env": {"environment"}, "err": {"error"}, "expr": {"expression"}, "ext": {"extension"}, "fn": {"function", "func", "callback"},
	"idx": {"index"}, "init": {"initialization"}, "inst": {"instance"}, "lang": {"language"}, "len": {"length"}, "max": {"maximum"},
	"min": {"minimum"}, "msg": {"message"}, "ns": {"namespace"}, "num": {"number"}, "obj": {"object"}, "op": {"operation", "operator"},
	"opt": {"option"}, "opts": {"option"}, "param": {"parameter"}, "params": {"parameter"}, "perm": {"permission"}, "pkg": {"package"},
	"pos": {"position"}, "prev": {"previous"}, "priv": {"private"}, "pub": {"public"}, "ref": {"reference"},
	"reg": {"registerer", "registry"}, "repo": {"repository"}, "req": {"request"}, "resp": {"response"}, "seq": {"sequence"},
	"sess": {"session"}, "sig": {"signature"}, "src": {"source"}, "stmt": {"statement"}, "str": {"string"}, "svc": {"service"},
	"tmpl": {"template"}, "ts": {"timestamp"}, "tx": {"transaction"}, "txn": {"transaction"}, "val": {"value"}, "ver": {"version"},
}

// abbreviationMatchesDoc reports whether words holds the full form of token, so "the target directory" covers dir.
// A token outside paramAbbreviations reports false.
func abbreviationMatchesDoc(token string, words map[string]bool) bool {
	for _, full := range paramAbbreviations[token] {
		if wordMatchesDoc(full, words) {
			return true
		}
	}
	return false
}

// missCondition ties a nil result to an unsuccessful search in the same sentence.
var missCondition = regexp.MustCompile(`\b(miss|missing|absent|not found|not present|not exist|none|nothing|no matching \w+|no (\w+ )?(match(es)?|(is |was )?found|exists?)|nil otherwise|otherwise nil)\b`)

// noLookupError removes assurances about success before looking for a description of failure.
var noLookupError = regexp.MustCompile(`\b((without (an? )?|with no |no |nil )(err|errors?|failures?)|(err|error) (is )?nil)\b`)

// lookupGaps reports whether doc omits the ordinary miss and whether it omits failure.
// A nil on API failure says nothing about a miss. Likewise, "without error" only describes success.
func lookupGaps(doc *ast.CommentGroup) (miss, failure bool) {
	miss, failure = true, true
	for _, sentence := range sentenceEnd.Split(declarationProse(doc), -1) {
		words := proseWords(strings.ToLower(sentence))
		prose := strings.Join(words, " ")
		if slices.Contains(words, "nil") && missCondition.MatchString(prose) {
			miss = false
		}
		for _, word := range strings.Fields(noLookupError.ReplaceAllString(prose, " ")) {
			if failureWords[word] {
				failure = false
			}
		}
	}
	return miss, failure
}

// goErrorName matches Go's own spellings of an error value or type, such as ErrNotFound, SyntaxError and io.EOF.
var goErrorName = regexp.MustCompile(`\b(Err[A-Z]\w*|[A-Z]\w*Error|(?:Unexpected)?EOF)\b`)

// returnsNamedError reports whether a sentence of doc says what comes back and names a Go error in it, as in "returns ErrCacheMiss if absent".
//
// name is the callable's own name, which does not count as an error even when it is spelled like one, as in AbortWithError.
func returnsNamedError(doc *ast.CommentGroup, name string) bool {
	for _, sentence := range sentenceEnd.Split(declarationProse(doc), -1) {
		returns := false
		for _, word := range proseWords(strings.ToLower(sentence)) {
			returns = returns || returnWords[word]
		}
		if !returns {
			continue
		}
		for _, match := range goErrorName.FindAllString(sentence, -1) {
			if match != name {
				return true
			}
		}
	}
	return false
}

// producingVerbs hand something back: "constructs a Sink" describes a returned Sink as plainly as "returns a Sink" does.
var producingVerbs = map[string]bool{
	"acquire": true, "assemble": true, "build": true, "calculate": true, "choose": true, "clone": true, "collect": true, "combine": true,
	"compute": true, "construct": true, "convert": true, "copy": true, "create": true, "decode": true, "derive": true, "determine": true,
	"encode": true, "extract": true, "fetch": true, "find": true, "format": true, "gather": true, "generate": true, "get": true,
	"infer": true, "initialize": true, "instantiate": true, "join": true, "list": true, "load": true, "look": true, "lookup": true,
	"make": true, "map": true, "marshal": true, "merge": true, "obtain": true, "open": true, "parse": true, "pick": true, "prepare": true,
	"produce": true, "provide": true, "query": true, "read": true, "render": true, "resolve": true, "retrieve": true, "select": true,
	"serialize": true, "split": true, "translate": true, "turn": true, "unmarshal": true,
}

// yesOrNoQuestion matches wording that says what a bool answers, as in "tells whether x is set", "is true when x is set" or "checks if x is set".
var yesOrNoQuestion = regexp.MustCompile(
	`\bwhether\b|\bis true (if|when|while|once|for)\b|\b(check|compar|decid|denot|detect|determin|indicat|report|say|see|signal|tell|test|validat|verif)\w*\s+(if|that)\b`)

// countingVerbs work out a number, so "counts the open streams" explains a numeric result.
var countingVerbs = map[string]bool{"count": true, "estimate": true, "measure": true, "sum": true}

// summaryLeadIn matches what a Go summary can put before its verb, as in "tries to", "helper function to" or "is a small function that".
var summaryLeadIn = regexp.MustCompile(
	`^((is|can be|should be) used to|(attempts?|tries) to|will|(is an? (\w+ ){0,3})?(function|helper|method|shortcut)( function| method)? (to|that|which)) `)

// verbStem returns the producing or counting verb word is a form of, or the empty string for any other word.
func verbStem(word string) string {
	for _, stem := range []string{word, strings.TrimSuffix(word, "s"), strings.TrimSuffix(word, "es"), strings.TrimSuffix(word, "ies") + "y"} {
		if producingVerbs[stem] || countingVerbs[stem] {
			return stem
		}
	}
	return ""
}

// summaryAction reads the verb of a summary sentence after dropping the callable's name and any summaryLeadIn.
//
// It returns the verb's stem, empty for a verb outside producingVerbs and countingVerbs, and the words after it.
// "VDFSeed is the seed for the delay service" gives is, and only the words that name the thing: seed. "Fields of the User" gives is and fields.
func summaryAction(sentence, name string) (stem string, object []string) {
	words := proseWords(strings.ToLower(sentence))
	if len(words) > 0 && words[0] == strings.ToLower(name) {
		words = words[1:]
		if len(words) > 0 && words[0] == "of" {
			return "is", identifierTokens(name)
		}
	}
	words = strings.Fields(summaryLeadIn.ReplaceAllString(strings.Join(words, " "), ""))
	if len(words) == 0 {
		return "", nil
	}
	if len(words) > 2 && words[0] == "is" && (words[1] == "the" || words[1] == "a" || words[1] == "an") {
		return "is", nounPhrase(words[2:])
	}
	return verbStem(words[0]), words[1:]
}

// nounPhrase returns words up to the first one that starts a further description, such as of, for or that.
func nounPhrase(words []string) []string {
	for index, word := range words {
		switch word {
		case "of", "for", "to", "around", "that", "which", "from", "in", "on", "by", "with", "used", "when", "where", "whose", "as":
			return words[:index]
		}
	}
	return words
}

// summaryNamesProducedValue reports whether doc's first sentence says what the callable hands back, using a verb other than "returns".
//
// Four forms count. "Tests whether t2 is on a new line" explains a bool, and "counts the open streams" explains a number.
// "Constructs a new Sink" and "is the active Sink" explain a value when those words name its type, or, for a type such as string
// or []byte, name what the callable's own name says it produces.
//
// Of several results in fnType the first has to be explained, so "looks up the user" covers (User, bool) just as "returns the user" does.
// symbol is the callable's name with any receiver type, and a nil doc reports false.
// A method returning a pointer to its own type reports false unless it makes a copy, because its verb describes the change rather than the result.
func summaryNamesProducedValue(fnType *ast.FuncType, doc *ast.CommentGroup, symbol string) bool {
	owner, name, isMethod := strings.Cut(symbol, ".")
	if !isMethod {
		owner, name = "", symbol
	}
	value := mainValueType(fnType)
	if value == nil || doc == nil {
		return false
	}
	summary := sentenceEnd.Split(declarationProse(doc), 2)[0]
	verb, object := summaryAction(summary, name)
	if exprIsIdent(value, "bool") {
		// "Is the validation function for checking that x is set" gives a role.
		return verb != "is" && yesOrNoQuestion.MatchString(strings.ToLower(summary))
	}
	if len(object) == 0 || leadsToError(object) {
		return false
	}
	words := map[string]bool{}
	for _, word := range object {
		// "Makes Sink implement json.Marshaler" says what the method is for, not what it hands back.
		if strings.HasPrefix(word, "implement") {
			return false
		}
		words[word] = true
	}
	switch {
	case countingVerbs[verb]:
		return isNumericType(value)
	case verb == "is":
		return namesResult(value, name, words)
	case exprIsIdent(value, "int") && !namesQuantity(words):
		// "Reads data into the buffer" often comes with a byte count nobody described.
		return false
	}
	copies := words["clone"] || words["copy"]
	return producingVerbs[verb] && (copies || !returnsOwnReceiver(value, owner)) && namesResult(value, name, words)
}

// isNumericType reports whether expr is a predeclared integer or floating-point type.
func isNumericType(expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return false
	}
	declared, ok := types.Universe.Lookup(ident.Name).(*types.TypeName)
	if !ok {
		return false
	}
	basic, ok := declared.Type().(*types.Basic)
	return ok && basic.Info()&types.IsNumeric != 0
}

// returnsOwnReceiver reports whether value is a pointer to owner, the method's receiver type.
func returnsOwnReceiver(value ast.Expr, owner string) bool {
	typeName, isPointer := receiverType(value)
	return isPointer && owner != "" && typeName == owner
}

// namesResult reports whether words mention value's type name, whole or in part, or for an unnamed type the noun in the callable's name.
// A returned function has to be called one, or a middleware: "locks the queue" says nothing about the unlock function the caller gets back.
func namesResult(value ast.Expr, name string, words map[string]bool) bool {
	if _, isFunction := value.(*ast.FuncType); isFunction {
		return words["function"] || words["func"] || words["middleware"]
	}
	names := namedResultTypes(value)
	if len(names) == 0 {
		names = []string{name}
	}
	return slices.ContainsFunc(names, func(typeName string) bool {
		return words[strings.ToLower(typeName)] || namesAnyNoun(identifierTokens(typeName), words)
	})
}

// namesAnyNoun reports whether words mention one of tokens, ignoring tokens under three letters except id.
func namesAnyNoun(tokens []string, words map[string]bool) bool {
	for _, token := range tokens {
		if (len(token) > 2 || token == "id") && wordMatchesDoc(token, words) {
			return true
		}
	}
	return false
}

// namesQuantity reports whether words say what a plain int result measures.
func namesQuantity(words map[string]bool) bool {
	for _, quantity := range []string{"count", "index", "length", "number", "port", "size"} {
		if words[quantity] {
			return true
		}
	}
	return false
}

// mainValueType returns the type of fnType's first non-error result, which Go puts before flags such as the bool in (User, bool).
// It returns nil when there is none, or when results share a type, as in (low, high int), because one phrase cannot tell those apart.
func mainValueType(fnType *ast.FuncType) ast.Expr {
	if fnType == nil || fnType.Results == nil {
		return nil
	}
	var value ast.Expr
	for _, field := range fnType.Results.List {
		if isErrorType(field.Type) {
			continue
		}
		if len(field.Names) > 1 || value != nil && formatExpr(field.Type) == formatExpr(value) {
			return nil
		}
		if value == nil {
			value = field.Type
		}
	}
	return value
}

// namedResultTypes returns the declared type names in expr behind pointers and slices, such as Label for []*pkg.Label.
//
// A generic type adds the names of its arguments, as in Map and Label for Map[string, *Label], since a comment may describe what a container holds.
// It returns none for a predeclared type such as string, and for a type without a name, such as a map or function.
func namedResultTypes(expr ast.Expr) []string {
	switch current := expr.(type) {
	case *ast.StarExpr:
		return namedResultTypes(current.X)
	case *ast.ArrayType:
		return namedResultTypes(current.Elt)
	case *ast.IndexExpr:
		return append(namedResultTypes(current.X), namedResultTypes(current.Index)...)
	case *ast.IndexListExpr:
		names := namedResultTypes(current.X)
		for _, argument := range current.Indices {
			names = append(names, namedResultTypes(argument)...)
		}
		return names
	case *ast.SelectorExpr:
		return []string{current.Sel.Name}
	case *ast.Ident:
		if types.Universe.Lookup(current.Name) == nil {
			return []string{current.Name}
		}
	}
	return nil
}

// qualifiedErrorName matches a Go error by name, with or without its package, as in ErrCacheMiss or io.EOF.
var qualifiedErrorName = regexp.MustCompile(`\b(?:[a-z]\w*\.)?(Err[A-Z]\w*|[A-Z]\w*Error|(?:Unexpected)?EOF)\b`)
