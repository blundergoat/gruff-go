// Package rule defines gruff-go's rule registry and analysers.
//
// This file spells out what a redirect target or request URL can look like, to tell whether request data still chooses the site it leads to.
// Data placed after the site is settled does not, as in "https://" + r.Host + r.URL.Path or base + "?" + r.URL.RawQuery.
package rule

import (
	"go/ast"
	"go/token"
	"regexp"
	"slices"
	"strings"
)

// Each mark stands in a spelled-out destination for text that the source does not show.
const (
	textFixed   = "\x01" // text the request does not supply, which may be empty
	textHost    = "\x02" // the host the visitor asked for, which is this site's own address
	textPath    = "\x03" // the request's own path or URL, which starts with a slash
	textVisitor = "\x04" // any other request data
)

// redirectSiteSettled matches a target that a visitor cannot send to another site.
//
// Either no path or visitor text comes before a query, before a slash that follows spelled-out text, or at all; or the target starts with a path
// on this site; or a whole host comes first. A slash after unknown text settles nothing, because "" + "/" + "/evil.example" leaves the site.
//
// An & does not end a host, so it settles only a target whose start the source does not show, as in loginURL + "&next=".
var redirectSiteSettled = regexp.MustCompile(`^[^\x03\x04]*(?:$|[?#]|[^:/\\\x01\x03\x04]/)|^\x01[^\x03\x04]*&|^[^:/\\\x01-\x04]+&` +
	`|^/[^/\\\x01-\x04]` +
	`|^(?:(?:https?|\x01):)?//[^/\\?#\x03\x04]+[/\x03]`)

// routedSiteSettled also matches the request's own path or URL used whole, as in r.URL.Path + "/".
//
// It is for handlers that a router chose by that path, which keeps out a path of //evil.example. Middleware can run before any router.
var routedSiteSettled = regexp.MustCompile(redirectSiteSettled.String() + `|^[\x01\x02]*\x03[^\x04]*(?:$|[?#&])`)

// requestSiteSettled matches a request URL whose host a visitor cannot choose. The host the visitor asked for counts as their choice here.
var requestSiteSettled = regexp.MustCompile(`^[^\x02-\x04]*(?:$|[?#]|[^:/\\\x02-\x04][/\x03])|^\x01[^\x02-\x04]*&`)

// formatVerb matches one plain fmt verb. A %% or an indexed verb such as %[1]s does not match, so shapesOfFormat gives up on that format.
var formatVerb = regexp.MustCompile(`%[-+# 0]*[0-9]*(?:\.[0-9]+)?[a-zA-Z]`)

// Most destinations need a handful of steps and one to four shapes. Past these limits the reader assumes visitor text, so the finding stays.
const (
	destinationStepLimit   = 400
	destinationShapeLimit  = 16
	destinationLengthLimit = 4096
)

// requestAddressMembers maps each request access that gives the site's own address to the member a handler overwrites to change it.
var requestAddressMembers = map[string]string{
	"Host": "Host", "RequestURI": "RequestURI", "URL": "URL", "URL.String": "URL",
	"URL.Path": "URL.Path", "URL.EscapedPath": "URL.Path", "URL.RequestURI": "URL.Path",
}

// destinationReader spells out destinations for one handler. steps counts down the work left before it gives up.
// isOutbound says that the handler sends a request to the destination, instead of redirecting the visitor there.
type destinationReader struct {
	scope      *requestTaintScope
	steps      int
	isOutbound bool
}

// destinationSite says where a value is read. binding is a variable whose shapes are known there, as target's are inside target = target + "?".
type destinationSite struct {
	position token.Pos
	binding  *ast.Object
	member   string
	shapes   []string
}

// destinationValue is a value whose writes the reader follows: a variable, one field of a variable, or one member of the request when binding is nil.
type destinationValue struct {
	binding *ast.Object
	member  string
}

// siteIsSettled reports whether every text that destination can be at position matches settled, so the visitor cannot pick the site.
// It reports false when no request data turns up in any of them, since the caller found some and the reader missed how it gets there.
func (s *requestTaintScope) siteIsSettled(destination ast.Expr, position token.Pos, settled *regexp.Regexp) bool {
	reader := &destinationReader{scope: s, steps: destinationStepLimit, isOutbound: settled == requestSiteSettled}
	hasRequestData := false
	for _, shape := range reader.shapesOf(destination, destinationSite{position: position}) {
		if !settled.MatchString(shape) {
			return false
		}
		hasRequestData = hasRequestData || strings.ContainsAny(shape, textHost+textPath+textVisitor)
	}
	return hasRequestData
}

// passesRequestOn reports whether the function hands its request to a handler it was given, as middleware does with next.ServeHTTP(w, r)
// or next(w, r).
//
// A handler declared with var does not count, since a routed function can serve one fixed page through it.
func (s *requestTaintScope) passesRequestOn() bool {
	passesOn := false
	ast.Inspect(s.body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return !passesOn
		}
		handler, members := flattenChain(call.Fun)
		request, _ := flattenChain(call.Args[1])
		if handler == nil || handler.Obj == nil || handler.Obj.Kind != ast.Var || !s.isRequestIdentifier(request) {
			return true
		}
		_, isDeclared := handler.Obj.Decl.(*ast.ValueSpec)
		passesOn = !isDeclared && (len(members) == 0 || members[len(members)-1] == "ServeHTTP")
		return !passesOn
	})
	return passesOn
}

// shapesOf returns every text that expression can be at site, with a mark for each part the source does not spell out.
func (d *destinationReader) shapesOf(expression ast.Expr, site destinationSite) []string {
	d.steps--
	if d.steps < 0 {
		return []string{textVisitor}
	}
	switch value := expression.(type) {
	case *ast.ParenExpr:
		return d.shapesOf(value.X, site)
	case *ast.StarExpr:
		return d.shapesOf(value.X, site)
	case *ast.Ident:
		return d.shapesOfName(value, site)
	case *ast.BasicLit:
		if text, ok := stringLiteral(value); ok {
			return []string{text}
		}
	case *ast.BinaryExpr:
		if value.Op == token.ADD {
			return joinShapes(d.shapesOf(value.X, site), d.shapesOf(value.Y, site))
		}
	case *ast.CallExpr:
		if shapes, ok := d.shapesOfFormat(value, site); ok {
			return shapes
		}
		// A URL variable turned back into text keeps the host that the handler gave it.
		if selector, ok := value.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "String" && len(value.Args) == 0 {
			if variable, ok := unwrapRequestExprParens(selector.X).(*ast.Ident); ok {
				return d.shapesOfName(variable, site)
			}
		}
	}
	root, members := flattenChain(expression)
	if len(members) > 0 && d.scope.isRequestIdentifier(root) {
		return d.shapesOfRequest(expression, strings.Join(members, "."), site)
	}
	// A field such as s.host changes with the writes to it in this function.
	if selector, ok := expression.(*ast.SelectorExpr); ok && root != nil && root.Obj != nil {
		return d.shapesOfField(selector, root, strings.Join(members, "."), site)
	}
	return []string{d.strongestMark(expression, site)}
}

// shapesOfFormat returns the shapes at site of a fmt.Sprintf call with a literal format and one plain verb for each argument.
// The second result is false for any other call.
func (d *destinationReader) shapesOfFormat(call *ast.CallExpr, site destinationSite) ([]string, bool) {
	if len(call.Args) == 0 || !selectorCallMatches(call, d.scope.fmtPkgs, "Sprintf") {
		return nil, false
	}
	format, ok := stringLiteral(call.Args[0])
	pieces := formatVerb.Split(format, -1)
	if !ok || len(pieces) != len(call.Args) || strings.Contains(strings.Join(pieces, ""), "%") {
		return nil, false
	}
	shapes := []string{pieces[0]}
	for index, argument := range call.Args[1:] {
		shapes = joinShapes(joinShapes(shapes, d.shapesOf(argument, site)), []string{pieces[index+1]})
	}
	return shapes, true
}

// shapesOfRequest returns the shapes at site of access, a read of the request whose member names are joined in members.
// The host and the path keep a mark of their own until the handler writes to them. A member such as Method carries no visitor text.
func (d *destinationReader) shapesOfRequest(access ast.Expr, members string, site destinationSite) []string {
	member, isAddress := requestAddressMembers[members]
	if !isAddress {
		if _, isVisitorText := d.scope.requestAccessLabel(access); isVisitorText {
			return []string{textVisitor}
		}
		return []string{textFixed}
	}
	start := textPath
	switch {
	case member == "Host":
		start = textHost
	case d.isOutbound && members != "URL.Path" && members != "URL.EscapedPath":
		// The request line "GET a:@evil.example/ HTTP/1.1" turns these forms into "a:@evil.example/" or "@evil.example/", which moves the host.
		start = textVisitor
	}
	return d.shapesAfterWrites(destinationValue{member: member}, []string{start}, token.NoPos, site.position)
}

// shapesOfName returns the shapes that the variable or constant name can hold at site.
//
// A parameter, or a variable of an enclosing function or the package, starts as fixed text and changes with the writes in this function.
func (d *destinationReader) shapesOfName(name *ast.Ident, site destinationSite) []string {
	switch {
	case d.scope.isRequestIdentifier(name):
		return []string{textVisitor}
	case name.Obj == nil:
		return []string{textFixed}
	case name.Obj == site.binding:
		return site.shapes
	}
	declaration, _ := name.Obj.Decl.(ast.Node)
	isLocal := declaration != nil && nodeContainsPosition(d.scope.body, declaration.Pos())
	if !isLocal && name.Obj.Kind != ast.Con {
		return d.shapesAfterWrites(destinationValue{binding: name.Obj}, []string{textFixed}, token.NoPos, site.position)
	}
	// A goto, an address taken or a write inside a closure hides when the variable changes.
	if isLocal && d.scope.clearingDefeatedByControlFlow(name.Obj) {
		return []string{textVisitor}
	}
	shapes := []string{""}
	if value := declaredValue(name.Obj); value != nil {
		shapes = d.shapesOf(value, destinationSite{position: declaration.Pos()})
	}
	if !isLocal {
		return shapes
	}
	return d.shapesAfterWrites(destinationValue{binding: name.Obj}, shapes, declaration.Pos(), site.position)
}

// declaredValue returns the expression that gives binding its first value, or nil when it starts empty, as in var target string.
func declaredValue(binding *ast.Object) ast.Expr {
	index, values := -1, []ast.Expr{}
	switch declaration := binding.Decl.(type) {
	case *ast.AssignStmt:
		index = slices.IndexFunc(declaration.Lhs, func(target ast.Expr) bool { return identifierBinds(target, binding) })
		values = declaration.Rhs
	case *ast.ValueSpec:
		index = slices.IndexFunc(declaration.Names, func(name *ast.Ident) bool { return name.Obj == binding })
		values = declaration.Values
	}
	if index < 0 || len(values) == 0 {
		return nil
	}
	// One call can give several variables their values.
	return values[min(index, len(values)-1)]
}

// strongestMark returns the mark for an expression the reader cannot spell out, going by the most visitor-controlled text it mentions at site.
//
// A call on the host alone still gives a host the visitor asked for. A call on the path counts as visitor text, since it can drop the first slash.
func (d *destinationReader) strongestMark(expression ast.Expr, site destinationSite) string {
	strongest := textFixed
	ast.Inspect(expression, func(node ast.Node) bool {
		part, ok := node.(ast.Expr)
		if !ok {
			return true
		}
		shapes := []string{}
		if root, members := flattenChain(part); len(members) > 0 && d.scope.isRequestIdentifier(root) {
			shapes = d.shapesOfRequest(part, strings.Join(members, "."), site)
		} else if selector, ok := part.(*ast.SelectorExpr); ok && root != nil && root.Obj != nil && isPlainField(selector) {
			shapes = d.shapesOfField(selector, root, strings.Join(members, "."), site)
		} else if name, ok := part.(*ast.Ident); ok {
			shapes = d.shapesOfName(name, site)
		} else {
			return true
		}
		for _, shape := range shapes {
			if strings.ContainsAny(shape, textPath+textVisitor) {
				strongest = textVisitor
			} else if strings.Contains(shape, textHost) {
				strongest = max(strongest, textHost)
			}
		}
		return false
	})
	return strongest
}

// shapesAfterWrites returns the shapes of value at position, given its shapes at start, by following the writes between the two in order.
// A write inside an if, a loop or a switch may run or not, so the shapes without it count as well.
func (d *destinationReader) shapesAfterWrites(value destinationValue, shapes []string, start, position token.Pos) []string {
	for _, statement := range statementsDominatingSink(d.scope.body, position) {
		if statement.Pos() <= start {
			continue
		}
		if assignment, ok := statement.(*ast.AssignStmt); ok {
			shapes = d.shapesAssigned(assignment, value, shapes)
			continue
		}
		ast.Inspect(statement, func(node ast.Node) bool {
			if assignment, ok := node.(*ast.AssignStmt); ok {
				shapes = mergeShapes(shapes, d.shapesAssigned(assignment, value, shapes))
			}
			return true
		})
	}
	return shapes
}

// shapesAssigned returns the shapes of value after assignment, which are the shapes before it when the assignment writes something else.
func (d *destinationReader) shapesAssigned(assignment *ast.AssignStmt, value destinationValue, before []string) []string {
	for index, target := range assignment.Lhs {
		root, members := flattenChain(target)
		isWrite := value.binding == nil && d.scope.isRequestIdentifier(root) || value.binding != nil && root != nil && root.Obj == value.binding
		if !isWrite {
			continue
		}
		assigned := assignment.Rhs[min(index, len(assignment.Rhs)-1)]
		site := destinationSite{position: assignment.Pos(), binding: value.binding, member: value.member, shapes: before}
		written := strings.Join(members, ".")
		field, isBelow := strings.CutPrefix("."+written, strings.TrimSuffix("."+value.member, "."))
		if !isBelow {
			field = ""
		}
		switch {
		case written == value.member:
			shapes := d.shapesOf(assigned, site)
			if assignment.Tok == token.ADD_ASSIGN {
				return joinShapes(before, shapes)
			}
			// Writing one element keeps the others.
			if _, isElement := target.(*ast.IndexExpr); isElement {
				return mergeShapes(before, shapes)
			}
			return shapes
		case strings.HasPrefix(value.member, written):
			// r = r.WithContext(ctx) keeps the address, and any other request or URL replaces it.
			if source, _ := flattenChain(assigned); !d.scope.isRequestIdentifier(source) {
				return []string{d.strongestMark(assigned, site)}
			}
		case field == ".Host":
			return joinShapes(joinShapes([]string{textFixed + "://"}, d.shapesOf(assigned, site)), []string{textPath})
		case field == ".Scheme":
			// Without a host this gives https:///evil.example, where a browser takes the path for the site.
			return replaceShape(before, textPath, []string{textFixed + "://" + textPath})
		case field == ".Path" || field == ".Opaque":
			// Without a host in front, the new path decides where the target leads. The request's own query still follows it.
			paths := d.shapesOf(assigned, site)
			if assignment.Tok == token.ADD_ASSIGN {
				paths = joinShapes([]string{textPath}, paths)
			}
			return replaceShape(before, textPath, joinShapes(paths, []string{"?" + textVisitor}))
		}
	}
	return before
}

// replaceShape returns shapes with replacements in place of old, or unchanged when old is not among them.
func replaceShape(shapes []string, old string, replacements []string) []string {
	index := slices.Index(shapes, old)
	if index < 0 {
		return shapes
	}
	return mergeShapes(slices.Delete(slices.Clone(shapes), index, index+1), replacements)
}

// joinShapes returns each text of left followed by each text of right.
// Past the length limit a visitor mark stands in for the right text. The left text stays, because it can settle the site.
func joinShapes(left, right []string) []string {
	joined := []string{}
	for _, start := range left {
		for _, end := range right {
			if len(start)+len(end) > destinationLengthLimit {
				end = textVisitor
			}
			joined = mergeShapes(joined, []string{start + end})
		}
	}
	return joined
}

// mergeShapes returns the texts of first and second once each, or a single visitor mark when there are too many to follow.
func mergeShapes(first, second []string) []string {
	merged := slices.Clone(first)
	for _, shape := range second {
		if !slices.Contains(merged, shape) {
			merged = append(merged, shape)
		}
	}
	if len(merged) > destinationShapeLimit {
		return []string{textVisitor}
	}
	return merged
}

// isPlainField reports whether selector names a field of a variable, as in s.host or s.config.host, without a call or an index in between.
func isPlainField(selector *ast.SelectorExpr) bool {
	switch inner := unwrapRequestExprParens(selector.X).(type) {
	case *ast.Ident:
		return true
	case *ast.SelectorExpr:
		return isPlainField(inner)
	}
	return false
}

// shapesOfField returns the texts that selector, a field such as s.host, can hold at site: what its variable holds, then every write to the field.
// root is that variable, and member is the path below it, such as host or config.host.
func (d *destinationReader) shapesOfField(selector *ast.SelectorExpr, root *ast.Ident, member string, site destinationSite) []string {
	d.steps--
	if d.steps < 0 {
		return []string{textVisitor}
	}
	if site.binding == root.Obj && site.member == member {
		return site.shapes
	}
	start := ast.Expr(root)
	if !isPlainField(selector) {
		start = selector.X
	}
	return d.shapesAfterWrites(destinationValue{binding: root.Obj, member: member}, []string{d.strongestMark(start, site)}, token.NoPos, site.position)
}
