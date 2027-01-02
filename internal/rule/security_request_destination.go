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
	textCutHost = "\x05" // what is left of the visitor's host without its domain, such as evil.example from evil.example.proxy.example
)

// cutHostEndsSite matches an address whose host ends with textCutHost, so the visitor picks the site. In "https://" + tenant + ".example.com"
// the fixed domain behind it settles the site.
var cutHostEndsSite = regexp.MustCompile(`\x05(?:$|[:/?#\x03\x04])`)

// redirectSiteSettled matches a target that a visitor cannot send to another site.
//
// Either no path or visitor text comes before a query, before a slash that follows spelled-out text, or at all; or the target starts with a path
// on this site; or a whole host comes first. A slash after unknown text settles nothing, because "" + "/" + "/evil.example" leaves the site.
//
// An & does not end a host, so it settles only a target whose start the source does not show, as in loginURL + "&next=".
var redirectSiteSettled = regexp.MustCompile(`^[^\x03\x04]*(?:$|[?#]|[^:/\\\x01\x03\x04]/)|^\x01[^\x03\x04]*&|^[^:/\\\x01-\x04]+&` +
	`|^/[^/\\\x01-\x04]` +
	`|^(?:(?:https?|\x01):)?//[^/\\?#\x03\x04]+[/\x03]`)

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
// readLoops records range targets, loop writes and the body each post statement follows.
// isNextRound is set while the reader follows loopWrites, which it does one level deep.
// headers and hiddenWrites are what readHeadersAndHiddenWrites finds.
type destinationReader struct {
	scope        *requestTaintScope
	steps        int
	isOutbound   bool
	rangeTargets map[*ast.Object]bool
	loopWrites   []*ast.AssignStmt
	postBodies   map[ast.Stmt]*ast.BlockStmt
	isNextRound  bool
	headers      []headerWrite
	hiddenWrites []destinationValue
}

// headerWrite is the first write in the header of an if, for or switch statement, such as target = r.FormValue("url") in
// if target = r.FormValue("url"); target != "".
type headerWrite struct {
	statement ast.Stmt
	write     *ast.AssignStmt
}

// readHeadersAndHiddenWrites lists the writes in statement headers, and the variables and fields that change out of sight, because a pointer to
// them is taken, as in fill(&target.url, r), or a closure assigns them. Like readLoops, it runs once for each destination.
// Returns no value.
func (d *destinationReader) readHeadersAndHiddenWrites() {
	addHeader := func(statement, first ast.Stmt) {
		if write, ok := first.(*ast.AssignStmt); ok {
			d.headers = append(d.headers, headerWrite{statement: statement, write: write})
		}
	}
	hide := func(target ast.Expr) {
		if root, members := flattenChain(target); root != nil && root.Obj != nil {
			d.hiddenWrites = append(d.hiddenWrites, destinationValue{binding: root.Obj, member: strings.Join(members, ".")})
		}
	}
	ast.Inspect(d.scope.body, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.IfStmt:
			addHeader(typed, typed.Init)
		case *ast.ForStmt:
			addHeader(typed, typed.Init)
		case *ast.SwitchStmt:
			addHeader(typed, typed.Init)
		case *ast.TypeSwitchStmt:
			addHeader(typed, typed.Init)
		case *ast.UnaryExpr:
			if typed.Op == token.AND {
				hide(typed.X)
			}
		case *ast.FuncLit:
			ast.Inspect(typed.Body, func(inner ast.Node) bool {
				if assignment, ok := inner.(*ast.AssignStmt); ok {
					for _, target := range assignment.Lhs {
						hide(target)
					}
				}
				return true
			})
		}
		return true
	})
}

// isWrittenOutOfSight reports whether hiddenWrites can change the field member of binding: the field itself, what holds it, or a part of it.
func (d *destinationReader) isWrittenOutOfSight(binding *ast.Object, member string) bool {
	return slices.ContainsFunc(d.hiddenWrites, func(hidden destinationValue) bool {
		return hidden.binding == binding &&
			(hidden.member == "" || strings.HasPrefix(member+".", hidden.member+".") || strings.HasPrefix(hidden.member+".", member+"."))
	})
}

// readLoops lists the variables that a range loop such as for _, target = range links assigns, and the writes of request data inside any loop.
// It runs once for each destination, so that a long function is not walked again for every value in it.
// Returns no value.
func (d *destinationReader) readLoops() {
	d.rangeTargets = map[*ast.Object]bool{}
	d.postBodies = map[ast.Stmt]*ast.BlockStmt{}
	var visit func(node ast.Node) bool
	inLoop := false
	visit = func(node ast.Node) bool {
		var body *ast.BlockStmt
		var step ast.Stmt
		switch statement := node.(type) {
		case *ast.AssignStmt:
			if inLoop && slices.ContainsFunc(statement.Rhs, func(value ast.Expr) bool { return !d.scope.exprCarriesNoRequestData(value) }) {
				d.loopWrites = append(d.loopWrites, statement)
			}
		case *ast.RangeStmt:
			for _, target := range []ast.Expr{statement.Key, statement.Value} {
				if name, ok := target.(*ast.Ident); ok && statement.Tok == token.ASSIGN && name.Obj != nil {
					d.rangeTargets[name.Obj] = true
				}
			}
			body = statement.Body
		case *ast.ForStmt:
			body, step = statement.Body, statement.Post
			if step != nil {
				d.postBodies[step] = body
			}
		}
		if body == nil || inLoop {
			return true
		}
		inLoop = true
		ast.Inspect(body, visit)
		if step != nil {
			ast.Inspect(step, visit)
		}
		inLoop = false
		return false
	}
	ast.Inspect(d.scope.body, visit)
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
	reader.readLoops()
	reader.readHeadersAndHiddenWrites()
	hasRequestData := false
	for _, shape := range reader.shapesOf(destination, destinationSite{position: position}) {
		if cutHostEndsSite.MatchString(shape) || !settled.MatchString(strings.ReplaceAll(shape, textCutHost, textHost)) {
			return false
		}
		hasRequestData = hasRequestData || strings.ContainsAny(shape, textHost+textPath+textVisitor+textCutHost)
	}
	return hasRequestData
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
	// A goto, an address taken, a write inside a closure or a range loop that assigns it hides when the variable changes.
	if isLocal && (d.scope.clearingDefeatedByControlFlow(name.Obj) || d.rangeTargets[name.Obj]) {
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

// cutsDomain reports whether expression removes a written-out domain from a host, as strings.TrimSuffix(r.Host, ".proxy.example") does.
// Removing a port such as ":80" or a first label such as "www." keeps the domain.
func cutsDomain(expression ast.Expr) bool {
	cuts := false
	ast.Inspect(expression, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return !cuts
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return !cuts
		}
		removed, _ := stringLiteral(call.Args[1])
		switch selector.Sel.Name {
		case "Replace", "ReplaceAll":
			// Another domain in its place still settles the site.
			replacement, isLiteral := stringLiteral(call.Args[min(2, len(call.Args)-1)])
			cuts = isLiteral && replacement == "" && strings.Contains(removed, ".") && !strings.HasSuffix(removed, ".")
		case "TrimSuffix", "CutSuffix":
			cuts = strings.Contains(removed, ".") && !strings.HasSuffix(removed, ".")
		}
		return !cuts
	})
	return cuts
}

// strongestMark returns the mark for an expression the reader cannot spell out, going by the most visitor-controlled text it mentions at site.
//
// A call on the host alone still gives a host the visitor asked for, unless it cuts off the domain. A call on the path counts as visitor text, since it
// can drop the first slash.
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
			if strings.ContainsAny(shape, textPath+textVisitor+textCutHost) {
				strongest = textVisitor
			} else if strings.Contains(shape, textHost) {
				strongest = max(strongest, textHost)
			}
		}
		return false
	})
	if strongest == textHost && cutsDomain(expression) {
		return textCutHost
	}
	return strongest
}

// shapesAfterWrites returns the shapes of value at position, given its shapes at start, by following the writes between the two in order.
// A write inside an if, a loop or a switch may run or not, so the shapes without it count as well.
// When position is inside a loop, a write further down the loop, or in the last part of its header, has happened by the next round.
func (d *destinationReader) shapesAfterWrites(value destinationValue, shapes []string, start, position token.Pos) []string {
	var loop ast.Node
	var body *ast.BlockStmt
	if len(d.loopWrites) > 0 && !d.isNextRound {
		loop, body = d.loopKeeping(value.binding, position)
	}
	enterLoop := func() {
		if loop == nil {
			return
		}
		d.isNextRound = true
		for _, assignment := range d.loopWrites {
			place := assignment.Pos()
			// A post statement runs after its own body, even when the loop that keeps the value is further out.
			if postBody := d.postBodies[assignment]; postBody != nil {
				place = postBody.Rbrace
			}
			if nodeContainsPosition(loop, place) && (place > position || place < body.Pos()) {
				shapes = mergeShapes(shapes, d.shapesAssigned(assignment, value, shapes))
			}
		}
		d.isNextRound = false
		loop = nil
	}
	for _, statement := range d.statementsBefore(position) {
		if statement.Pos() <= start {
			continue
		}
		if loop != nil && statement.Pos() > body.Pos() {
			enterLoop()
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
	enterLoop()
	return shapes
}

// statementsBefore returns the statements that have run when position is reached, in order, with the first writes in the headers around it.
func (d *destinationReader) statementsBefore(position token.Pos) []ast.Stmt {
	statements := statementsDominatingSink(d.scope.body, position)
	count := len(statements)
	for _, header := range d.headers {
		if nodeContainsPosition(header.statement, position) && header.write.End() <= position {
			statements = append(statements, header.write)
		}
	}
	if len(statements) > count {
		slices.SortStableFunc(statements, func(a, b ast.Stmt) int { return int(a.Pos() - b.Pos()) })
	}
	return statements
}

// loopKeeping returns the outermost loop around position that keeps binding from one round to the next, and its body, or nil when there is none.
// A variable declared in the body, or by a range loop, starts again in every round. A nil binding stands for the request, which every loop keeps.
func (d *destinationReader) loopKeeping(binding *ast.Object, position token.Pos) (ast.Node, *ast.BlockStmt) {
	var loop ast.Node
	var body *ast.BlockStmt
	ast.Inspect(d.scope.body, func(node ast.Node) bool {
		if loop != nil || node == nil || !nodeContainsPosition(node, position) {
			return false
		}
		switch statement := node.(type) {
		case *ast.ForStmt:
			if binding == nil || !nodeContainsPosition(statement.Body, binding.Pos()) {
				loop, body = statement, statement.Body
			}
		case *ast.RangeStmt:
			if binding == nil || !nodeContainsPosition(statement, binding.Pos()) {
				loop, body = statement, statement.Body
			}
		}
		return true
	})
	return loop, body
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
		case written == "" || strings.HasPrefix(value.member, written+"."):
			// r = r.WithContext(ctx) keeps the address, and any other request or URL replaces it.
			if source, _ := flattenChain(assigned); !d.scope.isRequestIdentifier(source) {
				// The new address can be made of the old one, so each such write reads all the writes before it again.
				d.steps--
				if d.steps < 0 {
					return []string{textVisitor}
				}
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
	if d.isWrittenOutOfSight(root.Obj, member) {
		return []string{textVisitor}
	}
	start := ast.Expr(root)
	if !isPlainField(selector) {
		start = selector.X
	}
	return d.shapesAfterWrites(destinationValue{binding: root.Obj, member: member}, []string{d.strongestMark(start, site)}, token.NoPos, site.position)
}
