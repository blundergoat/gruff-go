// Package rule defines gruff-go's rule registry and analysers.
//
// This file holds security.plaintext-transport-literal. A request sent to an http:// address on another host crosses the
// network unencrypted, so anyone on the path can read or change it.
package rule

import (
	"go/ast"
	"go/token"
	"net/netip"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// plaintextClientMethods are the net/http client calls whose first argument is the request URL.
var plaintextClientMethods = map[string]bool{
	"Get":      true,
	"Head":     true,
	"Post":     true,
	"PostForm": true,
}

// plaintextRequestConstructors map each net/http request constructor to the index of its URL argument.
var plaintextRequestConstructors = map[string]int{
	"NewRequest":            1,
	"NewRequestWithContext": 2,
}

// PlaintextTransportLiteralRule flags an http:// URL that names a remote host and is passed to a net/http client.
//
// The host must be written in the literal, or in a same-package constant or a literal the function assigns, so
// "http://" + host stays quiet. Loopback, link-local and cloud metadata hosts stay on the machine or its local link, so they stay quiet.
// URLs in prose, struct tags or constants never sent to a client are not checked.
type PlaintextTransportLiteralRule struct{}

// Definition declares security.plaintext-transport-literal for plaintext HTTP requests to remote hosts.
// It returns the default-enabled advisory rule with medium confidence.
func (PlaintextTransportLiteralRule) Definition() Definition {
	return Definition{
		ID:             "security.plaintext-transport-literal",
		Title:          "Plaintext HTTP endpoint",
		Description:    "Flags an http:// URL literal naming a remote host that is passed to a net/http client call such as http.Get, a client's Post or http.NewRequest. Loopback, link-local and cloud metadata hosts stay quiet.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"http", "security", "transport"},
		Remediation:    "Use https:// for remote endpoints; keep http:// for loopback and metadata addresses, or for a network path you have confirmed is private and trusted.",
	}
}

// AnalyzeUnit returns one finding per net/http client call whose URL argument is an http:// literal naming a remote host.
//
// unit is the scanned Go file and ctx supplies the same-package sibling files whose constants may hold the URL.
// A file that does not import net/http, or has no syntax, returns nil.
func (PlaintextTransportLiteralRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil {
		return nil
	}
	scan := &plaintextScan{
		unit:       unit,
		ctx:        ctx,
		httpNames:  packageImportNames(unit.AST, "net/http", "http"),
		fmtNames:   packageImportNames(unit.AST, "fmt", "fmt"),
		fileValues: map[string]string{},
	}
	if len(scan.httpNames) == 0 {
		return nil
	}
	recordPackageStringValues(unit.AST, scan.fileValues)
	findings := []finding.Finding{}
	for _, decl := range unit.AST.Decls {
		function, ok := decl.(*ast.FuncDecl)
		if !ok || function.Body == nil {
			continue
		}
		for _, endpoint := range scan.endpoints(function.Body) {
			position := unit.FileSet.Position(endpoint.node.Pos())
			findings = append(findings, finding.Finding{
				Message:  "plaintext http:// endpoint passed to a network client",
				File:     unit.File.Path,
				Location: &finding.Location{Line: position.Line, Column: position.Column},
				Metadata: map[string]any{"host": endpoint.host, "sink": endpoint.sink},
			})
		}
	}
	return findings
}

// plaintextScan holds one file's net/http and fmt import names and the string values of its package-level constants and variables.
// The values declared in sibling files of the package are read only when a URL argument names one the file does not declare.
type plaintextScan struct {
	unit          parser.Unit
	ctx           Context
	httpNames     map[string]bool
	fmtNames      map[string]bool
	fileValues    map[string]string
	siblingValues map[string]string
}

// plaintextEndpoint is one reportable URL argument, its host and the client call it is passed to.
type plaintextEndpoint struct {
	node ast.Node
	host string
	sink string
}

// recordPackageStringValues adds to values each package-level constant or variable of file that has a single string literal value.
// It returns no value; a name declared without a value, or with a computed one, is left out.
func recordPackageStringValues(file *ast.File, values map[string]string) {
	for _, decl := range file.Decls {
		general, ok := decl.(*ast.GenDecl)
		if !ok || (general.Tok != token.CONST && general.Tok != token.VAR) {
			continue
		}
		for _, spec := range general.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok || len(value.Names) != len(value.Values) {
				continue
			}
			for i, name := range value.Names {
				if text, ok := stringLiteralValue(value.Values[i]); ok {
					values[name.Name] = text
				}
			}
		}
	}
}

// endpoints returns HTTP calls whose URL resolves to a remote plaintext literal in body.
func (s *plaintextScan) endpoints(body *ast.BlockStmt) []plaintextEndpoint {
	return s.bodyEndpoints(body, body, s.clientLocals(body))
}

// bodyEndpoints returns the remote plaintext calls in body and its closures.
// outerBody supplies writes to captured URL variables. Reusing clients lets a closure recognise a client declared in that outer body.
func (s *plaintextScan) bodyEndpoints(body, outerBody *ast.BlockStmt, clients map[*ast.Object]bool) []plaintextEndpoint {
	found := []plaintextEndpoint{}
	ast.Inspect(body, func(node ast.Node) bool {
		if literal, ok := node.(*ast.FuncLit); ok {
			found = append(found, s.bodyEndpoints(literal.Body, outerBody, clients)...)
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		argument, sink, ok := s.urlArgument(call, clients)
		if ok {
			if host, remote := s.remoteHTTPHost(argument, body, outerBody); remote {
				found = append(found, plaintextEndpoint{node: argument, host: host, sink: sink})
			}
		}
		return true
	})
	return found
}

// clientLocals returns the lexical bindings that body declares as net/http clients.
func (s *plaintextScan) clientLocals(body *ast.BlockStmt) map[*ast.Object]bool {
	clients := map[*ast.Object]bool{}
	ast.Inspect(body, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.AssignStmt:
			for index, lhs := range typed.Lhs {
				if index >= len(typed.Rhs) {
					break
				}
				if name, ok := lhs.(*ast.Ident); ok && name.Obj != nil && s.isClientValue(typed.Rhs[index]) {
					clients[name.Obj] = true
				}
			}
		case *ast.ValueSpec:
			for index, name := range typed.Names {
				if name.Obj != nil && (s.isClientType(typed.Type) ||
					(index < len(typed.Values) && s.isClientValue(typed.Values[index]))) {
					clients[name.Obj] = true
				}
			}
		}
		return true
	})
	return clients
}

// isClientValue reports whether expr is http.DefaultClient or an http.Client composite literal, with or without &.
func (s *plaintextScan) isClientValue(expr ast.Expr) bool {
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = unary.X
	}
	if composite, ok := expr.(*ast.CompositeLit); ok {
		return s.isClientType(composite.Type)
	}
	return s.isDefaultClient(expr)
}

// isClientType reports whether expr is the type http.Client or *http.Client.
func (s *plaintextScan) isClientType(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Client" {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	return ok && receiver.Obj == nil && s.httpNames[receiver.Name]
}

// isDefaultClient reports whether expr is http.DefaultClient.
func (s *plaintextScan) isDefaultClient(expr ast.Expr) bool {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "DefaultClient" {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	return ok && receiver.Obj == nil && s.httpNames[receiver.Name]
}

// urlArgument returns call's URL argument and a sink label when call is a net/http client call: a package-level Get, Head,
// Post or PostForm, a request constructor, or one of those methods on http.DefaultClient or a client in clients.
func (s *plaintextScan) urlArgument(call *ast.CallExpr, clients map[*ast.Object]bool) (ast.Expr, string, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, "", false
	}
	name := selector.Sel.Name
	if receiver, ok := selector.X.(*ast.Ident); ok && receiver.Obj == nil && s.httpNames[receiver.Name] {
		if index, constructor := plaintextRequestConstructors[name]; constructor && len(call.Args) > index {
			return call.Args[index], "http." + name, true
		}
		if plaintextClientMethods[name] && len(call.Args) > 0 {
			return call.Args[0], "http." + name, true
		}
		return nil, "", false
	}
	if !plaintextClientMethods[name] || len(call.Args) == 0 {
		return nil, "", false
	}
	if s.isDefaultClient(selector.X) {
		return call.Args[0], "http.DefaultClient." + name, true
	}
	if receiver, ok := selector.X.(*ast.Ident); ok && clients[receiver.Obj] {
		return call.Args[0], "http.Client." + name, true
	}
	return nil, "", false
}

// remoteHTTPHost returns the host of expr's http:// URL and true when that host is written out and isLocalOnlyHost rejects it.
// expr may be a string literal, a + concatenation, an fmt.Sprintf format, or a name in body or the package.
// outerBody gives the outer function containing any local binding captured by body.
func (s *plaintextScan) remoteHTTPHost(expr ast.Expr, body, outerBody *ast.BlockStmt) (string, bool) {
	text, ok := s.leadingURLText(expr, body, outerBody)
	if !ok {
		return "", false
	}
	host, ok := httpLiteralHost(text)
	if !ok || isLocalOnlyHost(host) {
		return "", false
	}
	return host, true
}

// leadingURLText returns the literal text at the start of expr, following parentheses, the left side of + and a Sprintf format.
// body provides the assignments before the use and outerBody supplies any captured binding. Uncertain values return false.
func (s *plaintextScan) leadingURLText(expr ast.Expr, body, outerBody *ast.BlockStmt) (string, bool) {
	switch typed := expr.(type) {
	case *ast.ParenExpr:
		return s.leadingURLText(typed.X, body, outerBody)
	case *ast.BasicLit:
		return stringLiteralValue(typed)
	case *ast.BinaryExpr:
		if typed.Op == token.ADD {
			return s.leadingURLText(typed.X, body, outerBody)
		}
	case *ast.Ident:
		return s.urlBindingText(typed, body, outerBody)
	case *ast.CallExpr:
		selector, ok := typed.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Sprintf" || len(typed.Args) == 0 {
			return "", false
		}
		if receiver, ok := selector.X.(*ast.Ident); ok && receiver.Obj == nil && s.fmtNames[receiver.Name] {
			return stringLiteralValue(typed.Args[0])
		}
	}
	return "", false
}

// urlBindingText returns the literal value of identifier at its use in body and whether the value is known.
// outerBody is the outermost function body, which supplies the writes to a captured binding.
func (s *plaintextScan) urlBindingText(identifier *ast.Ident, body, outerBody *ast.BlockStmt) (string, bool) {
	binding := identifier.Obj
	if binding == nil {
		// The parser resolves names within one file. An unbound name can refer to a package declaration in a sibling.
		return s.siblingValue(identifier.Name)
	}
	value, position := urlBindingValue(identifier, body)
	// A closure can run after a later outer write, so a mutable capture loses its literal evidence.
	if position > outerBody.Pos() && position < body.Pos() && urlBindingMayChange(binding, outerBody, position, outerBody.End()) {
		return "", false
	}
	if value != nil {
		return stringLiteralValue(value)
	}
	// Package fallback requires the package binding itself. A shadowing local or an uncertain write leaves the URL unresolved.
	if position.IsValid() || s.unit.AST.Scope.Lookup(identifier.Name) != binding {
		return "", false
	}
	text, ok := s.fileValues[identifier.Name]
	return text, ok
}

// urlBindingValue returns the last definite value and its source position before identifier is read in body.
// A missing value with a valid position signals an uncertain write. An invalid position leaves the package initializer eligible.
func urlBindingValue(identifier *ast.Ident, body *ast.BlockStmt) (ast.Expr, token.Pos) {
	binding := identifier.Obj
	var value ast.Expr
	var position token.Pos
	switch declaration := binding.Decl.(type) {
	case *ast.AssignStmt:
		if initial, found := replacementValueFor(declaration, binding); found {
			value, position = initial, declaration.Pos()
		}
	case *ast.ValueSpec:
		if len(declaration.Names) == len(declaration.Values) {
			for index, name := range declaration.Names {
				if name.Obj == binding {
					value, position = declaration.Values[index], declaration.Pos()
					break
				}
			}
		}
	}
	for _, statement := range statementsDominatingSink(body, identifier.Pos()) {
		if assignment, ok := statement.(*ast.AssignStmt); ok {
			if replacement, found := replacementValueFor(assignment, binding); found {
				value, position = replacement, assignment.Pos()
			}
		}
	}
	if urlBindingMayChange(binding, body, position, identifier.Pos()) {
		return nil, identifier.Pos()
	}
	return value, position
}

// urlBindingMayChange reports whether body can write to binding after the selected assignment and before the use.
func urlBindingMayChange(binding *ast.Object, body *ast.BlockStmt, after, before token.Pos) bool {
	if binding.Kind == ast.Con {
		return false
	}
	// A jump can skip a write, and an escaped binding can change outside the visible assignment order.
	scope := requestTaintScope{body: body}
	if scope.clearingDefeatedByControlFlow(binding) {
		return true
	}
	changed := false
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil || changed || node.Pos() >= before {
			return false
		}
		switch typed := node.(type) {
		case *ast.AssignStmt:
			changed = typed.Pos() > after && typed.End() <= before && assignmentWritesBinding(typed, binding)
		case *ast.RangeStmt:
			changed = typed.Pos() > after && rangeWritesBinding(typed, binding)
		}
		return !changed
	})
	return changed
}

// siblingValue returns the string literal value of the package-level constant or variable called name in a sibling file.
// Sibling files are read from the project on first use only; it returns false when no sibling declares such a name.
func (s *plaintextScan) siblingValue(name string) (string, bool) {
	if s.siblingValues == nil {
		s.siblingValues = map[string]string{}
		for _, sibling := range samePackageSiblings(s.unit, s.ctx) {
			recordPackageStringValues(sibling.AST, s.siblingValues)
		}
	}
	text, ok := s.siblingValues[name]
	return text, ok
}

// httpLiteralHost returns the host written in the http:// URL text, without user information or port.
// It returns false for another scheme, an empty host, or a host built from a format verb or template.
func httpLiteralHost(text string) (string, bool) {
	const scheme = "http://"
	if len(text) < len(scheme) || !strings.EqualFold(text[:len(scheme)], scheme) {
		return "", false
	}
	authority := text[len(scheme):]
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	host := authority
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end > 0 {
			host = host[1:end]
		}
	} else if colon := strings.LastIndex(host, ":"); colon >= 0 {
		host = host[:colon]
	}
	if host == "" || strings.ContainsAny(host, "%{}$<> ") {
		return "", false
	}
	return strings.ToLower(host), true
}

// isLocalOnlyHost reports whether a request to host stays on the machine, its local link or a private network.
//
// Such a host is localhost, a .localhost name, the cloud metadata names metadata and metadata.google.internal, or an IP address
// that is loopback (127.0.0.0/8, ::1), unspecified (0.0.0.0, ::) or link-local (169.254.0.0/16, fe80::/10), IPv4-mapped forms included.
// A name without a dot or ending in .sock counts too: it is not a public name, and mostly fills the URL of a client that dials a Unix socket.
// A DNS name that only starts like an address, such as 127.api.example, is remote.
func isLocalOnlyHost(host string) bool {
	switch host {
	case "localhost", "metadata", "metadata.google.internal":
		return true
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".sock") || !strings.ContainsAny(host, ".:") {
		return true
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	address = address.Unmap()
	return address.IsLoopback() || address.IsUnspecified() || address.IsLinkLocalUnicast()
}
