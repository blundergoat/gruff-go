// Package rule defines gruff-go's rule registry and analysers.
//
// This file holds security.jwt-verify-bypass. A JWT whose signature is never checked can be forged by anyone, so its
// claims must not decide who a caller is or what they may do.
package rule

import (
	"go/ast"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// jwtImportRoots are the module paths of the JWT libraries whose no-verify and decode-only APIs the rule knows.
var jwtImportRoots = []string{
	"github.com/dgrijalva/jwt-go",
	"github.com/form3tech-oss/jwt-go",
	"github.com/go-jose/go-jose",
	"github.com/golang-jwt/jwt",
	"github.com/lestrrat-go/jwx",
	"github.com/square/go-jose",
	"gopkg.in/go-jose/go-jose.v2",
	"gopkg.in/square/go-jose.v2",
}

// jwtDecodeOnlyCalls read a token's claims without checking its signature: golang-jwt ParseUnverified, go-jose
// UnsafeClaimsWithoutVerification and jwx ParseInsecure.
var jwtDecodeOnlyCalls = map[string]bool{
	"ParseInsecure":                   true,
	"ParseUnverified":                 true,
	"UnsafeClaimsWithoutVerification": true,
}

// jwtPackageVerifyCalls verify a signature when called on a JWT library package, as jwt.Parse(token, keyFunc) does.
var jwtPackageVerifyCalls = map[string]bool{
	"Parse":           true,
	"ParseRequest":    true,
	"ParseString":     true,
	"ParseWithClaims": true,
	"Verify":          true,
}

// jwtLogCallWords are the first words of logger method names, so Info, InfoContext and LogAttrs count and Login does not.
var jwtLogCallWords = map[string]bool{
	"debug":   true,
	"error":   true,
	"fatal":   true,
	"info":    true,
	"log":     true,
	"panic":   true,
	"print":   true,
	"trace":   true,
	"warn":    true,
	"warning": true,
}

// jwtLogCallSuffixes are the endings a logger adds to a level word for its format, key-value and newline forms, as in
// Infof, Infow and Infoln.
var jwtLogCallSuffixes = []string{"f", "w", "ln"}

// importVersionSuffix matches a major-version path element such as v5.
var importVersionSuffix = regexp.MustCompile(`^v[0-9]+$`)

// JWTVerifyBypassRule flags JWT code that turns signature verification off, or decodes claims without it and then uses them.
//
// An explicit no-verify mode always reports. A decode-only call reports unless the same function also verifies that token or
// its decoded claims reach only logging calls or direct returns to the caller.
type JWTVerifyBypassRule struct{}

// Definition declares security.jwt-verify-bypass for tokens trusted without a signature check.
// It returns the advisory, medium-confidence definition for this opt-in rule.
func (JWTVerifyBypassRule) Definition() Definition {
	return Definition{
		ID:             "security.jwt-verify-bypass",
		Title:          "JWT used without signature verification",
		Description:    "Flags JWT parsing that disables signature verification, and claims decoded without verification that the same function uses beyond logging or returning them directly.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: false,
		Tags:           []string{"auth", "jwt", "security"},
		Remediation:    "Verify the token's signature with the library's verifying parser and an expected key and algorithm before using any claim; keep unverified decoding for logging only.",
	}
}

// AnalyzeUnit returns one finding per no-verify mode and per decode-only call whose claims the function uses beyond logging.
//
// unit is the scanned Go file; a file that imports none of the known JWT libraries returns nil, as does missing syntax.
// Each function body is one scope, including its function literals; the rule never follows claims into another function.
func (JWTVerifyBypassRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil {
		return nil
	}
	jwtNames := jwtImportNames(unit.AST)
	if len(jwtNames) == 0 {
		return nil
	}
	scan := jwtScan{
		jwtNames:    jwtNames,
		importNames: fileImportNames(unit.AST),
		logNames:    packageImportNames(unit.AST, "log", "log"),
		fmtNames:    packageImportNames(unit.AST, "fmt", "fmt"),
	}
	for name := range packageImportNames(unit.AST, "log/slog", "slog") {
		scan.logNames[name] = true
	}
	findings := []finding.Finding{}
	for _, decl := range unit.AST.Decls {
		function, ok := decl.(*ast.FuncDecl)
		if !ok || function.Body == nil {
			continue
		}
		for _, bypass := range scan.bypasses(function.Body) {
			position := unit.FileSet.Position(bypass.node.Pos())
			findings = append(findings, finding.Finding{
				Message:  bypass.message,
				File:     unit.File.Path,
				Location: &finding.Location{Line: position.Line, Column: position.Column},
				Metadata: map[string]any{"api": bypass.api},
			})
		}
	}
	return findings
}

// jwtScan holds one file's JWT library, log and slog, fmt and other import names.
type jwtScan struct {
	jwtNames    map[string]bool
	importNames map[string]bool
	logNames    map[string]bool
	fmtNames    map[string]bool
}

// jwtBypass is one reportable node with its finding message and the API name shown in metadata.
type jwtBypass struct {
	node    ast.Node
	message string
	api     string
}

// jwtImportNames returns the local names under which file imports a known JWT library, leaving out blank and dot imports.
// An unaliased import uses the package name its path implies, such as jwt for github.com/golang-jwt/jwt/v5.
func jwtImportNames(file *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, imported := range file.Imports {
		importPath, err := strconv.Unquote(imported.Path.Value)
		if err != nil || !hasJWTImportRoot(importPath) {
			continue
		}
		if imported.Name != nil {
			if imported.Name.Name != "_" && imported.Name.Name != "." {
				names[imported.Name.Name] = true
			}
			continue
		}
		names[impliedPackageName(importPath)] = true
	}
	return names
}

// hasJWTImportRoot reports whether importPath is one of jwtImportRoots or a package inside one.
func hasJWTImportRoot(importPath string) bool {
	for _, root := range jwtImportRoots {
		if importPath == root || strings.HasPrefix(importPath, root+"/") {
			return true
		}
	}
	return false
}

// impliedPackageName returns the package name an unaliased import of importPath is used under.
// It skips a trailing major-version element and drops a gopkg.in .vN suffix and a go- prefix or -go suffix, so
// github.com/dgrijalva/jwt-go gives jwt and gopkg.in/square/go-jose.v2 gives jose.
func impliedPackageName(importPath string) string {
	base := path.Base(importPath)
	if importVersionSuffix.MatchString(base) {
		base = path.Base(path.Dir(importPath))
	}
	if index := strings.Index(base, ".v"); index > 0 {
		base = base[:index]
	}
	base = strings.TrimSuffix(strings.TrimPrefix(base, "go-"), "-go")
	return base
}

// fileImportNames returns every local package name file imports, so a call on a package can be told apart from a call on a value.
func fileImportNames(file *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, imported := range file.Imports {
		if imported.Name != nil {
			names[imported.Name.Name] = true
			continue
		}
		if importPath, err := strconv.Unquote(imported.Path.Value); err == nil {
			names[impliedPackageName(importPath)] = true
		}
	}
	return names
}

// bypasses returns body's explicit no-verify modes and its decode-only calls whose claims are used beyond logging.
// Each decode-only call is compared with verification calls in the same function or literal.
func (s jwtScan) bypasses(body *ast.BlockStmt) []jwtBypass {
	parents := astParentMap(body)
	found := []jwtBypass{}
	decodeCalls := []*ast.CallExpr{}
	verifyCalls := []*ast.CallExpr{}
	ast.Inspect(body, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.SelectorExpr:
			if receiver, ok := typed.X.(*ast.Ident); ok && s.jwtNames[receiver.Name] && typed.Sel.Name == "UnsafeAllowNoneSignatureType" {
				found = append(found, jwtBypass{node: typed, message: "JWT signature verification disabled", api: "UnsafeAllowNoneSignatureType"})
			}
		case *ast.CallExpr:
			selector, ok := typed.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch {
			case s.isPackageCall(selector, "WithVerify") && len(typed.Args) == 1 && isFalseIdent(typed.Args[0]):
				found = append(found, jwtBypass{node: typed, message: "JWT signature verification disabled", api: "WithVerify(false)"})
			case jwtDecodeOnlyCalls[selector.Sel.Name]:
				decodeCalls = append(decodeCalls, typed)
			case s.isVerifyCall(typed, selector):
				verifyCalls = append(verifyCalls, typed)
			}
		}
		return true
	})
	for _, call := range decodeCalls {
		selector := call.Fun.(*ast.SelectorExpr)
		if jwtHasMatchingVerification(call, verifyCalls, parents) || s.claimsOnlyLoggedOrReturned(call, body, parents) {
			continue
		}
		found = append(found, jwtBypass{node: call, message: "JWT claims used without signature verification", api: selector.Sel.Name})
	}
	return found
}

// jwtHasMatchingVerification reports whether a call in verifyCalls uses the token from decode.
// parents identifies the enclosing callable for each call.
// go-jose verifies the parsed receiver; the other supported parsers receive the encoded token as their first argument.
func jwtHasMatchingVerification(decode *ast.CallExpr, verifyCalls []*ast.CallExpr, parents map[ast.Node]ast.Node) bool {
	selector := decode.Fun.(*ast.SelectorExpr)
	scope := jwtLiteralScope(decode, parents)
	for _, verify := range verifyCalls {
		if jwtLiteralScope(verify, parents) != scope {
			continue
		}
		method := verify.Fun.(*ast.SelectorExpr)
		switch selector.Sel.Name {
		case "UnsafeClaimsWithoutVerification":
			if (method.Sel.Name == "Claims" || method.Sel.Name == "VerifySignature") && sameJWTValue(selector.X, method.X) {
				return true
			}
		case "ParseUnverified", "ParseInsecure":
			if method.Sel.Name != "Claims" && method.Sel.Name != "VerifySignature" &&
				len(decode.Args) > 0 && len(verify.Args) > 0 && sameJWTValue(decode.Args[0], verify.Args[0]) {
				return true
			}
		}
	}
	return false
}

// jwtLiteralScope walks parents from node and returns its innermost function literal, or nil for the outer function.
func jwtLiteralScope(node ast.Node, parents map[ast.Node]ast.Node) *ast.FuncLit {
	for current := parents[node]; current != nil; current = parents[current] {
		if literal, ok := current.(*ast.FuncLit); ok {
			return literal
		}
	}
	return nil
}

// sameJWTValue reports whether left and right identify the same token binding or literal.
// More complex expressions return false.
func sameJWTValue(left, right ast.Expr) bool {
	right = ast.Unparen(right)
	switch first := ast.Unparen(left).(type) {
	case *ast.Ident:
		second, ok := right.(*ast.Ident)
		return ok && first.Name == second.Name && first.Obj == second.Obj
	case *ast.SelectorExpr:
		second, ok := right.(*ast.SelectorExpr)
		return ok && first.Sel.Name == second.Sel.Name && sameJWTValue(first.X, second.X)
	case *ast.BasicLit:
		second, ok := right.(*ast.BasicLit)
		return ok && first.Kind == second.Kind && first.Value == second.Value
	}
	return false
}

// isPackageCall reports whether selector calls name on a JWT library package.
func (s jwtScan) isPackageCall(selector *ast.SelectorExpr, name string) bool {
	receiver, ok := selector.X.(*ast.Ident)
	return ok && s.jwtNames[receiver.Name] && selector.Sel.Name == name
}

// isVerifyCall reports whether call, whose function is selector, verifies a token signature: a verifying parser on a JWT
// package, a ParseWithClaims or VerifySignature method, a Parse method called with two or more arguments, or go-jose's
// Claims(key, &out). A call on any other imported package, such as time.Parse, never counts.
func (s jwtScan) isVerifyCall(call *ast.CallExpr, selector *ast.SelectorExpr) bool {
	name := selector.Sel.Name
	if receiver, ok := selector.X.(*ast.Ident); ok && s.importNames[receiver.Name] {
		return s.jwtNames[receiver.Name] && jwtPackageVerifyCalls[name]
	}
	switch name {
	case "ParseWithClaims", "VerifySignature":
		return true
	case "Parse", "Claims":
		return len(call.Args) >= 2
	}
	return false
}

// isFalseIdent reports whether expr is the predeclared false.
func isFalseIdent(expr ast.Expr) bool {
	identifier, ok := expr.(*ast.Ident)
	return ok && identifier.Name == "false"
}

// claimsOnlyLoggedOrReturned reports whether every use of decoded claims logs or directly forwards them.
//
// The call identifies the decoded names in body. parents maps each node of body to its parent.
// It returns false when no decoded name can be tracked, because the claims then leave the function unseen.
func (s jwtScan) claimsOnlyLoggedOrReturned(call *ast.CallExpr, body *ast.BlockStmt, parents map[ast.Node]ast.Node) bool {
	decoded := jwtDecodedNames(call, parents)
	if len(decoded) == 0 {
		return false
	}
	onlyLoggedOrReturned := true
	ast.Inspect(body, func(node ast.Node) bool {
		identifier, ok := node.(*ast.Ident)
		if !ok || !decoded[identifier.Name] || nodeWithin(identifier, call, parents) || isAssignmentTarget(identifier, parents) {
			return true
		}
		if !s.insideLogCall(identifier, parents) && !directlyReturnedClaim(identifier, parents) {
			onlyLoggedOrReturned = false
		}
		return true
	})
	return onlyLoggedOrReturned
}

// directlyReturnedClaim follows node through parents to recognise a returned claim, field or map entry.
// Calls, comparisons and other operations on the claim count as use within the function.
func directlyReturnedClaim(node ast.Node, parents map[ast.Node]ast.Node) bool {
	for parent := parents[node]; parent != nil; parent = parents[parent] {
		switch expr := parent.(type) {
		case *ast.ReturnStmt:
			return true
		case *ast.ParenExpr, *ast.StarExpr:
		case *ast.SelectorExpr:
			if expr.X != node {
				return false
			}
		case *ast.IndexExpr:
			if expr.X != node {
				return false
			}
		case *ast.UnaryExpr:
			if expr.Op != token.AND {
				return false
			}
		default:
			return false
		}
		node = parent
	}
	return false
}

// jwtDecodedNames returns the names call decodes claims into, using parents to find the assignment that receives call's result.
// ParseUnverified's second argument and UnsafeClaimsWithoutVerification's arguments are claims targets; ParseUnverified and
// ParseInsecure also decode into the first name their result is assigned to.
func jwtDecodedNames(call *ast.CallExpr, parents map[ast.Node]ast.Node) map[string]bool {
	decoded := map[string]bool{}
	selector := call.Fun.(*ast.SelectorExpr)
	addTarget := func(expr ast.Expr) {
		if unary, ok := expr.(*ast.UnaryExpr); ok {
			expr = unary.X
		}
		if identifier, ok := expr.(*ast.Ident); ok && identifier.Name != "_" {
			decoded[identifier.Name] = true
		}
	}
	switch selector.Sel.Name {
	case "UnsafeClaimsWithoutVerification":
		for _, argument := range call.Args {
			addTarget(argument)
		}
	case "ParseUnverified":
		if len(call.Args) >= 2 {
			addTarget(call.Args[1])
		}
	}
	if selector.Sel.Name == "ParseUnverified" || selector.Sel.Name == "ParseInsecure" {
		if assign, ok := parents[call].(*ast.AssignStmt); ok && len(assign.Rhs) == 1 && len(assign.Lhs) > 0 {
			addTarget(assign.Lhs[0])
		}
	}
	return decoded
}

// isAssignmentTarget reports whether identifier is a name being declared or assigned, which sets the value and does not use it.
// parents maps each node of the function body to its parent.
func isAssignmentTarget(identifier *ast.Ident, parents map[ast.Node]ast.Node) bool {
	switch parent := parents[identifier].(type) {
	case *ast.AssignStmt:
		for _, target := range parent.Lhs {
			if target == identifier {
				return true
			}
		}
	case *ast.ValueSpec:
		for _, name := range parent.Names {
			if name == identifier {
				return true
			}
		}
	}
	return false
}

// nodeWithin reports whether node is call itself or lies inside it, following parents upward.
func nodeWithin(node ast.Node, call *ast.CallExpr, parents map[ast.Node]ast.Node) bool {
	for current := node; current != nil; current = parents[current] {
		if current == call {
			return true
		}
	}
	return false
}

// insideLogCall reports whether identifier is an argument, at any depth, of a logging call within its own statement.
// parents maps each node of the function body to its parent.
//
// A logging call is a log, slog or fmt print or Errorf call, or a method whose name starts with a logger word such as Info.
// A method recognised only by its name must also be a statement of its own, so user := store.Info(ctx, claims.Subject) is a use.
func (s jwtScan) insideLogCall(identifier *ast.Ident, parents map[ast.Node]ast.Node) bool {
	for current := parents[identifier]; current != nil; current = parents[current] {
		if _, statement := current.(ast.Stmt); statement {
			return false
		}
		call, ok := current.(*ast.CallExpr)
		if !ok || !s.isLogCall(call) {
			continue
		}
		if _, statement := parents[call].(*ast.ExprStmt); statement || s.callsImportedPackage(call) {
			return true
		}
	}
	return false
}

// callsImportedPackage reports whether call is a function of a package the file imports, as log.Printf is, rather than a method on a value.
func (s jwtScan) callsImportedPackage(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	return ok && s.importNames[receiver.Name]
}

// isLogCall reports whether call writes a log or message: any log or slog package call, an fmt Print, Fprint or Errorf call,
// or a method on a value whose name's first word is one of jwtLogCallWords, alone or with one of jwtLogCallSuffixes.
func (s jwtScan) isLogCall(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	name := selector.Sel.Name
	if receiver, ok := selector.X.(*ast.Ident); ok && s.importNames[receiver.Name] {
		if s.fmtNames[receiver.Name] {
			return strings.HasPrefix(name, "Print") || strings.HasPrefix(name, "Fprint") || name == "Errorf"
		}
		return s.logNames[receiver.Name]
	}
	words := tokenizeForMisspelling(name)
	if len(words) == 0 {
		return false
	}
	if jwtLogCallWords[words[0]] {
		return true
	}
	for _, suffix := range jwtLogCallSuffixes {
		if level := strings.TrimSuffix(words[0], suffix); level != words[0] && jwtLogCallWords[level] {
			return true
		}
	}
	return false
}
