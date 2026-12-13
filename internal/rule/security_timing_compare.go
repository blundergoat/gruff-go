// Package rule defines gruff-go's rule registry and analysers.
//
// This file holds security.timing-safe-comparison. Comparing a MAC or a secret's hash with ==, != or bytes.Equal stops at
// the first differing byte, so response timing can reveal how much of a forged signature or token was right.
package rule

import (
	"go/ast"
	"go/doc"
	"go/token"
	"path"
	"slices"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// digestKind says how strong the evidence is that a value is a secret-bearing digest.
type digestKind int

const (
	// digestNone marks a value with no digest evidence.
	digestNone digestKind = iota
	// digestHash marks a plain hash, which reports only beside a secret word because hashes also identify public content.
	digestHash
	// digestMAC marks an HMAC classified as a secret comparison.
	digestMAC
)

// hashImportPaths are the unkeyed hash packages whose Sum functions and New constructors produce a plain hash, keyed by
// import path with the name an unaliased import uses. crypto/hmac is handled apart because its results are MACs.
var hashImportPaths = map[string]string{
	"crypto/md5":                    "md5",
	"crypto/sha1":                   "sha1",
	"crypto/sha3":                   "sha3",
	"crypto/sha256":                 "sha256",
	"crypto/sha512":                 "sha512",
	"golang.org/x/crypto/blake2b":   "blake2b",
	"golang.org/x/crypto/blake2s":   "blake2s",
	"golang.org/x/crypto/md4":       "md4",
	"golang.org/x/crypto/ripemd160": "ripemd160",
	"golang.org/x/crypto/sha3":      "sha3",
}

// timingSecretWords are the name words that make a plain-hash comparison a secret comparison.
// key and token are left out on purpose: they name cache keys and pagination tokens far more often than secrets.
var timingSecretWords = map[string]bool{
	"auth":       true,
	"credential": true,
	"csrf":       true,
	"mac":        true,
	"nonce":      true,
	"otp":        true,
	"password":   true,
	"secret":     true,
	"session":    true,
	"sign":       true,
	"signature":  true,
}

// TimingSafeComparisonRule flags an HMAC, or a hash in a secret-named comparison, compared with ==, != or bytes.Equal.
//
// The digest must be computed in the same function or by a same-package helper whose body returns one; a name alone never counts.
// A plain hash or an HMAC with a salt key reports only when a compared name carries a secret word such as signature or password.
type TimingSafeComparisonRule struct{}

// Definition declares security.timing-safe-comparison, which asks for hmac.Equal or subtle.ConstantTimeCompare on secret digests.
// It returns the default-enabled advisory rule with medium confidence.
func (TimingSafeComparisonRule) Definition() Definition {
	return Definition{
		ID:             "security.timing-safe-comparison",
		Title:          "Digest compared without constant time",
		Description:    "Flags ==, != and bytes.Equal comparisons of a computed HMAC, or of a computed hash beside a secret-looking name, against a value that is not a constant.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"crypto", "security", "timing"},
		Remediation:    "Compare MACs, signatures and token digests with hmac.Equal or subtle.ConstantTimeCompare so the time taken does not reveal how many bytes matched.",
	}
}

// AnalyzeUnit returns one finding per ==, != or bytes.Equal comparison of a secret digest against a non-constant value.
//
// unit is the scanned Go file, and ctx supplies the same-package sibling files that may declare a digest helper or a constant.
// Each function body is one scope, including the function literals inside it; package-level initializers are not checked.
// Missing syntax or positions return nil, and the result is empty when no comparison qualifies.
func (TimingSafeComparisonRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil {
		return nil
	}
	scan := &timingScan{unit: unit, ctx: ctx, imports: newTimingImports(unit.AST), fileConsts: map[string]bool{}, helperKinds: map[string]digestKind{}}
	recordPackageConsts(unit.AST, scan.fileConsts)
	findings := []finding.Finding{}
	for _, decl := range unit.AST.Decls {
		function, ok := decl.(*ast.FuncDecl)
		if !ok || function.Body == nil {
			continue
		}
		for _, comparison := range scan.comparisons(function.Body) {
			position := unit.FileSet.Position(comparison.node.Pos())
			findings = append(findings, finding.Finding{
				Message:  "computed digest compared without constant time",
				File:     unit.File.Path,
				Location: &finding.Location{Line: position.Line, Column: position.Column},
				Metadata: map[string]any{"comparison": comparison.operator, "digest": comparison.digest},
			})
		}
	}
	return findings
}

// timingImports holds the import names one file uses for the packages the timing rule reads.
type timingImports struct {
	hmacNames     map[string]bool
	hashNames     map[string]bool
	hexNames      map[string]bool
	encodingNames map[string]bool
	fmtNames      map[string]bool
	bytesNames    map[string]bool
}

// timingScan holds one file's import names and constants, and reads its same-package sibling files only when a
// comparison needs a helper or a constant they may declare.
type timingScan struct {
	unit          parser.Unit
	ctx           Context
	imports       timingImports
	fileConsts    map[string]bool
	helperKinds   map[string]digestKind
	siblings      []parser.Unit
	siblingsRead  bool
	siblingConsts map[string]bool
}

// timingBody records, for one function body, what each name is assigned.
// Tracking ignores order, so a name assigned a digest anywhere in the body counts.
type timingBody struct {
	imports timingImports
	defs    map[*ast.Object][]ast.Expr
	kinds   map[*ast.Object]digestKind
	// scan judges same-package helper calls; it is nil while a helper's own body is read, so helpers never chain.
	scan *timingScan
}

// timingComparison is one reportable comparison node, the operator and the digest kind shown in the finding's metadata.
type timingComparison struct {
	node     ast.Node
	operator string
	digest   string
}

// newTimingImports reads the names under which file imports the hash, HMAC, encoding, fmt and bytes packages.
// It returns maps that are empty, never nil, for a package the file does not import.
func newTimingImports(file *ast.File) timingImports {
	imports := timingImports{
		hmacNames:     packageImportNames(file, "crypto/hmac", "hmac"),
		hashNames:     map[string]bool{},
		hexNames:      packageImportNames(file, "encoding/hex", "hex"),
		encodingNames: packageImportNames(file, "encoding/base64", "base64"),
		fmtNames:      packageImportNames(file, "fmt", "fmt"),
		bytesNames:    packageImportNames(file, "bytes", "bytes"),
	}
	for importPath, name := range hashImportPaths {
		for imported := range packageImportNames(file, importPath, name) {
			imports.hashNames[imported] = true
		}
	}
	for name := range packageImportNames(file, "encoding/base32", "base32") {
		imports.encodingNames[name] = true
	}
	return imports
}

// samePackageSiblings returns the files in ctx.ProjectUnits that share unit's directory and package clause, without unit itself.
// For a production unit the package's _test.go files are left out, because a production build never compiles their declarations.
// It returns an empty slice when unit is the only parsed file of its package.
func samePackageSiblings(unit parser.Unit, ctx Context) []parser.Unit {
	// Discovery supplies slash-separated display paths on every platform, including Windows.
	dir := path.Dir(unit.File.Path)
	productionUnit := !isGoTestFile(unit.File.Path)
	siblings := []parser.Unit{}
	for _, candidate := range ctx.ProjectUnits {
		candidatePath := candidate.File.Path
		// A cheap prefix test rejects files of other directories before the exact directory comparison.
		if dir != "." && !strings.HasPrefix(candidatePath, dir) {
			continue
		}
		if candidate.AST == nil || candidatePath == unit.File.Path || path.Dir(candidatePath) != dir || candidate.AST.Name.Name != unit.AST.Name.Name {
			continue
		}
		if productionUnit && isGoTestFile(candidatePath) {
			continue
		}
		siblings = append(siblings, candidate)
	}
	return siblings
}

// recordPackageConsts adds the names of file's package-level constants to consts and returns no value.
func recordPackageConsts(file *ast.File, consts map[string]bool) {
	for _, decl := range file.Decls {
		general, ok := decl.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST {
			continue
		}
		for _, spec := range general.Specs {
			if value, ok := spec.(*ast.ValueSpec); ok {
				for _, name := range value.Names {
					consts[name.Name] = true
				}
			}
		}
	}
}

// packageSiblings returns the scanned file's same-package siblings, reading them from the project on first use only.
func (s *timingScan) packageSiblings() []parser.Unit {
	if !s.siblingsRead {
		s.siblings = samePackageSiblings(s.unit, s.ctx)
		s.siblingsRead = true
	}
	return s.siblings
}

// comparisons returns the ==, != and bytes.Equal comparisons in body that set a secret digest against a value that is not a constant.
// An HMAC side always qualifies; a plain-hash side qualifies only when a name in the comparison carries a secret word.
func (s *timingScan) comparisons(body *ast.BlockStmt) []timingComparison {
	var state *timingBody
	found := []timingComparison{}
	check := func(node ast.Node, operator string, left ast.Expr, right ast.Expr) {
		// Most comparisons test a literal, nil or a file constant; they need no assignment tracking or sibling files.
		if s.isFileConstant(left) || s.isFileConstant(right) {
			return
		}
		if state == nil {
			state = newTimingBody(s.imports, body, s)
		}
		leftKind, rightKind := state.digestOf(left), state.digestOf(right)
		kind := digestNone
		if leftKind != digestNone && !s.isSiblingConstant(right) {
			kind = leftKind
		}
		if rightKind > kind && !s.isSiblingConstant(left) {
			kind = rightKind
		}
		if kind == digestNone || (kind == digestHash && !namesSecret(left) && !namesSecret(right)) {
			return
		}
		label := "hash"
		if kind == digestMAC {
			label = "hmac"
		}
		found = append(found, timingComparison{node: node, operator: operator, digest: label})
	}
	ast.Inspect(body, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.BinaryExpr:
			if typed.Op == token.EQL || typed.Op == token.NEQ {
				check(typed, typed.Op.String(), typed.X, typed.Y)
			}
		case *ast.CallExpr:
			if len(typed.Args) == 2 && selectorCallMatches(typed, s.imports.bytesNames, "Equal") {
				check(typed, "bytes.Equal", typed.Args[0], typed.Args[1])
			}
		}
		return true
	})
	return found
}

// helperKind returns the digest kind that the same-package function called name returns, judged from its own body.
// A predeclared name, a function declared in another package, a method, or one that returns no digest gives digestNone.
func (s *timingScan) helperKind(name string) digestKind {
	if kind, seen := s.helperKinds[name]; seen {
		return kind
	}
	s.helperKinds[name] = digestNone
	if doc.IsPredeclared(name) {
		return digestNone
	}
	helper, ok := packageFuncDecl(s.unit.AST, name)
	if !ok {
		for _, sibling := range s.packageSiblings() {
			if helper, ok = packageFuncDecl(sibling.AST, name); ok {
				break
			}
		}
	}
	if !ok {
		return digestNone
	}
	state := newTimingBody(newTimingImports(helper.file), helper.decl.Body, nil)
	kind := digestNone
	ast.Inspect(helper.decl.Body, func(node ast.Node) bool {
		if _, nested := node.(*ast.FuncLit); nested {
			return false
		}
		if returned, ok := node.(*ast.ReturnStmt); ok && len(returned.Results) > 0 {
			if resultKind := state.digestOf(returned.Results[0]); resultKind > kind {
				kind = resultKind
			}
		}
		return true
	})
	s.helperKinds[name] = kind
	return kind
}

// isFileConstant reports whether expr is treated as constant using the scanned file alone.
// It includes literal values, nil, booleans, local and package constants, empty composite literals and supported conversions.
func (s *timingScan) isFileConstant(expr ast.Expr) bool {
	switch typed := expr.(type) {
	case *ast.ParenExpr:
		return s.isFileConstant(typed.X)
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		// A runtime parameter can shadow a package constant with the same name.
		if typed.Obj != nil {
			return typed.Obj.Kind == ast.Con
		}
		switch typed.Name {
		case "nil", "true", "false":
			return true
		}
		return s.fileConsts[typed.Name]
	case *ast.CompositeLit:
		return len(typed.Elts) == 0
	case *ast.CallExpr:
		if len(typed.Args) != 1 {
			return false
		}
		if identifier, ok := typed.Fun.(*ast.Ident); ok && identifier.Name == "string" {
			return s.isFileConstant(typed.Args[0])
		}
		if _, ok := typed.Fun.(*ast.ArrayType); ok {
			return s.isFileConstant(typed.Args[0])
		}
	}
	return false
}

// isSiblingConstant reports whether expr names a sibling's constant and has no binding of its own.
func (s *timingScan) isSiblingConstant(expr ast.Expr) bool {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = paren.X
	}
	identifier, ok := expr.(*ast.Ident)
	if !ok || identifier.Obj != nil {
		return false
	}
	if s.siblingConsts == nil {
		s.siblingConsts = map[string]bool{}
		for _, sibling := range s.packageSiblings() {
			recordPackageConsts(sibling.AST, s.siblingConsts)
		}
	}
	return s.siblingConsts[identifier.Name]
}

// newTimingBody records what each name in body is assigned.
// imports are the import names of the file that holds body, and scan judges helper calls or is nil to count none.
// It returns the record that digestOf reads.
func newTimingBody(imports timingImports, body *ast.BlockStmt, scan *timingScan) *timingBody {
	state := &timingBody{imports: imports, defs: map[*ast.Object][]ast.Expr{}, kinds: map[*ast.Object]digestKind{}, scan: scan}
	ast.Inspect(body, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.AssignStmt:
			state.define(typed.Lhs, typed.Rhs)
		case *ast.ValueSpec:
			names := make([]ast.Expr, len(typed.Names))
			for index, name := range typed.Names {
				names[index] = name
			}
			state.define(names, typed.Values)
		}
		return true
	})
	return state
}

// define records each value in rhs as an assignment to the matching name in lhs, and returns no value.
// A single call assigned to several names, such as blake2b.New256's hash and error, is recorded for the first name only.
func (b *timingBody) define(lhs []ast.Expr, rhs []ast.Expr) {
	record := func(target ast.Expr, value ast.Expr) {
		if identifier, ok := target.(*ast.Ident); ok && identifier.Obj != nil && identifier.Name != "_" {
			b.defs[identifier.Obj] = append(b.defs[identifier.Obj], value)
		}
	}
	switch {
	case len(lhs) == len(rhs):
		for index := range lhs {
			record(lhs[index], rhs[index])
		}
	case len(rhs) == 1 && len(lhs) > 1:
		record(lhs[0], rhs[0])
	}
}

// nameKind returns the strongest digest kind among the values the body assigns to name, and digestNone for an unassigned name.
// A name that is assigned in terms of itself counts only its other assignments.
func (b *timingBody) nameKind(name *ast.Object) digestKind {
	if kind, seen := b.kinds[name]; seen {
		return kind
	}
	b.kinds[name] = digestNone
	kind := digestNone
	for _, value := range b.defs[name] {
		if valueKind := b.digestOf(value); valueKind > kind {
			kind = valueKind
		}
	}
	b.kinds[name] = kind
	return kind
}

// hashValueKind returns digestMAC or digestHash when the body assigns name an hmac.New or hash New constructor's value.
func (b *timingBody) hashValueKind(name *ast.Object) digestKind {
	kind := digestNone
	for _, value := range b.defs[name] {
		if valueKind := b.imports.hashConstructor(value); valueKind > kind {
			kind = valueKind
		}
	}
	return kind
}

// digestOf returns the digest kind of expr: a digest the function computes, or a conversion, slice or encoding of one.
func (b *timingBody) digestOf(expr ast.Expr) digestKind {
	switch typed := expr.(type) {
	case *ast.ParenExpr:
		return b.digestOf(typed.X)
	case *ast.Ident:
		return b.nameKind(typed.Obj)
	case *ast.SliceExpr:
		return b.digestOf(typed.X)
	case *ast.CallExpr:
		return b.digestCall(typed)
	}
	return digestNone
}

// digestCall returns the digest kind call produces: a Sum, a same-package helper that returns a digest, or a string,
// byte-slice, hex, base64, base32 or %x encoding of a digest. A call through a local variable is never a helper.
func (b *timingBody) digestCall(call *ast.CallExpr) digestKind {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		if fun.Name == "string" && len(call.Args) == 1 {
			return b.digestOf(call.Args[0])
		}
		// A callback parameter has a binding even without an assignment. A sibling function can be unresolved in this file.
		if b.scan != nil && (fun.Obj == nil || fun.Obj.Kind == ast.Fun) {
			return b.scan.helperKind(fun.Name)
		}
	case *ast.ArrayType:
		if len(call.Args) == 1 {
			return b.digestOf(call.Args[0])
		}
	case *ast.SelectorExpr:
		if receiver, ok := fun.X.(*ast.Ident); ok {
			switch {
			case b.imports.hashNames[receiver.Name] && strings.HasPrefix(fun.Sel.Name, "Sum"):
				return digestHash
			case fun.Sel.Name == "Sum":
				return b.hashValueKind(receiver.Obj)
			case fun.Sel.Name == "EncodeToString" && b.imports.hexNames[receiver.Name] && len(call.Args) == 1:
				return b.digestOf(call.Args[0])
			case fun.Sel.Name == "Sprintf" && b.imports.fmtNames[receiver.Name]:
				return b.hexFormatDigest(call)
			}
		}
		if fun.Sel.Name == "Sum" {
			return b.imports.hashConstructor(fun.X)
		}
		if fun.Sel.Name == "EncodeToString" && len(call.Args) == 1 && b.imports.isEncodingValue(fun.X) {
			return b.digestOf(call.Args[0])
		}
	}
	return digestNone
}

// hexFormatDigest returns the strongest digest kind among the arguments an fmt.Sprintf call formats with a literal %x or %X verb.
// A format without a hex verb gives digestNone.
func (b *timingBody) hexFormatDigest(call *ast.CallExpr) digestKind {
	if len(call.Args) < 2 {
		return digestNone
	}
	format, ok := stringLiteralValue(call.Args[0])
	if !ok || (!strings.Contains(format, "%x") && !strings.Contains(format, "%X")) {
		return digestNone
	}
	kind := digestNone
	for _, argument := range call.Args[1:] {
		if argumentKind := b.digestOf(argument); argumentKind > kind {
			kind = argumentKind
		}
	}
	return kind
}

// hashConstructor returns the digest kind of expr when it calls a hash or HMAC constructor.
// An HMAC with a salt key is treated as a plain hash.
func (i timingImports) hashConstructor(expr ast.Expr) digestKind {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return digestNone
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !strings.HasPrefix(selector.Sel.Name, "New") {
		return digestNone
	}
	receiver, ok := selector.X.(*ast.Ident)
	switch {
	case !ok:
		return digestNone
	case i.hmacNames[receiver.Name]:
		if len(call.Args) == 2 && timingSaltKey(call.Args[1]) {
			return digestHash
		}
		return digestMAC
	case i.hashNames[receiver.Name]:
		return digestHash
	}
	return digestNone
}

// timingSaltKey reports whether key names a salt variable or field without an explicit secret name.
func timingSaltKey(key ast.Expr) bool {
	if namesSecret(key) {
		return false
	}
	var name string
	switch expr := ast.Unparen(key).(type) {
	case *ast.Ident:
		name = expr.Name
	case *ast.SelectorExpr:
		name = expr.Sel.Name
	}
	return slices.Contains(tokenizeForMisspelling(name), "salt")
}

// isEncodingValue reports whether expr names an encoding such as base64.StdEncoding or base32.HexEncoding.
func (i timingImports) isEncodingValue(expr ast.Expr) bool {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	return ok && i.encodingNames[receiver.Name]
}

// namesSecret reports whether any identifier in expr, split at camelCase and other word boundaries, is one of timingSecretWords.
// Variable, field, function and argument names all count; string literal text does not.
func namesSecret(expr ast.Expr) bool {
	secret := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if identifier, ok := node.(*ast.Ident); ok {
			for _, word := range tokenizeForMisspelling(identifier.Name) {
				if timingSecretWords[word] {
					secret = true
				}
			}
		}
		return !secret
	})
	return secret
}
