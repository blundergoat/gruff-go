// Package rule defines gruff-go's rule registry and analysers.
//
// A developer scanning Go code sees weak-digest warnings when local names or use suggest security-sensitive values.
// A digest used only to choose a numbered storage bucket stays quiet when the full local flow proves that role.
package rule

import (
	"go/ast"
	"go/token"
	"slices"
	"strconv"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// weakDigestContextWords names security contexts where MD5/SHA1 should not be used.
//
// A match in the function name, its doc comment, the enclosing assignment or a call argument makes an MD5 or SHA-1 call reportable.
// In a bucket-key function's name or doc, key alone is allowed, while any other word here ends the storage-bucket exception.
// In a function named for a cache key, key alone is allowed anywhere.
var weakDigestContextWords = []string{
	"auth",
	"credential",
	"csrf",
	"key",
	"nonce",
	"otp",
	"password",
	"passwd",
	"salt",
	"secret",
	"session",
	"signature",
	"signing",
	"token",
}

// webSocketAcceptText is the fixed text that RFC 6455 makes a WebSocket server append to the client's key and hash with SHA-1.
// The result shows that the server speaks the protocol. It protects nothing, and no other digest is accepted.
const webSocketAcceptText = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// weakDigestAPIs are crypto/md5 and crypto/sha1 constructors or digest helpers.
var weakDigestAPIs = map[string]bool{
	"New": true,
	"Sum": true,
}

// weakCryptoCallContext carries the primitive and reason shown for one weak-crypto warning.
//
// Classification fills it only after a concrete call has reportable evidence.
// An empty context with false means this call contributes no warning.
type weakCryptoCallContext struct {
	primitive string
	reason    string
}

// WeakCryptoRule warns developers about weak primitives with concrete local evidence.
//
// Use it during a Go scan to find security-shaped digests, obsolete ciphers and undersized RSA keys.
// Proven storage-only digest flows stay quiet; any other MD5 or SHA-1 call still needs a security word nearby to be reported.
type WeakCryptoRule struct{}

// Definition declares the security.weak-crypto rule for weak primitive usage.
// It returns fixed rule metadata, advisory severity and medium confidence, enabled by default with no thresholds.
func (WeakCryptoRule) Definition() Definition {
	return Definition{
		ID:             "security.weak-crypto",
		Title:          "Weak crypto primitive",
		Description:    "Flags MD5/SHA1 in security-looking contexts, direct DES/RC4 construction, and RSA key generation below 2048 bits.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"crypto", "security"},
		Remediation:    "Use modern primitives such as SHA-256 or HMAC-SHA-256 for security hashes, AES-GCM or ChaCha20-Poly1305 for encryption, and RSA keys of at least 2048 bits.",
	}
}

// AnalyzeUnit returns the weak-crypto warnings for this scanned Go file.
//
// Missing syntax or positions returns nil; an empty result means no supported call needs a warning.
// The unit is the scanned Go file; a unit importing none of crypto/md5, crypto/sha1, crypto/des, crypto/rc4 or crypto/rsa also returns nil.
// Only calls written directly in a func or method body are checked; calls inside function literals or package-level initializers are not.
func (WeakCryptoRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	// Without parsed syntax or source positions, this rule has no call it can locate in the developer's report.
	if unit.AST == nil || unit.FileSet == nil {
		return nil
	}
	packages := weakCryptoPackages{
		md5:     packageImportNames(unit.AST, "crypto/md5", "md5"),
		sha1:    packageImportNames(unit.AST, "crypto/sha1", "sha1"),
		des:     packageImportNames(unit.AST, "crypto/des", "des"),
		rc4:     packageImportNames(unit.AST, "crypto/rc4", "rc4"),
		rsa:     packageImportNames(unit.AST, "crypto/rsa", "rsa"),
		strconv: packageImportNames(unit.AST, "strconv", "strconv"),
		io:      packageImportNames(unit.AST, "io", "io"),
	}
	// A file without supported weak-crypto imports contributes no warning from this rule.
	if !packages.any() {
		return nil
	}
	findings := []finding.Finding{}
	// Inspect each declared function so warnings follow the local use of its values.
	for _, decl := range unit.AST.Decls {
		function, ok := decl.(*ast.FuncDecl)
		// Declarations without a function body have no crypto use to report here.
		if !ok || function.Body == nil {
			continue
		}
		parents := astParentMap(function.Body)
		ast.Inspect(function.Body, func(node ast.Node) bool {
			// Nested callbacks are outside this declaration-level check and do not inherit the enclosing function's purpose.
			if _, nested := node.(*ast.FuncLit); nested {
				return false
			}
			call, ok := node.(*ast.CallExpr)
			// Only calls can supply the concrete primitive use shown in a warning.
			if !ok {
				return true
			}
			context, ok := weakCryptoCall(call, function, parents, packages)
			// A call without reportable crypto evidence leaves this rule's result unchanged.
			if !ok {
				return true
			}
			position := unit.FileSet.Position(call.Pos())
			findings = append(findings, finding.Finding{
				Message:  "weak cryptographic primitive used",
				File:     unit.File.Path,
				Location: &finding.Location{Line: position.Line, Column: position.Column},
				Metadata: map[string]any{
					"primitive": context.primitive,
					"reason":    context.reason,
				},
			})
			return true
		})
	}
	return findings
}

// weakCryptoPackages records imported names used to classify crypto calls in a scanned Go file.
//
// Decimal conversion names help prove a storage-only bucket return.
// Empty maps mean the file imports none of that package's supported names.
type weakCryptoPackages struct {
	md5     map[string]bool
	sha1    map[string]bool
	des     map[string]bool
	rc4     map[string]bool
	rsa     map[string]bool
	strconv map[string]bool
	io      map[string]bool
}

// any reports whether a weak-crypto package has a usable selector import name; blank and dot imports and strconv alone do not count.
// A false result makes AnalyzeUnit return nil for the file before any call is inspected.
func (packages weakCryptoPackages) any() bool {
	return len(packages.md5) > 0 || len(packages.sha1) > 0 || len(packages.des) > 0 || len(packages.rc4) > 0 || len(packages.rsa) > 0
}

// weakCryptoCall classifies a weak-crypto call when the parser-only evidence is strong enough.
//
// The call sits in function, parents maps each body node to its enclosing node, and packages holds the file's crypto and strconv import names.
//
// It returns the primitive and reason with true for DES, 3DES, RC4, an undersized RSA key size, or MD5/SHA-1 in a security context.
// RSA sizes are literal text read by strconv.Atoi, so octal 03000 reads as 3000, and hex or computed sizes are missed.
// An MD5/SHA-1 call that passes digestChoosesStorageBucket or lacks a security context, or any other call, gives an empty context and false.
func weakCryptoCall(call *ast.CallExpr, function *ast.FuncDecl, parents map[ast.Node]ast.Node, packages weakCryptoPackages) (weakCryptoCallContext, bool) {
	// An imported MD5 call needs local purpose evidence before it becomes a security warning.
	if primitive, ok := weakDigestCall(call, packages.md5, "md5"); ok {
		// A New call whose one digest byte provably picks a numbered bucket in a bucket-key function stays quiet; a Sum call never qualifies.
		if digestChoosesStorageBucket(call, function, parents, packages.strconv) {
			return weakCryptoCallContext{}, false
		}
		// A password, token or similar purpose makes this MD5 call reportable.
		if word, contextOK := weakDigestSecurityContext(call, function, parents); contextOK {
			return weakCryptoCallContext{primitive: primitive, reason: word}, true
		}
		return weakCryptoCallContext{}, false
	}
	// An imported SHA-1 call follows the same contextual warning policy.
	if primitive, ok := weakDigestCall(call, packages.sha1, "sha1"); ok {
		if webSocketAcceptDigest(call, function.Body, parents, packages.io) {
			return weakCryptoCallContext{}, false
		}
		// The same numbered-bucket proof applies to SHA-1; a full digest or a secret input fails it and falls through to the context check.
		if digestChoosesStorageBucket(call, function, parents, packages.strconv) {
			return weakCryptoCallContext{}, false
		}
		// A security-shaped purpose makes this SHA-1 call reportable.
		if word, contextOK := weakDigestSecurityContext(call, function, parents); contextOK {
			return weakCryptoCallContext{primitive: primitive, reason: word}, true
		}
		return weakCryptoCallContext{}, false
	}
	// A developer constructing DES receives an obsolete-cipher warning.
	if selectorCallMatches(call, packages.des, "NewCipher") {
		return weakCryptoCallContext{primitive: "DES", reason: "obsolete-block-cipher"}, true
	}
	// A developer constructing triple DES receives the same obsolete-cipher advice.
	if selectorCallMatches(call, packages.des, "NewTripleDESCipher") {
		return weakCryptoCallContext{primitive: "3DES", reason: "obsolete-block-cipher"}, true
	}
	// A developer constructing RC4 receives an obsolete-stream-cipher warning.
	if selectorCallMatches(call, packages.rc4, "NewCipher") {
		return weakCryptoCallContext{primitive: "RC4", reason: "obsolete-stream-cipher"}, true
	}
	// An RSA size that strconv.Atoi reads below 2048 gives a warning whose reason names the size, such as key-size-1024.
	if bits, ok := rsaGenerateKeyBits(call, packages.rsa); ok && bits < 2048 {
		return weakCryptoCallContext{primitive: "RSA", reason: "key-size-" + strconv.Itoa(bits)}, true
	}
	return weakCryptoCallContext{}, false
}

// digestChoosesStorageBucket accepts a local MD5/SHA-1 constructor only when its sole digest use selects a decimal bucket number.
//
// digestCall is the digest call in function, parents maps each body node to its enclosing node, and strconvPackages holds strconv import names.
// It reports true only when that whole local flow is proven, and weakCryptoCall then stays quiet about the call.
// A false result leaves the digest eligible, and weakCryptoCall warns only when weakDigestSecurityContext also finds a security word.
func digestChoosesStorageBucket(
	digestCall *ast.CallExpr,
	function *ast.FuncDecl,
	parents map[ast.Node]ast.Node,
	strconvPackages map[string]bool,
) bool {
	// The function name and string result declaration must describe a bucket key before the local flow can suppress the warning.
	if !digestHasStorageBucketPurpose(digestCall, function) {
		return false
	}
	assignment, assigned := parents[digestCall].(*ast.AssignStmt)
	// An unnamed or reassigned hasher cannot prove where its digest goes.
	if !assigned || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
		return false
	}
	hasher, named := assignment.Lhs[0].(*ast.Ident)
	// Parser object identity keeps a same-spelled variable in another scope from borrowing this exception.
	if !named || hasher.Obj == nil {
		return false
	}
	// A security-named hasher is stronger evidence than the enclosing bucket-shaped method name.
	if _, securityHasher := weakDigestContextWord(hasher.Name); securityHasher {
		return false
	}
	bucketIndex := bucketDigestIndex(function.Body, hasher, parents)
	// A complete local flow needs one input, one first-byte digest and a decimal bucket return.
	return bucketIndex != nil && returnsDecimalBucket(function, bucketIndex, strconvPackages)
}

// digestHasStorageBucketPurpose checks that a function's name and string result describe a storage-bucket key; a doc comment is optional.
//
// digestCall must be a no-argument New call, and the name of function must contain bucket and key but no other security word.
// function also needs one result declaration typed string, which may name several results, such as (left, right string).
// It reports true when all of that holds and any doc comment names no security word besides key; otherwise false stops the proof.
func digestHasStorageBucketPurpose(digestCall *ast.CallExpr, function *ast.FuncDecl) bool {
	selector, selectorOK := digestCall.Fun.(*ast.SelectorExpr)
	nameContext, hasNameContext := weakDigestContextWord(function.Name.Name)
	_, hasBucketName := firstContextWord(function.Name.Name, []string{"bucket"})
	// Only a no-argument New call in a function whose name holds bucket and key can start the storage proof.
	if !selectorOK || selector.Sel.Name != "New" || len(digestCall.Args) != 0 || !hasBucketName || !hasNameContext || nameContext != "key" {
		return false
	}
	// Any other security word in the name, such as token or session, ends the proof.
	if hasNonKeyDigestContext(function.Name.Name) {
		return false
	}
	// A storage bucket key is a string path; a numeric or opaque result has another role.
	if function.Type.Results == nil || len(function.Type.Results.List) != 1 {
		return false
	}
	resultType, isString := function.Type.Results.List[0].Type.(*ast.Ident)
	// Only a string result can establish the storage-path role used to keep this digest quiet.
	if !isString || resultType.Name != "string" {
		return false
	}
	// A documented security purpose overrides the storage-bucket shape.
	if function.Doc != nil && hasNonKeyDigestContext(function.Doc.Text()) {
		return false
	}
	return true
}

// bucketDigestIndex proves that one local hasher reads nonsecret input and exposes only one byte as a named bucket index.
//
// Copying the hasher or using its full digest fails the proof, leaving the digest to the security-context check.
// The body is the function body, hasher the variable holding the New result, and parents maps each body node to its enclosing node.
// It returns the bucket index object holding the first byte of Sum(nil), or nil unless hasher's only uses are one nonsecret Write and that Sum.
func bucketDigestIndex(body *ast.BlockStmt, hasher *ast.Ident, parents map[ast.Node]ast.Node) *ast.Object {
	var bucketIndex *ast.Object
	writes, sums := 0, 0
	safe := true
	ast.Inspect(body, func(node ast.Node) bool {
		use, isName := node.(*ast.Ident)
		// Only uses of this hasher can establish or break the bucket-only flow.
		if !isName || use == hasher || use.Obj != hasher.Obj {
			return true
		}
		method, isMethod := parents[use].(*ast.SelectorExpr)
		// A copied, returned, or reassigned hasher could be used as key material elsewhere.
		if !isMethod || method.X != use {
			safe = false
			return false
		}
		methodCall, isCall := parents[method].(*ast.CallExpr)
		// Only an actual Write or Sum invocation supplies evidence of how the hasher is used.
		if !isCall || methodCall.Fun != method {
			safe = false
			return false
		}
		switch method.Sel.Name {
		case "Write":
			writes++
			// Write takes one byte slice; any other argument shape cannot be traced to its input, so the proof fails.
			if len(methodCall.Args) != 1 {
				safe = false
				return false
			}
			// Unknown or secret-bearing input fails the proof even when only one digest byte is used.
			if !bucketInputHasNonsecretOrigin(body, methodCall.Args[0], 0) {
				safe = false
				return false
			}
		case "Sum":
			sums++
			index, indexed := parents[methodCall].(*ast.IndexExpr)
			// The complete digest must stay out of the result; only its first byte may select a bucket.
			if !indexed || index.X != methodCall || len(methodCall.Args) != 1 || !isNilIdentifier(methodCall.Args[0]) || !isZeroIndex(index.Index) {
				safe = false
				return false
			}
			bucketIndex = assignedBucketIndex(index, parents)
			// A digest byte without a named bucket index does not prove storage use.
			if bucketIndex == nil {
				safe = false
				return false
			}
		// Any other method, such as Reset, means the hasher does more than pick a bucket, so the proof fails.
		default:
			safe = false
			return false
		}
		return true
	})
	// Without exactly one Write and one Sum, the caller cannot claim a storage-only digest.
	if !safe || writes != 1 || sums != 1 {
		return nil
	}
	return bucketIndex
}

// bucketInputHasNonsecretOrigin follows single-use local aliases to a neutral parameter or literal, ignoring unshadowed built-in len reads.
//
// Rebinding, borrowing, unknown transformations and security-named origins fail the proof, leaving the digest to the security-context check.
// The body is searched for alias definitions, input is the expression written to the hasher, and depth counts steps followed, capped at 8.
// It reports true for a string literal or a once-used parameter or alias, ignoring those len reads, through parentheses and byte-slice conversions.
func bucketInputHasNonsecretOrigin(body *ast.BlockStmt, input ast.Expr, depth int) bool {
	// Security-shaped input or an alias chain beyond the bounded proof keeps the digest reportable.
	if _, securityInput := exprTextContext(input, weakDigestContextWord); securityInput || depth > 8 {
		return false
	}
	switch value := input.(type) {
	case *ast.ParenExpr:
		return bucketInputHasNonsecretOrigin(body, value.X, depth+1)
	case *ast.BasicLit:
		return value.Kind == token.STRING
	case *ast.CallExpr:
		kind, isBytes := value.Fun.(*ast.ArrayType)
		// Only a single byte-slice conversion can preserve the proved nonsecret input role.
		if !isBytes || kind.Len != nil || len(value.Args) != 1 {
			return false
		}
		element, isByte := kind.Elt.(*ast.Ident)
		return isByte && element.Name == "byte" && element.Obj == nil && bucketInputHasNonsecretOrigin(body, value.Args[0], depth+1)
	case *ast.Ident:
		return bucketInputNameHasNonsecretOrigin(body, value, depth)
	}
	return false
}

// bucketInputNameHasNonsecretOrigin rejects locals with extra uses that could modify or escape their bytes.
//
// The name is the identifier read from body, and depth counts steps followed; unshadowed built-in len(name) calls are not counted as uses.
// It reports true for a parameter used once, or a := local used once whose value itself has a nonsecret origin, and false otherwise.
func bucketInputNameHasNonsecretOrigin(body *ast.BlockStmt, name *ast.Ident, depth int) bool {
	// An unresolved name cannot establish where the bytes came from, so the bucket exception stays unavailable.
	if name.Obj == nil {
		return false
	}
	parents := astParentMap(body)
	uses := 0
	ast.Inspect(body, func(node ast.Node) bool {
		// Count references to this exact local binding so an extra consumer cannot borrow the bucket exception.
		if use, named := node.(*ast.Ident); named && use.Obj == name.Obj {
			// The built-in length check reads the input without borrowing or changing its bytes.
			if call, called := parents[use].(*ast.CallExpr); called && len(call.Args) == 1 && call.Args[0] == use {
				// A genuine built-in length read does not change or expose the input bytes.
				if builtin, identified := call.Fun.(*ast.Ident); identified && builtin.Name == "len" && builtin.Obj == nil {
					return true
				}
			}
			uses++
		}
		return true
	})
	// A direct parameter must have only the one relevant input use to qualify as storage-only.
	if _, parameter := name.Obj.Decl.(*ast.Field); parameter {
		return uses == 1
	}
	assignment, assigned := name.Obj.Decl.(*ast.AssignStmt)
	// A reassigned or multi-value local cannot prove a single nonsecret origin.
	if !assigned || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
		return false
	}
	return uses == 2 && bucketInputHasNonsecretOrigin(body, assignment.Rhs[0], depth+1)
}

// hasNonKeyDigestContext keeps explicit security descriptions from being hidden by a storage-bucket name.
// It reports true when description holds any security context word other than key, such as password, token or secret, and false otherwise.
func hasNonKeyDigestContext(description string) bool {
	// Check the supported security words before treating this description as storage-only.
	for _, word := range weakDigestContextWords {
		// A storage key names a location; other security words describe material that needs a warning.
		if word == "key" {
			continue
		}
		// Any other security word, such as token, ends the storage-bucket proof.
		if _, present := firstContextWord(description, []string{word}); present {
			return true
		}
	}
	return false
}

// isNilIdentifier accepts Sum(nil), which reads the digest without appending it to another value.
// It reports true only when expression is the predeclared nil identifier, and false for any other expression or a local named nil.
func isNilIdentifier(expression ast.Expr) bool {
	name, ok := expression.(*ast.Ident)
	return ok && name.Name == "nil" && name.Obj == nil
}

// isZeroIndex accepts only the first digest byte, the bounded value used for a numbered storage bucket.
// It reports true only when expression is the integer literal 0, and false for any other expression, including 0x0 or a named constant.
func isZeroIndex(expression ast.Expr) bool {
	literal, ok := expression.(*ast.BasicLit)
	return ok && literal.Kind == token.INT && literal.Value == "0"
}

// assignedBucketIndex returns the local index variable receiving one digest byte; any other destination fails the storage-bucket proof.
//
// The digestByte is the first-byte index of a Sum call, followed upward through parents past parentheses and built-in int or uint8 conversions.
// Anything else, including a plain assignment or a variable whose name lacks the word index, gives nil.
func assignedBucketIndex(digestByte *ast.IndexExpr, parents map[ast.Node]ast.Node) *ast.Object {
	// Follow enclosing syntax until the digest byte reaches a named index or the proof runs out.
	for parent := parents[digestByte]; parent != nil; parent = parents[parent] {
		assignment, ok := parent.(*ast.AssignStmt)
		// Only a direct, named bucket index can be followed to the returned storage path.
		if !ok {
			switch expression := parent.(type) {
			case *ast.ParenExpr:
				continue
			case *ast.CallExpr:
				cast, builtin := expression.Fun.(*ast.Ident)
				// A built-in integer conversion preserves the byte's bucket role; a shadowed conversion does not.
				if builtin && cast.Obj == nil && (cast.Name == "uint8" || cast.Name == "int") && len(expression.Args) == 1 {
					continue
				}
			}
			return nil
		}
		// A reassigned or multi-value destination cannot establish the bucket index needed for suppression.
		if assignment.Tok != token.DEFINE || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
			return nil
		}
		name, named := assignment.Lhs[0].(*ast.Ident)
		// A destination the parser cannot resolve cannot be followed to the returned bucket key.
		if !named || name.Obj == nil {
			return nil
		}
		// A destination without an index-shaped name cannot certify this digest byte's storage role.
		if _, isIndex := firstContextWord(name.Name, []string{"index"}); !isIndex {
			return nil
		}
		return name.Obj
	}
	return nil
}

// returnsDecimalBucket proves the first digest byte becomes a decimal suffix on a nonsecurity storage prefix.
//
// The bucketIndex object must appear only in its definition and one use in function, and strconvPackages names the strconv imports for Itoa.
// It reports true when a top-level return in function is a non-security prefix plus strconv.Itoa of bucketIndex, and false otherwise.
func returnsDecimalBucket(function *ast.FuncDecl, bucketIndex *ast.Object, strconvPackages map[string]bool) bool {
	uses := 0
	ast.Inspect(function.Body, func(node ast.Node) bool {
		name, isName := node.(*ast.Ident)
		// A bucket index used anywhere beyond its declaration and returned suffix may carry a security value.
		if isName && name.Obj == bucketIndex {
			uses++
		}
		return true
	})
	// The source needs exactly one declaration and one return use of the selected digest byte.
	if uses != 2 {
		return false
	}
	// Inspect local returns for the exact prefix-plus-number storage key.
	for _, statement := range function.Body.List {
		result, isReturn := statement.(*ast.ReturnStmt)
		// An early empty return has no bucket key to classify.
		if !isReturn || len(result.Results) != 1 {
			continue
		}
		joined, isJoin := result.Results[0].(*ast.BinaryExpr)
		// The user-facing storage key must be a prefix plus a decimal bucket number.
		if !isJoin || joined.Op != token.ADD {
			continue
		}
		decimalCall, isCall := joined.Y.(*ast.CallExpr)
		// A different conversion could expose the digest as security key material.
		if !isCall || !selectorCallMatches(decimalCall, strconvPackages, "Itoa") || len(decimalCall.Args) != 1 {
			continue
		}
		decimalSelector := decimalCall.Fun.(*ast.SelectorExpr)
		decimalPackage := decimalSelector.X.(*ast.Ident)
		// A local object named strconv cannot certify the standard decimal conversion.
		if decimalPackage.Obj != nil {
			continue
		}
		// A security-named prefix means the returned value may be a credential or signature.
		if _, securityPrefix := exprTextContext(joined.X, weakDigestContextWord); securityPrefix {
			continue
		}
		// Returning the proved bucket index as a decimal suffix completes the storage-only exception.
		if isBucketIndexArgument(decimalCall.Args[0], bucketIndex) {
			return true
		}
	}
	return false
}

// isBucketIndexArgument accepts an index byte directly or through Go's int conversion for strconv.Itoa.
// It reports true when argument is the bucketIndex variable or an int conversion of it, nested to any depth, and false otherwise.
func isBucketIndexArgument(argument ast.Expr, bucketIndex *ast.Object) bool {
	name, isName := argument.(*ast.Ident)
	// A different integer could make a decoy bucket return hide another digest use.
	if isName {
		return name.Obj == bucketIndex
	}
	conversion, isCall := argument.(*ast.CallExpr)
	// The observed Go source converts its byte index to int before writing the decimal suffix.
	if !isCall || len(conversion.Args) != 1 {
		return false
	}
	cast, isInt := conversion.Fun.(*ast.Ident)
	return isInt && cast.Name == "int" && cast.Obj == nil && isBucketIndexArgument(conversion.Args[0], bucketIndex)
}

// weakDigestCall reports MD5/SHA1 New or Sum calls through imported package names.
//
// When call is New or Sum on an import name in packages, it returns primitive, a dot and the selector, such as md5.New, with true.
// Any other call gives an empty string and false.
func weakDigestCall(call *ast.CallExpr, packages map[string]bool, primitive string) (string, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	// A call outside the supported MD5/SHA-1 APIs contributes no contextual digest warning.
	if !ok || !weakDigestAPIs[selector.Sel.Name] {
		return "", false
	}
	receiver, ok := selector.X.(*ast.Ident)
	// A receiver that is not a supported package import cannot certify this digest call.
	if !ok || !packages[receiver.Name] {
		return "", false
	}
	return primitive + "." + selector.Sel.Name, true
}

// weakDigestSecurityContext finds the security context for MD5/SHA1 findings.
//
// It returns the first word of weakDigestContextWords in the name of function, its doc, the target that call is assigned to, found through parents,
// or the call's arguments.
// In a function named for a cache key the word key does not count, since that digest only names an entry.
func weakDigestSecurityContext(call *ast.CallExpr, function *ast.FuncDecl, parents map[ast.Node]ast.Node) (string, bool) {
	words := weakDigestContextWords
	if strings.Contains(strings.ToLower(strings.ReplaceAll(function.Name.Name, "_", "")), "cachekey") {
		words = slices.DeleteFunc(slices.Clone(words), func(word string) bool { return word == "key" })
	}
	classify := func(text string) (string, bool) { return firstContextWord(text, words) }
	// A security word in the function name explains the digest warning to the developer.
	if word, ok := classify(function.Name.Name); ok {
		return word, true
	}
	// An attached description may explain a security purpose that the function name omits.
	if function.Doc != nil {
		// A documented security purpose keeps the digest reportable.
		if word, ok := classify(function.Doc.Text()); ok {
			return word, true
		}
	}
	// A security-shaped assignment also makes the digest's purpose visible.
	if word, ok := enclosingAssignmentContext(call, parents, classify); ok {
		return word, true
	}
	return callArgumentContext(call, classify)
}

// webSocketAcceptDigest reports whether this SHA-1 call hashes the fixed handshake suffix.
// For a streaming digest, body must write the suffix to the binding created by call.
// parents identifies that binding and ioNames identifies the imported standard-library writer.
func webSocketAcceptDigest(call *ast.CallExpr, body *ast.BlockStmt, parents map[ast.Node]ast.Node, ioNames map[string]bool) bool {
	if len(call.Args) == 1 {
		return usesLiteralText(call.Args[0], webSocketAcceptText)
	}
	assignment, ok := parents[call].(*ast.AssignStmt)
	if !ok || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
		return false
	}
	hasher, ok := assignment.Lhs[0].(*ast.Ident)
	if !ok || hasher.Obj == nil {
		return false
	}
	wroteSuffix, reused := false, false
	ast.Inspect(body, func(node ast.Node) bool {
		use, ok := node.(*ast.Ident)
		if !ok || use == hasher || use.Obj != hasher.Obj {
			return true
		}
		if write, ok := parents[use].(*ast.CallExpr); ok && len(write.Args) == 2 && write.Args[0] == use {
			if selector, ok := write.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "WriteString" {
				pkg, _ := selector.X.(*ast.Ident)
				if isImportedPackageIdentifier(pkg, ioNames) {
					wroteSuffix = wroteSuffix || usesLiteralText(write.Args[1], webSocketAcceptText)
					return true
				}
			}
		}
		method, ok := parents[use].(*ast.SelectorExpr)
		if !ok || method.X != use || method.Sel.Name != "Write" && method.Sel.Name != "Sum" {
			reused = true
			return false
		}
		write, ok := parents[method].(*ast.CallExpr)
		if ok && method.Sel.Name == "Write" && len(write.Args) == 1 && usesLiteralText(write.Args[0], webSocketAcceptText) {
			wroteSuffix = true
		}
		// A digest taken before the suffix is written covers only the caller's text.
		reused = reused || method.Sel.Name == "Sum" && !wroteSuffix
		return true
	})
	return wroteSuffix && !reused
}

// usesLiteralText reports whether body supplies the exact text directly or via a declared constant or variable.
func usesLiteralText(body ast.Node, text string) bool {
	isUsed := false
	holdsText := func(node ast.Node) bool {
		literal, ok := node.(ast.Expr)
		if ok {
			content, written := stringLiteral(literal)
			isUsed = isUsed || written && content == text
		}
		return !isUsed
	}
	ast.Inspect(body, func(node ast.Node) bool {
		if name, ok := node.(*ast.Ident); ok && name.Obj != nil {
			if _, ok := name.Obj.Decl.(*ast.ValueSpec); ok {
				if value := declaredValue(name.Obj); value != nil {
					ast.Inspect(value, holdsText)
				}
			}
		}
		return holdsText(node)
	})
	return isUsed
}

// selectorCallMatches reports whether call invokes selectorName on one of packages.
// A false result means another selector or receiver; the receiver is matched by spelling, so a local shadowing an import name still matches.
func selectorCallMatches(call *ast.CallExpr, packages map[string]bool, selectorName string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	// Only the expected selector call can establish the primitive named in this warning.
	if !ok || selector.Sel.Name != selectorName {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	return ok && packages[receiver.Name]
}

// rsaGenerateKeyBits returns a literal RSA key size when call is rsa.GenerateKey.
//
// The rsaPackages set holds the file's crypto/rsa import names; a computed size, or any other call, gives 0 and false.
// Literal text is read with strconv.Atoi, so 0x400, 1_024 or 1024.0 also gives 0 and false and that small key goes unreported.
// A leading-zero octal such as 03000, really 1536, gives 3000 and true, so that small key is missed too.
func rsaGenerateKeyBits(call *ast.CallExpr, rsaPackages map[string]bool) (int, bool) {
	// An unsupported call or missing size argument cannot establish an RSA key-size warning.
	if !selectorCallMatches(call, rsaPackages, "GenerateKey") || len(call.Args) < 2 {
		return 0, false
	}
	literal, ok := call.Args[1].(*ast.BasicLit)
	// A computed key size is outside this literal-only check and contributes no size finding.
	if !ok {
		return 0, false
	}
	bits, err := strconv.Atoi(literal.Value)
	// An unreadable integer literal leaves the RSA size unproved rather than inventing a warning.
	if err != nil {
		return 0, false
	}
	return bits, true
}

// weakDigestContextWord classifies password, token, signature, and similar digest contexts.
// It returns the security word that firstContextWord matches in text with true, or false when text holds none of weakDigestContextWords.
func weakDigestContextWord(text string) (string, bool) {
	return firstContextWord(text, weakDigestContextWords)
}
