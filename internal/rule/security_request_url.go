// Package rule defines gruff-go's rule registry and analysers.
//
// This file implements parser-only SSRF and open-redirect checks that trace request-controlled values into net/http URL and redirect sinks.
// Guard evidence is recognised from syntax alone: it suppresses a candidate without proving the destination was really validated.
package rule

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// destinationSanitizerTokens are exact identifier tokens that affirmatively name a destination allowlist or validator.
//
// A call whose name holds one of these tokens, such as validateURL, counts as guard evidence and can hide a finding.
// The validator's body is never read, so a validator that accepts everything still suppresses; syntax parsers are intentionally absent.
var destinationSanitizerTokens = map[string]bool{
	"allow": true, "allowed": true, "allowlist": true, "whitelist": true,
	"validate": true, "validated": true, "validation": true, "validator": true,
	"verify": true, "verified": true, "verification": true, "verifier": true,
	"sanitize": true, "sanitized": true, "sanitizer": true,
	"sanitise": true, "sanitised": true, "sanitiser": true,
	"permit": true, "permitted": true, "trust": true, "trusted": true,
}

// redirectDestinationTokens extend affirmative validation with exact local or
// relative-target terminology. A generic prefix operation is not sufficient.
var redirectDestinationTokens = map[string]bool{"local": true, "relative": true}

// RequestControlledURLRule flags request-derived values used as the URL of an outbound HTTP request without allowlist or validation evidence.
//
// It reports as security.request-controlled-url, on by default; review each finding for a submitted URL that can reach net/http.
// Recognised guard syntax suppresses a candidate, but validator behaviour is not inspected, so a quiet scan is not proof against SSRF.
type RequestControlledURLRule struct{}

// Definition provides the request-URL metadata shown in scan output, explaining the SSRF risk and the trusted-destination fix.
// It returns the default-enabled, advisory, medium-confidence security.request-controlled-url definition with its SSRF wording and fix.
func (RequestControlledURLRule) Definition() Definition {
	return Definition{
		ID:             "security.request-controlled-url",
		Title:          "Request-controlled request URL",
		Description:    "Flags request-derived values passed as the URL of an outbound net/http request without an affirmative destination allowlist or validation check (possible SSRF). Uses bounded same-function evidence and candidate wording.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"http", "security", "ssrf"},
		Remediation:    "Validate request-derived URLs against an allowlist of trusted hosts, or build the request URL from a fixed base before fetching.",
	}
}

// AnalyzeUnit finds request-controlled URLs that reach HTTP client sinks, filling the user's report with unconstrained outbound destinations.
//
// Only functions and closures that declare a named http.Request pointer parameter are scanned.
// A nested closure is scanned only when it declares such a parameter itself, so a sink in one that captures the outer request is missed.
//
// It returns one finding, with sink and source metadata, per HTTP client sink whose request-controlled URL lacks recognised guard syntax.
// With no such sink it gives an empty slice; guard evidence is syntactic, so a validator is trusted by name and placement, not by its body.
//
// It returns nil when unit has no AST or FileSet, isProductionCodePath rejects its path, or the file does not import net/http.
func (RequestControlledURLRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	// A user sees no URL findings for unparsed, non-production, or test-only input.
	if unit.AST == nil || unit.FileSet == nil || !isProductionCodePath(unit.File.Path) {
		return nil
	}
	httpPackageAliases := packageImportNames(unit.AST, "net/http", "http")
	// A file without a net/http import gets no findings, even when it fetches URLs through another HTTP library.
	if len(httpPackageAliases) == 0 {
		return nil
	}
	scanFindings := []finding.Finding{}
	// Review each handler separately so the report cites the user's exact sink.
	forEachRequestFunc(unit.AST, httpPackageAliases, func(requestScope *requestTaintScope, functionBody *ast.BlockStmt) {
		httpClientBindings := collectHTTPClientBindings(requestScope.functionType, functionBody, httpPackageAliases)
		ast.Inspect(functionBody, func(syntaxNode ast.Node) bool {
			// Skip nested closures here; only those declaring their own named request parameter receive a separate scan.
			if _, isNestedFunction := syntaxNode.(*ast.FuncLit); isNestedFunction {
				return false
			}
			candidateCall, isCall := syntaxNode.(*ast.CallExpr)
			// Non-call syntax cannot be an outbound request shown to the user.
			if !isCall {
				return true
			}
			urlArgumentIndex, sinkLabel, isHTTPSink := httpClientURLArg(candidateCall, httpPackageAliases, httpClientBindings)
			// Ignore calls that do not expose a valid net/http URL argument.
			if !isHTTPSink || urlArgumentIndex >= len(candidateCall.Args) {
				return true
			}
			urlArgument := candidateCall.Args[urlArgumentIndex]
			requestSource, isRequestControlled := requestScope.exprHasRequest(urlArgument, candidateCall.Pos())
			// A destination with no traced request input produces no URL finding; an internal host alone does not suppress it.
			if !isRequestControlled {
				return true
			}
			// Request text after a fixed host picks a path or query there, not where the server connects.
			if requestScope.siteIsSettled(urlArgument, candidateCall.Pos(), requestSiteSettled) {
				return true
			}
			// Recognised destination-guard syntax suppresses this candidate; validator behaviour is not inspected.
			if destinationHasConstraint(requestScope, functionBody, urlArgument, destinationConstraintOptions{}, candidateCall.Pos()) {
				return true
			}
			sinkPosition := unit.FileSet.Position(candidateCall.Pos())
			scanFindings = append(scanFindings, finding.Finding{
				Message:  "request-controlled value used as HTTP request URL without allowlist or validation (possible SSRF)",
				File:     unit.File.Path,
				Location: &finding.Location{Line: sinkPosition.Line, Column: sinkPosition.Column},
				Metadata: map[string]any{"sink": sinkLabel, "source": requestSource},
			})
			return true
		})
	})
	return scanFindings
}

// OpenRedirectRule flags request-derived values used as a redirect destination without validation that the target is safe.
//
// A finding marks a submitted value that can steer a visitor's browser.
// Recognised guard syntax suppresses a candidate, but validator behaviour is not inspected, so a quiet scan is not proof of a safe redirect.
type OpenRedirectRule struct{}

// Definition provides the open-redirect metadata shown in scan output, explaining when a submitted destination can steer the browser.
// It returns the default-enabled advisory rule with medium confidence.
func (OpenRedirectRule) Definition() Definition {
	return Definition{
		ID:             "security.open-redirect-candidate",
		Title:          "Open redirect candidate",
		Description:    "Flags request-derived values passed to http.Redirect or a Location header without a nearby allowlist or validation check (possible open redirect). Uses bounded same-function evidence and candidate wording.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"http", "redirect", "security"},
		Remediation:    "Validate redirect targets against an allowlist or require a relative path before redirecting request-derived destinations.",
	}
}

// AnalyzeUnit reports request-controlled redirect destinations without recognised guards, which may send a visitor off the site.
//
// Only functions and closures that declare a named http.Request pointer parameter are scanned.
// A nested closure is scanned only when it declares such a parameter itself, so a sink in one that captures the outer request is missed.
//
// It returns one finding, with sink and source metadata, per http.Redirect or Location-header sink whose target is request-controlled.
// A target is skipped when its site is settled before any visitor text, or when it has recognised guard syntax.
// With no such sink it gives an empty slice; guard evidence is syntactic, so a validator is trusted by name and placement, not by its body.
//
// It returns nil when unit has no AST or FileSet, isProductionCodePath rejects its path, or the file does not import net/http.
func (OpenRedirectRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	// A user sees no redirect findings for unparsed, non-production, or test input.
	if unit.AST == nil || unit.FileSet == nil || !isProductionCodePath(unit.File.Path) {
		return nil
	}
	httpPackageAliases := packageImportNames(unit.AST, "net/http", "http")
	// A file with no net/http import of its own is skipped, even when it redirects through writer types declared in another file.
	if len(httpPackageAliases) == 0 {
		return nil
	}
	stringsPackageAliases := packageImportNames(unit.AST, "strings", "strings")
	scanFindings := []finding.Finding{}
	// Review each handler separately so each reported location stays tied to one response.
	forEachRequestFunc(unit.AST, httpPackageAliases, func(requestScope *requestTaintScope, functionBody *ast.BlockStmt) {
		ast.Inspect(functionBody, func(syntaxNode ast.Node) bool {
			// Skip nested closures here; only those declaring their own named request parameter receive a separate scan.
			if _, isNestedFunction := syntaxNode.(*ast.FuncLit); isNestedFunction {
				return false
			}
			candidateCall, isCall := syntaxNode.(*ast.CallExpr)
			// Non-call syntax cannot set the redirect shown in the scan report.
			if !isCall {
				return true
			}
			redirectTarget, sinkLabel, isRedirectSink := redirectTargetArg(candidateCall, httpPackageAliases, functionBody)
			// Ignore calls that do not control an HTTP redirect destination.
			if !isRedirectSink {
				return true
			}
			requestSource, isRequestControlled := requestScope.exprHasRequest(redirectTarget, candidateCall.Pos())
			// Fixed destinations do not create an open-redirect warning for the user.
			if !isRequestControlled {
				return true
			}
			// The visitor cannot leave the site when it is settled before their text, as in an HTTPS upgrade or "/login?next=" + r.URL.Path.
			if requestScope.siteIsSettled(redirectTarget, candidateCall.Pos(), redirectSiteSettled) {
				return true
			}
			constraintOptions := destinationConstraintOptions{additionalValidatorTokens: redirectDestinationTokens, stringPackageAliases: stringsPackageAliases}
			// Recognised destination-guard syntax suppresses this candidate; validator behaviour is not inspected.
			if destinationHasConstraint(requestScope, functionBody, redirectTarget, constraintOptions, candidateCall.Pos()) {
				return true
			}
			sinkPosition := unit.FileSet.Position(candidateCall.Pos())
			scanFindings = append(scanFindings, finding.Finding{
				Message:  "request-controlled value used as redirect target without validation (possible open redirect)",
				File:     unit.File.Path,
				Location: &finding.Location{Line: sinkPosition.Line, Column: sinkPosition.Column},
				Metadata: map[string]any{"sink": sinkLabel, "source": requestSource},
			})
			return true
		})
	})
	return scanFindings
}

// redirectTargetArg returns the destination and sink label for a redirect call, so http.Redirect and Location-header findings read alike.
//
// candidateCall is the call under test, httpPackageAliases the local names of net/http, and functionBody is searched for a later WriteHeader.
// A Location write qualifies only when a later WriteHeader on the same writer may share its control path and has a redirect or unresolved status.
// It reports false with a nil destination and an empty label when no supported sink matches.
func redirectTargetArg(candidateCall *ast.CallExpr, httpPackageAliases map[string]bool, functionBody *ast.BlockStmt) (ast.Expr, string, bool) {
	// A standard redirect exposes its destination as the third argument in reports.
	if selectorCallMatches(candidateCall, httpPackageAliases, "Redirect") && len(candidateCall.Args) >= 4 {
		return candidateCall.Args[2], "http.Redirect", true
	}
	methodSelector, isSelector := candidateCall.Fun.(*ast.SelectorExpr)
	// Only two-argument Set calls are recognised as Location-header sinks here; Header.Add and direct map writes are missed.
	if !isSelector || methodSelector.Sel.Name != "Set" || len(candidateCall.Args) != 2 {
		return nil, "", false
	}
	// Request or unrelated headers do not redirect the user's browser.
	if !isHeaderMethodCallReceiver(methodSelector.X) {
		return nil, "", false
	}
	headerName, hasLiteralHeader := stringLiteral(candidateCall.Args[0])
	// A dynamic or non-Location header is not an open-redirect sink.
	if !hasLiteralHeader || !isLocationHeader(headerName) {
		return nil, "", false
	}
	// Location is also valid metadata on non-redirect responses, for example 201 Created.
	// A later WriteHeader on the same writer keeps this a redirect candidate when its status is a redirect or cannot be resolved.
	if !locationHeaderHasRedirectStatus(functionBody, candidateCall, httpPackageAliases) {
		return nil, "", false
	}
	return candidateCall.Args[1], "Header.Set(Location)", true
}

// isHeaderMethodCallReceiver recognises x.Header() response access, which keeps request-header writes out of redirect findings.
// It reports true only when headerAccessorExpression is a no-argument call of a method named Header, and false otherwise.
func isHeaderMethodCallReceiver(headerAccessorExpression ast.Expr) bool {
	headerAccessorCall, isCall := headerAccessorExpression.(*ast.CallExpr)
	// The browser response header accessor has no arguments.
	if !isCall || len(headerAccessorCall.Args) != 0 {
		return false
	}
	methodSelector, isSelector := headerAccessorCall.Fun.(*ast.SelectorExpr)
	return isSelector && methodSelector.Sel.Name == "Header"
}

// isLocationHeader reports whether headerName targets the redirect Location header, ignoring case as net/http canonicalises header keys.
// headerName is compared to Location with equalFoldASCII, so only a case-insensitive exact match counts.
func isLocationHeader(headerName string) bool {
	return equalFoldASCII(headerName, "Location")
}

// equalFoldASCII reports case-insensitive equality for ASCII header names without pulling in Unicode folding.
// leftValue and rightValue match when they have the same byte length and agree byte by byte after the letters A to Z are lowercased.
func equalFoldASCII(leftValue, rightValue string) bool {
	// Different lengths cannot name the same response header.
	if len(leftValue) != len(rightValue) {
		return false
	}
	// Compare each byte because HTTP header names are ASCII in this scanner.
	for characterIndex := 0; characterIndex < len(leftValue); characterIndex++ {
		leftCharacter, rightCharacter := leftValue[characterIndex], rightValue[characterIndex]
		// Normalize uppercase input a user may write in source.
		if 'A' <= leftCharacter && leftCharacter <= 'Z' {
			leftCharacter += 'a' - 'A'
		}
		// Normalize the expected header name the same way.
		if 'A' <= rightCharacter && rightCharacter <= 'Z' {
			rightCharacter += 'a' - 'A'
		}
		// One differing character means the call will not redirect the browser.
		if leftCharacter != rightCharacter {
			return false
		}
	}
	return true
}

// destinationConstraintOptions adds redirect-only evidence to the shared URL policy.
//
// Request scans leave both maps empty; redirect scans provide relative tokens and strings aliases.
// Recognised destination-guard syntax suppresses a candidate; validator behaviour is not inspected.
type destinationConstraintOptions struct {
	additionalValidatorTokens map[string]bool
	stringPackageAliases      map[string]bool
}

// destinationHasConstraint looks for guard syntax that suppresses a URL or redirect candidate before it reaches the report.
//
// It accepts exact validator tokens, parsed scheme and host allowlists, committed relative-prefix guards, or protocol-relative slash-trimming loops.
// requestScope and functionBody give the handler's request input and body, sinkArgument is the destination, and sinkPosition marks the sink.
// constraintOptions adds redirect validator tokens, and its strings aliases turn on the relative-prefix and protocol-relative checks.
//
// It reports true when any such evidence is found, and false when the finding stands; validator bodies are never inspected.
func destinationHasConstraint(requestScope *requestTaintScope, functionBody *ast.BlockStmt, sinkArgument ast.Expr, constraintOptions destinationConstraintOptions, sinkPosition token.Pos) bool {
	// An inline validator explains why the destination is absent from the report.
	if argHasDestinationSanitizer(requestScope, sinkArgument, constraintOptions.additionalValidatorTokens) {
		return true
	}
	sinkValueNames := requestScope.sanitizerValueNames(sinkArgument)
	// An earlier exact-named validator can protect a named sink value.
	if bodyHasDestinationSanitizer(requestScope.file, functionBody, sinkValueNames, constraintOptions.additionalValidatorTokens, sinkPosition) {
		return true
	}
	// Explicit scheme and host guards provide structural destination evidence.
	if bodyHasParsedDestinationAllowlist(requestScope, functionBody, sinkValueNames, sinkPosition) {
		return true
	}
	// Redirect scans accept only structural same-origin evidence from strings helpers.
	if len(constraintOptions.stringPackageAliases) > 0 {
		return bodyHasCommittedRelativePrefix(functionBody, sinkValueNames, constraintOptions.stringPackageAliases, sinkPosition) ||
			bodyStripsProtocolRelativePrefix(requestScope, functionBody, sinkValueNames, constraintOptions.stringPackageAliases, sinkPosition)
	}
	return false
}

// argHasDestinationSanitizer recognises a call named with an exact validator token whose complete result is passed to the sink.
//
// A sanitizer nested beside raw request input does not constrain the final destination expression.
// sinkArgument must itself be that call, additionalValidatorTokens widens the token set, and requestScope must find request input in it.
// It reports true for such a call, which suppresses the candidate, and false for any other sinkArgument.
func argHasDestinationSanitizer(requestScope *requestTaintScope, sinkArgument ast.Expr, additionalValidatorTokens map[string]bool) bool {
	candidateCall, isCall := unwrapRequestExprParens(sinkArgument).(*ast.CallExpr)
	if !isCall || !callHasDestinationToken(candidateCall, additionalValidatorTokens) {
		return false
	}
	_, containsRequestInput := requestScope.exprHasRequest(candidateCall, token.NoPos)
	return containsRequestInput
}

// bodyHasDestinationSanitizer recognises a validator call before the sink only when its call name holds a complete approved identifier token.
//
// functionBody is searched outside nested closures for such a call before sinkPosition, with additionalValidatorTokens added to the shared set.
// It reports true when the call reads one of sinkValueNames, no intervening write is recognised, and the call guards it; no names give false.
// Range-clause assignments do not invalidate that evidence. file declares the handler.
func bodyHasDestinationSanitizer(file *ast.File, functionBody *ast.BlockStmt, sinkValueNames, additionalValidatorTokens map[string]bool, sinkPosition token.Pos) bool {
	// Inline request expressions have no local name for a separate validator call.
	if len(sinkValueNames) == 0 {
		return false
	}
	foundBodySanitizer := false
	ast.Inspect(functionBody, func(syntaxNode ast.Node) bool {
		// Stop once the scan has an affirmative reason to omit the finding.
		if foundBodySanitizer {
			return false
		}
		// Validator calls inside nested closures do not suppress this sink, even when the closure runs before it.
		if _, isNestedFunction := syntaxNode.(*ast.FuncLit); isNestedFunction {
			return false
		}
		candidateCall, isCall := syntaxNode.(*ast.CallExpr)
		// Later or non-validator calls cannot protect the sink already reported.
		if !isCall || candidateCall.Pos() >= sinkPosition || !callHasDestinationToken(candidateCall, additionalValidatorTokens) {
			return true
		}
		// The validator must reference the exact value used by the outbound action,
		// control whether the sink is reachable, and remain valid for that value.
		if nodeUsesAnyIdent(candidateCall, sinkValueNames) &&
			!anyNameAssignedBetween(functionBody, sinkValueNames, candidateCall.End(), sinkPosition) &&
			validatorCallProtectsSink(file, functionBody, candidateCall, sinkPosition) {
			foundBodySanitizer = true
		}
		return !foundBodySanitizer
	})
	return foundBodySanitizer
}

// validatorCallProtectsSink recognises the two affirmative control-flow forms a validator guard can take around the sink.
//
// A rejecting guard counts when the whole if ends before the sink, its body ends with return, and its false condition implies validator success.
// A positive guard counts when its true body contains the sink and its true condition implies validator success. Goto paths are not followed.
//
// It searches functionBody, outside nested closures, for an if whose enclosing regions hold sinkPosition and whose condition holds validatorCall,
// or tests its stored result, as in if err := validateURL(target); err != nil. file tells what the validator returns.
// It reports true when such a guard has either form for the sink, and false otherwise.
func validatorCallProtectsSink(file *ast.File, functionBody *ast.BlockStmt, validatorCall *ast.CallExpr, sinkPosition token.Pos) bool {
	protected := false
	result := findValidatorResult(file, functionBody, validatorCall)
	ast.Inspect(functionBody, func(node ast.Node) bool {
		if protected {
			return false
		}
		if _, nested := node.(*ast.FuncLit); nested {
			return false
		}
		guard, ok := node.(*ast.IfStmt)
		if !ok || !exprContainsExactCall(guard.Cond, validatorCall) &&
			!validatorResultReaches(functionBody, validatorCall, result, guard.Cond.Pos()) {
			return true
		}
		// A guard inside an optional outer branch does not dominate a sink after
		// that branch; every enclosing control region must also contain the sink.
		if !enclosingControlRegionsContainPosition(functionBody, guard, sinkPosition) {
			return true
		}
		if guard.Body.Pos() < sinkPosition && sinkPosition < guard.Body.End() &&
			conditionOutcomeImpliesValidator(guard.Cond, validatorCall, result, true) {
			protected = true
			return false
		}
		if guard.End() < sinkPosition && blockEndsWithReturn(guard.Body) &&
			conditionOutcomeImpliesValidator(guard.Cond, validatorCall, result, false) {
			protected = true
			return false
		}
		return true
	})
	return protected
}

// validatorResult is the variable that takes the last result of a validator call, as err does in _, err := validateURL(target).
type validatorResult struct {
	// variable is nil when no variable takes the result.
	variable *ast.Object
	// isError tells that nil in variable means success. In a parsed address, nil means that the validator refused the text.
	isError bool
}

// isIn reports whether expression is the variable of result.
func (result validatorResult) isIn(expression ast.Expr) bool {
	return result.variable != nil && identifierBinds(expression, result.variable)
}

// findValidatorResult returns the variable in functionBody that takes the last result of validatorCall, and whether it holds an error.
// It returns the zero value when there is none. file tells what the validator returns.
func findValidatorResult(file *ast.File, functionBody *ast.BlockStmt, validatorCall *ast.CallExpr) validatorResult {
	var variable *ast.Object
	ast.Inspect(functionBody, func(node ast.Node) bool {
		if assignment, ok := node.(*ast.AssignStmt); ok && len(assignment.Rhs) == 1 && assignment.Rhs[0] == validatorCall {
			if name, ok := assignment.Lhs[len(assignment.Lhs)-1].(*ast.Ident); ok {
				variable = name.Obj
			}
		}
		return variable == nil
	})
	return validatorResult{variable: variable, isError: variable != nil && validatorReturnsError(file, validatorCall, variable)}
}

// validatorResultReaches reports whether result still says at position that validatorCall failed, if it did.
//
// The call must run on every path in functionBody that reaches position. A later write to result ends the proof, except one that runs only after
// the validator passed: if err == nil && target == "" { err = errEmpty } cannot hide a failure.
func validatorResultReaches(functionBody *ast.BlockStmt, validatorCall *ast.CallExpr, result validatorResult, position token.Pos) bool {
	if result.variable == nil || validatorCall.End() > position || !enclosingControlRegionsContainPosition(functionBody, validatorCall, position) {
		return false
	}
	reaches := true
	ast.Inspect(functionBody, func(node ast.Node) bool {
		if !reaches || node == nil || node.Pos() >= position {
			return false
		}
		if node.Pos() < validatorCall.End() {
			return true
		}
		switch statement := node.(type) {
		case *ast.IfStmt:
			return statement.Init != nil || statement.Else != nil || !conditionOutcomeImpliesValidator(statement.Cond, validatorCall, result, true)
		case *ast.AssignStmt:
			reaches = !assignmentWritesBinding(statement, result.variable)
		case *ast.RangeStmt:
			reaches = !rangeWritesBinding(statement, result.variable)
		}
		return reaches
	})
	return reaches
}

// conditionOutcomeImpliesValidator reports whether observing one boolean result of condition proves that validatorCall itself succeeded.
//
// It preserves AND and OR semantics instead of counting a call merely because it appears somewhere in a condition.
// outcome is the observed value of condition, and a condition that is validatorCall itself gives outcome back.
// result is the variable that stores the call's last result, if any: a boolean stands for the call, and an error means success when it is nil.
// Nil in any other result proves nothing.
// Negation, comparison with true or false, && and || are followed recursively, and any other form gives false.
func conditionOutcomeImpliesValidator(condition ast.Expr, validatorCall *ast.CallExpr, result validatorResult, outcome bool) bool {
	condition = unwrapRequestExprParens(condition)
	if condition == validatorCall || result.isIn(condition) {
		return outcome
	}
	switch expression := condition.(type) {
	case *ast.UnaryExpr:
		if expression.Op == token.NOT {
			return conditionOutcomeImpliesValidator(expression.X, validatorCall, result, !outcome)
		}
	case *ast.BinaryExpr:
		switch expression.Op {
		case token.EQL, token.NEQ:
			if result.isError && result.isIn(expression.X) && isNilIdentifier(expression.Y) {
				return (expression.Op == token.EQL) == outcome
			}
			// validate(u) == false guards exactly what !validate(u) guards.
			// Recognising both forms keeps correctly validated destinations from producing a finding.
			if operand, literal, ok := booleanComparisonOperand(expression); ok {
				return conditionOutcomeImpliesValidator(operand, validatorCall, result,
					comparisonOperandOutcome(expression.Op, literal, outcome))
			}
		case token.LAND:
			if outcome {
				return conditionOutcomeImpliesValidator(expression.X, validatorCall, result, true) ||
					conditionOutcomeImpliesValidator(expression.Y, validatorCall, result, true)
			}
			return conditionOutcomeImpliesValidator(expression.X, validatorCall, result, false) &&
				conditionOutcomeImpliesValidator(expression.Y, validatorCall, result, false)
		case token.LOR:
			if outcome {
				return conditionOutcomeImpliesValidator(expression.X, validatorCall, result, true) &&
					conditionOutcomeImpliesValidator(expression.Y, validatorCall, result, true)
			}
			return conditionOutcomeImpliesValidator(expression.X, validatorCall, result, false) ||
				conditionOutcomeImpliesValidator(expression.Y, validatorCall, result, false)
		}
	}
	return false
}

// validatorReturnsError reports whether variable, which stores the last result of validatorCall, holds an error.
//
// What file declares settles it: the validator's own result type first, then the type written for the variable.
// For a validator from elsewhere, a name such as err has to do.
func validatorReturnsError(file *ast.File, validatorCall *ast.CallExpr, variable *ast.Object) bool {
	if validator := declaredValidatorType(file, validatorCall); validator != nil {
		if validator.Results == nil || len(validator.Results.List) == 0 {
			return false
		}
		return isErrorResult(file, validator.Results.List[len(validator.Results.List)-1].Type, variable.Name)
	}
	var written ast.Expr
	switch declaration := variable.Decl.(type) {
	case *ast.ValueSpec:
		written = declaration.Type
	case *ast.Field:
		written = declaration.Type
	}
	return isErrorResult(file, written, variable.Name)
}

// declaredValidatorType finds the signature of the function, method or function variable that validatorCall runs.
//
// It returns nil when file does not declare it, or declares several methods of that name.
func declaredValidatorType(file *ast.File, validatorCall *ast.CallExpr) *ast.FuncType {
	switch callee := validatorCall.Fun.(type) {
	case *ast.Ident:
		if callee.Obj == nil {
			return nil
		}
		switch declaration := callee.Obj.Decl.(type) {
		case *ast.FuncDecl:
			return declaration.Type
		case *ast.Field:
			signature, _ := declaration.Type.(*ast.FuncType)
			return signature
		case *ast.ValueSpec:
			if signature, ok := declaration.Type.(*ast.FuncType); ok {
				return signature
			}
			if len(declaration.Names) == 1 && len(declaration.Values) == 1 {
				return literalSignature(declaration.Values[0])
			}
		case *ast.AssignStmt:
			if len(declaration.Lhs) == 1 && len(declaration.Rhs) == 1 {
				return literalSignature(declaration.Rhs[0])
			}
		}
	case *ast.SelectorExpr:
		// A name without a declaration in this file is an imported package, whose functions are not the methods below.
		// A field such as h.checker has a type that this file need not show, so a method of the same name can belong to something else.
		if owner, ok := callee.X.(*ast.Ident); !ok || owner.Obj == nil {
			return nil
		}
		return onlyMethodSignature(file, callee.Sel.Name)
	}
	return nil
}

// literalSignature returns the signature of value when it is a function literal, and nil otherwise.
func literalSignature(value ast.Expr) *ast.FuncType {
	if literal, ok := value.(*ast.FuncLit); ok {
		return literal.Type
	}
	return nil
}

// onlyMethodSignature returns the signature of the method called name, or nil when file declares none or more than one.
func onlyMethodSignature(file *ast.File, name string) *ast.FuncType {
	var signature *ast.FuncType
	for _, declaration := range file.Decls {
		method, ok := declaration.(*ast.FuncDecl)
		if !ok || method.Recv == nil || method.Name.Name != name {
			continue
		}
		if signature != nil {
			return nil
		}
		signature = method.Type
	}
	return signature
}

// isErrorResult reports whether a result of type resultType holds an error, or a list of them.
//
// The type error counts, a type with an Error method in file, and a type whose name says so, such as *AppError.
// variableName decides when resultType is nil or a type of this package that shows none of these. A type of another package,
// such as *url.URL, has only its own name to go by.
func isErrorResult(file *ast.File, resultType ast.Expr, variableName string) bool {
	switch written := resultType.(type) {
	case *ast.StarExpr:
		return isErrorResult(file, written.X, variableName)
	case *ast.ArrayType:
		return isErrorResult(file, written.Elt, variableName)
	case *ast.SelectorExpr:
		return nameSuggestsError(written.Sel.Name)
	case *ast.Ident:
		if isErrorType(written) || nameSuggestsError(written.Name) || declaresErrorMethod(file, written.Name) {
			return true
		}
	}
	return nameSuggestsError(variableName)
}

// declaresErrorMethod reports whether file gives the type called typeName an Error method, which makes it an error.
func declaresErrorMethod(file *ast.File, typeName string) bool {
	for _, declaration := range file.Decls {
		method, ok := declaration.(*ast.FuncDecl)
		if !ok || method.Name.Name != "Error" || method.Recv == nil || len(method.Recv.List) != 1 {
			continue
		}
		if owner, _ := receiverType(method.Recv.List[0].Type); owner == typeName {
			return true
		}
	}
	return false
}

// nameSuggestsError reports whether a variable or type name says that its value describes a failure, as err2, errURL and problem do.
func nameSuggestsError(name string) bool {
	name = strings.TrimRight(strings.ToLower(name), "0123456789")
	if name == "e" || strings.HasSuffix(name, "err") || strings.HasSuffix(name, "error") || strings.HasSuffix(name, "errors") {
		return true
	}
	for _, start := range []string{"err", "failed", "failure", "invalid", "problem", "violation"} {
		if strings.HasPrefix(name, start) {
			return true
		}
	}
	return false
}

// booleanComparisonOperand splits a comparison against a predeclared true or false into the other operand and that literal's value.
//
// Only comparisons that name a boolean literal qualify, so a == b still falls through unproven.
// It returns the other operand, the literal's value and true, checking the right side first, or nil, false and false when neither side qualifies.
func booleanComparisonOperand(comparison *ast.BinaryExpr) (ast.Expr, bool, bool) {
	if literal, ok := universeBoolLiteral(comparison.Y); ok {
		return comparison.X, literal, true
	}
	if literal, ok := universeBoolLiteral(comparison.X); ok {
		return comparison.Y, literal, true
	}
	return nil, false, false
}

// universeBoolLiteral reports whether expr is the predeclared true or false; it returns that constant's value and true, or false and false.
// A local may shadow either name, so a resolved identifier is not the constant.
func universeBoolLiteral(expr ast.Expr) (bool, bool) {
	identifier, isIdentifier := unwrapRequestExprParens(expr).(*ast.Ident)
	// A resolved identifier is a declared shadow, not the predeclared constant.
	if !isIdentifier || identifier.Obj != nil {
		return false, false
	}
	switch identifier.Name {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// comparisonOperandOutcome maps an observed comparison result back to the value the non-literal operand must have held for it to occur.
// For the == operator it gives outcome == literal, and for any other operator outcome != literal, where literal is the compared constant.
func comparisonOperandOutcome(operator token.Token, literal bool, outcome bool) bool {
	// Observing `operand == literal` as outcome means they agree exactly when outcome holds.
	if operator == token.EQL {
		return outcome == literal
	}
	return outcome != literal
}

// exprContainsExactCall reports whether expression contains this very AST call node, not merely another call with the same text or name.
// It walks expression and compares each node to targetCall by pointer identity, so only that very node counts.
func exprContainsExactCall(expression ast.Expr, targetCall *ast.CallExpr) bool {
	found := false
	ast.Inspect(expression, func(node ast.Node) bool {
		if node == targetCall {
			found = true
			return false
		}
		return !found
	})
	return found
}

// callHasDestinationToken looks for a validator token in the name of candidateCall, matching complete camel-case and snake-case tokens.
//
// Whole tokens keep names such as parser, allowance, disallow, untrusted and sanitation from colliding with a validator word.
// Each lowercased token of the name of candidateCall is looked up in destinationSanitizerTokens and additionalValidatorTokens.
// It reports true for the first match whose immediately preceding token is not a recognised negation, and false when none qualifies.
func callHasDestinationToken(candidateCall *ast.CallExpr, additionalValidatorTokens map[string]bool) bool {
	callNameTokens := splitIdentifierTokens(callName(candidateCall))
	// Whole tokens only, so a validator word buried inside a longer token never suppresses a finding.
	for tokenIndex, identifierToken := range callNameTokens {
		identifierToken = strings.ToLower(identifierToken)
		// Negated names such as notTrusted remain visible findings for the user.
		if (destinationSanitizerTokens[identifierToken] || additionalValidatorTokens[identifierToken]) && !precededByDestinationNegation(callNameTokens, tokenIndex) {
			return true
		}
	}
	return false
}
