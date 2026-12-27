// Store review guidance for known false-positive shapes in the rule catalogue.
//
// A developer can use these descriptions to recognize a match and check whether a documented rule option applies.
// Keep cited rule IDs and configuration keys aligned with the active registry.
package rule

// reviewedFalsePositiveShapes supplies catalogue guidance for recognising and handling possible false positives, keyed by rule ID.
//
// Detector definitions keep owning behavior and policy; this catalogue layer adds only user-facing recognition and mitigation text.
// Each Shape describes code a rule can flag without a real defect, and each Mitigation gives the user a practical next step.
var reviewedFalsePositiveShapes = map[string]FalsePositiveShape{
	"dead-code.empty-block": {
		Shape: "An intentionally empty if or else branch with no explanatory comment, such as a placeholder guard or ignored case, " +
			"can look unfinished to the syntax-only check.",
		Mitigation: "Add a short comment explaining why the branch is empty, simplify the condition, or disable the rule for the reviewed path.",
	},
	"dead-code.unused-private-const": {
		Shape: "A package-private constant referenced through reflection, build-tagged files, or indirect registration " +
			"can appear unreferenced to the parser-only package index.",
		Mitigation: "Keep a parser-visible reference, remove the declaration, or leave this opt-in rule disabled for that package.",
	},
	"dead-code.unused-private-function": {
		Shape: "A package-private function reached through reflection, build-tagged files, or indirect registration " +
			"can appear unreferenced to the parser-only package index.",
		Mitigation: "Keep a parser-visible reference, remove the function, or disable the rule for the reviewed package.",
	},
	"dead-code.unused-private-type": {
		Shape: "A package-private type referenced through reflection, build-tagged files, or indirect registration " +
			"can appear unreferenced to the parser-only package index.",
		Mitigation: "Keep a parser-visible reference, remove the type, or leave this opt-in rule disabled for that package.",
	},
	"dead-code.unused-private-var": {
		Shape: "A package-private variable referenced through reflection, build-tagged files, or indirect registration " +
			"can appear unreferenced to the parser-only package index.",
		Mitigation: "Keep a parser-visible reference, remove the variable, or leave this opt-in rule disabled for that package.",
	},
	"docs.comment-rubric": {
		Shape:      "A concise but substantive comment can miss the configured line or token threshold.",
		Mitigation: "Tune threshold or minWordsBeyondSymbol for the selected paths, or remove the path from this rule's scope.",
	},
	"docs.config-field-comment": {
		Shape:      "An obvious configuration field, or one documented by its containing schema, can lack a field-local comment in an included path.",
		Mitigation: "Add a field comment, narrow includePaths to the schema that requires them, or disable the rule for the reviewed path.",
	},
	"docs.exported-symbol-comment": {
		Shape: "A generated or externally constrained exported declaration outside the built-in generated, internal, and test exclusions " +
			"can lack a local doc comment.",
		Mitigation: "Add the Go doc comment, mark generated source canonically, or disable the rule for the reviewed path.",
	},
	"docs.missing-param-doc": {
		Shape:      "A doc comment can describe a parameter by its role instead of its name, or leave a self-explanatory parameter unmentioned, so the parameter name never appears as a word.",
		Mitigation: "Name the parameter in the doc comment, rename it to the word the prose already uses, or keep this opt-in rule disabled for the reviewed path.",
	},
	"docs.missing-return-doc": {
		Shape:      "A doc comment can explain the result with a verb the rule does not know, or in a language other than English, so the prose is not recognised as describing it.",
		Mitigation: "Say what the callable returns in plain words, or keep this opt-in rule disabled for the reviewed path.",
	},
	"docs.suppression-without-rationale": {
		Shape:      "A suppression separated from its explanation by a blank line, another directive or a declaration doc comment can be reported.",
		Mitigation: "Put the rationale directly above the directive in a standalone comment, or explain it inline.",
	},
	"maintainability.ignored-error": {
		Shape:      "A deliberately discarded value whose name or constructor marks it as an error is indistinguishable from an accidental discard unless a comment beside it gives the reason.",
		Mitigation: "Handle or log the error, or give the reason in a comment beside the discard.",
	},
	"maintainability.loop-variable-address": {
		Shape:      "The nearest go.mod syntax version can differ from the effective build semantics selected by an external toolchain override.",
		Mitigation: "Index the collection or copy the loop value explicitly, or review the finding against the effective Go version.",
	},
	"naming.contextual-generic": {
		Shape:      "A domain-meaningful name such as item or result can match the generic-name heuristic in a long function.",
		Mitigation: "Override genericNames or accumulatorNames without that term, adjust minBodyLines or minFunctionLines, or rename the identifier with its domain role.",
	},
	"naming.get-prefix": {
		Shape:      "A zero-argument receiver method named Get... can be required by a protocol, framework, or compatibility API.",
		Mitigation: "Add the exact method name to excludeNames, rename it when compatible, or keep this opt-in rule disabled.",
	},
	"naming.identifier-quality": {
		Shape:      "A project-specific term can match a configured placeholder name even when it carries clear domain meaning.",
		Mitigation: "Remove that term from placeholderNames or rename the identifier to make its role explicit.",
	},
	"naming.misspelling": {
		Shape:      "A proper noun, vendor term, or domain word can collide with a built-in misspelling entry.",
		Mitigation: "Add the exact token to ignore, or correct the identifier when the match is a typo.",
	},
	"naming.package-stutter": {
		Shape:      "An exported compatibility name or accepted domain noun can intentionally repeat its package name.",
		Mitigation: "Add the exact symbol to allowStutter, rename it when compatible, or keep this opt-in rule disabled.",
	},
	"naming.receiver-consistency": {
		Shape:      "A type can deliberately mix pointer and value receivers for method-set or API design, and equally common names can be ambiguous.",
		Mitigation: "Add the type to allowMixed, inspect the reported group, or keep this opt-in rule disabled.",
	},
	"security.archive-path-traversal": {
		Shape:      "A containment check in another package, in a method, or behind a second helper is not inspected, so the join still reports.",
		Mitigation: "Keep the containment check beside the extraction or in a same-package helper, or review the helper before disabling the rule.",
	},
	"security.github-actions-pull-request-target": {
		Shape:      "A job that runs the checked-out pull request only behind an actor, label or repository condition the scanner cannot evaluate still reports.",
		Mitigation: "Use a safer trigger, isolate trusted work in another job, or disable the rule only after reviewing every privileged path.",
	},
	"security.github-actions-secrets-in-pr": {
		Shape:      "A secret reference in a pull-request workflow can sit behind a trusted-actor condition the text scanner does not evaluate.",
		Mitigation: "Gate the secret-bearing job explicitly or move it to a separate trusted workflow.",
	},
	"security.jwt-verify-bypass": {
		Shape:      "Claims decoded without verification and used only to route a token to the service that verifies it, such as reading an issuer or address claim, still report.",
		Mitigation: "Verify the token in the same function, keep unverified claims to logging, or review that the routing value cannot widen access before disabling the rule.",
	},
	"security.open-redirect-candidate": {
		Shape:      "A redirect validation helper outside the current function, or with an unrecognised name, is not visible to the local proof.",
		Mitigation: "Keep the allowlist or validation check visible beside the redirect sink, or review the helper before disabling the rule.",
	},
	"security.path-traversal-file-access": {
		Shape:      "A containment helper in another package, a method, or a helper that delegates the check to a second helper is not inspected, so the sink still reports.",
		Mitigation: "Apply filepath.IsLocal or filepath.Rel beside the filesystem sink or in a same-package helper, or review the helper before disabling the rule.",
	},
	"security.plaintext-transport-literal": {
		Shape:      "An http:// address for a service on a private network, such as a private IP address or a cluster-internal name with a dot, reports because the rule cannot see the network path.",
		Mitigation: "Use https:// where the service supports it, or confirm the path stays on a trusted private network before disabling the rule.",
	},
	"security.request-body-without-limit": {
		Shape:      "A request-body limit applied by a wrapper or helper outside the current function is not visible to the same-function check.",
		Mitigation: "Keep http.MaxBytesReader or io.LimitReader visible before the full read, or review the wrapper before disabling the rule.",
	},
	"security.request-controlled-url": {
		Shape:      "A request-derived URL validated by a helper outside the analyzed function can still appear unconstrained.",
		Mitigation: "Keep the trusted-host or fixed-base check visible in the same function so the bounded detector can see it.",
	},
	"security.template-injection-xss": {
		Shape:      "A custom sanitizer or safe rendering abstraction outside the current function is not visible to the local taint proof.",
		Mitigation: "Use html/template or html.EscapeString visibly before the response sink, or review the abstraction before disabling the rule.",
	},
	"security.timing-safe-comparison": {
		Shape:      "A hash of public content compared beside a name that carries a secret word, such as a session cache entry's checksum, reports even though no secret can leak through its timing.",
		Mitigation: "Use hmac.Equal or subtle.ConstantTimeCompare for MACs and secrets, or review that the compared digest is public before disabling the rule.",
	},
	"security.unsafe-deserialization": {
		Shape:      "Request-derived bytes authenticated or validated outside the current function can still look untrusted at a gob or YAML decoder.",
		Mitigation: "Use a typed vetted format or keep the trust-boundary validation visible beside decoding.",
	},
	"security.weak-crypto": {
		Shape:      "MD5 or SHA-1 used only for a non-security checksum can appear security-sensitive when nearby names imply credentials or integrity.",
		Mitigation: "Use a modern digest for security work, or make the non-security checksum context explicit before disabling the rule.",
	},
	"security.xxe-candidate": {
		Shape:      "A custom XML entity map containing only fixed local entities still matches the decoder configuration heuristic.",
		Mitigation: "Leave Decoder.Entity unset where possible, or validate the fixed map before disabling the rule.",
	},
	"sensitive-data.connection-string": {
		Shape:      "A non-secret fixture password embedded in a connection URL for a non-local host is indistinguishable from a credential.",
		Mitigation: "Use runtime substitution or a local placeholder connection string instead of an embedded password.",
	},
	"sensitive-data.jwt-token": {
		Shape:      "A syntactically valid sample, expired, or test JWT is indistinguishable from a live token literal.",
		Mitigation: "Use a non-token placeholder or load the fixture from an approved secure test source.",
	},
	"sensitive-data.phi-pattern": {
		Shape:      "A structurally valid synthetic SSN, Medicare MBI, or labelled MRN outside the placeholder set can look like real health data.",
		Mitigation: "Use a recognised placeholder or keep this opt-in rule disabled for the reviewed fixture path.",
	},
	"sensitive-data.pii-pattern": {
		Shape:      "A realistic synthetic email, phone number, or Luhn-valid payment-card fixture can look like real personal data.",
		Mitigation: "Use a reserved email domain, an invalid test number, or keep this opt-in rule disabled for the reviewed fixture path.",
	},
	"sensitive-data.secret-pattern": {
		Shape:      "A quoted string fixture or config file example with a secret-shaped assignment can look like a committed credential.",
		Mitigation: "Use a recognised placeholder prefix or move the value to runtime configuration; do not suppress by matching secret text.",
	},
	"test-quality.helper-missing-t-helper": {
		Shape:      "A failing helper can intentionally report its own location, or use a custom testing wrapper the syntax check does not recognise.",
		Mitigation: "Call Helper on the testing object, or review and disable the rule for the intentional reporting helper.",
	},
	"test-quality.parallel-range-capture": {
		Shape:      "The nearest go.mod syntax version can differ from the effective build semantics selected by an external toolchain override.",
		Mitigation: "Update the go directive or copy the range value before t.Parallel, then review against the effective Go version.",
	},
}

// withReviewedFalsePositiveShapes enriches the canonical catalogue without overriding guidance already owned by an individual rule definition.
// It returns definition unchanged unless FalsePositiveShapes is empty and its ID has a reviewed shape, which becomes the sole entry.
func withReviewedFalsePositiveShapes(definition Definition) Definition {
	if len(definition.FalsePositiveShapes) > 0 {
		return definition
	}

	knownShape, ok := reviewedFalsePositiveShapes[definition.ID]
	if !ok {
		return definition
	}

	definition.FalsePositiveShapes = []FalsePositiveShape{knownShape}
	return definition
}
