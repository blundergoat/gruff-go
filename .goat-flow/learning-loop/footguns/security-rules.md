---
category: security-rules
last_reviewed: 2026-12-13
---

# Security-Rule Footguns

## Footgun: Workflow action ref safety is shape-based, not tag-aware

**Status:** active | **Created:** 2026-06-05 | **Evidence:** OBSERVED

`security.github-actions-unpinned-action` is a parser-only text rule. It cannot ask GitHub whether `owner/action@ref` names a tag or a branch, so the classifier `internal/rule/security_workflow.go` (search: `isMutableActionRef`) and its regexes `internal/rule/security_workflow.go` (search: `actionShaRefPattern`) and `internal/rule/security_workflow.go` (search: `actionVersionTagPattern`) are the security boundary. Broad "looks pinned" patterns create false negatives: short SHA prefixes and digit-prefixed branch names can otherwise be misclassified as safe pins.

How to avoid:
- Keep commit pins to a full 40-character hex SHA and keep version-tag recognition narrow. When touching `isMutableActionRef`, add adversarial cases beside `internal/rule/security_workflow_test.go` (search: `third-party short sha prefix`) and `internal/rule/security_workflow_test.go` (search: `third-party digit-prefixed branch`) as well as positive release-tag cases, because a parser-only rule cannot recover later with API truth.

## Footgun: Template XSS must classify Execute receivers, not file imports

**Status:** active | **Created:** 2026-06-05 | **Evidence:** OBSERVED

Importing `html/template` in a file does not make `text/template` auto-escaped. The `security.template-injection-xss` rule must decide whether an `Execute` call is backed by `text/template` from the call receiver, not from package presence alone. The relevant boundary is `internal/rule/security_template_xss.go` (search: `textTemplateXSSHit`), with receiver classification in `internal/rule/security_template_xss.go` (search: `templateExecuteReceiverKind`) and value tracking in `internal/rule/security_template_xss.go` (search: `collectTemplateValueKinds`).

How to avoid:
- In mixed-import files, require same-file evidence that the `Execute` receiver came from `text/template`, while preserving `html/template` auto-escape as a no-finding case. Pin both sides: `internal/rule/security_template_xss_test.go` (search: `text template still flags when html template is also imported`) and `internal/rule/security_template_xss_test.go` (search: `html template execute stays safe when text template is also imported`).

## Footgun: secret-pattern precision guards are Go-only; config files and test fixtures both bite

**Status:** active | **Created:** 2026-06-14 | **Evidence:** OBSERVED

The generic `sensitive-data.secret-pattern` rule (`internal/rule/builtin.go`, search: `func (r SensitiveDataRule) AnalyzeUnit`) is `SeverityError`, so a false positive fails the grade and blocks a CI/agent gate. Two related traps live here:

- **Precision guards were gated to Go.** The comment-skip (search: `lineIsCodeBearing`) and the "value looks like a literal" check (search: `goSecretAssignmentLooksLiteral`) only run when `unit.File.Type == source.FileTypeGo`. Config files (`.toml` / `.yaml` / `.env`) are `FileTypeText` and got none of them, so commented-out example assignments like `# api_key = "your-minimax-api-key"` flagged at Error severity. Corpus calibration surfaced 16 such false positives in `cc-connect/config.example.toml`, all `#`-commented `your-…` placeholders. The fix added `textLineIsComment` (skips `#` / `//` / `;` comment-only lines for non-Go text) and broadened `isPlaceholderSecretAssignment` beyond `${VAR}` to `your-` prefixes and a narrow `placeholderSecretTokens` list (`changeme`, `placeholder`, `redacted`, …). Keep that list narrow: a broad substring match creates false negatives on real high-entropy secrets, which for a security rule is the worse failure.
- **Test fixtures self-flag in the dogfood scan.** Any `_test.go` line carrying ≥20 contiguous `[A-Za-z0-9_./+=-]` chars after a secret-shaped key (e.g. `access_token = "abcdefghijklmnopqrstuvwxyz123456"`) is itself a secret-pattern hit when gruff-go scans its own repo, dropping the dogfood from grade A. Build real-token fixtures from `secretPatternFixtureValue()` (search in `internal/rule/builtin_test.go`), which splits the body across two literals so no single source line matches.

How to avoid:
- When changing secret detection, exercise BOTH file types: Go (`builtin_test.go`) and non-Go config (`internal/rule/secret_pattern_config_test.go`, search: `TestSensitiveDataRuleSkipsConfigCommentsAndPlaceholders`), with negative cases (comments, placeholders) and positive cases (real credentials still flag).
- `internal/rule/builtin_test.go` sits near the 500-line `size.file-length` cap; add new secret-pattern fixtures to a focused sibling test file, not to `builtin_test.go`, or the dogfood gains a `size.file-length` advisory.
- After any change, run `go run ./cmd/gruff-go analyse .` and confirm grade A, then re-scan the corpus to confirm the false-positive count dropped without zeroing real-credential detection.

## Footgun: an early return added before `url.Parse` silently widens which credentials are reported

**Status:** active | **Created:** 2026-08-11 | **Evidence:** OBSERVED

`splitConnectionURL` (`internal/rule/sensitive.go`, search: `func splitConnectionURL`) returns a
single struct that carries three independent decisions: whether a credential was extracted at all
(`passwordState`), what the password was, and what the canonical host is. `AnalyzeUnit`
(search: `parts.passwordState != connectionPasswordPresent`) drops the candidate entirely when
`passwordState` is unset, so **any** early return of the zero value is also a decision not to report.

That makes ordering load-bearing in a way the code does not advertise. M22 G3 needed comma-separated
(replica-set) authorities to yield no canonical host. Placing that check *before*
`url.Parse("//" + authority)` looked equivalent and was not: at the previous revision, an authority
whose last member lacks a port (`db1:5432,db2`, `localhost:27017,localhost`, `[::1]:5432,[::1]`)
failed `url.Parse` with `invalid port`, returned the zero value, and was never reported. The early
return preserved `passwordState`, so 387 of 1024 probed URIs moved from silent to reported - a change
to *which URIs are reported* on an Error-severity rule, which M22 listed as a kill criterion. The
whole `internal/rule` suite, `make check`, and the dogfood scan were all green with the breach in
place; only an old-vs-new differential caught it.

How to avoid:
- When changing `splitConnectionURL`, ask which of the three decisions each return path is making.
  Only return `connectionURLParts{}` to mean "this is not a credential-bearing URI at all".
- A change intended to affect *exemption* must leave `passwordState` alone and must sit **after**
  every parse/validation gate that already decides extraction.
- Prove reporting parity with a differential, not with a passing suite. Enumerate authority shapes
  against both revisions and compare counts; `internal/rule/sensitive_connection_test.go`
  (search: `multi host with unparseable member stays unreported`) pins the shape that regressed.
- The same trap fired a second time on 2026-08-13, in the opposite direction. Splitting the
  credential at the *first* raw `@` made `app:p@ssw0rd@db.prod.example.com/orders` resolve to a host
  of `ssw0rd@db.prod.example.com`; the "authority still contains `@`" guard then returned the zero
  value, and a live production credential was never reported. `splitConnectionCredentials`
  (search: `func splitConnectionCredentials`) now advances while the remaining authority still holds
  an `@`. Do not "simplify" that walk back to a single `strings.Index`.
- The walk must stop at the authority, not at the last `@` in the string. `connectionAuthority`
  (search: `func connectionAuthority`) trims path, query, and fragment first, so a `?owner=a@b`
  query cannot become the boundary and hand back a host of `b` - which would silently void the
  localhost exemption for a legitimate placeholder DSN. `internal/rule/sensitive_connection_test.go`
  (search: `query at sign is not the credential boundary`) pins that direction.

## Footgun: `ast.Inspect` flattens control flow, so a nested `break` reads as an escape from the outer loop

**Status:** active | **Created:** 2026-08-13 | **Evidence:** OBSERVED
**Decision changed:** whether a control-flow escape scan may use a single flat `ast.Inspect` walk
**Trigger phase:** ACT

`loopTrimsOneLeadingSlash` (`internal/rule/security_request_url_constraints.go`, search: `func loopTrimsOneLeadingSlash`) accepts a `//`-stripping loop as proof that a redirect target cannot stay protocol-relative. It has to reject escapes, because a `break` leaves the loop with the prefix intact.

The first implementation scanned for those escapes with one `ast.Inspect` over the loop body, skipping only `*ast.FuncLit`. `ast.Inspect` walks the whole subtree, so a `break` belonging to a *nested* `for`, `range`, `switch`, `type switch`, or `select` was attributed to the trim loop. Go binds an unlabelled `break` to the innermost enclosing breakable construct, so those breaks never escape the trim at all. A fully normalised handler with an unrelated inner loop reported a false `security.open-redirect-candidate`, which fails the default advisory gate at exit 1 and lowers the grade.

The whole `internal/rule` suite, `make check`, and the dogfood scan were green with the defect in place - every fixture wrote its `break` at the top level of the trim loop, which is the one depth where the flat walk happens to be correct.

How to avoid:
- Any scan that asks "can this statement leave *this* construct" must track depth. Re-enter nested breakable constructs with a flag rather than relying on one flat walk: `trimLoopBodyEscapes` (search: `func trimLoopBodyEscapes`) recurses with `insideNestedBreakable` and `isBreakableConstruct` (search: `func isBreakableConstruct`) names the capturing node types.
- Attribute by token *and* depth. `branchLeavesTrimLoop` (search: `func branchLeavesTrimLoop`) escapes on any `goto`, on any labelled branch, and on an unlabelled `break` only when no inner construct captures it. An unlabelled `continue` re-tests the loop condition and never escapes.
- Cover both depths in fixtures. A rule that only ever sees a top-level `break` cannot distinguish the two behaviours; `internal/rule/security_request_url_constraints_test.go` (search: `break bound to a nested loop still normalises`, `break bound to the trim loop leaves the prefix intact`) pins the pair.

## Footgun: an invalidation check must match the property the guard proved

**Status:** active | **Created:** 2026-08-13 | **Evidence:** OBSERVED
**Decision changed:** which later writes may void a destination guard
**Trigger phase:** ACT

The request-URL rules expire a guard once the guarded value can change before the sink, via `anyNameAssignedBetween` (`internal/rule/security_request_url_constraints.go`, search: `func anyNameAssignedBetween`). That helper answers one question - "was this name written?" - but the file proves three different properties, and they do not all expire on the same writes.

The redirect proofs are statements about a *prefix*: a committed `/segment` start (search: `func bodyHasCommittedRelativePrefix`) and a loop that strips every leading slash (search: `func bodyStripsProtocolRelativePrefix`). Appending to the value cannot put `//` back at the front, so a query-string append does not expire them. Using the generic write check anyway reported Caddy's file server (the `redirect` function in Caddy's modules/caddyhttp/fileserver/staticfiles.go, part of the external calibration corpus rather than this repository), which writes the canonical safe form: strip in a loop, then `toPath += "?" + r.URL.RawQuery`. That is a false positive on the exact pattern the rule exists to bless, in the kind of production Go server gruff-go is aimed at.

The scheme-and-host proof is different: it is about a parsed struct, and `anyNameAssignedBetween` is still correct there because `parsed.Host = …` really does change the destination.

The corpus caught this and the unit suite did not: no fixture appended to a target after normalising it.

How to avoid:
- Ask what the guard proved before choosing the invalidation check. Prefix proofs use `anyNamePrefixRewrittenBetween` (search: `func anyNamePrefixRewrittenBetween`); whole-value proofs keep `anyNameAssignedBetween`.
- A self-extension is `target += suffix` or `target = target + suffix` with the target leftmost. `assignmentPreservesPrefix` (search: `func assignmentPreservesPrefix`) and `leftmostConcatName` (search: `func leftmostConcatName`) encode that; `target = "/" + target` prepends and must still expire the proof.
- Pin both directions. `internal/rule/security_request_url_constraints_test.go` (search: `query append after slash stripping stays safe`, `prepending after stripping puts the prefix back`) holds the pair.

## Footgun: a statement-order dominance proof is undone by goto, closures, and address-of

**Status:** active | **Created:** 2026-08-16 | **Evidence:** OBSERVED
**Decision changed:** whether a "this write always runs first" proof may suppress a security finding
**Trigger phase:** ACT

Suppressing a request-taint finding because a later write replaced the value needs the write to *dominate* the sink. `statementsDominatingSink` (`internal/rule/security_request_taint_clearing.go`, search: `func statementsDominatingSink`) establishes that from statement order: at each level of the sink's enclosing statement lists, everything before the sink's own statement runs first. That reasoning is sound for branches, loops, and case clauses the sink already sits inside - and silently wrong for three constructs, each of which turns a false-positive fix into a *false negative* in a default-enabled security rule:

- `goto skip` jumps over the clearing assignment, so the sink still reads request data. Jumping over an assignment (unlike a declaration) is legal Go.
- A closure defined before the clear and called after it - `reset := func() { target = r.FormValue("x") }` then `reset()` - rewrites the binding with an `AssignStmt` whose position precedes the clear, so a position-windowed rewrite check never sees it.
- `fill(&target, r)` writes through a pointer with no assignment to the binding anywhere in the caller.

All three were introduced while fixing a genuine false positive and were caught only by writing probes specifically for the escape hatches, not by the corpus: 7,592 findings across six real repositories were byte-identical before and after, because production Go rarely uses any of them. A clean corpus diff is evidence of no regression, not evidence that a suppression path is sound.

How to avoid:
- A suppression proof needs an explicit defeat list, not just a positive rule. `clearingDefeatedByControlFlow` (search: `func clearingDefeatedByControlFlow`) refuses to clear when the body holds a `goto`, takes the binding's address, or assigns it inside any `ast.FuncLit`.
- Bias the residual error toward reporting. Wrongly keeping taint costs one finding a reviewer dismisses; wrongly clearing it hides the SSRF the rule exists to catch.
- Probe the escape hatches directly. `internal/rule/security_request_taint_clearing_test.go` (search: `a goto can skip the clear so the taint stands`, `a closure that rewrites the value defeats the clear`) and `TestRequestControlledURLClearWithAddressTaken` pin one case each.

## Footgun: a normalisation proof must cover every spelling the sink accepts

**Status:** active | **Created:** 2026-08-13 | **Evidence:** OBSERVED

hallucination-risk: medium (the loop *looks* like complete same-origin normalisation, and it is the shape security write-ups quote, so both an author and a reviewer read it as sufficient)

`security.open-redirect-candidate` clears a redirect when the handler strips leading slashes in a loop (`internal/rule/security_request_url_constraints.go`, search: `func bodyStripsProtocolRelativePrefix`). The loop proves the value cannot begin `//`. It proves nothing about `/\`, which never satisfies `strings.HasPrefix(target, "//")` and so passes through untouched.

That distinction does not survive the trip to a browser. `http.Redirect` forwards the value verbatim - its `path.Clean` step treats `\` as an ordinary path character, not a separator - and WHATWG URL parsing resolves `\` as `/` in the authority position. `/\evil.example` therefore navigates off-site, and the rule reported nothing.

The gap was invisible because the sibling proof already knew about it: `isSafeRelativePrefix` (search: `func isSafeRelativePrefix`) rejects a literal prefix whose second byte is `/` **or** `\`. Two proofs for the same property disagreed about which spellings count, and only one of them was tested - neither `security_request_url_constraints_test.go` nor `security_request_url_review_test.go` contained a single backslash case.

Resolution: the loop now clears a redirect only when a fold (`strings.ReplaceAll(v, "\\", "/")`, or `strings.Replace` with a negative count) precedes it (search: `func bodyFoldsBackslashBefore`). Order is load-bearing - a fold after the loop re-creates the prefix the loop removed.

The fix needed a second bound, and the corpus is what surfaced it. Requiring the fold unconditionally reported Caddy's file server (the same external-corpus `redirect` function), where the only request-controlled data is `?`+`RawQuery` appended *after* normalisation. A suffix cannot grow an authority at the front, so the fold is now required only when request data reaches the leading characters (search: `func requestControlsLeadingCharacters`) - the same prefix-versus-suffix distinction `assignmentPreservesPrefix` already drew.

Evidence:
- `internal/rule/security_request_url_constraints_test.go` (search: `slash-only stripping leaves a backslash authority`) pins the unfolded loop to a finding.
- `internal/rule/security_request_url_constraints_test.go` (search: `backslash fold after the loop is too late`) pins the ordering requirement.
- `internal/rule/security_request_url_constraints_test.go` (search: `bounded replace leaves a backslash behind`) pins that a counted `Replace` is not a fold.

How to avoid repeating: when one rule grows a second proof for a property it already decides elsewhere, diff the two against the same character set before shipping. Ask what the *sink* accepts, not what the guard inspects - a redirect target reaches a URL parser with its own equivalences, so `\`, percent-encoding, and case folding all belong in the comparison. A proof that admits fewer spellings than the sink is a false negative, not conservatism.

In the 0.7.0 Go repair, Chi's literal route matched a parsed path or route context. The redirect used `http.Request.RequestURI`, which retains the raw client request target and can include an authority. Require the guard to constrain the expression sent to the sink before clearing the finding. `internal/rule/security_request_source.go` (search: `"RequestURI": true`) classifies this field as request-controlled, and `internal/rule/security_request_url.go` (search: `func destinationHasConstraint`) owns the destination proof.

## Footgun: same-package context includes `_test.go` files that production builds never compile

**Status:** active | **Created:** 2026-12-09 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** which sibling files a rule may read when it judges production code
**Trigger phase:** ACT

`Context.ProjectUnits` holds every parsed `.go` file in the scanned file's directory, test files included (`internal/analysis/package_context.go`, search: `func projectContextFiles`). A rule that looks up a same-package declaration by filtering `ProjectUnits` on directory and package clause can find one that exists only in a `_test.go` file. `go build` never compiles that declaration, so the rule judges production code by code that does not ship.

In 0.7.0 review probes this cut both ways. A `const serviceURL = "http://…"` in `config_test.go` made `security.plaintext-transport-literal` report a production `http.Get(serviceURL)`, and a containment helper declared only in `helpers_test.go` kept `security.path-traversal-file-access` quiet. The rule tests missed both because every sibling fixture had a production file name.

How to avoid:
- Read same-package declarations through `samePackageSiblings` (`internal/rule/security_timing_compare.go`, search: `func samePackageSiblings`). It skips `_test.go` siblings when the scanned file is production code and keeps them for a test file.
- Give a new sibling-reading rule one fixture whose sibling is a `_test.go` file. `internal/rule/security_path_traversal_test.go` (search: `helper declared only in a test file reports`) and `internal/rule/security_plaintext_transport_test.go` (search: `constant in a test file stays quiet`) pin the two directions.

## Footgun: an assignment map misses callback parameters

**Status:** active | **Created:** 2026-12-13 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Check what a call refers to before looking up a package function by name.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** Check the identifier's binding even when the function body never assigns to it. A callback parameter has a binding as soon as it's declared. A function in a sibling file can be unresolved in the current file.

At `106551b`, a callback named `digest` inherited a package function's classification. Renaming just the parameter to `callback` took the finding count from one to zero. Both names now give zero. See `internal/rule/security_timing_compare.go` (search: `func (b *timingBody) digestCall`) and `internal/rule/security_timing_compare_test.go` (search: `callback shadows sibling helper`).

## Resolved Entries

## Footgun: URL parsing hid request destinations through two independent routes

**Status:** resolved | **Created:** 2026-07-11 | **Resolved:** 2026-07-11 | **Evidence:** OBSERVED

`url.Parse` validates syntax, not destination trust. It previously hid findings
when its `parse` name matched a sanitizer stem and when an assigned parse result
was treated as an arbitrary helper output that broke request taint. Removing only
the word-list entry would have left the stored-result false negative.

M02 makes known `net/url` parsing taint-transparent and uses exact destination
tokens plus explicit scheme-and-host or same-origin evidence. The first corpus
candidate then exposed the opposite precision edge in Caddy: a loop safely strips
every leading `//`. That row was classified `false-positive`, retained as rejected
evidence, and the final four-repository comparison returned to the unchanged
`0` request-URL and `1` open-redirect populations.

How to avoid repeating:
- Test both inline parsing and assigned parse results; syntax wrappers can affect
  taint separately from sanitizer-name policy.
- Pair every unsafe parse/prefix fixture with an affirmative host+scheme,
  trusted-base, committed-segment, or repeated-`//` normalization fixture.
- Run the M03 comparison before accepting a default security-rule change; unit
  fixtures did not contain Caddy's robust normalization loop.

## Footgun: `filepath.Clean` is suppressed by two independent mechanisms in the request-taint engine

**Status:** resolved | **Created:** 2026-06-04 | **Resolved:** 2026-06-05 | **Evidence:** OBSERVED

hallucination-risk: high (a PR review flagged "Clean is not containment" as if it were a one-line word-list edit; it is not)

`filepath.Clean` normalises a path but does **not** constrain it (`Clean("../../etc/passwd")` is unchanged), so unlike `filepath.Rel` / `IsLocal` / `Base` it is not genuine path-traversal containment. PR #4's review (Copilot) correctly flagged that the path-traversal rule treated `Clean` as evidence. Acting on it was bigger than it looked, because two separate code paths suppressed a Clean'd request value:

- **The sanitizer word list.** The former `pathSanitizerWords` list contained `"clean"`, so the inline check accepted `os.Open(filepath.Clean(r.FormValue("f")))`. The current rule checks containment in `internal/rule/security_path_traversal.go` (search: `func isPathContainmentAPI`).
- **Taint propagation.** `internal/rule/security_request_source.go` (search: `func (s *requestTaintScope) directRequestExpr`) propagated taint only through string builders, conversions, and `+`; an arbitrary call such as `filepath.Clean(x)` broke the chain. So the **variable-stored** form `c := filepath.Clean(r.FormValue("f")); os.Open(c)` was silent regardless of the word list, because `c` was never marked tainted.

Deleting `"clean"` from `pathSanitizerWords` alone would have made the inline form fire but left the var-stored form silent - an inconsistent half-fix where adding a local variable suppressed the finding. The fix made `path.Clean` / `filepath.Clean` taint-transparent in `directRequestExpr`, removed `"clean"` from containment/sanitizer word lists where Clean alone was not enough, and added regression tests for inline and stored Clean forms.

Evidence for the resolved boundary:
- `internal/rule/security_path_traversal_test.go` (search: `clean alone still flags`) pins the var-stored Clean form to a finding.
- `internal/rule/security_path_traversal_test.go` (search: `clean plus containment helper`) keeps Clean plus a real containment helper quiet.
- `internal/rule/security_request_url_test.go` (search: `cleaned request url is still request controlled`) pins that Clean does not erase taint for SSRF-style URL sinks.

How to avoid repeating:
- When changing request-sanitizer evidence, check both `internal/rule/security_request_source.go` (search: `func (s *requestTaintScope) directRequestExpr`) and the rule-specific sanitizer word list. Any taint-transparent wrapper added to `directRequestExpr` can affect SSRF, open redirect, and path traversal, so add focused tests in each impacted rule file and run the dogfood scan.
