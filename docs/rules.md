# Rule Catalog

`gruff-go` ships **82 rules** across **10 pillars**. **62 rules are enabled by default** and 20 rules are opt-in. Projects can disable default rules via `selection.excludeRules` or `rules.<id>.enabled: false`, and can enable opt-in rules with `rules.<id>.enabled: true`.

Opt-in rules: `complexity.cyclomatic`, `dead-code.unused-private-const`, `dead-code.unused-private-type`, `dead-code.unused-private-var`, `maintainability.exit-before-deferred-cleanup`, `modernisation.ioutil-deprecated`, `naming.acronym-case`, `naming.get-prefix`, `naming.package-stutter`, `naming.package-underscore`, `naming.receiver-consistency`, `sensitive-data.aws-access-key`, `sensitive-data.connection-string`, `sensitive-data.gcp-service-account`, `sensitive-data.github-token`, `sensitive-data.google-api-key`, `sensitive-data.phi-pattern`, `sensitive-data.pii-pattern`, `test-quality.static-analysis-redundant-test`, `test-quality.unread-case-field`.

Print the live registry any time with `gruff-go list-rules` (text) or `gruff-go list-rules --format json` (full metadata including thresholds, severities, capability labels, and any documented `falsePositiveShapes`). The listing is always the built-in release defaults; a project `.gruff-go.yaml` is validated but its overrides are not shown.

The first summary sentence, the `Opt-in rules:` line, catalog rows, `### <rule-id>` headings, and exact `Pillar`, `Default severity`, `Default-enabled`, `Threshold`, `Confidence`, `Capability`, and `Tags` bullets form a narrow structured authoring contract. Tests compare those markers with the built-in no-config registry, including counts and the exact opt-in set. Keep both the catalog row and per-rule bullets in the same change as intentional registry metadata updates. Each rule section must also reproduce every `falsePositiveShapes` description and mitigation exactly. Other explanatory prose, examples and options remain free-form.

## Rule reference

Generated Go files are skipped by default when their leading comments contain both `generated` and `DO NOT EDIT`, case-insensitive. `--include-ignored` opts those files back into scanning, and rule-level generated-file guards respect that run setting.

`docs.comment-rubric` inspects every file unless its `includePaths` option narrows the set, and `excludePaths` removes paths from that set. Each of its checks is opt-in (`requirePackageSummary`, `requireFunctionComments`, `requireNamedTypeComments`, `requireStructComments`, `requireInterfaceComments`, `requireConstComments`, `requireVarComments`, all `false` by default), so its default-on status reports nothing until you turn one on.

`docs.config-field-comment` is path-scoped: it enforces doc comments on exported struct fields only for files listed in its `includePaths` option. Without configured paths it inspects nothing, so its default-on status is a no-op until you opt selected configuration schema files in.

| Rule ID | Pillar | Severity | Capability | Default threshold | Description |
|---------|--------|----------|------------|-------------------|-------------|
| [`complexity.cognitive`](#complexitycognitive) | complexity | warning | parser | `maxComplexity: 25` | Functions whose nested control flow and boolean decisions exceed the threshold. |
| [`complexity.cyclomatic`](#complexitycyclomatic) | complexity | warning | parser | `maxComplexity: 20` | Opt-in: functions whose branch count exceeds the threshold. |
| [`complexity.nesting-depth`](#complexitynesting-depth) | complexity | warning | parser | `maxDepth: 5` | Functions whose nesting depth exceeds the threshold. |
| [`dead-code.empty-block`](#dead-codeempty-block) | dead-code | advisory | parser | - | Empty control-flow blocks that usually indicate unfinished code. |
| [`dead-code.unreachable-code`](#dead-codeunreachable-code) | dead-code | advisory | parser | - | Statements after terminal control flow in the same block. |
| [`dead-code.unused-private-const`](#dead-codeunused-private-const) | dead-code | advisory | parser | - | Opt-in candidate for package-private constants that are not referenced in their parsed package. |
| [`dead-code.unused-private-function`](#dead-codeunused-private-function) | dead-code | advisory | parser | - | Package-private top-level functions that are not referenced in their parsed package. |
| [`dead-code.unused-private-type`](#dead-codeunused-private-type) | dead-code | advisory | parser | - | Opt-in candidate for package-private named types that are not referenced in their parsed package. |
| [`dead-code.unused-private-var`](#dead-codeunused-private-var) | dead-code | advisory | parser | - | Opt-in candidate for package-private variables that are not referenced in their parsed package. |
| [`dependency.go-mod-remote-replace`](#dependencygo-mod-remote-replace) | security | advisory | parser | - | go.mod replace directives that redirect a module to a different remote module. |
| [`docs.comment-rubric`](#docscomment-rubric) | documentation | advisory | parser | `minPackageCommentLines: 1` | Path-scoped maintainer comments for package summaries and declarations. |
| [`docs.config-field-comment`](#docsconfig-field-comment) | documentation | advisory | parser | - | Doc comments on exported struct fields, optionally scoped with `includePaths`. |
| [`docs.exported-symbol-comment`](#docsexported-symbol-comment) | documentation | advisory | parser | - | Missing doc comments on exported declarations and methods of exported interfaces. |
| [`docs.missing-param-doc`](#docsmissing-param-doc) | documentation | advisory | parser | - | Documented callables whose doc comment does not name each parameter. |
| [`docs.missing-return-doc`](#docsmissing-return-doc) | documentation | advisory | parser | - | Documented callables whose comment leaves their return or error case unexplained. |
| [`docs.package-comment`](#docspackage-comment) | documentation | advisory | parser | - | Packages with no package-level comment in any file. |
| [`docs.suppression-without-rationale`](#docssuppression-without-rationale) | documentation | advisory | parser | - | `nolint` and `nosec` suppression comments that do not explain why the suppression is intentional. |
| [`docs.unexported-function-comment`](#docsunexported-function-comment) | documentation | advisory | parser | - | Unexported functions and methods without a doc comment. |
| [`maintainability.context-todo-production`](#maintainabilitycontext-todo-production) | maintainability | advisory | parser | - | `context.TODO()` calls in production files. |
| [`maintainability.exit-before-deferred-cleanup`](#maintainabilityexit-before-deferred-cleanup) | maintainability | warning | parser | - | A command exits on failure before removing its temporary file. |
| [`maintainability.ignored-error`](#maintainabilityignored-error) | maintainability | advisory | parser | - | Error-looking values assigned directly to the blank identifier. |
| [`maintainability.log-fatal-library`](#maintainabilitylog-fatal-library) | maintainability | advisory | parser | - | `log.Fatal*` and `os.Exit` calls outside command entrypoints and tests. |
| [`maintainability.loop-variable-address`](#maintainabilityloop-variable-address) | maintainability | advisory | parser | - | Storing, sending, or appending the address of a range variable copy. |
| [`modernisation.ioutil-deprecated`](#modernisationioutil-deprecated) | modernisation | advisory | parser | - | Deprecated `io/ioutil` APIs with direct `io` or `os` replacements. |
| [`naming.acronym-case`](#namingacronym-case) | naming | advisory | parser | - | Identifiers that spell Go initialisms with mixed casing. |
| [`naming.contextual-generic`](#namingcontextual-generic) | naming | advisory | parser | `minBodyLines: 15`, `minFunctionLines: 50` | Generic names used only when the surrounding loop or function is large enough that context is weak. |
| [`naming.get-prefix`](#namingget-prefix) | modernisation | advisory | parser | - | Accessor-style receiver methods with a discouraged `Get` prefix. |
| [`naming.identifier-quality`](#namingidentifier-quality) | naming | advisory | parser | - | Local identifiers matching a placeholder name list. |
| [`naming.misspelling`](#namingmisspelling) | naming | advisory | parser | - | Identifiers, doc comments, and struct tags containing common programming misspellings. |
| [`naming.package-stutter`](#namingpackage-stutter) | naming | advisory | parser | - | Exported identifiers whose lowercase form starts with their own package name (`config.ConfigOptions`). |
| [`naming.package-underscore`](#namingpackage-underscore) | naming | advisory | parser | - | Package names containing underscores. |
| [`naming.receiver-consistency`](#namingreceiver-consistency) | naming | advisory | parser | - | Methods on the same type with inconsistent receiver names or pointer/value forms. |
| [`security.archive-path-traversal`](#securityarchive-path-traversal) | security | advisory | parser | - | Archive entry paths joined into extraction destinations without containment evidence. |
| [`security.github-actions-broad-permissions`](#securitygithub-actions-broad-permissions) | security | warning | parser | - | Workflows granting blanket write access (permissions: write-all or bare write). |
| [`security.github-actions-pull-request-target`](#securitygithub-actions-pull-request-target) | security | advisory | parser | - | pull_request_target jobs that check out the pull request's code and then run it. |
| [`security.github-actions-remote-shell`](#securitygithub-actions-remote-shell) | security | warning | parser | - | Workflow run steps piping a remote download into a shell. |
| [`security.github-actions-secrets-in-pr`](#securitygithub-actions-secrets-in-pr) | security | advisory | parser | - | pull_request_target workflows referencing a named secret other than GITHUB_TOKEN. |
| [`security.github-actions-unpinned-action`](#securitygithub-actions-unpinned-action) | security | warning | parser | - | Third-party actions pinned to a mutable branch ref instead of a tag or SHA. |
| [`security.http-client-no-timeout`](#securityhttp-client-no-timeout) | security | advisory | parser | - | `http.Client` literals in production files without `Timeout`. |
| [`security.http-server-no-timeout`](#securityhttp-server-no-timeout) | security | advisory | parser | - | Production `http.Server` literals and `ListenAndServe` helpers without explicit timeout controls. |
| [`security.jwt-verify-bypass`](#securityjwt-verify-bypass) | security | advisory | parser | - | JWT parsing with signature verification off, or unverified claims used beyond logging or direct returns. |
| [`security.open-redirect-candidate`](#securityopen-redirect-candidate) | security | advisory | parser | - | Request-derived values used as a redirect target without validation. |
| [`security.path-traversal-file-access`](#securitypath-traversal-file-access) | security | advisory | parser | - | Request-derived paths reaching filesystem sinks without containment evidence. |
| [`security.permissive-file-mode`](#securitypermissive-file-mode) | security | advisory | parser | - | File and directory calls using world-writable or overly permissive literal modes. |
| [`security.plaintext-transport-literal`](#securityplaintext-transport-literal) | security | advisory | parser | - | `http://` URLs naming a remote host passed to a `net/http` client. |
| [`security.request-body-without-limit`](#securityrequest-body-without-limit) | security | advisory | parser | - | Full reads of `http.Request.Body` without local size-limit evidence. |
| [`security.request-controlled-url`](#securityrequest-controlled-url) | security | advisory | parser | - | Request-derived values used as an outbound HTTP request URL without allowlist/validation (SSRF). |
| [`security.shell-command`](#securityshell-command) | security | warning | parser | - | `exec.Command` invocations that route through a shell interpreter. |
| [`security.template-injection-xss`](#securitytemplate-injection-xss) | security | advisory | parser | - | Request-derived values reaching an HTML response without escaping (text/template, unsafe `template.HTML`, raw writes). |
| [`security.timing-safe-comparison`](#securitytiming-safe-comparison) | security | advisory | parser | - | An HMAC, or a hash beside a secret-looking name, compared with `==`, `!=` or `bytes.Equal`. |
| [`security.tls-insecure-config`](#securitytls-insecure-config) | security | warning | parser | - | `tls.Config` literals that disable verification or allow obsolete TLS versions. |
| [`security.unsafe-deserialization`](#securityunsafe-deserialization) | security | advisory | parser | - | Decoding request-controlled input via `encoding/gob` or `gopkg.in/yaml`. |
| [`security.weak-crypto`](#securityweak-crypto) | security | advisory | parser | - | MD5/SHA1 in security contexts, DES/RC4 construction, or RSA keys below 2048 bits. |
| [`security.xxe-candidate`](#securityxxe-candidate) | security | advisory | parser | - | `xml.Decoder` configured with a custom entity map (possible XXE); stdlib XML is safe by default. |
| [`sensitive-data.anthropic-api-key`](#sensitive-dataanthropic-api-key) | sensitive-data | warning | parser | - | Anthropic API key literals (`sk-ant-…`). |
| [`sensitive-data.aws-access-key`](#sensitive-dataaws-access-key) | sensitive-data | warning | parser | - | AWS access key id (`AKIA…` / `ASIA…`) literals. |
| [`sensitive-data.connection-string`](#sensitive-dataconnection-string) | sensitive-data | warning | parser | - | Database/queue URLs with embedded passwords. |
| [`sensitive-data.gcp-service-account`](#sensitive-datagcp-service-account) | sensitive-data | warning | parser | - | Files containing both `"type": "service_account"` and a PEM private-key header (GCP service-account JSON keys). |
| [`sensitive-data.github-token`](#sensitive-datagithub-token) | sensitive-data | warning | parser | - | GitHub PAT / OAuth / user / server / refresh tokens (`gh[pousr]_…`). |
| [`sensitive-data.gitlab-token`](#sensitive-datagitlab-token) | sensitive-data | warning | parser | - | GitLab personal, trigger, runner, and application token literals. |
| [`sensitive-data.google-api-key`](#sensitive-datagoogle-api-key) | sensitive-data | warning | parser | - | Google API key literals (`AIza…`). |
| [`sensitive-data.jwt-token`](#sensitive-datajwt-token) | sensitive-data | warning | parser | - | JWT-shaped literals (`eyJ…`). |
| [`sensitive-data.npm-token`](#sensitive-datanpm-token) | sensitive-data | warning | parser | - | npm access token literals (`npm_…` / `npm_pat_…`). |
| [`sensitive-data.phi-pattern`](#sensitive-dataphi-pattern) | sensitive-data | warning | parser | - | Opt-in. US SSN, Medicare MBI, and labelled MRN identifiers. |
| [`sensitive-data.pii-pattern`](#sensitive-datapii-pattern) | sensitive-data | warning | parser | - | Opt-in. Email, phone, and Luhn-valid payment-card numbers. |
| [`sensitive-data.private-key`](#sensitive-dataprivate-key) | sensitive-data | warning | parser | - | PEM-encoded private keys embedded in source. |
| [`sensitive-data.secret-pattern`](#sensitive-datasecret-pattern) | sensitive-data | warning | parser | - | High-risk secret-like key/value assignments. |
| [`sensitive-data.slack-token`](#sensitive-dataslack-token) | sensitive-data | warning | parser | - | Slack bot / user / app / refresh tokens (`xox[bpar]-…`). |
| [`sensitive-data.stripe-key`](#sensitive-datastripe-key) | sensitive-data | warning | parser | - | Stripe live secret / publishable / restricted keys (`(sk\|pk\|rk)_live_…`). |
| [`size.file-length`](#sizefile-length) | size | error | parser | `maxLines: 1000` | Files exceeding the substantive line-count threshold. |
| [`size.function-length`](#sizefunction-length) | size | warning | parser | `maxLines: 80` | Functions exceeding the code-line threshold. |
| [`size.parameter-count`](#sizeparameter-count) | size | advisory | parser | `maxParameters: 8` | Functions whose parameter list exceeds the threshold. |
| [`test-quality.duplicate-test-body`](#test-qualityduplicate-test-body) | test-quality | advisory | parser | - | Groups of four or more tests with matching bodies after literal normalization. |
| [`test-quality.empty-test`](#test-qualityempty-test) | test-quality | advisory | parser | - | Empty runnable tests, including a sole `testing.T.Parallel()` call. |
| [`test-quality.fatal-in-goroutine`](#test-qualityfatal-in-goroutine) | test-quality | advisory | parser | - | `t.Fatal`, `t.Fatalf`, and `t.FailNow` calls inside goroutines. |
| [`test-quality.helper-missing-t-helper`](#test-qualityhelper-missing-t-helper) | test-quality | advisory | parser | - | Failing test helpers that never call `t.Helper()`. |
| [`test-quality.parallel-range-capture`](#test-qualityparallel-range-capture) | test-quality | advisory | parser | - | Parallel subtests in pre-Go 1.22 modules that capture range variables without an explicit shadow copy. |
| [`test-quality.self-comparison`](#test-qualityself-comparison) | test-quality | warning | parser | - | Testify compares the same string or integer binding with itself. |
| [`test-quality.sleep-in-test`](#test-qualitysleep-in-test) | test-quality | advisory | parser | - | `time.Sleep` calls that wait a written-out time for work the test started. |
| [`test-quality.static-analysis-redundant-test`](#test-qualitystatic-analysis-redundant-test) | test-quality | advisory | parser | - | Opt-in candidate for test assertions that restate parser-visible code-shape facts. |
| [`test-quality.tempdir-misuse`](#test-qualitytempdir-misuse) | test-quality | advisory | parser | - | `os.MkdirTemp("", …)` and `ioutil.TempDir("", …)` in tests where `t.TempDir()` is available. |
| [`test-quality.unread-case-field`](#test-qualityunread-case-field) | test-quality | warning | parser | - | Opt-in check for varying test case fields that the test never reads. |

Default size thresholds are production-oriented and stay unchanged for `_test.go` files. When a size rule defaults to `warning` or `error` (`size.function-length`, `size.file-length`), findings in `_test.go` files keep the same threshold, message, metadata, fingerprint identity, and catalogue confidence, but soften severity to `advisory` so table-driven and integration-test bulk does not carry production exit-code weight. Advisory defaults such as `size.parameter-count` are already advisory, and explicit severity overrides in config apply to test files as configured.

**Two bands for size and complexity.** Every `size.*` and `complexity.*` finding reports in one of two bands (FAMILY-CONTRACT.md section 12, "Size and complexity findings in two bands"). Under 1.5x its limit, the finding reports as an advisory notice regardless of configured severity, carries `limitBand: lower` in its metadata, and asks you not to grow the unit further. At 1.5x the limit or above, it keeps its severity (including the `_test.go` softening above), carries `limitBand: upper`, and asks you to split the unit or simplify its execution path. The boundary does not round: a 119-line function against an 80-line limit is in the lower band, while 120 lines enters the upper band. Messages and fingerprints stay identical across both bands so baseline entries keep matching when a unit crosses the boundary. `--fail-on warning` and `--fail-on error` do not fail on lower-band notices; the default `analyse` gate (`advisory`) still does.

**Function literals assigned to package-level vars.** `size.function-length`, `size.parameter-count`, `complexity.cognitive`, `complexity.cyclomatic`, and `complexity.nesting-depth` measure package-level function-literal vars (`var Mix = func(seed int) int { ... }`) under the var's name. `docs.missing-param-doc` and `docs.missing-return-doc` also inspect documented package-level function-literal vars, while `docs.exported-symbol-comment` checks exported vars as variable declarations.

## Severity tiers

Every rule has a default severity; configs can override per rule. ADR-009 collapsed the internal scale to three buckets that match the cross-port canonical model used by gruff-rs / gruff-ts / gruff-py / gruff-php:

| Severity | Default penalty weight | HTML colour | Use it for |
|----------|------------------------|-------------|------------|
| `error` | 12 | red | Almost certainly broken; block merges. |
| `warning` | 4 | amber | Worth fixing in the next clean-up pass. |
| `advisory` | 1 | muted | Informational; trend over time. |

The `--fail-on` flag sets the threshold at which findings flip the exit code from `0` to `1`. Its binary default is per command - `advisory` for `analyse`, `none` for `summary`, `report` and `dashboard`; see [`configuration.md`](configuration.md#failon). The previous five-bucket vocabulary (`critical`, `high`, `medium`, `low`, `info`) and its aliases (`notice`, `warn`) are no longer accepted by config or CLI parsing - see [CHANGELOG `v0.2.0`](../CHANGELOG.md#v020---2026-05-28) for the mapping.

## Per-rule reference

### `complexity.cognitive`

- **Pillar:** complexity
- **Default severity:** warning
- **Default-enabled:** yes
- **Threshold:** `maxComplexity` (default `25`)
- **Confidence:** low
- **Capability:** parser
- **Tags:** `metric`

Flags Go functions whose parser-only cognitive complexity exceeds the configured threshold. The metric adds one point for each `if`, loop, `switch`, type switch, and `select`, adds the current nesting level for nested control flow, and adds one point for each `&&` / `||` operator inside conditions. Function literals reset the count. Two shapes are softened because they were the commonest findings not worth acting on: the cases of a `switch`, type switch or `select` stay at the statement's own nesting level, and an early-exit guard (an `if` with no `else` whose body is one `return`, `continue`, `break` or `panic`) adds one point with no nesting penalty. `_test.go` files are not measured.

This is intentionally separate from `complexity.cyclomatic`: cyclomatic counts independent branch paths, while cognitive complexity emphasizes nesting and review difficulty.

**Remediation.** In the upper band: simplify the execution path - return early, merge branches that lead to the same result, and drop flags that steer later branches; moving branches into helpers leaves the path as hard to follow. In the lower band: do not add to this function; put new code in a new function.

**Known precision limit.** Loops and independent `if` checks can push a function over the score limit even when the steps are easy to follow. Early `return` and `continue` guards still add to the score. Keep each guard beside the work it protects and keep related lifecycle steps together so their order is visible.

**Known precision limit.** Guards and loops inside a `switch` or type switch add to the function's score even when each case is easy to follow on its own. Keep each case's checks and actions together when readers can verify them directly at the dispatch.

### `complexity.cyclomatic`

- **Pillar:** complexity
- **Default severity:** warning
- **Default-enabled:** no
- **Threshold:** `maxComplexity` (default `20`)
- **Confidence:** high
- **Capability:** parser

Opt-in after precision calibration: measured on the 0.6.0 corpus after its repair, its findings at one and a half times the limit were worth acting on 23 times in 40, under the 0.60 floor, so it is off by default rather than deleted. `complexity.cognitive` stays on and covers the same functions. Enable it with `rules.complexity.cyclomatic.enabled: true`.

Flags Go functions whose branch count exceeds the configured cyclomatic complexity threshold. The metric counts `if`, `for`, `range`, each `switch`, type switch and `select` once however many cases it has, and `&&` / `||` short-circuit operators. A flat dispatch over many cases is one decision, as gruff-rs counts one per `match`. `_test.go` files are not measured.

Each finding's metadata carries the measured `complexity` and the active `threshold`. The score object's `complexityDistribution` is finding-only: it bins over-threshold `complexity.cyclomatic` findings, not every parsed function. All-zero bins mean no over-threshold complexity findings were reported.

**Remediation.** In the upper band: simplify the execution path - return early, merge branches that lead to the same result, and drop flags that steer later branches; moving branches into helpers leaves the path as hard to follow. In the lower band: do not add to this function; put new code in a new function.

### `complexity.nesting-depth`

- **Pillar:** complexity
- **Default severity:** warning
- **Default-enabled:** yes
- **Threshold:** `maxDepth` (default `5`)
- **Confidence:** high
- **Capability:** parser

Flags functions whose maximum control-flow nesting depth exceeds the threshold. Function literals reset the depth counter so callbacks aren't double-counted as part of their enclosing function.

**Remediation.** In the upper band: simplify the execution path - return early, merge branches that lead to the same result, and drop flags that steer later branches; moving branches into helpers leaves the path as hard to follow. In the lower band: do not add to this function; put new code in a new function.

### `dead-code.empty-block`

- **Pillar:** dead-code
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser

Flags empty control-flow blocks (`if {}`, `for {}`, `switch {}`, etc.) that usually indicate unfinished or accidentally orphaned code.

**Remediation.** Remove the empty block or add the intended implementation.

**Known precision limit.** An intentionally empty if or else branch with no explanatory comment, such as a placeholder guard or ignored case, can look unfinished to the syntax-only check. Add a short comment explaining why the branch is empty, simplify the condition, or disable the rule for the reviewed path. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `dead-code.unreachable-code`

- **Pillar:** dead-code
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `control-flow`

Flags statements that follow `return`, `panic`, `break`, `continue`, or `goto` in the same lexical block. It also treats an `if`/`else`, `switch`, type switch, or `select` as terminal when every syntactic branch exits. Switch and type-switch checks require a `default` case and skip `fallthrough` shapes so reachable-after-branch code is not mislabelled. Labels reset the same-block check because a `goto` may target the label. One finding covers all statements after the same exit.

**Remediation.** Remove the unreachable statement or move it before the terminating control-flow statement.

### `dead-code.unused-private-const`

- **Pillar:** dead-code
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `candidate`, `cross-file`, `dead-code`

Opt-in candidate for package-private top-level constants whose names are not referenced anywhere else in the same parsed package. Files the scan leaves out, such as generated files, still count as references. Test files, generated files, vendor paths, reflection-heavy packages, iota groups, and multi-name const specs are excluded to keep parser-only evidence precision-first.

**Remediation.** Delete the constant if nothing uses it. If it is used from a file behind a build tag, or kept on purpose as part of a constant group, keep it and accept this finding in the baseline.

**When to keep it off.** The rule is opt-in because grouped constants and build tags make parser-only certainty too weak; leave it off for a package where they decide whether a constant is used.

**Known precision limit.** A package-private constant referenced through reflection, build-tagged files, or indirect registration can appear unreferenced to the parser-only package index. Keep a parser-visible reference, remove the declaration, or leave this opt-in rule disabled for that package. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `dead-code.unused-private-function`

- **Pillar:** dead-code
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `cross-file`, `dead-code`

Flags package-private top-level functions whose names are not referenced anywhere else in the same package. Files the scan leaves out, such as generated files, assembly and linked files of the project, still count as references. A function that `//export`, `//go:wasmexport` or `//go:linkname` hands to other code is not reported. Methods, `init`, `main`, external `_test` packages, and packages that import `reflect` are excluded so reflection-heavy or entrypoint-driven code does not produce parser-only false positives.

**Remediation.** Remove the unused helper, make the missing call explicit, or rename/export it only when another package is expected to call it.

**Known precision limit.** A package-private function reached through reflection, build-tagged files, or indirect registration can appear unreferenced to the parser-only package index. Keep a parser-visible reference, remove the function, or disable the rule for the reviewed package. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `dead-code.unused-private-type`

- **Pillar:** dead-code
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `candidate`, `cross-file`, `dead-code`

Opt-in candidate for package-private top-level types whose names are not referenced anywhere else in the same parsed package. Files the scan leaves out, such as generated files, still count as references. Test files, generated files, vendor paths, and reflection-heavy packages are excluded, and name collisions elsewhere in the package suppress the finding because the rule does not resolve bindings.

**Remediation.** Delete the type if nothing uses it. If it is referenced only from generated code, through reflection, or from a file behind a build tag, keep it and accept this finding in the baseline.

**When to keep it off.** The rule is opt-in because parser-only evidence cannot see generated, reflective or build-tagged references; enable it for a package only once those are not part of its contract.

**Known precision limit.** A package-private type referenced through reflection, build-tagged files, or indirect registration can appear unreferenced to the parser-only package index. Keep a parser-visible reference, remove the type, or leave this opt-in rule disabled for that package. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `dead-code.unused-private-var`

- **Pillar:** dead-code
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `candidate`, `cross-file`, `dead-code`

Opt-in candidate for package-private top-level variables whose names are not referenced anywhere else in the same parsed package. Files the scan leaves out, such as generated files, still count as references. Test files, generated files, vendor paths, reflection-heavy packages, blank identifiers, and common registration tables are excluded to avoid noisy parser-only false positives.

**Remediation.** Delete the variable if nothing reads it. If it is used only through indirect registration, reflection, or a file behind a build tag, keep it and accept this finding in the baseline.

**When to keep it off.** The rule is opt-in because parser-only evidence cannot prove a variable is not used through indirect registration or a build-tagged file; leave it off for a package where either is part of the contract.

**Known precision limit.** A package-private variable referenced through reflection, build-tagged files, or indirect registration can appear unreferenced to the parser-only package index. Keep a parser-visible reference, remove the variable, or leave this opt-in rule disabled for that package. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `dependency.go-mod-remote-replace`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `dependency`, `security`, `supply-chain`

Flags `go.mod` replace directives whose replacement target is a different remote module path or version. Remote replacements silently swap a dependency's source and warrant a supply-chain review. Scanned as text; no `go list` or proxy queries.

Each finding's metadata carries the replacement target.

**Remediation.** Confirm the replacement module and version are trusted and intentional, and prefer pinning the original module to a vetted release where possible.

### `docs.comment-rubric`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Threshold:** `minPackageCommentLines` (default `1`)
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `comments`, `documentation`, `rubric`

Flags files that opt into a stricter maintainer-comment rubric. The rule can require a package summary with enough non-empty lines, plus directly attached comments for functions, named type declarations, package-scope constants, and package-scope variables. Local `const` and `var` declarations are not enforced.

Use `includePaths` to keep the rule scoped to files where the project wants the stricter standard. `excludePaths` removes fixture or generated paths from that scoped set. `ignoreTests: true` skips `_test.go` files entirely.

**Default package summary threshold.** `minPackageCommentLines` defaults to `1`: a single-line `// Package foo …` summary passes when `requirePackageSummary: true` and no threshold is configured. Projects that want the stricter two-line floor opt in via `threshold: 2`.

**Test-file scoping.** On `*_test.go` files the rule does not enforce `requireConstComments` or `requireVarComments`, even when `ignoreTests` is false. Test-scope const and var declarations rarely earn the required comment. Function, named-type, and package-summary checks continue to fire on test files unless `ignoreTests: true`.

**Quality floor (`minWordsBeyondSymbol`).** When this option is positive, every required comment must add at least N unique tokens that are NOT part of the symbol's own identifier tokens. Both inputs are tokenised via the same camel-case-aware splitter the acronym-case rule uses, then lowercased and de-duplicated. The check runs after the existing "comment normalises differently from the symbol" gate; both must pass. At `0` (the default) this check is off. Use this option to reject "name + filler" boilerplate like `// Definition is.` on a `Definition()` method while still accepting substantive docs on short-named symbols.

```yaml
rules:
  docs.comment-rubric:
    enabled: true
    threshold: 2
    severity: advisory
    options:
      includePaths:
        - internal/analysis/report.go
      minWordsBeyondSymbol: 3
      requirePackageSummary: true
      requireFunctionComments: true
      requireNamedTypeComments: true
      requireConstComments: true
      requireVarComments: true
```

**Remediation.** Add maintainer-oriented package summaries and directly attached comments for the selected declaration kinds. When `minWordsBeyondSymbol` is set, replace name-restatement summaries with substantive context.

**Known precision limit.** A concise but substantive comment can miss the configured line or token threshold. Tune threshold or minWordsBeyondSymbol for the selected paths, or remove the path from this rule's scope. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `docs.config-field-comment`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `comments`, `documentation`, `struct-fields`

Flags exported fields on struct types declared inside configured `includePaths` that have no useful doc comment. The "useful comment" check is shared with `docs.comment-rubric`: the comment must exist (at least one non-empty line) and must normalise differently from the field name itself. Embedded fields (no `Names` on the `*ast.Field`) and unexported fields are out of scope and never produce findings.

The rule is default-enabled and intended for user-facing configuration schema types where every knob deserves documentation. When `includePaths` is unset the rule is a no-op; add the config/schema files you want enforced.

```yaml
rules:
  docs.config-field-comment:
    enabled: true
    severity: advisory
    options:
      includePaths:
        - internal/config/config.go
        - internal/analysis/report.go
```

**Remediation.** Add a doc comment to every exported field of structs declared in the configured `includePaths`.

**Known precision limit.** An obvious configuration field, or one documented by its containing schema, can lack a field-local comment in an included path. Add a field comment, narrow includePaths to the schema that requires them, or disable the rule for the reviewed path. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `docs.exported-symbol-comment`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser

Flags missing doc comments on exported functions, methods on exported receiver types, types, variables, and constants. It also checks each method declared directly in an exported interface, including methods with unexported names. Embedded interfaces are checked at their own declaration if eligible. A comment such as `// Add ...` only repeats the function name. A generator marker such as `// +kubebuilder:object:root=true` needs a separate line of prose to document a type or callable.

For a function or method, the message also lists what the new comment should cover, built from the signature: each parameter by name, skipping blank and unnamed parameters and context, HTTP request and response, and testing handles; the returned value or values, only when a non-error result exists; and when an error is returned, only when a result has the type `error`. A function or method with none of these keeps the bare message.

Set `ignoreInternalPackages: false` when internal package exports should follow the same documentation bar as public API packages.

**Remediation.** Start with the symbol name and purpose. For a callable, explain what each input controls, what it returns and when it can fail. If it returns no value, say so and describe the effect.

**Known precision limit.** A generated or externally constrained exported declaration outside the built-in generated, internal, and test exclusions can lack a local doc comment. Add the Go doc comment, mark generated source canonically, or disable the rule for the reviewed path. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `docs.missing-param-doc`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser

Checks parameter descriptions on documented functions, receiver methods, methods declared in exported interfaces, and package-level variables holding a function literal.

The rule reads the doc comment as plain prose: a parameter counts as named when its full name appears as a word in any letter case, or when every meaningful camelCase or snake_case token appears in singular or simple plural form (ignoring trailing `Val`, `Str`, `List`, `Slice`, or `Map` suffixes when preceded by a stem). A conventional short name also matches its full word, so “the target directory” names `dir` and “the request” names `req`. No tag format is required. The parameter check starts once a callable has useful prose. For a function or method with a missing or placeholder comment, the applicable exported or unexported comment rule gives one finding with the signature details to document. A package-level var holding a function literal is read through the var's own doc comment, and closures inside function bodies are out of scope. Blank and unnamed parameters are skipped, and so are parameters whose type expression is `context.Context`, `*http.Request`, `http.ResponseWriter`, or a `testing` handle (`*testing.T`, `*testing.B`, `*testing.F`, `*testing.M`, `testing.TB`, `*testing.PB`). One finding per callable names every missing parameter.

**Remediation.** Name each listed parameter in plain prose. Explain what it controls and when a limit, nil or an empty input changes the result.

**Known precision limit.** A doc comment can describe a parameter by its role instead of its name, or leave a self-explanatory parameter unmentioned, so the parameter name never appears as a word. Keep the useful explanation and add the parameter name beside the role it describes. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

#### Explain a returned slice

Cobra’s `AppendActiveHelp` adds a marked help line to the completions. Callers need the returned slice. Keep the display order in the comment when adding the two parameter names.

```go
// AppendActiveHelp appends activeHelpStr as a marked help line to compArray.
// It returns the updated completion slice. The shell displays successive
// help lines in the order they were added.
```

### `docs.missing-return-doc`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser

Checks return and error descriptions on documented functions, receiver methods, methods declared in exported interfaces, and package-level function variables. For a signature without results, prose such as “Returns no value” satisfies the rule.

Explain the result in plain prose. A summary such as “Creates a router” or “Converts a row into an API payload” identifies the result.
“Converts a price by a multiplier” describes the calculation alone. Add a sentence such as “It returns the charged total in cents.”

A summary can also hand the value back in other words, as long as it names the value:

- “Constructs a new sink” and “picks the sink with room left” explain a `*Sink`, and “computes a stable ID” explains the string from `generateKeyID`.
- “Tests whether the key is set” and “is true when the key is set” explain a `bool`. “Detects a loop” does not say what true means.
- “Counts the open streams” explains a number.
- “Constructs a function that accepts known users” explains a returned function, and so does “is a middleware that logs requests”. “Acquires the lock” says nothing about a returned unlock function.
- “VDFSeed is the seed for the delay service” and “Fields of the User” explain what comes back. “VersionInfo is the resolver for the field” and “NewSink is the constructor for Sink” give only a role.
- “Looks up the user stored under a key” explains `(*User, bool)`: of several results with different types, the first is the one to name.

For a group such as `(low, high int)`, name both results or describe the list, for example “Returns the smallest and largest readings.”
A plural or a count after the return word also covers the group, as in “Returns the bounds of the sample” or “Returns both readings.”
You can also describe the values in separate sentences. Mentioning only `low` leaves the second value unexplained.
An alternative such as “or an error” describes the failure case and does not count as another value.

Explain errors separately. “Returns an error when the file is missing” describes the error alone, while “returns the error message” describes a value.
Naming the error result, using a failure word such as `fails`, or returning a Go error by name also counts, as in “returns `ErrCacheMiss` when the key is absent”. The rule reports at most one finding per callable.

For a direct lookup, explain how callers can tell a miss from a failed request. For example, “Returns the milestone by title, nil on a miss, or an error if the API request fails.”
Gruff checks for this distinction when the function returns a matching row, propagates the fetch error and returns `nil, nil` after searching all rows. It skips the extra check for delegated lookups and ambiguous exits. “Without error” alone leaves the failure case unexplained.

**Remediation.** Explain what each result means, including any special meaning of nil. If the call can fail, say when it returns an error. If it returns no value, say so and describe what it does.

**Known precision limit.** A doc comment can explain the result with a verb the rule does not know, or in a language other than English, so the prose is not recognised as describing it. Keep the accurate summary. Spell out what the call returns and when it can fail. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `docs.package-comment`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser

Flags Go packages that lack a package-level description. A directive such as `//nolint:revive` or a generator marker alone leaves the package undocumented. A separate line of prose in the same comment group counts. External test packages such as `package foo_test` that consist entirely of `_test.go` files are skipped.

**Remediation.** Add a package comment that explains the package's responsibility, scope, and the public surface.

### `docs.suppression-without-rationale`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `comments`, `documentation`

Flags `//nolint` and `#nosec` suppression comments that contain only the directive, rule list, or punctuation. Suppressions with explicit rationale markers such as `-- reason`, `// reason`, or a nearby `reason:` comment pass, and so does a staticcheck line beside them that gives one, such as `//lint:ignore U1000 kept for the schema`. Go files are inspected through parsed comment groups so raw string fixtures and prose that merely mention suppression syntax are ignored; text/config files are scanned only when the line itself starts with a suppression directive.

**Remediation.** Add a short reason that explains why the suppression is intentional, or remove the suppression if it is no longer needed.

**Known precision limit.** A suppression separated from its explanation by a blank line, another directive or a declaration doc comment can be reported. Put the rationale directly above the directive in a standalone comment, or explain it inline. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `docs.unexported-function-comment`

- **Pillar:** documentation
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser

Flags unexported functions and methods, including exported methods on unexported receiver types, whose comments are missing, contain only generator markers, or merely repeat the callable name. It checks internal packages and test files. Explain the helper's purpose and what each named input controls. Describe its results or state that it returns no value and explain the effect. Describe any error conditions. Use `rules.docs.unexported-function-comment.enabled: false` to disable this check.

### `maintainability.context-todo-production`

- **Pillar:** maintainability
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `context`

Flags `context.TODO()` calls in production files. Test files, files that import `testing`, `testdata`, and example paths are skipped. The rule reports static evidence only: it does not claim cancellation is broken, only that ownership is still expressed as a TODO placeholder in production code.

**Remediation.** Accept a caller-provided context or use a documented bootstrap context where cancellation is intentionally unavailable.

### `maintainability.exit-before-deferred-cleanup`

- **Pillar:** maintainability
- **Default severity:** warning
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `errors`, `lifecycle`

In a Go command, `os.Exit(1)` skips deferred calls. If a command fails after you defer `os.Remove(file.Name())`, the temporary file can stay on disk even if you closed it.

Run just this check with `go tool gruff-go analyse --include-rule maintainability.exit-before-deferred-cleanup --fail-on none .`.

**Remediation.** Return the failure status from the function that created the file. Let the caller exit after the deferred removal runs. For example, replace an exit in the failed command branch with `return 1` and pass the status to `main`.

```go
func main() { os.Exit(install()) }

func install() int {
    file, err := os.CreateTemp("", "installer-*")
    if err != nil {
        return 1
    }
    defer os.Remove(file.Name())
    // Write and close the file before running the installer.
    if err := runInstaller(file.Name()); err != nil {
        return 1
    }
    return 0
}
```

**Known precision limit.** This check follows one local file at a time in a named function in `package main`. It looks for a direct `os.Exit` with a nonzero integer literal. It skips uncertain branches, reassigned files and visible child handoffs. A helper can remove the file through a path saved elsewhere. Check who owns the path and whether the helper already attempted removal before changing the exit.

### `maintainability.ignored-error`

- **Pillar:** maintainability
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `errors`

Flags direct assignments of error-looking values to the blank identifier, such as `_ = err`, `_ = runErr`, or `_ = fmt.Errorf(...)`. The rule deliberately does not flag arbitrary `_ = call()` shapes because parser-only analysis cannot prove return types without type information.

A discard with a comment of three or more words beside it or directly above it is accepted, because the comment gives the reason the remediation asks for. A TODO or FIXME is not a reason.

Each finding's metadata carries the ignored expression and the parser-only evidence kind.

**Remediation.** Handle the error, return it to the caller, or document why ignoring it is safe.

**Known precision limit.** A deliberately discarded value whose name or constructor marks it as an error is indistinguishable from an accidental discard unless a comment beside it gives the reason. Handle or log the error, or give the reason in a comment beside the discard. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `maintainability.log-fatal-library`

- **Pillar:** maintainability
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `errors`, `lifecycle`

Flags `log.Fatal`, `log.Fatalf`, `log.Fatalln`, and `os.Exit` calls outside command entrypoints, `package main`, tests, and generated files. Reusable packages should return errors to callers rather than terminating the whole process.

A function named for ending the process, such as `exitProcess` or a logger's own `Fatalf`, is skipped. So is an exit that runs after a receive from a channel passed to `signal.Notify`, because once the signal arrives no caller is left to return an error to. A failure to start up still reports, even beside such a handler or in another case of its `select`. So does an exit in a function that itself returns an error, because its caller is still waiting for one.

**Remediation.** Return an error and let the command or service bootstrap layer decide whether process termination is appropriate.

### `maintainability.loop-variable-address`

- **Pillar:** maintainability
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `loops`

Flags storing, sending, or appending the address of a range key/value variable when the loop retains shared-variable semantics. Returning the address ends the loop, so no later iteration can change what the caller holds. Assignment-form loops (`for key, value = range items`) always reuse preexisting variables, so their escaping addresses flag for every Go version and even without module metadata.

Declaration-form loops (`for key, value := range items`) flag only when the nearest `go.mod` selects a language version before Go 1.22. Go 1.22 introduced a new key/value variable for each declaration-form iteration, so those loops are silent in modules declaring Go 1.22 or newer. A found `go.mod` without a `go` directive has Go's implicit 1.16 semantics and flags; when no `go.mod` is resolvable between the file and scan root, the version-dependent declaration case stays silent rather than guessing. The gate is applied to each range statement, so a modern module can suppress a `:=` loop while still reporting an `=` loop in the same file.

Taking an indexed element address such as `&slice[i]` remains accepted, as does a range-variable address used only within the current iteration without a known escaping store.

**Remediation.** Prefer declaration-form iteration variables in Go 1.22+ modules, take the address of the indexed element, copy the value into a deliberately scoped local before taking its address, or change the data structure to store values instead of pointers.

**Known precision limit.** The nearest go.mod syntax version can differ from the effective build semantics selected by an external toolchain override. Index the collection or copy the loop value explicitly, or review the finding against the effective Go version. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `modernisation.ioutil-deprecated`

- **Pillar:** modernisation
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** high
- **Capability:** parser
- **Tags:** `go-style`

Flags `io/ioutil` selectors that have direct modern replacements: `io.ReadAll`, `os.ReadFile`, `os.WriteFile`, `io.NopCloser`, `io.Discard`, `os.MkdirTemp`, and `os.CreateTemp`.

Each finding's metadata carries the deprecated API and replacement API.

**Remediation.** Replace `io/ioutil` calls with the matching `io` or `os` package API.

### `naming.acronym-case`

- **Pillar:** naming
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `go-style`, `naming`

Flags type names, function and method names, variable and constant names, struct fields, and function parameters that spell configured initialisms with mixed casing, such as `HttpClient`, `UrlParser`, `JsonReport`, or `IdGenerator`. Canonical forms such as `HTTPClient`, `parseURL`, `JSONReport`, and `userID` pass; a lowercase initialism at the start of an unexported name, such as `urlParser`, also passes. Generated files are skipped, and C selector names reached through cgo are not Go declarations owned by this rule.

`allowlists.acceptedAbbreviations` suppresses findings for matching tokens project-wide. Use the rule-local `allow` list only for exact third-party or generated API names that must stay as-is.

```yaml
allowlists:
  acceptedAbbreviations:
    - UUID

rules:
  naming.acronym-case:
    enabled: true
    options:
      acronyms: ["HTTP", "URL", "JSON", "ID", "UUID"]
      allow: ["ThirdPartyHttpName"]
```

**Known precision limit.** A hand-written binding, framework hook, or external API may require a declaration whose name uses non-Go initialism casing. Add the exact required identifier to rules.naming.acronym-case.options.allow, or keep generated bindings marked as generated code. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

**Remediation.** Use Go's canonical all-caps initialism spelling within identifiers, such as `userID` and `parseURL`.

### `naming.contextual-generic`

- **Pillar:** naming
- **Default severity:** advisory
- **Default-enabled:** yes
- **Threshold:** `minBodyLines` (default `15`), `minFunctionLines` (default `50`)
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `naming`
- **Options:**
  - `genericNames []string` - range value names to check. Default: `[item, value, entry, elem, v]`
  - `accumulatorNames []string` - accumulator names to check. Default: `[out, result]`
  - `requireMultiple bool` - require at least two matching accumulator declarations in a long function before flagging. Default: `true`

Flags generic range value names only when the loop body has more than `minBodyLines` code lines. Blank lines and comment-only lines inside the body do not count, and the finding's `bodyLines` metadata reports the code-line count. Short loops such as `for _, item := range items { ... }` pass because the range expression provides enough context; longer loops ask for a more specific role name. Test files and generated files are skipped.

The optional accumulator branch flags `:=` declarations of names such as `out` or `result` only in functions with more than `minFunctionLines` code lines, again leaving out blank lines and comment-only lines; the finding's `functionLines` metadata reports that count. By default, the function also needs multiple matching accumulator declarations so ordinary small builders do not produce noise. A declaration counts when the function builds the variable up: it starts as a composite literal, `make` or `new`, is passed to `append`, is assigned again whole or in part, or has a `Set` method called on it. A `result` that only holds one call's answer does not count.

```yaml
rules:
  naming.contextual-generic:
    enabled: true
    thresholds:
      minBodyLines: 20
      minFunctionLines: 60
    options:
      genericNames: ["item", "entry", "record"]
      accumulatorNames: ["out", "result", "buffer"]
      requireMultiple: true
```

**Remediation.** Rename long-loop values and long-function accumulators to describe the data role they carry, such as `finding`, `skippedPath`, `scoreRow`, or `rendered`.

**Known precision limit.** A domain-meaningful name such as item or result can match the generic-name heuristic in a long function. Override genericNames or accumulatorNames without that term, adjust minBodyLines or minFunctionLines, or rename the identifier with its domain role. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `naming.get-prefix`

- **Pillar:** modernisation
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `go-style`, `naming`

Flags receiver methods named like `GetUser()` or `GetCacheStats()` when they have no parameters and return either one result or `(T, error)`. Package-level helpers, including context accessors such as `GetLogger(ctx)`, are not flagged because the verb often describes lookup semantics rather than field-style access. Methods with lookup parameters, such as `GetUserByID(id string)`, are not flagged because the verb carries useful action context.

```yaml
rules:
  naming.get-prefix:
    enabled: true
    options:
      excludePaths: ["**/*.pb.go"]
      excludeNames: ["GetLegacyName"]
```

**Remediation.** Rename accessor-style methods from `GetThing` to `Thing` unless parameters make the lookup action explicit.

**Known precision limit.** A zero-argument receiver method named Get... can be required by a protocol, framework, or compatibility API. Add the exact method name to excludeNames, rename it when compatible, or keep this opt-in rule disabled. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `naming.identifier-quality`

- **Pillar:** naming
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `naming`

Flags local `:=` assignments, `var` declarations, and `const` declarations in non-test files whose name matches a configurable list of placeholder tokens. Test files are skipped because disposable identifier names are often appropriate there. A name that repeats a word of its type or of the call that made it says what it holds and stays quiet, such as `obj` for a `types.Object` or `tmp` from `os.MkdirTemp`.

```yaml
rules:
  naming.identifier-quality:
    enabled: true
    options:
      # Override the default placeholder list.
      placeholderNames: ["foo", "bar", "baz", "tmp"]
```

**Remediation.** Rename the identifier to something that names its role, or remove it if it is no longer needed. Override the option list when your project has additional placeholder terms to enforce or legitimate uses for one of the built-in placeholders.

**Known precision limit.** A project-specific term can match a configured placeholder name even when it carries clear domain meaning. Remove that term from placeholderNames or rename the identifier to make its role explicit. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `naming.misspelling`

- **Pillar:** naming
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `naming`
- **Options:**
  - `extra map[string]string` - additional `wrong → right` pairs to add to the built-in dictionary
  - `ignore []string` - tokens to suppress (lowercased)

Flags identifiers (`func`, `type`, `var`, `const`, struct field names), doc comments, and struct tags containing tokens from a conservative built-in dictionary of common programming misspellings (`recieve`, `seperate`, `lenght`, `occured`, `enviroment`, etc., ~40 entries). Tokens are extracted with camelCase / snake_case / non-letter splitting, lowercased, and matched exactly against the dictionary.

```yaml
rules:
  naming.misspelling:
    enabled: true
    options:
      extra:
        # Project-specific additions, also expressed as wrong → right.
        privledge: privilege
      ignore:
        # Real proper nouns that look like misspellings.
        - "thier"
```

**Remediation.** Replace the misspelled token with the suggested correction the finding includes. Add legitimate proper nouns or vendor-specific terms to the `ignore` option.

**Known precision limit.** A proper noun, vendor term, or domain word can collide with a built-in misspelling entry. Add the exact token to ignore, or correct the identifier when the match is a typo. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `naming.package-stutter`

- **Pillar:** naming
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `go-style`, `naming`
- **Options:**
  - `allowStutter []string` - identifiers (PascalCase form) to exempt from the stutter check. Default: `[Config, Finding]`.

Flags exported top-level types, non-method functions, and exported package-scope variables/constants whose lowercase form starts with their own package name. Stuttering is caught two ways: (a) exact match (`type Rule` in `package rule`, unless allowlisted) and (b) prefix match with an uppercase letter following the package name (`type RuleRegistry` in `package rule`, `type HttpServerOptions` in `package httpserver`). Plain extensions of the package word like `type Rules` in `package rule` (next char is lowercase, the word continues) do *not* fire.

Method names are not checked: a receiver makes the call site unambiguous (`r.RuleApply()` already reads cleanly).

```yaml
rules:
  naming.package-stutter:
    enabled: true
    options:
      # Extend the default allowlist with project-specific accepted stutters.
      allowStutter: ["Config", "Finding", "ParserParser"]
```

**Remediation.** Rename so call sites read without repetition: `rule.RuleRegistry` → `rule.Registry`, `config.ConfigOptions` → `config.Options`. Add genuine single-noun stutters that the community accepts to `allowStutter`.

**Known precision limit.** An exported compatibility name or accepted domain noun can intentionally repeat its package name. Add the exact symbol to allowStutter, rename it when compatible, or keep this opt-in rule disabled. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `naming.package-underscore`

- **Pillar:** naming
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** high
- **Capability:** parser
- **Tags:** `go-style`

Flags Go package names that use underscores instead of short lowercase words (the Go convention favours `oauth2`, not `o_auth_2`). Idiomatic external test packages such as `package api_test` in `_test.go` files are exempt; package names like `bad_pkg_test` still fire because the production-name portion contains an underscore.

**Remediation.** Rename the package to a short lowercase name without underscores. Use a package-relative import alias at the call sites if the change ripples wider than expected.

### `naming.receiver-consistency`

- **Pillar:** naming
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `go-style`, `naming`

Flags methods on the same receiver type that use inconsistent receiver names or pointer/value forms. The rule groups methods across the scanned project by receiver type name, strips leading `*`, and reports methods that use the minority receiver name or form.

```yaml
rules:
  naming.receiver-consistency:
    enabled: true
    options:
      inspectGroup: both
      allowMixed: ["Registry"]
```

**Remediation.** Use one receiver name and one receiver pointer/value form per type, or explicitly allow a deliberate mixed form.

**Known precision limit.** A type can deliberately mix pointer and value receivers for method-set or API design, and equally common names can be ambiguous. Add the type to allowMixed, inspect the reported group, or keep this opt-in rule disabled. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.archive-path-traversal`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `archive`, `security`

Flags Go files that import `archive/zip` or `archive/tar` and join an archive entry `Name` into an extraction destination with `filepath.Join` or `path.Join` without containment evidence. An entry name is the `Name` of a tar header read with `Next` from a tar reader, of a zip entry ranged or indexed from a `File` list, or of a value declared as `*tar.Header`, `*zip.File` or `zip.FileHeader`, including locals assigned from it. A tar reader is one made by `tar.NewReader`, one returned by a function in the same file, or a struct field declared `*tar.Reader`. Any other `Name` field, such as a configured stream name, is not an entry name. Function literals are checked too, together with the guards of the bodies around them. Evidence is `filepath.IsLocal`, `Localize` or a `".."` test on the entry name, a checked `filepath.Rel` result over the joined path, `os.OpenInRoot` or `os.OpenRoot`, or `strings.HasPrefix` over the joined path against a base that ends in a path separator, such as `filepath.Clean(dest)+string(os.PathSeparator)`. A same-package helper counts when the entry or joined path is passed to the parameter its body checks and the helper uses the result. Production scans look up helpers in production source. A bare prefix test lets a sibling such as `/dest-evil` through, and a `".."` test on the joined path sees nothing because `Join` has already removed the dots, so neither suppresses.

**Known limitation.** The rule can miss ZIP entries passed around as slices, including `[]*zip.File` parameters.

Each finding's metadata carries the archive entry expression and the missing check kind.

**Remediation.** Clean the joined path and verify it remains inside the extraction root before creating files.

**Known precision limit.** A containment check in another package, in a method, or behind a second helper is not inspected, so the join still reports. Keep the containment check beside the extraction or in a same-package helper, or review the helper before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.github-actions-broad-permissions`

- **Pillar:** security
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `ci`, `github-actions`, `security`

Flags GitHub Actions workflows that grant blanket write access with `permissions: write-all` or a bare `permissions: write`. Scoped grants such as a `permissions:` block with `contents: write` underneath are not flagged. Workflow YAML under `.github/workflows` is scanned as text.

**Remediation.** Grant the least-privilege permission scopes the workflow needs (for example `contents: read`) instead of blanket write access.

### `security.github-actions-pull-request-target`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `ci`, `github-actions`, `security`

Flags workflows triggered by `pull_request_target` with a job that checks out the pull request's own code and then runs a `run:` step or a local `./` action. The checkout is an `actions/checkout` step whose ref or repository names `github.event.pull_request.head`, `github.event.pull_request.merge_commit_sha`, `github.head_ref` or `refs/pull/`, or a `run:` script that switches to that code with `gh pr checkout`, or with `git checkout` or `git switch` and a pull request ref. Such a script also executes the code when it runs another command after the switch. A `git fetch` of a pull request ref alone leaves the base branch checked out and does not count. `pull_request_target` runs with repository secrets and a write token, so executing PR-controlled code can leak them. A base-branch checkout, execution before the checkout, and checkout and execution in different jobs are not flagged, and a job or step whose `if:` condition excludes `pull_request_target` is skipped. Two risky shapes are not flagged: a job that hands the checked-out pull request to a third-party action without a `run:` step or local action, and a checkout whose ref comes from an earlier step's output. When the YAML structure is too ambiguous to tell which job owns a line, the checkout, the pull request ref and the execution are searched across the whole file. Candidate wording.

**Remediation.** Use `pull_request` for untrusted contributions, or keep `pull_request_target` jobs free of fork-controlled checkout and execution.

**Known precision limit.** A job that runs the checked-out pull request only behind an actor, label or repository condition the scanner cannot evaluate still reports. Use a safer trigger, isolate trusted work in another job, or disable the rule only after reviewing every privileged path. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.github-actions-remote-shell`

- **Pillar:** security
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `ci`, `github-actions`, `security`

Flags workflow run steps that download a remote script with `curl`/`wget`/`Invoke-WebRequest` and pipe it into a shell (for example `curl … | bash`), executing unreviewed remote code in CI.

**Remediation.** Download the script to a file, verify its checksum, and review it before executing rather than piping a remote download into a shell.

### `security.github-actions-secrets-in-pr`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `ci`, `github-actions`, `security`

Flags workflows triggered by `pull_request_target` that reference a named secret other than the auto-provided `GITHUB_TOKEN`, exposing it to fork-controlled runs. A plain `pull_request` run from a fork receives no secrets, so it is not reported. Each finding's metadata carries the referenced secret name.

An own job or step `if:` guard can silence a secret reference when exact `github.event_name` comparisons prove that scope unreachable for the detected PR event. Comparisons ignore case and support a whole expression wrapper, parentheses, negation, AND and OR. Unknown, malformed or unsupported guards and ambiguous YAML ownership retain warnings; a step guard cannot cover job/workflow env or siblings.

**Remediation.** Keep named secrets out of pull-request-triggered workflows. Run secret-using jobs only on trusted events such as `push`, and when a `workflow_run` job follows a pull-request workflow, check the triggering repository and branch before it uses secrets.

**Known precision limit.** A secret reference in a pull-request workflow can sit behind a trusted-actor condition the text scanner does not evaluate. Gate the secret-bearing job explicitly or move it to a separate trusted workflow. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.github-actions-unpinned-action`

- **Pillar:** security
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `ci`, `github-actions`, `security`

Flags third-party GitHub Actions referenced by a mutable branch ref (for example `@main` or `@master`), which a maintainer can repoint to new code without review. Version-shaped tags (`@v4`, `@v4.1.0`) and full 40-character commit-SHA pins pass, and first-party `actions/*` and `github/*` are exempt. So are actions of the project's own GitHub owner, which the rule reads from the `go.mod` beside the `.github` folder: `module github.com/acme/tool` makes `acme/*` first-party. Each finding's metadata carries the action and ref.

**Remediation.** Pin third-party actions to a release tag or a full commit SHA instead of a branch ref so the referenced code cannot change underneath you.

### `security.http-client-no-timeout`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `http`, `security`

Flags `http.Client` composite literals in production files that do not set the `Timeout` field. Test files and example paths are skipped. A literal also counts as having a timeout when the file sets one on its variable afterwards, as in `client := &http.Client{}` and `client.Timeout = timeout`. The rule does not infer timeout ownership through wrapper factories.

**Remediation.** Set `http.Client.Timeout` or use a shared client whose timeout ownership is explicit.

**Known precision limit.** The rule reports an `http.Client` literal without a `Timeout` field even when one constructor option supplies the client and a later option sets `Timeout` on that same client. Apply the option that sets `Timeout` after the option that supplies the `http.Client`, and document that the later option sets the timeout on the supplied client.

**Known precision limit.** The rule reports an `http.Client` literal without a `Timeout` field even when its custom transport's `RoundTrip` method returns an error immediately without network I/O. Document beside the literal that the transport returns an error before any network I/O.

### `security.http-server-no-timeout`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `http`, `security`

Flags production `http.Server` composite literals that omit all explicit timeout controls (`ReadHeaderTimeout`, `ReadTimeout`, and `WriteTimeout`) and direct `http.ListenAndServe` / `http.ListenAndServeTLS` helper calls. A control set on the server's variable later in the file counts too. The rule reports static-risk evidence only; it does not claim exploitability without deployment context.

**Remediation.** Construct an `http.Server` with explicit read/header/write timeout ownership before calling `ListenAndServe`.

### `security.jwt-verify-bypass`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `auth`, `jwt`, `security`

Flags JWT code that uses a token without checking its signature. Two shapes report:

- An explicit no-verify mode: `jwt.WithVerify(false)` in `lestrrat-go/jwx`, or `jwt.UnsafeAllowNoneSignatureType` in `golang-jwt`.
- A decode-only call whose claims the same function then uses: `ParseUnverified` (`golang-jwt`), `UnsafeClaimsWithoutVerification` (`go-jose`) or `ParseInsecure` (`jwx`).

A decode-only call stays quiet when a verifying call in the same function uses the same token input or go-jose receiver. The rule cannot establish that verification succeeded before the function relied on a claim. Check the order of those calls and how the function handles errors.

The rule also skips claims used only for logging. It recognises `log`, `slog`, `fmt.Print*`, `fmt.Fprint*`, `fmt.Errorf` and standalone calls to methods whose names start with a logger word such as `Info` or `Debugf`. Using a method's result, as in `user, err := users.Info(claims["sub"])`, counts as a use.

When reviewing a log statement, check what its arguments do. Go evaluates them before calling the logger. A function that takes a claim can act on it before the logger sees its result.

Directly returned claims also stay quiet. The rule reads one function at a time, so it cannot see whether a caller verifies or trusts the returned claims. Files that import none of `golang-jwt/jwt`, `dgrijalva/jwt-go`, `form3tech-oss/jwt-go`, `lestrrat-go/jwx` or `go-jose` are not checked.

Each finding's metadata names the API (`api`), never a token or claim value.

**Remediation.** Verify the token's signature with the library's verifying parser and an expected key and algorithm before using any claim; keep unverified decoding for logging only.

**Known precision limit.** Claims decoded without verification and used only to route a token to the service that verifies it, such as reading an issuer or address claim, still report. Verify the token in the same function, keep unverified claims to logging, or review that the routing value cannot widen access before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.open-redirect-candidate`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `http`, `redirect`, `security`

Flags request-derived values passed to `http.Redirect` or a `Location` response header without an affirmative allowlist, validator, or relative-path check (possible open redirect). Uses bounded same-function evidence: the request value can be inline (`r.FormValue`, `r.URL.Query().Get`) or a local tainted from one. Safe evidence is a literal committed path segment such as `"/account/" + value`, an exiting `HasPrefix(value, "/account/")` guard, a loop that strips every leading protocol-relative `//`, an exact validator/allowlist/local/relative identifier token whose boolean or error result stops the redirect, or an explicit parsed HTTP scheme-and-host allowlist. A bare `HasPrefix(value, "/")`, `url.Parse`, or a helper whose name merely contains `parse`, `prefix`, `allow`, or `trusted` is not destination validation. Candidate wording.

Gruff accepts a redirect when the destination already identifies its site before request-controlled text appears. Examples include a query after `loginURL`, a fixed folder such as `"/account/" + value`, and `"https://" + r.Host + r.URL.RequestURI()` where the browser has already supplied the site's host. Using the request path alone, including `r.URL.Path + "/"`, produces a finding in routed handlers and middleware. Gruff follows local variables, concatenation, `fmt.Sprintf`, and earlier writes to the request in the same function. A slash after a base that may be empty also produces a finding. Writes inside a closure, in another function, or through an alias fall outside this analysis.

Each finding's metadata carries the redirect sink and request source label, never a raw value.

**Remediation.** Validate redirect targets against an allowlist or require a relative path before redirecting request-derived destinations.

**Known precision limit.** A redirect validation helper outside the current function, or with an unrecognised name, is not visible to the local proof. Keep the allowlist or validation check visible beside the redirect sink, or review the helper before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.path-traversal-file-access`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `filesystem`, `path-traversal`, `security`

Flags request-derived values passed to filesystem sinks (`os.Open`, `os.ReadFile`, `os.OpenFile`, `os.Create`, `os.WriteFile`, `os.Remove`, `ioutil.ReadFile`, …) or `http.ServeFile` unless `filepath.Base`, `filepath.IsLocal`, `filepath.Localize`, `filepath.Rel` or `path.Base` is applied to the same value inline or before the sink, or inside a same-package helper that checks the parameter receiving that value and uses the result. Checks on paths derived from that parameter, such as `filepath.Join(absRoot, name)`, also count. A helper's name proves nothing: a `safePath` or `validatePath` that checks nothing still reports, so does one that calls `filepath.IsLocal` and ignores the result, and a helper that delegates the check to a second helper is not followed. A helper declared only in a `_test.go` file is not read for production code. `filepath.Clean` / `path.Clean` preserve request taint because normalising a path does not prove it stayed under the intended base directory. Taint propagates through `filepath.Join`/`path.Join`, `filepath.Clean`/`path.Clean`, and string concatenation but not into a local assigned from another function's result, so such a local goes unchecked whatever the function does. Candidate wording.

When a helper returns a new path, check that the caller actually uses it. The rule can recognise the transformation inside the helper without confirming which path the caller opens.

Each finding's metadata carries the filesystem sink and request source label.

**Remediation.** Constrain request-derived paths with `filepath.Clean` plus a containment check (`filepath.Rel`/`IsLocal`) or reduce them to a basename before opening files.

**Known precision limit.** A containment helper in another package, a method, or a helper that delegates the check to a second helper is not inspected, so the sink still reports. Apply filepath.IsLocal or filepath.Rel beside the filesystem sink or in a same-package helper, or review the helper before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.permissive-file-mode`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `filesystem`, `security`

Flags literal file and directory modes in `os.OpenFile`, `os.Chmod`, `os.Mkdir`, and `os.MkdirAll` when they are world-writable or, for file creation/chmod calls, world-executable. The rule recognises octal, `0o` literals, and `os.ModePerm`; it does not guess through named constants when the literal value is not visible in the expression.

**Remediation.** Use least-privilege modes such as `0600`, `0640`, `0644`, `0700`, or `0755` depending on whether the target is a file or directory.

### `security.plaintext-transport-literal`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `http`, `security`, `transport`

Flags remote `http://` URLs passed to the `net/http` functions `Get`, `Head`, `Post`, `PostForm`, `NewRequest` and `NewRequestWithContext`. It also checks `Get`, `Head`, `Post` and `PostForm` on `http.DefaultClient` or an `http.Client` the same function creates. The rule doesn't recognise clients passed as parameters or stored in struct fields.

The URL can be a string literal, a `+` concatenation or `fmt.Sprintf` format that starts with one, a local string known at the call, or a package-level constant or variable of the same package. For production code, constants and variables declared only in `_test.go` files are not read, because a production build never compiles them.

The host must be written in the literal. `"http://" + host` and `"http://%s/status"` stay quiet because the rule cannot tell whether that host is local. Loopback hosts (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`), the unspecified addresses `0.0.0.0` and `::`, link-local addresses (`169.254.0.0/16`, `fe80::/10`), their IPv4-mapped forms, and the cloud metadata names `metadata` and `metadata.google.internal` stay quiet too. So does a name without a dot or ending in `.sock`, such as `http://unix/`: no public name server knows it, and it mostly fills the URL of a client that dials a Unix socket. A DNS name that only starts like an address, such as `127.api.example`, reports. URLs in comments, struct tags, log text and constants that are never passed to a client are not checked.

Each finding's metadata carries the host (`host`) and the client call (`sink`).

**Remediation.** Use https:// for remote endpoints; keep http:// for loopback and metadata addresses, or for a network path you have confirmed is private and trusted.

**Known precision limit.** An http:// address for a service on a private network, such as a private IP address or a cluster-internal name with a dot, reports because the rule cannot see the network path. Use https:// where the service supports it, or confirm the path stays on a trusted private network before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.request-body-without-limit`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `http`, `security`

Flags `io.ReadAll` or `ioutil.ReadAll` calls that read a handler's `*http.Request.Body` directly in production files without local evidence of `http.MaxBytesReader` or `io.LimitReader`. Reads of unrelated `io.Reader` values, test files, and already-limited wrapper expressions are ignored. A function that reads a request this program built is not reported either: one that sends the request itself with `client.Do(req)`, an `http.RoundTripper` method with the exact `RoundTrip(*http.Request) (*http.Response, error)` signature, which receives the client's own outgoing request, and a helper taking a `testing.TB` or `*testing.T`, `*testing.B` or `*testing.F` parameter, which only runs under `go test`.

Each finding's metadata carries the request parameter name and read call.

**Remediation.** Wrap request bodies with `http.MaxBytesReader` or `io.LimitReader` before reading them fully.

**Known precision limit.** A request-body limit applied by a wrapper or helper outside the current function is not visible to the same-function check. Keep http.MaxBytesReader or io.LimitReader visible before the full read, or review the wrapper before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.request-controlled-url`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `http`, `security`, `ssrf`

Flags request-derived values passed as the URL of an outbound `net/http` request (`http.Get`/`Head`/`Post`/`PostForm`, `http.NewRequest`/`NewRequestWithContext`, or the same methods on an `http.Client` value) without an affirmative destination constraint (possible SSRF). The request value may be inline or a same-function local tainted from a request accessor, including through `io.ReadAll(r.Body)`, string concatenation, `fmt.Sprintf`, and assigned `url.Parse`/`url.ParseRequestURI` results. Parsing validates syntax only and never suppresses the finding by itself.

Safe evidence is an exact validator/allowlist identifier token that references the sink value, explicit earlier guards that reject every parsed URL outside an allowed HTTP scheme and exact host, or construction from a fixed trusted base, as in `"https://api.example.com/items/" + id` or `baseURL + r.URL.Path`. Without the slash after the host, a value such as `.evil.example` still picks another host, so that form reports. `r.RequestURI`, `r.URL.String()` and `r.URL.RequestURI()` report there too, because a raw request line such as `GET a:@evil.example/ HTTP/1.1` makes them start with `a:@evil.example/` or `@evil.example/`, which moves the host. `r.URL.Path` and `r.URL.EscapedPath()` stay on it. A function that sends the request it was given, with `client.Do(req)` and no `http.ResponseWriter`, is a client and is not checked. Identifier matching is token-based: `validateURL` and `isAllowedDestination` count, while `parser`, `parseAndReturn`, `allowanceURL`, `untrustedURL`, `notTrustedURL`, and `disallowHost` do not. Candidate wording.

Each finding's metadata carries the HTTP sink and request source label.

**Remediation.** Validate request-derived URLs against an allowlist of trusted hosts, or build the request URL from a fixed base before fetching.

**Known precision limit.** A request-derived URL validated by a helper outside the analyzed function can still appear unconstrained. Keep the trusted-host or fixed-base check visible in the same function so the bounded detector can see it. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.shell-command`

- **Pillar:** security
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `security`

Flags `exec.Command` and `exec.CommandContext` calls that invoke a shell interpreter (`sh`, `bash`, `zsh`, `cmd.exe`, `powershell.exe`, etc.) with a command string argument. The matcher recognises aliased `os/exec` imports and path-qualified shell binaries such as `/bin/sh` or `C:\Windows\System32\cmd.exe`. Direct execution stays quiet whether an argument varies (`exec.Command("gofmt", "-l", dir)`) or the executable name varies (`exec.Command(userInput)`); explicit shell execution such as `exec.Command("sh", "-c", command)` remains a warning because shell interpretation is present. A script written out in full at the call, such as `exec.Command("sh", "-c", "ldd --version || true")`, stays quiet because no input can change it.

**Known precision limit.** Intentional shell orchestration whose command text is fixed in a constant or variable, not written at the call, can still look like injection-prone execution. Call the target executable directly where possible, or disable the rule for the reviewed path when shell syntax is required. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

**Remediation.** Call the target executable directly and pass arguments without shell interpretation.

### `security.template-injection-xss`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `http`, `security`, `xss`

Flags request-derived values reaching an HTML response without escaping: `text/template` (not `html/template`) executed into an `http.ResponseWriter`, `html/template` `HTML`/`JS`/`URL`/`CSS`/`HTMLAttr` conversions of request-derived values, and raw `w.Write`/`fmt.Fprintf(w, …)`/`io.WriteString(w, …)` of request-derived data when the handler sets an HTML `Content-Type`. `html/template` auto-escaping and `html.EscapeString` (or other escape/sanitise wrappers) are treated as safe. Candidate wording, bounded same-function evidence.

Each finding's metadata carries the reason (`text-template-response`, `raw-html-conversion`, or `unescaped-response-write`).

**Remediation.** Render HTML with `html/template` so output is auto-escaped, or escape request-derived values with `html.EscapeString` before writing them to the response.

**Known precision limit.** A custom sanitizer or safe rendering abstraction outside the current function is not visible to the local taint proof. Use html/template or html.EscapeString visibly before the response sink, or review the abstraction before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.timing-safe-comparison`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `crypto`, `security`, `timing`

Flags a digest compared with `==`, `!=` or `bytes.Equal` against a value that is not a constant. Such a comparison stops at the first differing byte, so its timing can reveal how much of a forged value was right.

The digest must be computed in the same function, or returned by a function of the same package whose body computes it. A variable that is only named `signature` never counts.

- An HMAC (`hmac.New(...).Sum`) reports unless its key is a salt-named variable or field without an explicit secret name. The rule applies the plain-hash comparison check to that digest.
- A plain hash reports only when a name in the comparison carries one of these words: `auth`, `credential`, `csrf`, `mac`, `nonce`, `otp`, `password`, `secret`, `session`, `sign`, `signature`. `key` and `token` are left out because they usually name cache keys and pagination tokens. The hash packages are `crypto/md5`, `crypto/sha1`, `crypto/sha3`, `crypto/sha256`, `crypto/sha512` and the `golang.org/x/crypto` packages `sha3`, `blake2b`, `blake2s`, `md4` and `ripemd160`.

A hex, base64, base32 or `%x` encoding of a digest, or its `string` or `[]byte` conversion, counts as the digest. `hmac.Equal` and `subtle.ConstantTimeCompare` are the safe forms and never report. A comparison with a literal, `nil` or a constant of the same package stays quiet. Helpers are followed one level only, and methods and functions of other packages are not read. For production code, helpers and constants declared only in `_test.go` files are not read either, because a production build never compiles them.

Each finding's metadata carries the comparison (`comparison`) and whether the digest is an `hmac` or a `hash` (`digest`).

**Remediation.** Compare MACs, signatures and token digests with hmac.Equal or subtle.ConstantTimeCompare so the time taken does not reveal how many bytes matched.

**Known precision limit.** A hash of public content compared beside a name that carries a secret word, such as a session cache entry's checksum, reports even though no secret can leak through its timing. Use hmac.Equal or subtle.ConstantTimeCompare for MACs and secrets, or review that the compared digest is public before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.tls-insecure-config`

- **Pillar:** security
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `security`, `tls`

Flags `tls.Config` composite literals that explicitly disable certificate verification with `InsecureSkipVerify: true` or set `MinVersion` to obsolete protocol constants: `tls.VersionSSL30`, `tls.VersionTLS10`, or `tls.VersionTLS11`. The rule intentionally does not flag an absent `MinVersion`; that is a hardening preference rather than concrete parser-only vulnerability evidence. A literal that also supplies `VerifyConnection` is not reported for `InsecureSkipVerify: true`, because it replaces the default check with its own. A callback written in place that only ever returns `nil` checks nothing, so its literal still reports. Review any other callback by hand.

Each finding's metadata carries the unsafe `field` and `value`.

**Remediation.** Keep certificate verification enabled and require TLS 1.2 or newer for minimum protocol versions.

**Known precision limit.** The rule reads one `tls.Config` literal, so it still reports `InsecureSkipVerify: true` when `VerifyConnection` is assigned in a later statement. Set `VerifyConnection` in the same literal, and confirm that the callback checks the certificate's signature, negotiated protocol, certificate count, and critical extensions.

### `security.unsafe-deserialization`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `deserialization`, `security`

Flags decoding of request-controlled input through formats that over-trust their payload: `encoding/gob` (`gob.NewDecoder(r.Body)`), and `gopkg.in/yaml.v2`/`v3` (`yaml.NewDecoder(r.Body)` or `yaml.Unmarshal` of request bytes). Request bytes read via `io.ReadAll(r.Body)` are tracked. Decoding a concrete typed value from a trusted local source, and `encoding/json` of request bodies, are not flagged. Candidate wording, bounded same-function evidence.

Each finding's metadata carries the decoded format and request source label.

**Remediation.** Decode untrusted input into a concrete typed struct with a vetted format (such as `encoding/json` with a size limit) rather than gob or unrestricted YAML.

**Known precision limit.** Request-derived bytes authenticated or validated outside the current function can still look untrusted at a gob or YAML decoder. Use a typed vetted format or keep the trust-boundary validation visible beside decoding. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.weak-crypto`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `crypto`, `security`

Flags weak cryptographic primitives when parser-only evidence is concrete: `crypto/md5` or `crypto/sha1` in security contexts;
direct DES, 3DES, or RC4 construction; and `rsa.GenerateKey(..., bits)` with a literal key size below 2048.

Plain checksum-style MD5/SHA1 use is ignored unless the function, target, comment, or call argument carries a security context word.
A local bucket key that hashes a nonsecret input and uses only the first digest byte as a decimal storage suffix is also ignored.
So is the SHA-1 answer of a WebSocket handshake, which RFC 6455 requires. In a function named for a cache key, the word `key` alone is no security context.
Full digest keys and secret inputs still report.

Each finding's metadata carries the primitive and reason.

**Remediation.** Use SHA-256 or HMAC-SHA-256 for security hashes, AES-GCM or ChaCha20-Poly1305 for encryption,
and RSA keys of at least 2048 bits.

**Known precision limit.** MD5 or SHA-1 used only for a non-security checksum can appear security-sensitive when nearby names imply credentials or integrity. Use a modern digest for security work, or make the non-security checksum context explicit before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `security.xxe-candidate`

- **Pillar:** security
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `security`, `xml`, `xxe`

Flags `xml.Decoder` configurations that populate a custom `Entity` map — either `decoder.Entity = …` on a value created by `xml.NewDecoder`, or an `&xml.Decoder{Entity: …}` literal — which re-enables entity resolution (possible XXE). The Go standard library `encoding/xml` does not expand external entities by default, so a plain decoder is never flagged, and neither is `xml.HTMLEntity`, its fixed table of HTML characters. Candidate wording.

Each finding's metadata records the `entity-map` evidence.

**Remediation.** Leave `xml.Decoder.Entity` unset so `encoding/xml`'s safe default applies, or validate and constrain any custom entity map fed from untrusted input.

**Known precision limit.** A custom XML entity map containing only fixed local entities still matches the decoder configuration heuristic. Leave Decoder.Entity unset where possible, or validate the fixed map before disabling the rule. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

**Sensitive-data marker policy.** Every `sensitive-data.*` detector emits one
zero-payload marker, unconditionally. A detector that classified its match emits
a fixed marker such as `[redacted:aws-access-key]`, `[redacted:private-key]`,
`[redacted:jwt]`, `[redacted:email]`, or `[redacted:ssn]`; a connection finding
may additionally name only the matched scheme
(`[redacted:connection-string:postgres]`). Generic assignment findings stay
`[redacted]`, because they classify nothing. Nothing configures a marker, and no
marker exposes credential or identifier payload bytes.

**Sensitive-data suppression.** A `sensitive-data.*` finding is suppressed only
by a hand-written `sensitiveExclusions` entry naming one rule, one
project-relative path, and a reason - see
[Configuration](configuration.md#sensitiveexclusions). Every entry is counted in
the report's `suppressions` array, so an accepted suppression stays reviewable.

### `sensitive-data.anthropic-api-key`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags Anthropic API key literals (`sk-ant-` prefix plus an alphanumeric body). A leaked Anthropic key bills model usage against the owning organisation and exposes any data the caller had access to send through the API.

**Remediation.** Revoke the key in the Anthropic console, then load credentials from a secret manager.

### `sensitive-data.aws-access-key`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** no
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags AWS access-key identifier literals (`(?:AKIA|ASIA)[0-9A-Z]{16}`) embedded in source or text files. Preview metadata unconditionally emits the zero-payload marker `[redacted:aws-access-key]` with zero key characters; raw and reusable fragments never reach text / JSON / SARIF / GitHub / HTML output.

**Remediation.** Rotate the key, then load credentials from the AWS SDK default provider chain rather than embedding them.

### `sensitive-data.connection-string`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `secrets`

Flags database / queue / cache connection URIs that embed a non-empty username and password in the URL - `postgres://user:pass@host`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `amqp://`, `amqps://`. Passwords containing raw or percent-encoded reserved bytes such as `/`, `:`, `+`, `=`, and encoded `@` are detected. Preview metadata unconditionally emits only the scheme marker (for example `[redacted:connection-string:postgres]`), never user, password, host, path, or query.

Obvious dev/test placeholders are skipped only when both halves match: the bare host is local-style (`localhost`, `127.0.0.1`, `::1`, `0.0.0.0`, `db`, `database`, `postgres`) and the entire case-normalised, path-percent-decoded password equals an approved placeholder such as `change_me`, `placeholder`, `dummy`, `dev_password`, or `test_password`. A literal `+` stays a plus rather than becoming a space. Mixed values such as `myPassphrase2024` and `not-invalid-prod`, malformed percent encodings, and placeholders on non-local hosts still fire.

**Remediation.** Pull the password from environment-specific runtime configuration; keep only the scheme and host in source-controlled strings.

**Known precision limit.** A non-secret fixture password embedded in a connection URL for a non-local host is indistinguishable from a credential. Use runtime substitution or a local placeholder connection string instead of an embedded password. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `sensitive-data.gcp-service-account`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** no
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags files containing both a `"type": "service_account"` field and a PEM private-key header (`-----BEGIN ... PRIVATE KEY-----`) - the documented shape of a GCP service-account JSON key file. Neither marker alone triggers the rule: `"type": "service_account"` in a doc snippet is harmless, and an isolated PEM key is already covered by `sensitive-data.private-key`. The co-occurrence is the signal.

The finding is located at the line of the `"type"` marker. Preview metadata unconditionally emits `[redacted:gcp-service-account]` and `[redacted:private-key]`; the type literal, key header/body, and reusable fragments never reach any output format.

**Overlap with `sensitive-data.private-key`.** Both rules fire independently on a real GCP key file, producing two `warning` findings on the same file: one for the GCP shape, one for the PEM. This matches ADR-007's stance that every rule should emit on its own evidence.

**Remediation.** Rotate the service-account key, delete the JSON file from source-control history, and re-issue credentials through a secret manager or Workload Identity.

### `sensitive-data.github-token`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** no
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags GitHub personal-access (`ghp_`), OAuth (`gho_`), user-to-server (`ghu_`), server-to-server (`ghs_`), and refresh (`ghr_`) tokens embedded in source or text files. The single character class `gh[pousr]_` covers all five variants, followed by a 36-255 alphanumeric body matching GitHub's published format.

**Remediation.** Revoke the token in GitHub's settings, then load credentials from a secret manager or environment-specific runtime configuration.

### `sensitive-data.gitlab-token`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags GitLab personal, trigger, runner, and application token literals with provider-specific prefixes such as `glpat-`, `glptt-`, `glrt-`, and `gloas-`. Preview metadata is redacted through the shared sensitive-data output path.

**Remediation.** Revoke the token in GitLab, then load credentials from a secret manager or environment-specific runtime configuration.

### `sensitive-data.google-api-key`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** no
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags Google API keys (`AIza` prefix plus exactly 35 base64url characters) embedded in source or text files. The fixed-width suffix prevents a bare `AIza` prefix from triggering a false positive on unrelated identifiers.

**Remediation.** Delete or restrict the key in the Google Cloud console, then load credentials from a secret manager.

### `sensitive-data.jwt-token`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `secrets`

Flags JWT-shaped literals - three base64url segments separated by dots, the first segment starting with `eyJ` (the literal base64 prefix for `{"`). Tokens can be signing keys, session tokens, or API credentials; the rule does not distinguish.

**Remediation.** Move the token to a secret manager or runtime-only configuration; never check signed tokens into source control. If the literal is a public test vector documented in code, add a `sensitiveExclusions` entry naming the rule, the file, and why - see [Configuration](configuration.md#sensitiveexclusions). The marker `[redacted:jwt]` is emitted unconditionally: it exposes no JWT segment bytes, and baselines never suppress sensitive-data findings.

**Known precision limit.** A syntactically valid sample, expired, or test JWT is indistinguishable from a live token literal. Use a non-token placeholder or load the fixture from an approved secure test source. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `sensitive-data.npm-token`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags npm access token literals with `npm_` and `npm_pat_` provider prefixes when the token body matches expected length and character constraints. Preview metadata is redacted through the shared sensitive-data output path.

**Remediation.** Revoke the token in npm, then load credentials from a secret manager or environment-specific runtime configuration.

### `sensitive-data.phi-pattern`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** no (opt-in)
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `secrets`, `phi`

Flags protected health information identifiers embedded in source or text: US Social Security numbers (dashed `AAA-GG-SSSS`, validated against the unissuable 000/666/9xx area, 00 group, and 0000 serial spaces), Medicare beneficiary identifiers (the 11-character MBI format whose letter positions exclude S/L/O/I/B/Z), and medical record numbers (a 6-10 digit run only when a nearby `MRN` / `medical record` / `patient id` label anchors it). Well-known placeholder SSNs (`123-45-6789`, the Woolworth and SSA-pamphlet numbers) are skipped. Each finding carries a `category` tag and unconditionally emits its fixed zero-payload marker (`[redacted:ssn]`, `[redacted:medicare]`, `[redacted:mrn]`), never identifier characters.

**Overlap with `sensitive-data.pii-pattern`.** Government and health identifiers belong to this rule, not the PII rule, so an SSN is reported once here rather than by both. Enable both rules together for full personal-data coverage without double-counting.

**Remediation.** Remove the identifier from source; use synthetic fixture data and store real PHI only in HIPAA-compliant systems. Mask or tokenise PHI before it reaches logs or reports.

**Known precision limit.** A structurally valid synthetic SSN, Medicare MBI, or labelled MRN outside the placeholder set can look like real health data. Use a recognised placeholder or keep this opt-in rule disabled for the reviewed fixture path. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `sensitive-data.pii-pattern`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** no (opt-in)
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `secrets`, `pii`

Flags personally identifiable information embedded in source or text: email addresses, phone numbers (NANP/E.164 shapes that carry phone punctuation - a leading `+` or grouping parens/dashes - so a bare digit run is not mistaken for one), and payment card numbers (13-19 digit runs that pass the Luhn checksum). Documentation and fixture placeholders are skipped: RFC 2606 example domains (`example.com`, `test`), generic local-parts (`you@`, `user@`, `noreply@`), and Luhn-invalid card-shaped numbers. Each finding carries a `category` tag and unconditionally emits its fixed zero-payload marker (`[redacted:email]`, `[redacted:phone]`, `[redacted:payment-card]`), never identifier characters.

**Overlap with `sensitive-data.phi-pattern`.** This rule covers contact and payment PII; government/health identifiers (SSN, Medicare, MRN) are owned by `sensitive-data.phi-pattern` so they are never counted twice.

**Remediation.** Remove the identifier from source; use synthetic fixture data or load real values from runtime configuration. Mask or tokenise PII before it reaches logs or reports.

**Known precision limit.** A realistic synthetic email, phone number, or Luhn-valid payment-card fixture can look like real personal data. Use a reserved email domain, an invalid test number, or keep this opt-in rule disabled for the reviewed fixture path. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `sensitive-data.private-key`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags PEM-encoded private-key headers (`-----BEGIN ... PRIVATE KEY-----`) and OpenPGP ones (`-----BEGIN PGP PRIVATE KEY BLOCK-----`) embedded in
source or text files. Plain prose that only describes the prefix, such as "begins with `-----BEGIN PRIVATE KEY-----`", is skipped.
So is a block without a key. Between its matching markers stands nothing, a mask of three or more dots, asterisks or capital `X` in a row, or one
placeholder in angle brackets such as `<your key here>`, with nothing else but line breaks, indentation and comment marks. A shortened key such as
`MIIEvQ...` and a header without its closing marker still warn.

In parsed Go files, the rule also skips a marker in one of these places:

- A pattern for an imported `regexp.Compile` or `regexp.MustCompile`, or their `go-re2` equivalents, with only regexp syntax after the
  marker, such as `-----BEGIN PRIVATE KEY-----[^-]+-----END PRIVATE KEY-----`.
- The text that a `strings` or `bytes` call takes as its second argument to look for, as in `strings.HasPrefix(key, marker)`. It can also
  be a constant of the same file.
- The markers around a key that the caller passes in, joined with `+` or next to it in a list. The key must be a function parameter, or a
  `strings.Builder` filled only from one.

The exemption belongs to that exact literal and requires no authored key body.
A second unproven header, an unresolved or shadowed call, a full or truncated key, and a Go file without parsed syntax still warn.

Preview metadata unconditionally emits `[redacted:private-key]` and never includes key type, header, or body bytes.

**Remediation.** Remove the key, rotate it, and load it from a secret manager or environment-specific runtime configuration.

### `sensitive-data.secret-pattern`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser

Flags high-risk secret-like literal assignments in Go source and text/config files. Matches assignments like `apiKey := "AKIA…"`, `password = "p@ssw0rd"`, `bearer = "…"`, and `authorization = "Bearer …"`.

All `sensitive-data.*` rules skip Go lines that are entirely comments and honour another tool's suppression comment through the inline filter: a bare `#nosec`, `//nolint`, `//nolint:all` or `//nolint:gosec` on the reported line, or alone on the line above it, suppresses the finding and is counted as an `inline` row in `suppressions` (FAMILY-CONTRACT.md section 13c). `#nosec G101`, gosec's hard-coded-credentials check, also covers every sensitive-data rule; a `#nosec` naming only other checks, such as `#nosec G304`, suppresses nothing. The generic `sensitive-data.secret-pattern` rule skips the contents of Go raw strings and still checks code outside the literal on the same line. Format-specific sensitive-data rules can still report matches inside raw strings. Go assignments that call helper functions to generate or fetch secret values are not treated as embedded secret literals.

Documentation placeholders such as `${sessionToken}` are skipped when they are not secret values. So are values that only name a secret: an explicit environment reference such as `process.env.OPENAI_API_KEY`, an unquoted documentation path in a list, or the name inside an AWS Secrets Manager ARN. Generic secret markers remain `[redacted]` for every path, and no configuration suppresses a sensitive-data finding except a reviewed `sensitiveExclusions` entry.

**Remediation.** Move secrets to a secret manager or environment-specific runtime configuration. Never commit production secrets to source control.

**Known precision limit.** A quoted string fixture or config file example with a secret-shaped assignment can look like a committed credential. Use a recognised placeholder prefix or move the value to runtime configuration; do not suppress by matching secret text. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `sensitive-data.slack-token`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags Slack bot (`xoxb-`), user (`xoxp-`), app (`xoxa-`), and refresh (`xoxr-`) tokens embedded in source or text files. The three-segment body (numeric / numeric / alphanumeric) matches Slack's documented format and avoids matching unrelated `xox`-prefixed identifiers.

**Remediation.** Revoke the token in Slack's app management console, then load credentials from a secret manager.

### `sensitive-data.stripe-key`

- **Pillar:** sensitive-data
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `secrets`

Flags Stripe secret (`sk_live_`), publishable (`pk_live_`), and restricted (`rk_live_`) keys against the live (production) environment, followed by ≥24 alphanumeric characters. Test-mode keys (`*_test_`) are intentionally not flagged: they expose only sandbox state.

**Remediation.** Roll the key in the Stripe dashboard, then load credentials from a secret manager.

### `size.file-length`

- **Pillar:** size
- **Default severity:** error
- **Default-enabled:** yes
- **Threshold:** `maxLines` (default `1000`)
- **Confidence:** high
- **Capability:** parser

Flags Go files whose substantive line count exceeds the configured threshold. Blank lines and comment-only lines are free (family ratification, 2026-08-05), so required documentation can never push a file over the size bar; strings containing comment markers still count because comment spans come from the parsed AST. Long files frequently mix unrelated responsibilities. In `_test.go` files the default severity is calibrated down to advisory, matching the existing size-rule test calibration; an explicitly configured severity is applied as configured. Only Go source files are measured; JSON, YAML and other data files never are.

**Remediation.** In the upper band: split this file by responsibility, one responsibility per file. In the lower band: do not add to this file; put new code in a new file.

### `size.function-length`

- **Pillar:** size
- **Default severity:** warning
- **Default-enabled:** yes
- **Threshold:** `maxLines` (default `80`)
- **Confidence:** high
- **Capability:** parser

Flags Go functions that exceed the configured code-line threshold. Blank lines, comment-only lines, and lines inside block comments are excluded via `go/scanner`; the finding metadata still includes `rawLines` for the original span. In `_test.go` functions, multiline table fixture literals such as `tests := []struct{ ... }{ ... }` are discounted from the executable line count so case matrices do not dominate the signal. In every file, a struct or map literal written with keys and passed straight to a call counts as one line, so a run of calls that each pass an options literal does not read as a long function; the metadata's `literalArgumentLines` records that discount, and a literal inside a discounted test table is not discounted twice. A `//nolint:funlen`, `//nolint:all` or bare `//nolint` comment on the `func` line, or alone on the line above it, suppresses that function's finding, counted as an `inline` row in `suppressions`.

`_test.go` findings keep the same threshold, fingerprint identity, and catalogue confidence (`high`) as production findings, while softening severity to `advisory` unless you explicitly configure a severity override.

**Remediation.** In the upper band: split this function at its steps, one step per function. In the lower band: do not add to this function; put new code in a new function.

### `size.parameter-count`

- **Pillar:** size
- **Default severity:** advisory
- **Default-enabled:** yes
- **Threshold:** `maxParameters` (default `8`)
- **Confidence:** high
- **Capability:** parser

Flags functions and methods whose parameter list exceeds the threshold (the method receiver is excluded from the count). The rule reads Go AST parameter fields, so generic functions, nested function types, and grouped names such as `y, z string` are counted without text-signature truncation.

**Known precision limit.** A framework callback, interface implementation, exported ABI, or compatibility surface may require a wide signature the user cannot reshape. Keep the required signature, then raise maxParameters or disable size.parameter-count in project configuration after review. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

**Remediation.** In the upper band: group the parameters that travel together into one object, or split the function by caller. In the lower band: do not add another parameter to this function.

### `test-quality.duplicate-test-body`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** low
- **Capability:** parser
- **Tags:** `tests`

Groups four or more runnable top-level `Test` functions in the same `_test.go` file when their bodies contain at least four statements, the contracted Go minimum, and match after literal normalization. Each complete group emits one finding at its first member, with every member's name, line and column in the message and metadata. Pairs, triples, benchmarks, fuzz targets, methods and non-runnable helpers are excluded.

Names, calls, operators and statement order remain significant. Literal kinds remain distinct. Strings containing ASCII whitespace retain their decoded values, as do literals anywhere inside a map or struct key, index or slice bound, or a type declared in the test body, such as a struct tag or array length. Other literal values, including those of local constants and variables, normalize by kind. Comments and formatting do not affect grouping.

The rule skips loops over literal array, slice and map tables, including straight-line local bindings and package-level declarations. It also recognizes ascending indexed loops and integer ranges over a table's length when the loop uses that index to read the table, and loops calling `Run` on the test's `testing.T` parameter. Parentheses do not hide a table. Shadowed variables, a shadowed `len` function and unused closures do not establish a table loop. Table values returned by helpers need a visible subtest loop to establish this exclusion.

**Known false-positive shape.** Separate tests can describe distinct behaviours even when their bodies have the same structure.

**Mitigation.** Keep separate tests when a shared case loop would obscure their intent; review every listed member before consolidating. Disable the rule with `rules.test-quality.duplicate-test-body.enabled: false` when separate tests are intentional.

**Remediation.** Go table-driven case loop: put the varying inputs and expected values in a case table, then run the shared assertions for each named case with `t.Run`.

### `test-quality.empty-test`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `tests`

Flags top-level `Test…` / `Benchmark…` / `Fuzz…` functions with no statements. It also reports a test whose sole statement calls `Parallel()` on its declared `testing.T` handle: scheduling the test supplies no verification. Additional work, other receivers and nested callbacks stay outside that scheduling-only shape.

**Remediation.** Add an assertion that exercises the behaviour the test name claims, or remove the empty test entirely.

### `test-quality.fatal-in-goroutine`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `tests`

Flags `t.Fatal`, `t.Fatalf`, and `t.FailNow` calls inside goroutines in `_test.go` files. Those calls stop only the goroutine that invoked them, so the parent test may continue without the intended failure control flow.

**Remediation.** Report the error back to the parent goroutine through a channel, use `t.Error` with explicit synchronisation, or move the fatal assertion back into the test goroutine.

### `test-quality.helper-missing-t-helper`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `tests`

Flags non-runnable test helper functions that accept `testing.TB`, `*testing.T`, or `*testing.B`, can fail the test through a testing failure call, and never call `Helper`. Runnable `Test…`, `Benchmark…`, and `Fuzz…` entrypoints are out of scope, and so are suite methods with the same signature, such as `func (s *Suite) TestDial(t *testing.T)`.

A whole benchmark or parameterized test body is not a helper, because `Helper` would only move each failure off the line that failed: a function that runs the benchmark loop or timer (`b.N`, `b.Loop`, `ResetTimer`, `StartTimer`, `StopTimer`, `ReportAllocs`, `ReportMetric` or `RunParallel`), and a function named `testXxx` that returns nothing and spans 30 lines or more. So is a function whose every use in the file is a test or subtest that does nothing but call it, as in `func TestGet(t *testing.T) { testRoute(t, "GET") }`, unless its name starts like a check, such as `assertRoute`. A `Helper` call reached through a type assertion, such as `if h, ok := ti.(tHelper); ok { h.Helper() }`, counts as calling `Helper`. A failure inside a closure, such as a `t.Run` body or a deferred function, is always reported at the closure's own line, so it does not make the outer function a failing helper.

**Remediation.** Call `t.Helper()` at the start of the helper so failures report the caller's line.

**Known precision limit.** A failing helper can intentionally report its own location, or use a custom testing wrapper the syntax check does not recognise. Call Helper on the testing object, or review and disable the rule for the intentional reporting helper. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `test-quality.parallel-range-capture`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `tests`

Flags table-driven `t.Run` closures that call `t.Parallel()` and reference a range variable without an explicit shadow copy before the subtest, but only when the nearest `go.mod` declares `go < 1.22`.

Go 1.22 changed declaration-form range-loop variable semantics so each iteration gets its own variables. For modules declaring `go 1.22` or newer, this rule stays silent. A found `go.mod` without a `go` directive uses Go's implicit 1.16 semantics and remains in scope. When no `go.mod` can be found between the file and scan root, the default-on rule stays silent rather than guessing.

The rule recognises the common `tc := tc` pattern as the local evidence that capture is intentional and stable in legacy modules.

**Remediation.** Create an explicit shadow copy such as `tc := tc` before starting the parallel subtest, or update the module to Go 1.22+ loop-variable semantics.

**Known precision limit.** The nearest go.mod syntax version can differ from the effective build semantics selected by an external toolchain override. Update the go directive or copy the range value before t.Parallel, then review against the effective Go version. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `test-quality.self-comparison`

- **Pillar:** test-quality
- **Default severity:** warning
- **Default-enabled:** yes
- **Confidence:** high
- **Capability:** parser
- **Tags:** `tests`

This rule checks Testify’s `assert.Equal`, `assert.Equalf`, `require.Equal` and `require.Equalf`, including package aliases. It reports two references to the same variable or constant declared in the file with a string, integer or rune literal and no explicit type. It skips shadowed imports, repeated calls and other initializers. Precision is unmeasured.

Save the expected value before reading the result. If a test overwrites `content` with a page readback, `assert.Equal(t, content, content)` accepts any page.

### `test-quality.sleep-in-test`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `flake`, `tests`

Flags a `time.Sleep` in a `_test.go` file that guesses how long other work takes. Such a guess is too short on a loaded CI machine, which makes the test flaky, and longer than needed everywhere else. The rule reports a sleep when it can see all of this:

- The function started some work before it: a `go` statement, or a call named for starting something, such as `server.Start()`, `startWorkers(t)` or `wg.Go(work)`.
- The sleep holds up the test itself. In a loop it paces a poll, and in a closure without a testing handle it usually stands in for slow work.
- The duration is written out on the spot, such as `100 * time.Millisecond`. A shared one, such as `tokenTTL`, is usually time the test needs.

A sleep between `start := time.Now()` and a later `time.Since(start)` in the same block is not reported, because the test times it. Neither is one inside a function passed to `synctest.Test` or `synctest.Run`, where time is a fake clock.

Many tests need real time to pass, for example until a token expires, and the parser cannot tell such a wait from a guess. Without evidence of a guess the rule stays quiet, so it misses a wait for work that an ordinary call started in the background.

**Remediation.** Wait on channels, contexts, condition variables, fake clocks, or explicit readiness signals instead of sleeping for an assumed duration.

**Known precision limit.** A test that starts work and then needs real time to pass, for example to let a lease expire or to check that nothing happens, can still be reported. Name the duration for what it stands for, such as `leaseTTL`, or measure it with `start := time.Now()` and `time.Since(start)` in the same block.

### `test-quality.static-analysis-redundant-test`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** no
- **Confidence:** high
- **Capability:** parser
- **Tags:** `candidate`, `tests`

Flags Go unit-test assertions whose main evidence is a parser-visible static code-shape fact rather than runtime behaviour. The initial candidate set covers same-package reflection assertions such as `reflect.TypeOf(T{}).Kind() != reflect.Struct`, `Name() != "T"`, `NumField() != N`, and direct `FieldByName("Field")` existence checks when the matching type or field declaration is visible in parsed Go source.

The rule is opt-in while calibration proves precision. It does not execute reflection, load packages, or use SSA/type information, and it does not flag assertions about returned values, errors, parsing, IO, security behaviour, or interaction between components.

**Remediation.** Remove the shape assertion if it is the only evidence in the test, or replace it with an assertion about meaningful runtime behaviour.

### `test-quality.tempdir-misuse`

- **Pillar:** test-quality
- **Default severity:** advisory
- **Default-enabled:** yes
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `tests`

Flags `os.MkdirTemp("", ...)` and `ioutil.TempDir("", ...)` in tests when a `*testing.T`, `*testing.B`, `*testing.F`, or `testing.TB` handle is in scope. `t.TempDir()` provides automatic cleanup and per-test isolation.

A directory that visibly holds a Unix socket is not reported, because the long paths `t.TempDir()` creates can exceed the socket path limit. The rule looks for a socket in the statements that set or use the directory and in the comment beside the call. A comment there that names `TempDir` is accepted too, because it explains the choice, unless it is a TODO.

**Remediation.** Replace process-wide temporary directory creation with `t.TempDir()` unless the test deliberately needs a non-test-owned parent directory.

**Known precision limit.** A directory that needs a short path for a Unix socket is still reported when neither the call, the code that uses the directory, nor a comment beside the call mentions a socket. Keep the short directory, say in a comment beside the call why `t.TempDir` does not fit, and make cleanup explicit with `os.RemoveAll`. The same guidance is available as structured `falsePositiveShapes` metadata from `list-rules --format json`.

### `test-quality.unread-case-field`

- **Pillar:** test-quality
- **Default severity:** warning
- **Default-enabled:** no
- **Confidence:** medium
- **Capability:** parser
- **Tags:** `tests`

Run this check on its own from the module root.

```sh
go tool gruff-go analyse --include-rule test-quality.unread-case-field --fail-on none .
```

A table can offer several inputs while the test runs the same setup each time. In NATS, `TestSublistMatchWithEmptyTokens` sets `cache` to both `true` and `false`, but calls `NewSublist(true)` in both subtests. Changing that call to `NewSublist(test.cache)` exercises both settings.

The warning points to the field declaration. It requires at least two different expressions supplied for that field in a local array or slice of anonymous structs. The table can appear directly in the range loop or in a local variable used only by that loop. Keyed and positional rows both work. An omitted value does not count as a second value.

A read inside a callback counts. A different variable with the same name does not. The check skips common case labels, fields marked for manual review and tables where the whole row is passed along or copied.

**Remediation.** Use the field in setup or an assertion. If an expected value has become obsolete, remove the field and its values.

**Known precision limit.** A table can carry values for a person to check by hand. Mark the field with a comment explaining the manual check. Before removing a field, check whether its initializer does work such as registering a mock expectation. Preserve that setup.

## Confidence evidence

A rule's confidence follows its measured precision: high at an error-adjusted score of 0.85 or more, medium from 0.70, low below, and a raise needs the lower bound of its 95% interval to clear the new band. Every finding carries its rule's confidence. These default-on rules have no measurement that sets their confidence, so the value below is inherited, not measured:

| Rule | Confidence | Measurement |
|---|---|---|
| `dead-code.empty-block` | medium | unmeasured |
| `dead-code.unreachable-code` | high | unmeasured |
| `dependency.go-mod-remote-replace` | high | too-few |
| `docs.comment-rubric` | medium | unmeasured |
| `docs.config-field-comment` | medium | unmeasured |
| `docs.missing-param-doc` | medium | pass, held: an added rule has no re-review route yet |
| `maintainability.context-todo-production` | high | unmeasured |
| `maintainability.ignored-error` | medium | unmeasured |
| `maintainability.log-fatal-library` | high | unmeasured |
| `maintainability.loop-variable-address` | medium | unmeasured |
| `naming.contextual-generic` | medium | insufficient |
| `naming.misspelling` | medium | unmeasured |
| `security.archive-path-traversal` | medium | unmeasured |
| `security.github-actions-broad-permissions` | high | too-few |
| `security.github-actions-pull-request-target` | medium | too-few |
| `security.github-actions-remote-shell` | high | unmeasured |
| `security.github-actions-secrets-in-pr` | medium | too-few |
| `security.github-actions-unpinned-action` | high | too-few |
| `security.jwt-verify-bypass` | medium | too-few |
| `security.open-redirect-candidate` | medium | too-few |
| `security.path-traversal-file-access` | medium | unmeasured |
| `security.permissive-file-mode` | high | too-few |
| `security.plaintext-transport-literal` | medium | insufficient |
| `security.request-body-without-limit` | medium | too-few |
| `security.request-controlled-url` | medium | unmeasured |
| `security.shell-command` | medium | too-few |
| `security.template-injection-xss` | medium | unmeasured |
| `security.timing-safe-comparison` | medium | too-few |
| `security.unsafe-deserialization` | medium | unmeasured |
| `security.xxe-candidate` | medium | unmeasured |
| `sensitive-data.anthropic-api-key` | high | unmeasured |
| `sensitive-data.gitlab-token` | high | unmeasured |
| `sensitive-data.jwt-token` | medium | unmeasured |
| `sensitive-data.npm-token` | high | unmeasured |
| `sensitive-data.private-key` | high | too-few |
| `sensitive-data.secret-pattern` | medium | unmeasured |
| `sensitive-data.slack-token` | high | unmeasured |
| `sensitive-data.stripe-key` | high | unmeasured |
| `test-quality.empty-test` | high | too-few |
| `test-quality.fatal-in-goroutine` | high | unmeasured |
| `test-quality.parallel-range-capture` | medium | unmeasured |
| `test-quality.self-comparison` | high | unmeasured |

## Configuring rules

Every rule above accepts the same override shape. See [`configuration.md`](configuration.md) for the full schema. Common patterns:

```yaml
rules:
  # Enable an opt-in rule and tighten its threshold and severity.
  complexity.cyclomatic:
    enabled: true
    threshold: 12
    severity: error

  # Disable a rule for this repo.
  docs.package-comment:
    enabled: false

  # Tune a rule's threshold.
  size.parameter-count:
    threshold: 6

  # Raise a warning-default rule to a hard-error gate.
  security.shell-command:
    enabled: true
    severity: error
```

