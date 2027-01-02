# Changelog

## Unreleased

### Added

- Opt in to `maintainability.exit-before-deferred-cleanup` to find failed commands that skip deferred temporary file removal. Run `go tool gruff-go analyse --include-rule maintainability.exit-before-deferred-cleanup --fail-on none .` to check just this rule.
- Opt in to `test-quality.unread-case-field` to find Go test tables that vary an input or expected result without reading it. Run `go tool gruff-go analyse --include-rule test-quality.unread-case-field --fail-on none .` to check just this rule.

### Changed

- Go scans parse files in parallel and reuse the edited file when checking its package. This shortens full scans and edit checks in large packages.
- **BREAKING:** `docs.missing-return-doc` now asks how a lookup signals a miss when the code returns `nil, nil` after searching the fetched rows. A comment that explains only a miss or only a failure can now fail an advisory gate. Describe both outcomes to clear the finding.
- **BREAKING:** `test-quality.self-comparison` now warns by default about Testify assertions that compare a string or integer with itself.
  A gate that fails on warnings can now fail after upgrading. To opt out, set `rules.test-quality.self-comparison.enabled` to `false`.

### Fixed

- `security.request-controlled-url` warns again when a type switch or a nested loop’s post statement replaces a fixed address with request data.

## v0.9.0 - 2026-12-30

### Added

- New opt-in rule `test-quality.self-comparison` flags Testify `Equal` and `Equalf` calls that compare a value with itself. Set `enabled: true` to use it.

### Changed

- **BREAKING: Go baselines now use `gruff.baseline.v4`**, which 0.8.0 cannot read. Version 0.9.0 still reads v3, but saving over a v3 file exits `2`, even with `--force`. [Save the new file separately](UPGRADING.md#upgrade-a-go-v3-baseline).
  - Fixing a warning on a variable no longer brings back reviewed findings on a function with the same name. Any v3 reviews this may have affected show again, which can fail a gate. None did in six projects.
  - A few code-scanning alerts can close and reopen once.
- **BREAKING: `summary` now uses the project baseline.** It leaves out findings in the baseline, so totals, grades and `--fail-on` results can change. The JSON output adds baseline details. A baseline from 0.5 or another Gruff tool makes it exit `2`. Pass `--no-baseline` for the previous view or `--baseline PATH` to select a file.
- **BREAKING: Saving a baseline can now fail.** `analyse --generate-baseline` and `baseline --out` exit `2` if a narrower scan, such as one folder, would drop reviews it did not check. Repeat the full scan, or pass `--force` to drop them. `analyse --generate-baseline` also applies `--fail-on` to findings a baseline cannot hold, such as a private key, so it can exit `1` after saving.
- **BREAKING: `init --force` removes settings that match the defaults.** It lists each one, and keeps ignored paths and other custom values. If you pinned a default on purpose, [add it back](UPGRADING.md#refresh-your-config-after-upgrading) to keep it when defaults change.
- `init` now writes 40 lines instead of 486. Rules you leave alone pick up new defaults when you upgrade.
- `init` and `summary` now suggest `analyse . --generate-baseline`, then a plain `analyse .`, which finds `gruff-baseline.json` on its own.
- Text reports list security findings first, and show whether the scan finished and how many findings you have reviewed. Six documentation rules list up to ten findings each, then count the rest. Use `analyse --format json` for the full list.
- `sensitive-data.private-key` also reports OpenPGP private keys, so a scan that used to pass can now exit `1`.
- `hook --diff -` now reports whole-file findings, such as `size.file-length`, for files the patch adds, renames or copies, so `--fail-on` can stop on them. They stay hidden for files the patch only edits.

### Fixed

- `complexity.cognitive` and `complexity.nesting-depth` no longer skip labelled loops and everything inside them, so a scan that used to pass can now exit `1`.
- `--help` now describes every flag, prints to standard output and exits `0` on every command, wherever it appears among the flags. `gruff-go help <command>` shows the same text. `init`, `list-rules` and five other commands used to print to standard error and exit `2`.
- `analyse` and `hook` no longer skip a file with merge conflicts or stop with an unrelated error. `--diff unstaged` checks the whole file, and `--diff staged` exits `2` and names the file.
- `hook --report-size-crossings` no longer mistakes adding or removing a same-named function for growth. It compares functions that share a name in order, and only if both versions have the same number of them.
- `analyse .` no longer fails when everything in the folder is skipped.
- A bare `--generate-baseline` now saves `gruff-baseline.json` at the project root. `baseline --out` without a value exits `2` instead of creating a file named `--`.
- The error for another Gruff tool's baseline now names that tool and suggests a separate filename, instead of a migration that could not work. `analyse --generate-baseline` needs `--force` to replace such a file at any path, not only `gruff-baseline.json`.
- gruff-go no longer hangs or runs out of memory when a config file, `.gitignore` or default baseline is a pipe or a link to a device. Scans treat the file as missing, and `init --force` and `--generate-baseline` do not overwrite it.
- **Fewer false positives in documentation rules**:
  - `docs.missing-return-doc` accepts more ways to describe a result, such as “constructs a new sink”, “looks up the user”, “tests whether the key is set” or “fields of the user”. It also accepts a returned error's Go name, such as `ErrCacheMiss`.
  - `docs.missing-param-doc` matches common short names to full words, such as `dir` to “directory”.
  - `docs.suppression-without-rationale` accepts a reason in a staticcheck `//lint:ignore` line beside the directive.
- **Fewer false positives in test rules**:
  - `test-quality.helper-missing-t-helper` skips suite test methods, functions that fail only inside closures, and shared test bodies whose callers do nothing else.
  - `test-quality.sleep-in-test` only reports a sleep that looks like a guess at how long background work takes: one that follows a `go` statement, `wg.Go(…)` or `Start…` call, has its duration written in place, and sits outside any loop or callback. It will miss some guesses.
  - `test-quality.tempdir-misuse` skips short directories made for Unix sockets.
- **Fewer false positives in security rules**:
  - `security.open-redirect-candidate` and `security.request-controlled-url` skip URLs when a visitor cannot change the site, as in `"https://" + r.Host + r.URL.Path`, `loginURL + "?next=" + next` or `baseURL + r.URL.Path`. Both accept a validator that returns an error. A redirect to the request's own path, as in `r.URL.Path + "/"`, still reports.
  - Rules about incoming requests skip functions that send the request they are given, such as a retrying HTTP client.
  - `security.http-client-no-timeout` and `security.http-server-no-timeout` accept a timeout set later on the same variable.
  - `security.shell-command` skips a script written out in full at the call.
  - `security.weak-crypto` skips the SHA-1 hash that a WebSocket handshake requires, and digests that only name a cache entry.
  - `security.plaintext-transport-literal` skips hosts without a dot or ending in `.sock`, which mostly stand in for a Unix socket.
  - `security.tls-insecure-config` skips `InsecureSkipVerify: true` when the same literal has a `VerifyConnection` callback that can refuse a connection.
  - `security.xxe-candidate` accepts `xml.HTMLEntity`.
  - `security.permissive-file-mode` accepts `os.OpenFile` with flags `0`, which cannot create a file.
  - `security.github-actions-unpinned-action` skips actions from the GitHub owner in your `go.mod` module path.
  - `dependency.go-mod-remote-replace` accepts `..` as a local folder.
  - `sensitive-data.secret-pattern` skips values that only name a secret, such as `process.env.OPENAI_API_KEY` or an AWS Secrets Manager ARN.
  - `sensitive-data.private-key` skips empty or masked blocks, such as `...` or `****`, and placeholders such as `<your key here>`. In Go code it also skips a PEM header that the code only looks for with `strings` or `bytes`, as in `strings.HasPrefix(key, header)`, matches with a regular expression, or puts around a key it receives.
- **Fewer false positives elsewhere**:
  - The four `dead-code.unused-private-*` rules count uses in files the scan leaves out, such as generated code, assembly and linked files. `dead-code.unused-private-function` also skips functions exposed through `//export`, `//go:wasmexport` or `//go:linkname`.
  - `dead-code.unreachable-code` reports once for all statements after the same exit.
  - `maintainability.context-todo-production` skips test helpers that import `testing`.
  - `maintainability.ignored-error` accepts a discard whose comment gives a reason.
  - `maintainability.log-fatal-library` skips functions named for ending the process, and exits that a signal triggers.
  - `maintainability.loop-variable-address` skips `return &item`, which ends the loop.
  - `naming.contextual-generic` calls a variable an accumulator only when the function builds it up, and no longer invents a source name when a loop ranges over a literal.
  - `naming.identifier-quality` accepts a placeholder name that repeats a word from its type or the call that made it, such as `obj` for a `types.Object`.

## v0.8.0 - 2026-12-24

### Added

- `hook --report-size-crossings` reports oversized functions that reach the upper size band.
- `analyse` and `report` accept `--profile security` to run and score only security and sensitive-data rules. `--profile default` preserves the configured selection.
- `list-rules <rule-id>` shows details for one rule. An unknown ID exits with code `2`.

### Changed

- **BREAKING** Three GitHub Actions rules now default to `warning` and can fail a build that uses `--fail-on warning`. Their severity weight rises from 1 to 4. The affected rules are `security.github-actions-broad-permissions`, `security.github-actions-remote-shell` and `security.github-actions-unpinned-action`.
  - Existing `severity: advisory` overrides keep the previous behaviour. See [Upgrading](UPGRADING.md) to adopt the new defaults or keep the old ones.
  - The default exit thresholds remain `advisory` for `analyse` and `none` for `hook`.
- **BREAKING** `analyse --diff`, `analyse --since` and `hook --diff` now report every finding in a file that you move or rename without editing. A gate that used to pass can now fail. If you use a baseline, regenerate it after the move to accept the old findings.
- `gruff-go init` now seeds `paths.ignore` with local agent-tooling globs (`.agents/**`, `.antigravitycli/**`, `.claude/**`, `.codex/**`, `.goat-flow/**`), leaving `.github/**` unignored so workflow security rules run. Existing `paths.ignore` entries stay preserved on `init --force`.

### Fixed

- The `--min-severity` error now points to `--fail-on` for exit codes and the `minimumSeverity` config key for display. Older flag aliases that still work no longer warn of removal in a past release.
- `docs.missing-return-doc` now accepts grouped results explained by a mix of names, prose, or conversions such as “converts polar input into Cartesian coordinates.” Describing one result twice still leaves the other unexplained, and conversion summaries that omit the output are flagged.
- `analyse --diff -` and `hook --diff -` now handle paths relative to a nested project or the repository root, including when you select the project from its parent directory, and recognise `eol=lf`/`eol=crlf` checkouts.
- `analyse --diff -` and `hook --diff -` now include the whole destination file for a pure rename and check whole files on binary edits, exiting `2` when a Go source file contains a NUL byte. Directory scans count only selected files in `analysedFiles` and skip parsing when no files match.
- Piped diffs now accept `git format-patch` preambles and deletion-only patches with Git's mnemonic prefixes, while rejecting truncated additions, invalid octal modes, truncated binary markers, malformed binary blocks, and extra hunk lines after a `No newline at end of file` marker.
- `analyse --diff -` and `hook --diff -` now exit with code `2` for a reversed Git patch (`git diff -R`). Its line numbers may not match your files. Pipe the patch without `-R`, or swap the two revisions.
- `analyse --diff -` and `hook --diff -` now exit with code `2` if the patch names an added or deleted file without its content, as `git diff -D` does for deletions. Pipe the patch without `-D`. Empty files still pass.
- `hook --report-size-crossings` now rejects `^!`, `^@`, and `^-` revision shorthands as `usage-error` and fails closed when `bounded-deep-scan` skips structural analysis.
- Diff scans now keep reviewed package findings (`naming.package-underscore`, `docs.comment-rubric`, and missing package comments) suppressed when the same finding moves to another file in the package.
- `--diff staged` now rechecks for unstaged edits after parsing so a save during the scan can invalidate the result.
- Scans limited by `--profile security` or rule and pillar selectors no longer mark unchecked baseline findings as resolved or stale.
- Scans through a directory symlink now honour `paths.ignore` entries for files under the link, including during `hook --diff` comparisons. If the link points to the project root, these exclusions no longer count unread baseline findings as resolved.
- `security.timing-safe-comparison` no longer flags a callback just because it shares a name with a package function that returns a digest.

## v0.7.0 - 2026-12-12

### Added

- New default rules (turn one off with `rules.<id>.enabled: false`):
  - `security.timing-safe-comparison` reports HMACs and secret hashes compared with `==`, `!=` or `bytes.Equal`.
  - `security.jwt-verify-bypass` reports JWT parsing with signature verification off, and unverified claims a function uses beyond logging. Claims it returns directly are skipped, so review their callers.
  - `security.plaintext-transport-literal` reports `http://` URLs to remote hosts in `net/http` calls.
  - `docs.unexported-function-comment` reports undocumented unexported functions and methods: 282 findings on Gin.
- Gruff suppression comments in Go files that name an unknown or retired rule raise a `suppression-unknown-rule` warning; only `hook --fail-on-diagnostics` exits `1` on it.

### Changed

- **BREAKING: Scans use the project root wherever you run them** - `analyse`, `baseline`, `report`, `summary`, `hook` and `check-ignore` take config and report paths from the nearest directory holding `go.mod`, `.git` or `.gruff-go.yaml`, at or above the targets (the current directory when you name none), and `analyse` looks for its default `gruff-baseline.json` there: from `src`, `analyse sample.go` now reports `src/sample.go`. There was no deprecation window, because the old root gave one file a different path, and baseline match, in each directory.
  - Nested modules are their own root; unmarked trees keep the old root.
  - Targets spanning projects exit `2` with `scan targets do not share a project root` unless you run from a project containing them all; a target that project's `paths.ignore` excludes is skipped and does not count. Scan each project separately instead.
  - Baselines made from a subdirectory, or for a nested module from the repository root, stop matching. Regenerate them at the project root with `analyse --generate-baseline gruff-baseline.json .`, then delete the old file; `--config` and `--baseline` paths still resolve from where you run.
- `security.open-redirect-candidate` and `security.request-body-without-limit` now run by default. A config that sets `enabled: false` for them keeps them off; 0.6.0 `init` wrote that for both and `init --force` keeps it, so set `enabled: true` to run them.
- **Doc checks find more gaps** - They now cover methods in exported interfaces and documented functions that return nothing, and treat a name-only comment or bare generator marker as missing. On Gin, `docs.exported-symbol-comment` went from 5 to 36 findings and `docs.missing-return-doc` from 125 to 280. Turn either rule off with `rules.<id>.enabled: false`.
- **Large scans take about half the time** - Per-file rules run on up to eight CPUs with unchanged output: HashiCorp Vault (5,161 files) 4.22 s → 1.86 s, Prometheus (1,180 files) 2.34 s → 1.19 s, median of seven runs.

### Removed

- Retired `maintainability.defer-in-loop`, `dependency.go-mod-local-replace` and `security.insecure-random-secret`, because none of their judged findings were right (0 of 28 for `maintainability.defer-in-loop`). Configs naming them still load with a notice; `migrate-config` removes them unless that would empty a rule selection.

### Fixed

- Partial scans no longer mark unscanned baseline entries resolved, and a failed whole-project scan reports none resolved or stale, so pruning keeps reviews that still apply.
- `security.path-traversal-file-access` and `security.archive-path-traversal` trust a helper for what its body checks, not its name.
- `security.github-actions-pull-request-target` reports only jobs that check out and run the pull request's code.
- `.gitignore` patterns with `[!...]`, a leading `]` or `-` in a class, or wildcards over non-ASCII names match as Git does.
- `docs.package-comment` no longer accepts a bare licence header as a package comment, or a test file's comment unless the package is all tests.
- Scans follow symbolic links in the working directory and named targets.
- Names starting with `..`, such as `..cache`, are no longer treated as outside the project: they report project-relative paths and match `paths.ignore`.
- A Go file with a NUL byte makes the scan exit `2` with a `parse` diagnostic, even over the scan budget.
- Config errors name removed preview keys and how to migrate a 0.5 config, point an unknown rule ID in a selection to `gruff-go list-rules --no-config`, and list the valid `minimumSeverity` values.

## v0.6.0 - 2026-11-29

Coordinated family release: `v3` analysis, summary and baseline schemas, `gruff.hook.v2`, one scoring curve across all five ports, measured rule confidence, retired low-precision rules, and callable doc checks on by default.

[`UPGRADING.md`](UPGRADING.md) has the migration for each break below, and how to pin `0.5.x` with your old config and baseline.

### Breaking changes

- **BREAKING: JSON moves to `gruff.analysis.v3` and `gruff.summary.v3`, with no `v2` writer** - Scores, paths and changed-region counts move to new keys, and Go-only data to the `go` extensions.
- **BREAKING: Baselines move to `gruff.baseline.v3`, and finding identities change once** - Entries no longer depend on line numbers; migrate a 0.5 file with `gruff-go baseline --migrate-baseline <old> --out <new>`.
- **BREAKING: Secret findings cannot be baselined** - Fix the credential or add a reason-bearing `sensitiveExclusions` entry.
- **BREAKING: SARIF fingerprints re-key once** - Same-named declarations become separate alerts, and `sensitive-data.*` results carry no fingerprint.
- **BREAKING: Every score changes under the family scoring curve** - Error weight drops from `30` to `12` and warning from `8` to `4`, so duplicating a codebase no longer lowers its grade; grade boundaries are unchanged.
- **BREAKING: Composite scores have two decimals and are `null` when no Go file was evaluated** - Empty or unparseable targets used to report `100` / `A`.
- **BREAKING: `score.pillars` lists every rule-backed pillar** - Each row has an `applicable` flag, so count finding-bearing pillars by `findings`.
- **BREAKING: Rule confidence follows measured precision** - Eight rules change score weight and `--min-confidence` results: `complexity.cognitive` drops to `low`; `docs.exported-symbol-comment`, `docs.suppression-without-rationale` and `naming.identifier-quality` rise to `high`; `security.http-client-no-timeout`, `security.tls-insecure-config`, `test-quality.sleep-in-test` and `test-quality.tempdir-misuse` drop to `medium`.
- **BREAKING: Exit gates move from a `minimumSeverity:` map to `failOn:`** - A 0.5 map exits `2`. Run `gruff-go migrate-config` to move the thresholds. The scalar `minimumSeverity` key filters the display. The CLI rejects `--min-severity` and directs users to `--fail-on`.
- **BREAKING: `allowlists.secretPreviews` and `sensitiveData.previewAllowlist` are removed** - Either key exits `2`, including the empty list 0.5 `init` wrote; `gruff-go migrate-config` removes them.
- **BREAKING: Configs without `schemaVersion` exit `2`** - Run `gruff-go init --force` to add it and keep your tuning.
- **BREAKING: `summary` exits `0` unless gated** - Pass `--fail-on` or set `failOn.summary` (0.5 `init` configs already set it); `analyse` still gates at `advisory`.
- **BREAKING: Agent hooks move to `gruff.hook.v2`** - The envelope adds required `run` and `suppressions` keys, and exits are strictly `0` clean, `1` for a finding gated by an explicit `--fail-on`, `--fail-on-new` or `--fail-on-diagnostics`, and `2` for a run failure.
- **BREAKING: `list-rules` always shows built-in defaults, and its JSON renames `severity` to `defaultSeverity`** - The analysis report's embedded rule list keeps `severity`.
- **BREAKING: Eight low-precision rules are removed** - `design.hotspot-file` (0/25), `maintainability.production-panic` (12/50), `security.sensitive-data-logging` (0/16), `security.sql-string-query` (1/9), `sensitive-data.high-entropy-string` (4/24, with its lockfile skip), `naming.negated-boolean`, `test-quality.no-failure-path` and `test-quality.skipped-test` scored below 50% on the 0.6.0 corpus (ADR-021). Configs naming them exit `2` until `gruff-go migrate-config` drops them, and composites may dip slightly because `design` has no rules left.
- **BREAKING: Ten rules move to opt-in** - `dependency.go-mod-local-replace`, `security.insecure-random-secret`, `sensitive-data.aws-access-key`, `sensitive-data.connection-string`, `sensitive-data.gcp-service-account`, `sensitive-data.github-token`, `sensitive-data.google-api-key`, `complexity.cyclomatic` (23/40 upper-band), `security.open-redirect-candidate` and `security.request-body-without-limit` had small samples or below-floor precision (ADR-021). Enable any with `rules.<id>.enabled: true`; 0.5 `init` configs keep them on.
- **BREAKING: Every `sensitive-data.*` rule defaults to `warning`** - Thirteen were `error`, so `--fail-on=error` no longer fails on default secret findings unless you set `severity: error`.
- **BREAKING: Size and complexity findings below 1.5x their limit report as `advisory`** - `--fail-on=warning` and `--fail-on=error` ignore them; at 1.5x or above they keep their severity, `limitBand` says which, and baselines keep matching.
- **BREAKING: Default discovery follows the family fallback policy** - `vendor`, `vendors`, `third_party`, `third-party`, `bower_components`, `dist` and `*.min.*` are skipped at any depth even when Git tracks them, and fallback skips defer to any governing `.gitignore`; name a file or pass `--include-ignored` to scan one.
- **BREAKING: An empty `--changed-ranges=` exits `2`** - `analyse` and `hook` used to scan the whole tree instead.
- **BREAKING: `sensitive-data.secret-pattern` skips Go raw strings** - Backtick literals usually hold docs, templates and samples; the other secret rules are unchanged.
- **BREAKING: Methods on generic types report as `Type.Method`** - `(*Stack[T]).Push` becomes `Stack.Push`, a one-time identity change, and `docs.exported-symbol-comment` now checks exported generic methods. Reviews from the opt-in `naming.get-prefix` and `naming.receiver-consistency` come back as new after `--migrate-baseline`.
- **BREAKING: The local dashboard returns `403` for non-loopback `Host` headers** - Pass `--allow-public` when serving behind another host.
- **BREAKING: Targets from unrelated external projects exit `2`** - Scan each project separately.
- **BREAKING: A rule configured under both its canonical ID and its legacy alias exits `2`** - Keep only the canonical ID.
- **BREAKING: `--diff staged` exits `2` when staged files have unstaged edits** - Stage or stash those edits first.

### Added

- **Display filters** - `--show-rule`, `--hide-rule`, `--show-pillar` and `--hide-pillar` narrow `analyse` and `report` output without changing totals, scores or exit codes. The old `--include-rules`, `--exclude-rules`, `--include-pillars` and `--exclude-pillars` still work with a warning.
- **`gruff-go migrate-config`** - Writes a 0.6 copy of a 0.5 config, adding `schemaVersion` and `failOn` and removing the preview keys and retired rules 0.6 refuses, and leaves the original untouched.
- **`baseline --migrate-baseline`** - Carries identifiable 0.5 reviews into a new `v3` file and leaves the original untouched.
- **Automatic root baseline** - `analyse` applies a root `gruff-baseline.json` (`--no-baseline` turns it off) and won't overwrite a 0.5 file there without `--force`.
- **Callable doc checks, on by default** - `docs.missing-param-doc` and `docs.missing-return-doc` flag documented functions, methods and function-literal vars whose comment skips a parameter, return value or error case, even under 0.5 `init` configs; plain Go prose counts, and `rules.<id>.enabled: false` turns either off.
- **`test-quality.duplicate-test-body`, on by default** - Flags four or more tests in one file that differ only in literals, even under 0.5 `init` configs; table-driven suites are skipped, and `rules.<id>.enabled: false` turns it off.
- **`sensitiveExclusions`** - Suppresses one `sensitive-data.*` rule in one file with a required `reason`, and every report counts each entry under `suppressions`.
- **Other tools' suppression comments** - Well-formed `#nosec` (`G101`, `G112`, `G204`, `G402` or bare), `//nolint` (`funlen`, `all`, `gosec` or bare) and `# zizmor: ignore[unpinned-uses|dangerous-triggers]` comments suppress matching findings in Go, YAML and dotenv files, counted as `inline` rows and SARIF `inSource` suppressions; prose and malformed directives never suppress.
- **More machine metadata** - `score.evaluatedFiles`, `score.scoredPillars`, `falsePositiveShapes` in `list-rules` JSON, and `generated`/`source` baseline fields; release archives include `UPGRADING.md`.

### Changed

- **Security and secret rules skip test, fixture and example paths** - Every `security.*`, `dependency.go-mod-*` and `sensitive-data.*` rule skips `test`, `tests`, `__tests__`, `spec`, `testdata`, `fixtures` and `examples` paths and test-named files, counting each skip. **Trade-off:** real credentials or security mistakes committed there are no longer reported.
- **Sample secrets stay quiet and `ASIA` tokens report** - Twenty published sample values (AWS example keys, the jwt.io token, the reCAPTCHA v2 test key and 14 test card numbers) and all-`X` masked AWS keys no longer warn, and `sensitive-data.aws-access-key` also flags `ASIA` session tokens.
- **Complexity rules skip tests and flat dispatch** - `complexity.cyclomatic` and `complexity.cognitive` ignore `_test.go` files, count a `switch` or `select` as one decision, and stop penalising flat switch cases and early-exit guards.
- **More code measured** - Size, complexity and callable-doc rules measure `var Mix = func(...)` declarations, and `size.function-length` counts a keyed literal argument as one line.
- **Clearer score context** - Text output hints when ignore rules skip every target path, and `score.coverage.caveat` names any failing (`F`) pillar inside an `A` or `B` composite.
- **Smaller rule refinements** - `docs.exported-symbol-comment` lists the missing doc elements, `dead-code.unused-private-{const,type,var}` suggest next steps, `naming.contextual-generic` counts code lines only, and `test-quality.empty-test` flags a test whose only statement is `t.Parallel()`.
- **Steadier per-file scores and baselines** - `score.topOffenders` uses the project curve, symbol-less baseline entries keep matching as line counts grow, collisions show a `baseline` diagnostic, and budget-skipped Go files are counted separately.
- **Scoped rule execution** - Explicit rule includes run only those rules, and an external single-file scan uses its enclosing project's config.
- **Built with Go `1.27.4`** - Release binaries parse Go 1.27 generic methods instead of exiting `2` (source builds need Go 1.27 or newer), and the toolchain fixes `GO-2026-6809` (`crypto/x509`) and `GO-2026-6859` (`net/http` `MaxBytesReader` race, reachable in `dashboard`).

### Fixed

- **`sensitive-data.private-key`** - PEM headers in regex patterns and PEM normalization calls with empty replacements no longer warn; real key bodies still do.
- **`dead-code.empty-block`** - Deliberate empty loops, channel drains, `select {}` and commented blocks stay quiet: 84 fewer corpus false positives.
- **GitHub Actions and HTTP security rules** - `security.github-actions-secrets-in-pr` checks only `pull_request_target` workflows (38 → 2 corpus findings), and `security.open-redirect-candidate`, `security.request-body-without-limit` and the weak-key check skip more safe patterns.
- **Test-quality rules** - `test-quality.helper-missing-t-helper` skips benchmarks, 30+ line `testXxx` bodies and `t.Run` closures, and `test-quality.sleep-in-test` skips `synctest`, test doubles and bounded polls.
- **Path traversal and request taint** - In `security.archive-path-traversal`, bare `filepath.Clean` and discarded checks no longer count as containment while `filepath.IsLocal`, `filepath.Localize` and `os.OpenInRoot` do; `security.request-*` taint follows `range` loops and reassignments.
- **Workflow YAML** - Actions rules parse indentless and flow-style YAML such as `on: {pull_request_target: ...}`, and ignore comments inside `on:`.
- **Suppression rationale and unreachable code** - `docs.suppression-without-rationale` accepts prose and multi-line `/* ... */` rationales but still flags a bare `#nosec G101,G204`, and `dead-code.unreachable-code` skips a locally shadowed `panic`.
- **Any launch directory** - Commands, config discovery and relative baseline paths resolve the same from any working directory, without leaking host paths.
- **Baseline edge cases** - A method that starts warning can't take a reviewed method's ordinal, symbols containing `#` no longer abort, and SARIF `baselineState: "new"` marks only new findings.
- **Changed-region diffs** - `--changed-scope=symbol` includes attached doc comments, pure deletions anchor correctly, Git-quoted diff paths decode, and truncated `--diff=-` hunks are rejected.
- **Hooks fail closed** - Hook base exports ignore `.gitattributes` `export-ignore`, and hooks, including `--fail-on-new`, fail closed on invalid baselines or incomplete Git comparisons.
- **Parse errors, SARIF URIs and discovery** - Go parser diagnostics redact quoted literals, SARIF URIs percent-encode special characters, and discovery skips walked symlinks and non-regular files.
- **Config and JSON errors** - The YAML parser handles quoted keys, in-token `#` and apostrophes, `--format json` refusals emit valid `gruff.analysis.v3` envelopes, and `init --force` keeps the original config on error.

## v0.5.0 - 2026-08-16

Sharper security and sensitive-data rules, secret previews redacted by default, a composite that scores every pillar, and baselines that match one-to-one. Three breaking changes: `size.file-length` moves to error severity at 1000 lines, fatal diagnostics exit `2`, and commands reject positional arguments they never used.

- **BREAKING: `size.file-length` is error at 1000 lines** - Comments and blanks stop counting, but `--fail-on=error` can fail on an unchanged file.
- **BREAKING: fatal diagnostics exit `2`** - A crash is distinct from a finding failure, and `none` disables only the failure at exit `1`.
- **BREAKING: unused positional arguments are rejected** - `dashboard`, `list-rules`, and `completion` exit `2` instead of ignoring a path you passed.
- **Flags work after paths** - Subcommands parse flags before, between, or after positional paths. Use `--` before a path starting with a dash.
- **A `-` patch value keeps the global flags after it** - `analyse --diff - --quiet` applies quiet mode instead of rejecting it as undefined; `--since -` and the verbosity, ANSI, and interaction flags recover too.
- **Secret previews are redacted by default** - Every sensitive-data rule and output format emits a redacted marker instead of the matched secret.
- **Passwords containing `@` are reported again** - The split stops at the authority, so `app:p@ssw0rd@db/orders` no longer resolves to a bogus host.
- **Placeholders are not credentials** - A password that is entirely `{{action}}`, `${VAR}`, or `<placeholder>` is exempt; `s3cret{9}` still reports.
- **Replica-set URIs are handled honestly** - `h1:27017,h2:27017` is no longer reduced to a misleading hostname; which URIs report is unchanged.
- **Backslash redirects are caught** - A `//`-trimming loop leaves `/\evil.example` intact, so it proves nothing unless a backslash fold runs first.
- **Computed redirect statuses are caught** - A `WriteHeader` status the parser cannot resolve counts as a redirect; a known non-redirect stays quiet.
- **Fewer redirect false positives** - A `break` bound to a nested loop, or a query appended after normalisation, no longer voids a valid proof.
- **Guards expire when the value changes** - Writing to a field or pointee of a guarded value re-opens the finding that guard had cleared.
- **Token generators flag any buffer name** - `insecure-random-secret` now reports `buf[i] = ...` and `token += string(...)` inside a generator.
- **Split destination guards no longer pass** - A scheme check and a host check from mutually exclusive branches stop counting as one guard.
- **Explicit boolean guards count as validation** - `if validateURL(u) == false` proves the same guard as `!validateURL(u)`, so the explicit style no longer reports a validated URL.
- **A shadowed import is no longer its package** - A local named `http`, `fmt`, `io`, `path`, or `url` stops being read as the imported package, removing false SSRF sinks and false taint propagation.
- **An overwritten request value stops reporting** - A write that must run before the sink clears the taint; a write inside a branch the sink sits outside of, a `+=`, or a later request write still reports. A `goto`, a closure that rewrites the value, or taking its address keeps the finding.
- **The composite scores every pillar** - A clean rule-backed pillar counts as 100 instead of being dropped from the average.
- **Baselines match one-to-one** - Exact findings match first, then stable identities once each, so a second secret on one line is not absorbed.
- **Reviewed findings stay occurrence-specific** - Baseline matching needs a named symbol or metric, so one accepted finding cannot hide another.
- **Duplicate YAML keys are rejected** - `.gruff-go.yaml` fails per mapping, naming both line numbers instead of silently taking the last value.
- **Path filters reject unsafe patterns** - Windows-style and bare `**` patterns are refused, and a trailing slash now matches `/**` consistently.
- **The security gate ceiling is enforced** - A registry test fails the build if a default-enabled `security.*` rule ships at error severity.
- **Gate defaults are documented per command** - `--min-severity` defaults to `advisory` for `analyse`/`summary` and `none` for `report`/`dashboard`.
- **Redirected output stays non-interactive** - Writing to `/dev/null` or a pipe no longer triggers the first-run config prompt or ANSI colour codes.
- **Summary separates its scan surface** - `summary --format text` counts Go files parsed, text files scanned, failed reads, and skips separately.
- **Context parse failures are counted** - A supporting file that fails to parse appears in the summary even when it was used only for context.
- **`size.file-length` anchors to the real line** - The finding points at the line crossing the budget, so diff and changed-region scans keep it.
- **cgo preambles count as code** - C source before `import "C"` reaches the substantive line count, so a large mixed Go/C file no longer bypasses `size.file-length`.
- **CI recipes lead with `--since`** - `docs/ci-integration.md` documents `--since <ref>` as the primary diff flag; `--diff-base` still works.
- **Skip-only tests report once** - A test whose only action is `Skip`, `Skipf`, or `SkipNow` emits `skipped-test` alone, not a stack of findings.
- **TODO marker precision** - Markers that introduce a string-literal line are flagged, while a TODO mentioned in prose stays quiet.
- **Random selection precision** - Sampling directly from an existing collection is exempt, while random values in a security context still report.
- **Go 1.22 range semantics** - Loop-variable rules apply per-iteration semantics, and a module with no Go directive is treated as Go 1.16.
- **Go toolchain pinned to 1.25.13** - Clears three standard-library `govulncheck` findings (GO-2026-6090, 6089, 5972) without suppressing the audit.
- **The Claude profile denies secret edits** - Secret paths and nine `.env` variants gain `Edit` denials; path-scoped `Write` rules never applied.
- **Deletes with a variable path block** - The deny guard rejects an unresolved expansion anywhere in the target, so `rm -rf cache/$TARGET` fails.
- **Post-turn scan limits fall back safely** - A nonnumeric limit reverts to the default instead of skipping every file while reporting clean.
- **GOAT Flow 1.15.1** - Refreshes Claude, Codex, and Copilot skills, safety hooks, and playbooks onto one Node hook launcher.

## v0.4.0 - 2026-06-14

Fewer false positives in the security, sensitive-data, and test-quality rules, plus a steadier agent hook. No schema or config changes from v0.3.0.

- **Generated-file handling** - The skip needs both `generated` and `DO NOT EDIT` and is Go-only, so a banner elsewhere no longer hides findings.
- **Sensitive-data false positives** - The scanner skips comments, `${name}` placeholders, `CHANGEME` examples, and PEM prose; real secrets flag.
- **Test-quality precision** - `no-failure-path` skips benchmarks and knows your own assertion helpers; `sleep-in-test` needs a real polling loop.
- **Explicit-file scans** - `analyse path/to/file.go` reads same-directory siblings for context, so cross-file false positives disappear.
- **SQL detection** - `sql-string-query` accepts queries built only from string literals, including bind parameters, and still flags interpolation.
- **Agent hook resilience** - `hook --diff HEAD` in a repo with no commits returns normal JSON with a warning and scans without diff filtering.
- **Docs and tooling** - `design.hotspot-file` is documented as score-neutral triage and `allowlists.secretPreviews` as preview-only.

## v0.3.0 - 2026-06-09

Codifies gruff's mission as a coding-agent guardrail for AI code a human can verify, and aligns the default pack to it: 83 rules across 11 pillars, 70 default-enabled.

- **BREAKING: `complexity.npath` removed** - Config now rejects the rule ID; drop the block or run `init --force --reset` (ADR-014).
- **BREAKING: `design.god-function` removed** - Correlated per-symbol findings cluster in scoring instead of a whole-function finding (ADR-018).
- **BREAKING: analysis JSON is `gruff.analysis.v2`** - Adds flat `line`/`column` and `stableIdentity`; the nested `location` stays for one release.
- **Agent hook contract** - New `hook --format json` emits the cross-port `gruff.hook.v1` contract for agent hooks, exiting 0 on advisory findings.
- **Diff-aware analysis** - `--changed-ranges`, `--since`, `--diff`, and `--changed-scope` score only what changed while still parsing the project.
- **Authoritative `paths.ignore`** - Ignores apply in every invocation, and new `check-ignore` reports exclusion with git-style exit codes (ADR-015).
- **Three-state baselines** - Every run classifies findings as `new`, `unchanged`, or `resolved`, with an opt-in `--baseline-show` (ADR-012).
- **Request-driven security rules** - Seven default-on rules trace request values into SSRF, path-traversal, redirect, XSS, XXE, and logging sinks.
- **Workflow security rules** - Five default-on rules flag unpinned actions, piped remote shells, broad permissions, and PR-exposed secrets.
- **Go-module and sensitive-data rules** - Two `go.mod` `replace` rules ship default-on, plus opt-in entropy, PII, and PHI detectors.
- **Default pack retuned** - Six convention rules move to opt-in and `complexity.cognitive` tightens to 25 (ADR-016).
- **Canonical text output** - Every command leads with a `gruff-go <version> <subcommand>` masthead and a shared `Composite:` and `Findings:` block.
- **Score clustering** - Correlated findings on one symbol bill the grade once instead of compounding; each finding is still reported (ADR-018).

## v0.2.0 - 2026-05-28

Severity harmonisation across the gruff family, per-command exit-code policy, and Markdown output. Hard-break with no deprecation cycle, per the pre-1.0 no-legacy-compat policy.

- **BREAKING: three severity buckets** - `advisory`, `warning`, and `error` replace the five old names, which are now rejected at load (ADR-009).
- **BREAKING: analysis schema `v0.1` → `v0.2`** - Severity keys become `{Advisory, Warning, Error}` and penalty weights collapse to `1 / 8 / 30`.
- **BREAKING: gate defaults split per command** - `analyse`/`summary` drop to `advisory`; `report`/`dashboard` drop to `none` and never exit 1.
- **BREAKING: `summary --format=json` is `gruff.summary.v2`** - A pillar digest replaces the full payload; use `analyse --format=summary-json`.
- **Per-command severity config** - New `minimumSeverity:` block sets a threshold per command; the CLI flag still wins (ADR-010).
- **`none` threshold value** - Accepted by `--min-severity` and `--fail-on` to report findings and still exit 0, the right default for inspection.
- **Markdown output** - `analyse --format=markdown` renders a CommonMark digest for CI logs and PR comments, with severity totals and top rules.
- **Canonical pillars table** - One 7-column table is shared by `summary` text, HTML, and Markdown, and always lists all ten pillars.
- **`penalty` field on pillars** - Reports the raw unclamped deduction, so you can rank the worst pillar once several have floored at 0.
- **Dashboard honours config** - The server consults `minimumSeverity.dashboard` when `--fail-on` is absent; the flag default previously overrode it.
- **`init --force` is safe on old configs** - Ignores, allowlists, thresholds, and options survive the regenerate instead of being overwritten.
- **Clearer schema-mismatch errors** - Config and baseline version errors name the expected version and the exact command that fixes it.
- **`acceptedAbbreviations` fix** - Only blank entries are rejected, and entries normalise to lowercase so `ID` and `id` are the same key.
- **Release tooling** - `publish-go-pkg.sh` verifies the tag against source metadata and rejects Go-invalid SemVer before creating it.
- **`docs/rules.md` accuracy** - `complexity.nesting-depth` and `complexity.npath` now document their real defaults, `maxDepth: 5` and `1024`.

## v0.1.1 - 2026-05-24

Onboarding, baselines, and 23 new default-enabled parser rules. Backwards-compatible with v0.1.0; schemas unchanged.

- **`gruff-go init`** - Writes a default `.gruff-go.yaml`; `--force` merges your existing overrides, and `--force --reset` overwrites from scratch.
- **First-run config prompt** - `analyse`, `summary`, `report`, and `dashboard` offer to generate a config, skipping the prompt in CI or with `-n`.
- **Fresh-start baselines** - `analyse --generate-baseline gruff-baseline.json .` captures a baseline from a clean scan in one step.
- **23 new default-enabled rules (41 → 64)** - Adds complexity, dead-code, maintainability, security, sensitive-data, and test-quality coverage.
- **Precision fixes** - `permissive-file-mode` ignores calls without `O_CREATE`, and `parallel-range-capture` only reports below Go 1.22.
- **CLI ergonomics** - `--fail-on` aliases `--min-severity` for family parity, and `--silent` aliases `--quiet`.
- **Shell completion** - `gruff-go completion [bash|zsh|fish]` prints a completion script, and a failed write now errors.
- **Dashboard `Options.Ready`** - An optional channel closes once the listener has bound, so tests can synchronise teardown without polling.
- **Release tooling** - `bump-version.sh` updates every version literal, and `preflight-checks.sh` adds `npm audit` and `govulncheck` gates.
- **Documentation** - New `docs/README.md` index and `docs/releasing.md` checklist; `allowlists.secretPreviews` controls redaction only.

## v0.1.0 - 2026-05-23

First public release. Parser-only Go code-quality scanner; six CLI commands; 41 rules across 9 pillars; six output formats; local HTML dashboard.

- **CLI commands** - `analyse`, `baseline`, `dashboard`, `report`, `summary`, and `list-rules`.
- **Rule catalogue** - 41 rules across 9 pillars, 40 of them enabled by default.
- **Configuration** - Strict `.gruff-go.yaml` schema with `.gitignore`-aware file discovery.
- **Workflow features** - Baselines and diff-mode track findings against a known-clean state or a base commit.
- **Output formats** - `text`, `json`, `summary-json`, `sarif`, `github`, and `html`.
- **Local dashboard** - The `dashboard` command serves the HTML report locally.
- **Schemas** - `gruff-go.analysis.v0.1`, `gruff-go.config.v0.1`, and `gruff-go.baseline.v0.1`, stable within `0.1.x`.
- **Install** - `go install github.com/blundergoat/gruff-go/cmd/gruff-go@v0.1.0` on Go 1.24+, or a prebuilt binary from the GitHub Release.
- **Known limitations** - Parser-only, with no type or SSA analysis; the dashboard accessibility review is ongoing.
