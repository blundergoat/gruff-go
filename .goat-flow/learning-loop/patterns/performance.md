---
category: performance
last_reviewed: 2026-12-07
---

# Performance Patterns

## Pattern: Keep rule metadata out of per-unit dispatch

**Created:** 2026-05-17

**Evidence:** OBSERVED

**Context:** `scripts/test-performance.sh --sweep` showed rule-set timings dominated by fixed per-scan dispatch overhead rather than one expensive rule. Before the registry change, the medium corpus measured `config-default` at `40.1 ms`, `no-config` at `28.0 ms`, and pathological `many-tiny-files` at `77.4 ms`.

**Approach:** Treat rule `Definition()` values and rule enablement as registry construction metadata, not hot-path work. Cache definitions in `internal/rule/rule.go` at `NewRegistryWithComposite`, precompute the active dispatch slices used by `Registry.Analyze`, and avoid duplicate byte-to-string conversion in `internal/parser/parser.go` before line counting. Protect the registry invariants with `internal/rule/rule_test.go` `TestRegistryCachesDefinitionsForDispatch` and `TestRegistryDoesNotDispatchDisabledRules` so future dispatch changes do not reintroduce per-unit definition allocation or disabled-rule calls.

**Result:** The post-change sweep measured `config-default` at `26.5 ms`, `no-config` at `18.5 ms`, and pathological `many-tiny-files` at `65.0 ms`.

## Pattern: Degrade deep source analysis and bind its performance baseline

**Created:** 2026-08-22

**Evidence:** ACTUAL_MEASURED

**Context:** A large `.go` file must remain eligible for size, sensitive-data, and configuration rules even when parsing and AST-backed rules would exceed a predictable cost budget. Skipping the file would make the performance safeguard remove security coverage.

**Approach:** Apply the paired line/byte check in `internal/parser/parser.go` (search: `func ParseWithBudget`) after Go source classification. On overflow, retain the raw source unit, emit the non-fatal `bounded-deep-scan` diagnostic, and omit its AST so `internal/analysis/runner.go` (search: `parserBudget`) keeps text-level analysis while naturally dropping syntax-dependent work. Keep the atomic CLI-over-config decision in `internal/cli/analyse_flags.go` (search: `deep-scan-budget`) and publish the same diagnostic through every reporter rather than treating degradation as an empty or skipped analysis.

**Measurement integrity:** `scripts/test-performance.sh` now rebuilds with `go build -trimpath` on every run, records the runtime-source, artifact, harness, toolchain, and host identities, and stores the comparand at `scripts/performance-baselines/linux-x86_64.json`. Its runtime-source and binary digests match the source-bound M11 cohort build. The sweep runs RSS probes from inside the hidden synthetic corpus so the measured command sees the same 501-file workload as the hyperfine cell.

**Verification:** `internal/analysis/runner_test.go` (search: `TestAnalyzeBoundedDeepScanRetainsTextRules`), `internal/parser/parser_test.go` (search: `bounded-deep-scan`), and `internal/report/machine_test.go` (search: `TestBoundedDeepScanDiagnosticReachesEveryRenderer`) protect retention, boundary, and visibility behavior.

## Pattern: Share a computed fact between rules through the rule Context

**Created:** 2026-12-07

**Evidence:** ACTUAL_MEASURED

**Context:** The function-length and contextual naming rules each computed the same code-bearing line set for a file, and the two range-loop rules read the same `go.mod` once for every file. In a CPU profile of a HashiCorp Vault scan, the `go.mod` lookup took 1.9% of samples.

**Approach:** Put a value that several rules need on `Context`, never in a package-level cache. A package-level cache outlives the run and returns a stale answer to the next scan in the same process. `internal/rule/rule.go` (search: `type unitFacts struct`) holds what the rules of one file share. The registry creates it for each file (search: `context.unitFacts = newUnitFacts`), so it is freed when that file's rules finish. `type runFacts struct` holds what one analysis call shares, and the registry creates it for each call. Both are nil when a test calls a rule with a zero `Context`; the accessor then computes a fresh value, so rule tests need no setup. Make each new fact safe to read from several goroutines: `sync.OnceValue` for a value of one file, a mutex for a map of one run. A rule must not change a value it shares.

**Result:** No profile sample fell in the `go.mod` lookup after the change, and all 15 pinned outputs of Gin, Prometheus and Vault stayed byte-identical.

**Verification:** `internal/rule/rule_test.go` (search: `TestRegistrySharesCodeBearingLinesWithinEachFile`), `internal/rule/naming_contextual_test.go` (search: `TestFunctionLengthAndContextualNamingComputeCodeLinesOnce`) and `internal/rule/test_quality_helper_and_parallel_test.go` (search: `TestNearestGoModVersionReadsEachGoModOncePerRun`).

## Pattern: Give a secret pattern a long literal that every match contains

**Created:** 2026-12-07

**Evidence:** ACTUAL_MEASURED

**Context:** Seven default secret rules searched every line of every file with a regular expression. In the Vault profile that search took 8.0% of CPU samples, and the Stripe pattern alone took 4.4% because it starts with an alternation, which leaves the regular-expression engine no literal prefix to jump to.

**Approach:** `internal/rule/sensitive.go` (search: `func requiredLiteral`) works out, from the pattern's own syntax tree, the longest literal text that every match must contain. The line scan (search: `func secretMatchesOnCodeLines`) skips a file that does not hold that text. The walk follows only parts that always take part in a match, so it gives nothing for an alternation, an optional part or a case-insensitive literal, and the scan then searches every line as before. When writing a new pattern, keep one literal of four or more characters outside any alternation: `(?:sk|pk|rk)_live_` gives `_live_`, while `(?:glpat|glptt|glrt|gloas)-` gives only `gl`, which most files contain.

**Result:** The line scan fell from 8.0% to 1.6% of samples, with the same findings.

**Verification:** `internal/rule/sensitive_test.go` (search: `TestRequiredLiteralIsPartOfEveryMatch`) pins the text for each pattern and checks every spelling a pattern allows; `TestRequiredLiteralGivesUpWhereAMatchCanLackTheText` covers the shapes that must give nothing.

## Pattern: Run per-file rules on a bounded pool and join their findings by file index

**Created:** 2026-12-07

**Evidence:** ACTUAL_MEASURED

**Context:** A scan ran every per-file rule on one goroutine, so a scan of a large repository used one CPU core for its rules.

**Approach:** `internal/rule/rule.go` (search: `func (r *Registry) analyzeUnits`) starts one worker for each CPU Go may use, at most eight and at most one for each file (search: `func unitWorkerCount`). Each worker takes the next file not yet started and stores that file's findings at the file's index. The findings are joined by index before the project rules, the composite rules and the final sort run, so they see the same sequence as with one worker. One file gets one worker and no goroutine. A rule's `AnalyzeUnit` therefore runs for several files at the same moment. It must not write anything another call can reach: no package-level variable, no map or slice the rule holds, nothing reached through `Context`, unless a lock guards the write. A test double that records its calls needs a lock too. The stub that recorded line sets in a shared map raced under `go test -race` as soon as the pool ran it. A worker catches a rule's panic and the registry raises it again on the calling goroutine, because a panic left on a worker ends the whole process, the dashboard server included. To choose the worker count in a test, set `runtime.GOMAXPROCS` and restore it in a cleanup; such a test must not call `t.Parallel`.

**Result:** Timed in turn with the previous build over seven runs, a scan of HashiCorp Vault took 1.83 s instead of 3.58 s and Prometheus 1.16 s instead of 2.23 s. All 15 pinned outputs of Gin, Prometheus and Vault stayed byte-identical. Six scans with a race-detecting build, with the default rules and with all 78, reported no data race.

**Verification:** `internal/rule/rule_test.go` (search: `TestRegistryAnalysesAsManyFilesAtOnceAsItHasWorkers`, `TestRegistryJoinsUnitFindingsInFileOrderWhicheverFileFinishesFirst`, `TestRegistryRaisesARulePanicOnTheCallingGoroutine`) and `internal/cli/cli_test.go` (search: `TestAnalyseReportIsTheSameWithOneRuleWorkerAndFour`). Run `go test -race ./internal/rule/... ./internal/analysis/...` after adding a rule.
