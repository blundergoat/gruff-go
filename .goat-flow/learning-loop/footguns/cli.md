---
category: cli
last_reviewed: 2026-12-13
---

# CLI Argument Footguns

## Footgun: a directory symlink loses its name during discovery and Git comparison

**Status:** active | **Created:** 2026-12-13 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Check descendant exclusions through a same-project link as well as a linked module. Keep each input's original name alongside its resolved path.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** Compare `check-ignore alias/hidden.go`, `analyse alias` and `hook --diff HEAD alias` with a visible sibling and an excluded file. Name the real file separately too. An exclusion written only for the alias must stay local to that walk.

If the link points to the project root, check baseline counts too. A walk that skips a file only under the link name is partial. Before this check, the scan marked one unread finding resolved and stale. See `internal/analysis/runner_baseline_test.go` (search: `TestIgnoredLinkDoesNotCountAsAWholeProjectScan`).

At `8e0e8a0`, `alias` pointed to `real` in the same project. The config excluded `alias/hidden.go`. Naming the file honoured the exclusion, but walking `alias` reported three findings in `real/hidden.go`. Adding a nested `go.mod` changed the root and hid the bug. After the live walk was fixed, the hook still failed on a parse error in the excluded file because the Git export contained only the real directory.

**Evidence:** `internal/source/source.go` (search: `func (w *discoveryWalker) walkDirectory`) checks both names. `internal/cli/hook_base.go` (search: `func pathsRelativeToProject`) keeps aliases by surviving input index. `internal/source/source_test.go` (search: `TestDiscoverLinkedDirectoryExclusions`) covers overlapping inputs. `internal/cli/positional_test.go` (search: `TestLinkedDirectoryWithinProject`) checks the Git comparison.

## Footgun: Go's `flag` package stops parsing at the first operand

**Status:** active | **Created:** 2026-08-12 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** A new subcommand must route through `parseCommandArguments`, never `FlagSet.Parse`; and a command that consumes no operands must reject them rather than let `Args()` fall on the floor.
**Trigger phase:** ACT

hallucination-risk: high (the stdlib behaviour produces no error and no warning — a flag placed after a path is simply absent, so the command runs successfully with the wrong configuration and every surface reports success)

Go's `flag.FlagSet.Parse` stops at the first non-flag token and leaves everything after it in
`FlagSet.Args()`. It does not error. A subcommand that treats `Args()` as paths therefore accepts
flags as filenames, and a subcommand that ignores `Args()` accepts them as nothing at all. Both
failures are silent.

Evidence:

- `internal/cli/flags.go` (search: `func parseCommandArguments`) — the repair. Before it existed,
  `analyse <path> --format json` emitted TEXT and exited 2 while
  `analyse --format json <path>` emitted JSON and exited 0. A bogus flag was rejected in front and
  ignored behind: `analyse --bogus <path>` exited 2, `analyse <path> --bogus` scanned and exited 0.
- `internal/cli/flag_order_test.go` (search: `TestPathCommandsAcceptFlagsAfterPaths`) — the six
  operand-accepting commands are pinned by a byte-identical-stdout comparison. The affected set is
  `analyse`, `baseline`, `summary`, `report`, **`hook`**, and **`check-ignore`**. `hook` matters
  most: it is the port's primary surface.
- Measured 2026-08-12, the second half of the same trap in commands that take no operands:
  `list-rules --no-config --format text ./nonexistent-path-xyz` exited **0** with the full rule list,
  operand discarded. `dashboard --no-config --port 38517 main.go` **bound a listener** and ran until
  killed, scanning whatever `--project`/`--paths` resolved to and never the path the user named.
  `completion bash extra` used `Arg(0)` and dropped the rest.
- `internal/cli/init.go` (search: `init takes no positional arguments`) — the one command that got
  this right from the start, and the template the others now copy.
- `internal/cli/dashboard.go` (search: `dashboard takes no positional arguments`) and
  `internal/cli/positional_test.go` — the repair for the no-operand half.

What this means in practice:

- `parseCommandArguments` partitions arguments into flags and operands, lets a registered
  non-Boolean flag claim its following token even when that token starts with `-`, then re-parses
  with a synthetic `--` so reordered operands stay positional. `--` and a bare `-` still terminate.
- Adding a subcommand means two decisions, not one: parse through `parseCommandArguments`, **and**
  decide what `NArg()` means for that command. There is no safe default — ignoring `Args()` is the
  silent-failure path.
- `dashboard` is the trap's worst shape because a rejected operand is cheap and an ignored one starts
  a server that scans the wrong tree. Prefer rejecting over guessing which flag the operand meant.
- All five gruff ports hit this class in their own argument layers, so a port-local fix is not a
  family fix. The gruff family contract governs the shared CLI surface and is maintained outside this
  repository; as of 2026-08-12 its CLI-surface section covers flag acceptance and input kinds but has
  no argument-ordering clause, so cross-port agreement here rests on convention rather than contract.

How to avoid:

- Never call `FlagSet.Parse` directly in `internal/cli`. Grep before adding a command:
  `rg -n 'flags?\.Parse\(' internal/cli` should return nothing.
- After adding a command that takes paths, add its row to `TestPathCommandsAcceptFlagsAfterPaths`.
  After adding one that does not, add its row to `TestCommandsRejectUnusedPositionalArguments`.
- When auditing which commands are affected, do not trust a `flag.NewFlagSet` grep as the answer.
  It over-matches commands that never consume operands and says nothing about which ones do. The
  question is what happens to `Args()`, so grep `\.Args\(\)` and `NArg\(\)` and read each site.

## Footgun: `go run` does not propagate the program's exit code

**Status:** active | **Created:** 2026-08-12 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Verify any CLI exit-code contract with a compiled binary; a `go run` exit status is evidence of nothing but success versus failure.
**Trigger phase:** VERIFY

hallucination-risk: medium (the number looks like a real exit code and is plausible — `1` where the program returned `2` — so it silently corrupts an exit-code table nobody re-checks)

`go run` exits **1** whenever the program exits non-zero, printing `exit status N` to stderr rather
than adopting `N`. gruff-go's exit contract distinguishes `0`, `1` (findings gated), and `2` (invalid
input or fatal diagnostic), so measuring it through `go run` collapses two of the three states.

Evidence:

- Measured 2026-08-12. `go run ./cmd/gruff-go check-ignore --no-config` reported exit **1**. The same
  invocation from a compiled binary reported exit **2**, which is what
  `internal/cli/check_ignore.go` (search: `check-ignore requires at least one path`) actually
  returns. A remediation plan's defect table recorded the wrong `1` from the `go run` measurement and
  had to be corrected during execution.
- `README.md` (search: `Invalid input or a fatal diagnostic`) — the three-state contract this
  destroys.

What this means in practice:

- `go run` is fine for reading output and for pass/fail. It is not fine for any assertion of the form
  "this exits 2".
- Redirecting stderr hides the `exit status N` line that would otherwise give the game away, so the
  common `>/dev/null 2>&1; echo $?` idiom is the exact shape that produces a wrong number silently.

How to avoid:

- `go build -o <tmp>/gruff-go ./cmd/gruff-go` first, then measure the binary. The dogfood and
  preflight paths already do this.
- In Go tests, call `Main(...)` directly — `internal/cli/flag_order_test.go` (search:
  `func captureCLIResult`) returns the real integer with no subprocess in the way.

## Footgun: `size.function-length` and `size.parameter-count` trade against each other when you extract from `runAnalyse`

**Status:** active | **Created:** 2026-09-21 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** When shortening a long CLI function by extracting a branch, make the extraction a method on
the type that already holds the values it needs. A free function has to take them as parameters and trips the
other size rule.
**Trigger phase:** ACT

The sibling entry in `setup.md` covers this rule firing when a value is threaded **through** the CLI. This is the
opposite move and it fires too. `runAnalyse` (`internal/cli/cli.go`, search: `func runAnalyse`) reached 81 code
lines against a threshold of 80 after M46's decisions 4 and 5 each added one, and the dogfood scan dropped to
`size.function-length ... 81 code lines, above threshold 80`.

Extracting the `--generate-baseline` branch into a free function cleared it and immediately produced
`runGenerateBaseline function has 8 parameters, above threshold 5`, because that branch needs the flag values,
the registry, the ignore paths, the config and the deep-scan budget. Making it a method on `analyseFlagValues`
(search: `func (values analyseFlagValues) baselineScan`) left five parameters, which is at the threshold and
passes, and the scan returned to `A 100.00/100, 0 findings`.

Both thresholds are the port's own dogfood configuration, so the scan is the only thing that reports them: run
`gruff-go analyse .` after any edit to a long CLI function, not only after adding a feature.

## Footgun: `path.Match` class syntax is narrower than Git's, so a rewritten `.gitignore` pattern can become a dropped line

**Status:** active | **Created:** 2026-12-04 | **Evidence:** OBSERVED
**Decision changed:** Before rewriting Git pattern syntax for `path.Match`, check each result against `git check-ignore`, including classes that start with `]` or `-`.
**Trigger phase:** ACT
**Caught at:** VERIFY

gruff-go's `.gitignore` matcher hands each segment to `path.Match` (ADR-005). Git reads a `]` or `-` placed first in a class as a member, while `path.Match` rejects both there. A rejected segment is dropped as malformed and the scan reports a `gitignore-parse-error` skip.

In 0.7.0 M09 the first rewrite of `[!a]` to `[^a]` also turned `[!-a].go` and `[!]a].go` into dropped lines. A review caught it, and the rewrite now escapes a `]` or `-` after the rewritten `!`. `withPathMatchClassNegation` in `internal/source/gitignore.go` (search: `which path.Match accepts only escaped`) holds the escape.

M29 fixed the leading members in `[]a]`, `[^]a]`, `[-a]` and `[^-a]` in the same adapter. `matchBytes` in `internal/source/gitignore.go` gives classes and `?` Git's byte semantics. When `*` retries at a UTF-8 continuation byte in that encoding, `path.Match` decodes it as `RuneError`. The adapter excludes that value so a wildcard cannot match half an encoded byte. `TestMatcherBracketClassesAgreeWithGit` in `internal/source/gitignore_test.go` verifies the cases with live Git.
