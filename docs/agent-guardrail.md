# Using gruff as an agent guardrail

gruff-go's purpose is to make AI-generated code something a human can trust:
legible enough to verify, secure where review misses, and tested for real rather
than padded with low-signal ceremony. See the [README mission](../README.md#mission)
for the framing and [ADR-011](../.goat-flow/learning-loop/decisions/ADR-011-mission-ai-generated-code-verifiability.md)
for the decision record.

This page is about deploying gruff for that purpose: as a gate on code a coding
agent produced and a human now has to sign off on.

## The loop

The guardrail is a cycle, not a one-shot scan:

1. The agent writes or edits code.
2. gruff scans it and emits findings (legibility, security, test quality).
3. The agent fixes the findings before handing off.
4. A human reviews code that is already legible, documented, and honestly tested.

Run gruff at step 2 as a non-optional step in the agent's edit loop, and again at
commit and in CI. The point is that the human at step 4 never sees the noise -
they see code that already clears the bar, with doc comments to check the
implementation against.

> Commands below use `gruff-go`; substitute however you installed it
> (`go tool gruff-go`, `./bin/gruff-go`, or a binary on `PATH`).

## Wiring it in

### In the agent loop (primary)

Run after the agent edits, and gate on every finding so the agent clears it all
before a human looks:

```bash
gruff-go analyse --fail-on advisory .
```

To judge the agent on its own work rather than the whole repo, scan only the
changed region with the diff-aware flags - `--diff`, `--since`,
`--changed-ranges`, and `--changed-scope symbol|hunk`. See
`gruff-go analyse --help` and [CI Integration](ci-integration.md) for the exact
recipes. Feed the findings back to the agent and re-run until clean.

Agent harnesses that consume `gruff-go hook --format json --diff ...` receive the
stable `gruff.hook.v2` payload. In a new git repository with no commits yet,
`--diff HEAD` cannot resolve a base; hook mode writes an actionable stderr
diagnostic and falls back to scanning the requested paths without diff/new-only
filtering rather than dropping the JSON contract.

While merge conflicts remain, `--diff unstaged` checks each conflicted file in
full. `--diff staged` exits with code 2 and names the files, because Git has no
single staged version of them. Both apply to `analyse` and `hook`.

With `hook --diff -`, whole-file findings such as `size.file-length` appear for
files that the patch adds, renames or copies. They stay hidden for files that it
only edits, because a patch cannot show whether such a finding is new.

### Report size crossings

Check `hook --capabilities` for `supports.sizeBandCrossings` and use the
option in `flags.sizeBandCrossings`. Existing commands keep their behaviour.

```bash
gruff-go hook --report-size-crossings --diff working-tree --fail-on warning --min-confidence medium .
```

This compares the working tree with `HEAD`. Use `--diff <ref>` to select a
single commit. The hook reports an already oversized function once when
its length moves from below 1.5 times the `size.function-length` limit
to that boundary or above. Both measurements must use the same limit
and match the same declaration in the changed scope. Functions that share a
name in one file are matched in order, but only if both versions have the same
number of them. Otherwise the hook reports no crossing for that name.
Growth within a band adds no finding. First violations follow the usual rules.

Use this option without `--baseline` or `--fail-on-new`. Staged, unstaged,
stdin, range and mixed selectors are unsupported. An invalid request or
unusable Git base exits with code 2. A crossing keeps its severity and
confidence. It exits with code 0 by default or 1 when the gate blocks it.

### Respecting `paths.ignore` (authoritative in every mode)

A hook passes gruff the exact files the agent changed - explicit paths, not a
project walk. `paths.ignore` in `.gruff-go.yaml` is authoritative in **every**
invocation shape: a path matching it produces no findings whether it arrives via
a directory scan, an explicit file argument, or any diff/changed-region mode, and
`--include-ignored` (which opts into git/default-ignored paths) never overrides
it. So the agent is never asked to "fix" a file the project deliberately
excludes - generated code, vendored trees, fixtures. Excluded files still appear
in the report's `paths.details` with `reason`, `source`, and the matching `pattern`, so
the hook can explain the exclusion rather than silently dropping the file.

To decide whether to invoke gruff on a file at all - before any analysis - use
`check-ignore`, which shares analyse's config resolution and ignore engine and
does no scanning:

```bash
# Skip gruff entirely for files gruff would ignore (JSON is the agent contract).
if [ "$(gruff-go check-ignore --format json "$file" | jq -r '.[0].ignored')" = "true" ]; then
  exit 0   # out of scope; nothing for the agent to fix
fi
gruff-go analyse --fail-on advisory "$file"
```

`check-ignore` mirrors `git check-ignore` exit codes (0 = at least one path
ignored, 1 = none, 2 = error), so it also composes in plain shell without `jq`.

### Pre-commit hook

```bash
# .git/hooks/pre-commit
gruff-go analyse --fail-on warning . || {
  echo "gruff: fix findings (or scope with --baseline) before committing" >&2
  exit 1
}
```

### CI gate

Run gruff in CI and upload SARIF for code scanning; see
[CI Integration](ci-integration.md) for the GitHub Actions recipe and exit-code
semantics.

```bash
gruff-go analyse --format sarif --fail-on error . > gruff.sarif
```

### Existing codebases

Adopt without drowning in legacy debt: baseline the current findings, then gate
only on new ones.

```bash
gruff-go analyse --generate-baseline gruff-baseline.json .
gruff-go analyse --baseline gruff-baseline.json --fail-on advisory .
```

Baseline and hook new-only filtering share one `gruff.baseline.v4` matcher: each entry stores a line-insensitive 16-hex SHA-256 `identity` and an occurrence `count`. A reviewed finding can move lines without resurfacing, and extra duplicates past the recorded count report as new. Baselines from `0.5` fail closed until migrated with `gruff-go baseline --migrate-baseline`. The hook also reads a v3 baseline and names the format it read in `run.baseline.schemaVersion`. It reports `baseline-review-required` when a v3 review of a shown finding [has to be checked again](../UPGRADING.md#upgrade-a-go-v3-baseline).

## How the rules serve the mission

| Axis | What enforces it |
| --- | --- |
| Legible enough to verify | `size.*`, `complexity.*`, and `docs.*` — including `docs.comment-rubric` with `minWordsBeyondSymbol` set (rejecting name-restatement comments) and `docs.missing-param-doc` / `docs.missing-return-doc` so comments state intent a reviewer can verify against the code. |
| Secure where the eye fails | the `security.*` and `sensitive-data.*` pillars. |
| Tested for real, not padded | `test-quality.*` — `empty-test`, `duplicate-test-body`, `sleep-in-test`, `helper-missing-t-helper`, `tempdir-misuse`, and `fatal-in-goroutine` — which catch empty, duplicated, flaky, and misstructured tests. |

Tune these in [Configuration](configuration.md); the full catalogue is in
[Rules](rules.md).

## Triage actions

Treat every finding as requiring one explicit action before handoff:

| Action | Use when | Agent response |
| --- | --- | --- |
| `APPLY` | The finding names a local, mechanical fix. | Edit the code and rerun gruff. |
| `APPLY-WITH-CHECK` | The fix changes behaviour, security posture, concurrency, or test intent. | Edit, then run the relevant test or reproduction before rerunning gruff. |
| `CONFIGURE` | The finding is legitimate but the project policy differs from the default rule pack. | Change config only with maintainer intent; record why the rule or path is out of scope. |
| `BASELINE` | Existing debt should be tracked without blocking unrelated new work. | Generate or refresh a baseline and keep new findings gated. |
| `LARGER-REFACTOR` | The finding points at a real design issue that is too broad for the current change. | Leave an explicit follow-up with the underlying findings grouped; do not hide the signal. |
| `SKIP-CODEBASE` | The path is generated, vendored, fixture-only, or otherwise outside the review boundary. | Use `check-ignore` / `paths.ignore` so gruff reports the skip instead of asking for a code edit. |

## Recommended settings for agent-generated code

- **`--fail-on advisory` inside the agent loop.** The agent should clear
  everything; do not let it defer findings to the human reviewer.
- **Enable `docs.comment-rubric`'s checks and set its signal floor.** The rule
  is on by default, but its `require*` checks and `minWordsBeyondSymbol` are
  off. A positive `minWordsBeyondSymbol` stops the agent from satisfying the doc
  requirement with a comment that just restates the symbol name; without it,
  documentation becomes ceremony.
- **Gate on the diff, baseline the rest.** New code clears the full bar; legacy
  debt is tracked, not blocking.

## Honest limit

gruff is parser-only heuristic analysis, not a proof. It can force the agent to
*produce* the artifact a reviewer checks - a doc comment, an assertion - but it
cannot verify that artifact is *truthful*: a doc comment can lie, an assertion
can be vacuous. That judgement stays with the human (or a semantic/LLM review
step). gruff makes the final review tractable; it does not replace it. Run it
beside `go vet`, `staticcheck`, `govulncheck`, and tests.
