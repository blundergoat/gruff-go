# AGENTS.md - gruff-go

<!-- goat-flow version: 1.22.0 -->

Go code-quality scanner.

`gruff-go` is a parser-only Go static analysis CLI. Its mission is to govern AI-generated code: used as a coding-agent hook, it forces output a human who didn't write it can verify, trust, and sign off on — legible, secure where review misses, and honestly tested (no low-signal test bloat). Judge every default, threshold, and rule against that goal; full framing in [`.goat-flow/architecture.md`](.goat-flow/architecture.md) → Mission, recorded in [ADR-011](.goat-flow/learning-loop/decisions/ADR-011-mission-ai-generated-code-verifiability.md). The Go application lives under `cmd/gruff-go` (entrypoint) and `internal/` (analysis pipeline, rule registry, scoring, report rendering, dashboard). GOAT Flow lives alongside for agent guardrails and project memory under `.goat-flow/`, `.codex/`, and `.agents/`.

## Truth Order
1. The user's explicit request for the current turn.
2. This `AGENTS.md` instruction file.
3. `.goat-flow/architecture.md`, `.goat-flow/code-map.md`, and `.goat-flow/glossary.md`.
4. `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, and `.goat-flow/learning-loop/decisions/`.
5. Installed `.agents/skills/` and `.goat-flow/skill-docs/` references.

## Workspace Boundary
This checkout is the target project. Installed GOAT Flow package templates under `node_modules/@blundergoat/goat-flow/` are vendor reference material only; adapt them into target files instead of treating framework internals as project surfaces.

## Autonomy Tiers
**Always:** Read relevant project files before changing them. Run `make check` after touching Go source. Preserve existing user edits.

**Ask First:** Before changing `package.json`, `package-lock.json`, `.goat-flow/hooks/`, `.agents/hooks.json`, `.codex/config.toml`, `.codex/hooks.json`, `.goat-flow/config.yaml`, schema versions (`SchemaVersion` constants, `gruff-go.*.v0.1`, and the family-contracted `gruff.analysis.v3`, `gruff.summary.v3`, `gruff.baseline.v4`, read-only `gruff.baseline.v3` and `gruff.hook.v2`, whose shapes `FAMILY-CONTRACT.md` owns), the rule registry's `Defaults()` policy, or anything that flips the dogfood `go run ./cmd/gruff-go analyse .` from grade A. State the intended edit, the files read, any matching footgun/lesson entries, and the rollback command. For breaking CLI/schema changes, also note the `CHANGELOG.md` entry that will record the break.

**Never:** Do not edit `node_modules/`, `.idea/`, `.git/`, or other agents' instruction surfaces (`CLAUDE.md`, `.claude/`, `GEMINI.md`, `.gemini/`) unless the user explicitly widens scope. Do not bypass safety hooks (`--no-verify`, `--no-gpg-sign`).

## Hard Rules
- `AGENTS.md` is the Codex and Antigravity root instruction file; do not defer to `CLAUDE.md`.
- Skills in `.agents/skills/` are installed verbatim; project-specific knowledge belongs in `.goat-flow/`.
- Keep `AGENTS.md` concise; move domain and architecture detail to cold-path docs.
- Use `rg`/`rg --files` for search. Open matching learning-loop entries before acting.
- When a goat-* skill is active, its Step 0 satisfies READ and selects the mode; SCOPE still applies before writes, then resume at ACT.
- Most rules under `internal/rule/` ship `DefaultEnabled: true`. Convention-only rules are opt-in ([ADR-016](.goat-flow/learning-loop/decisions/ADR-016-default-pack-retune-to-verifiability-mission.md)), and rules that proved imprecise are opt-in or retired ([ADR-021](.goat-flow/learning-loop/decisions/ADR-021-rules-wrong-more-often-than-right-are-retired.md)). Default `--fail-on` is `advisory` after ADR-009, so every default-enabled rule fires on default scans regardless of severity tier. A new rule that would dominate default scans (high finding count or unproven precision) should ship `DefaultEnabled: false`, not at a higher severity tier to dodge the gate.
- `scripts/bump-version.sh <new-version>` updates the version in `internal/cli/cli.go`, `internal/analysis/report.go`, `internal/report/machine_test.go`, `package.json`, `package-lock.json` and the CLI goldens; do not edit those by hand. It does not update `CONTRIBUTING.md`, `docs/output-formats.md`, or line 1 of `CLAUDE.md` and `.github/copilot-instructions.md`, and its final check fails until they match.

## Commit Messages
Use conventional commits (`type(scope): subject` or `type: subject`). On a `<type>/<digits>` branch - feat, fix, chore, refactor, docs, test, perf, build, ci, or security - start the subject with `#<digits> `, taken from the branch name only; on any other branch use no prefix. Name the concrete behavior or surface instead of weak subjects such as "update things", and add a body when motivation or multi-axis scope is not obvious. Full guidance: `docs/coding-standards/git-commit-message.md`.

## Key Resources
- Learning loop: `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, `.goat-flow/learning-loop/decisions/`.
- Orientation: `.goat-flow/architecture.md`, `.goat-flow/code-map.md`, `.goat-flow/glossary.md`.
- Skill meta guidance: `.goat-flow/skill-docs/`; read only the relevant file.
- Tool playbooks: `.goat-flow/skill-docs/playbooks/README.md` is the CLI/MCP availability index (examples: `browser-use.md`, `page-capture.md`, skill-quality-testing); read before declaring tool unavailability.

## Essential Commands
- `bash scripts/preflight-checks.sh` — primary completion gate: metadata, dependency/vulnerability audits, shell checks, formatting, vet, tests, and dogfood scan.
- `make check` — gofmt + go vet + go test ./... (Go edit-time floor).
- `go run ./cmd/gruff-go analyse .` — dogfood scan; must return grade A with zero findings on `main`.
- `UPDATE_GOLDEN=1 go test ./internal/cli/...` — regenerate CLI golden snapshots after a rendered-format change. Always review the diff.
- `scripts/bump-version.sh <new-version>` — update the source and package version literals and regenerate goldens; version mentions in prose stay hand-edited.
- `node .goat-flow/hooks/deny-dangerous.mjs --self-test && node .goat-flow/hooks/deny-git-mutations.mjs --self-test && node .goat-flow/hooks/gruff-code-quality.mjs --self-test=smoke && node .goat-flow/hooks/post-turn-safety.mjs --self-test` — verify all four hooks `.goat-flow/config.yaml` enables. `post-turn-safety.mjs` accepts bare `--self-test` only; `--self-test=smoke` prints usage and exits 2 without running.
- `node node_modules/@blundergoat/goat-flow/dist/cli/cli.js audit . --agent codex` — GOAT Flow setup audit (use `--agent antigravity` for Antigravity).

## Execution Loop: READ → SCOPE → ACT → VERIFY

### READ
MUST read relevant files before changes. For analyser, rule, scoring, or report work, read the matching `internal/<pkg>/*.go` plus its `*_test.go`; rule fixtures are inline Go sources, and golden snapshots live under `internal/cli/testdata/`. For policy decisions, derive 2-4 search terms, read matching rows in each learning-loop `INDEX.md`, then open candidate entries; grep an individual bucket only after an index miss, and reword once before recording no hit. Before declaring any tool or capability unavailable, read the matching playbook in `.goat-flow/skill-docs/playbooks/` (e.g. `browser-use.md`, `page-capture.md`) and run that doc's "Availability Check" section verbatim — project-local CLI tools at `~/.local/bin/` are valid; do not conflate "no harness/MCP tool" with "no tool".
Before creating, changing, reviewing, consolidating, moving, or pruning tests, read `.goat-flow/skill-docs/playbooks/test-selection.md`.

### SCOPE
Declare mode, files allowed to change, non-goals, and max blast radius before writes. Stop and re-scope before crossing into schema versions, the rule registry's default policy, CLI flag surface, or vendored dependencies.

### ACT
MUST declare `State: [MODE] | Goal: [one line] | Exit: [condition]` before substantive work. Make the smallest project-specific change that satisfies the request. Prefer editing existing files; do not copy GOAT Flow setup templates verbatim into project docs.

For milestone work, run `node_modules/.bin/goat-flow plans time start <milestone-file> --category <product|proof|other>` before editing. Tick each completed task `- [x]` immediately. Run `node_modules/.bin/goat-flow plans time stop <milestone-file>` while waiting for approval and start again when work resumes. Add `--finalize` to the final stop.

### VERIFY
Run the narrowest real checks available and report literal pass/fail lines from this session. For Go edits, `make check` is the floor. For `.sh` edits, `shellcheck` when available plus `bash -n` at minimum. For rule or scoring changes, also run `go run ./cmd/gruff-go analyse .` and confirm the dogfood grade is unchanged.

**Hallucination red-flags:**
1. **Checks passed.** Do not claim tests or any check passed (`make check`, `shellcheck`, dogfood scan, goat-flow audit) without the literal pass/fail line copied verbatim from this session's run. Paraphrase, cached output, or prior-session results do not count.
2. **Completion.** Do not claim completion without listing the specific files changed this turn. If no files changed, say so.
3. **Fix verification.** Do not claim a fix works without re-running the reproduction that first showed the bug. "Looks correct" is not verification.
4. **Hedged claims.** "Should work", "probably fine", "looks good" are guesses, not evidence.

On completion or "passing" claims, comply with the **Rationalisations to reject** table and Proof Gate in `.goat-flow/skill-docs/skill-preamble.md` - do not restate, just comply.

## Definition of Done
- Changed files are listed in the final response.
- `bash scripts/preflight-checks.sh` passes, or its exact blocker is recorded; `make check` remains the floor after Go source changes.
- `CHANGELOG.md` carries an entry under `[Unreleased]` for any user-visible change.
- Router Table paths resolve on disk.
- New footgun, lesson, decision, or pattern entries include evidence.

## Artifact Routing
- Footguns: `.goat-flow/learning-loop/footguns/` after reading its `README.md`.
- Lessons: `.goat-flow/learning-loop/lessons/` after reading its `README.md`.
- Decisions: `.goat-flow/learning-loop/decisions/` after reading its `README.md`.
- Patterns: `.goat-flow/learning-loop/patterns/` after reading its `README.md`.
- Session continuity: `.goat-flow/logs/sessions/`.

## Quality Bar
Every line in this hot-path file must be a behavioral rule, scope boundary, command, verification gate, router pointer, or composition rule. Domain knowledge belongs in `.goat-flow/` cold-path files.

## Router Table
| Resource | Path |
|----------|------|
| Instruction file | `AGENTS.md` |
| Architecture | `.goat-flow/architecture.md` |
| Orientation | `.goat-flow/code-map.md`, `.goat-flow/glossary.md` |
| Learning loop | `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, `.goat-flow/learning-loop/decisions/` |
| Skill reference (meta) | `.goat-flow/skill-docs/` |
| Security policy (optional; read by `goat-security`) | `.goat-flow/security-policy.md` |
| Tool playbooks (README index for CLI/MCP availability checks; examples: browser-use, page-capture, skill-quality-testing) | `.goat-flow/skill-docs/playbooks/` — read BEFORE declaring a tool unavailable |
| Codex & Antigravity skills/config | `.agents/skills/`, `.agents/hooks.json`, `.codex/config.toml`, `.codex/hooks.json`, `.goat-flow/hooks/` |
| Application entrypoint | `cmd/gruff-go/main.go` |
| Application packages | `internal/{cli,source,parser,rule,config,baseline,diff,finding,scoring,analysis,report,dashboard,pathfilter}/` |
| Dogfood scanner config | `.gruff-go.yaml` |
| User-facing docs | `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/{rules,configuration,output-formats,dashboard,ci-integration}.md` |
| Release tooling | `scripts/preflight-checks.sh`, `scripts/bump-version.sh`, `scripts/test-performance.sh`, `Makefile` |
| Project package metadata | `package.json`, `package-lock.json`, `go.mod` |
| Commit guidance | `docs/coding-standards/git-commit-message.md` |
| Peer instructions | `CLAUDE.md`, `.github/copilot-instructions.md` |
| Workspace notes | `.goat-flow/logs/sessions/`, `.goat-flow/plans/` |
