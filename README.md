# gruff-go

[![CI](https://github.com/blundergoat/gruff-go/actions/workflows/gruff-go.yml/badge.svg)](https://github.com/blundergoat/gruff-go/actions/workflows/gruff-go.yml)
[![Release](https://img.shields.io/github/v/release/blundergoat/gruff-go?sort=semver&color=blue)](https://github.com/blundergoat/gruff-go/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/blundergoat/gruff-go.svg)](https://pkg.go.dev/github.com/blundergoat/gruff-go)
[![Go Report Card](https://goreportcard.com/badge/github.com/blundergoat/gruff-go)](https://goreportcard.com/report/github.com/blundergoat/gruff-go)
[![License: MIT](https://img.shields.io/github/license/blundergoat/gruff-go)](LICENSE)

`gruff-go` is an opinionated, parser-only code-quality scanner for Go, built to govern AI-generated code. It reads Go packages without executing them, scores findings across 10 quality pillars, and emits reports for terminals, CI annotations, SARIF consumers, static HTML, and a local dashboard.

## Mission

gruff exists to make AI-generated code something a human can trust. Its primary use is a **coding-agent hook**: when an agent writes code, gruff is the gate that forces output a reviewer who didn't write it can actually sign off on. It optimises for three things:

- **Legible enough to verify** — a reviewer can confirm the code does what was asked.
- **Secure where the eye fails** — it catches the security classes human review reliably misses.
- **Tested for real, not padded** — it forces high-signal tests and rejects low-signal test ceremony.

The framing it encodes: *you are a coding agent, and a human who didn't write this code has to read, review, and trust it.* That is also why gruff can require doc comments even on a private one-liner (`docs.comment-rubric`) — not as ceremony, but because coding agents routinely produce code that superficially works while misunderstanding the requirement. Forcing the agent to state intent, usage, contract, and failure behaviour in prose gives the reviewer something to check the implementation against; a mismatch between the doc comment and the code is a signal the change needs a deeper look.

gruff is heuristic static analysis, not a proof: it can create the artifact a reviewer checks (a doc comment, an assertion) but cannot verify that artifact is truthful. Run it beside `go vet`, `staticcheck`, `govulncheck`, tests, and human review — as the forcing function that makes that review tractable, not a replacement for it.

## Status At A Glance

| Field | Value |
| --- | --- |
| Release line | `0.9.0` source tree |
| Runtime | Go `1.25+` |
| Module | `github.com/blundergoat/gruff-go` |
| Binary | `gruff-go` |
| Rule catalogue | 82 rules across 10 pillars; 62 enabled by default |
| Primary config | `.gruff-go.yaml` |
| Analysis schema | `gruff.analysis.v3` |
| Baseline schema | `gruff.baseline.v4` for new saves, `gruff.baseline.v3` for older input |
| Severity gate | `--fail-on` with `advisory`, `warning`, `error`, `none` |
| Dashboard | `127.0.0.1:8765` by default |

See the [0.9.0 changes](CHANGELOG.md) and [upgrade guide](UPGRADING.md) before updating CI. `summary` now uses your project baseline, so its totals and grade can change.

## Requirements

- Go `1.25` or newer, matching [`go.mod`](https://github.com/blundergoat/gruff-go/blob/main/go.mod).
- Git only for changed-region scans (`--diff-base`, `--since`, or `--diff`).
- No runtime dependencies outside the Go standard library.

gruff-go parses code with the Go it was built with. To scan code that declares generic methods, use a release binary or build with Go `1.27` or newer.

## Install

Pin the [published version](https://github.com/blundergoat/gruff-go/tags) as a project tool.

```bash
go get -tool github.com/blundergoat/gruff-go/cmd/gruff-go@v0.9.0
go tool gruff-go summary .
```

To build from source, clone the repository or start at the build step in an existing checkout.

```bash
git clone https://github.com/blundergoat/gruff-go.git
cd gruff-go
go build -o ./bin/gruff-go ./cmd/gruff-go
./bin/gruff-go --version
./bin/gruff-go --help
```

Linux, macOS, and Windows archives are attached to each [GitHub Release](https://github.com/blundergoat/gruff-go/releases). Releases include `checksums.txt`.

## Quick Start

Run the first scan from your project root. Gruff uses its built-in defaults when the project has no configuration.

```bash
go tool gruff-go summary .

# Inspect the current module.
go tool gruff-go analyse .

# Gate on warning and error findings.
go tool gruff-go analyse --fail-on warning .

# Check your unstaged edits. If git fails, the command fails too, instead of passing on an empty patch.
(set -o pipefail; git diff | go tool gruff-go analyse --diff - --fail-on warning)

# Check a coding agent's edits. Low-confidence findings are reported but do not fail the check.
go tool gruff-go hook --diff working-tree --fail-on warning --min-confidence medium .

# Emit SARIF for code scanning.
go tool gruff-go analyse --format sarif --fail-on error . > gruff.sarif

# Generate a fresh-start baseline.
go tool gruff-go analyse . --generate-baseline

# Start the local dashboard.
go tool gruff-go dashboard --project .
```

Subcommands parse flags before, between, or after positional path arguments. Put `--` before a path that starts with a dash.

## Commands

| Command | Purpose |
| --- | --- |
| `analyse` | Run rules over the supplied paths and emit a report. |
| `hook` | Emit the `gruff.hook.v2` JSON contract for coding-agent changes. |
| `summary` | Print a compact score, per-pillar counts, top rules, and top files. |
| `report` | Render static HTML or JSON to stdout or `--output <file>`. |
| `baseline` | Run a scan and write the current findings to a baseline file. |
| `init` | Write a compact [`.gruff-go.yaml`](https://github.com/blundergoat/gruff-go/blob/main/docs/configuration.md) that inherits rule defaults. |
| `migrate-config` | Rewrite a 0.5 config for the current schema, writing the result to a different file. |
| `check-ignore` | Report whether `paths.ignore` / gitignore would exclude given paths, and why. |
| `list-rules [rule-id]` | Print rule metadata as text or JSON, or show details for one rule. |
| `dashboard` | Serve the local browser dashboard. |
| `list`, `help` | Show command lists and command-specific help. |
| `completion` | Print a shell completion script. |

`analyze` is accepted as an alias for `analyse`.

Run `go tool gruff-go help <command>` for command-specific flags.

### Choosing which rules run

On `analyse` and `report`, omitting `--profile` is the same as using `--profile default`. Both keep the project's rule selection and scoring. Use `--profile security` to run only security and sensitive-data rules, even if project settings disable them. Only pillars with active rules count toward the profile grade.

On `analyse`, `--include-rule`, `--exclude-rule`, `--include-pillar` and `--exclude-pillar` choose which rules run. With `--profile security`, the command exits with code `2` if you include a rule or pillar outside the profile or exclude every rule. If a filtered save would discard unchecked reviews, it exits `2` and preserves the baseline. Use a separate filename for the filtered scan, or pass `--force` to discard those reviews.

### Choosing which findings to show

On `analyse` and `report`, display filters such as `--show-rule`, `--hide-rule` and `--show-pillar` leave the grade and exit code unchanged. The older plural aliases also filter the display.

For example, `--include-rules docs.package-comment` means `--show-rule docs.package-comment`. On `analyse`, the singular `--include-rule docs.package-comment` selects that rule for execution.

## Output Formats

`go tool gruff-go analyse --format <fmt>` accepts:

| Format | Use it for |
| --- | --- |
| `text` | Human terminal output. |
| `json` | Full `gruff.analysis.v3` report. |
| `summary-json` | Compact CI digest without the full finding list. |
| `sarif` | SARIF 2.1.0 for code scanning. |
| `github` | GitHub Actions workflow annotations. |
| `html` | Self-contained inspection report. |
| `markdown` | CI-ready Markdown summary for PR comments or job summaries. |

`go tool gruff-go report --format <fmt>` accepts `html` and `json`. See [`docs/output-formats.md`](https://github.com/blundergoat/gruff-go/blob/main/docs/output-formats.md) for schema details and HTML flags.

Both `analyse` and `summary` use the project’s `gruff-baseline.json`. To see reviewed findings, run `gruff-go summary --no-baseline .`. To use another file, run `gruff-go summary --baseline reviews.json .`.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | No finding met `--fail-on`, and no fatal diagnostic occurred. |
| `1` | At least one finding met `--fail-on`. |
| `2` | Invalid input or a fatal diagnostic such as config, parse, baseline, path, or diff failure. |

`--fail-on` defaults per command: `advisory` (every finding fails) for `analyse`, and `none` (never fails on findings) for `summary`, `report`, and `dashboard` — see [configuration](https://github.com/blundergoat/gruff-go/blob/main/docs/configuration.md#failon). Pass `warning` for a moderate gate or `error` for a strict gate.

If you used `--min-severity` to set the exit threshold in 0.5, switch to `--fail-on`. Since 0.6.0, `analyse`, `summary`, `report` and `hook` reject `--min-severity` with exit code `2` and point you to `--fail-on`.

To filter displayed findings by severity on `analyse`, `summary` or `report`, set `minimumSeverity` in `.gruff-go.yaml`.

## CI Usage

Generic CI command:

```bash
go tool gruff-go analyse --format github --fail-on warning .
```

SARIF upload jobs can use:

```bash
go tool gruff-go analyse --format sarif --fail-on error . > gruff-go.sarif
```

For incremental rollout, generate a baseline first and commit it after review; `analyse` applies a root `gruff-baseline.json` automatically. See [`docs/ci-integration.md`](https://github.com/blundergoat/gruff-go/blob/main/docs/ci-integration.md) for GitHub Actions and GitLab examples.

## Configuration

To share thresholds or ignore generated files, optionally create `.gruff-go.yaml` in the project root.

```bash
go tool gruff-go init
go tool gruff-go summary .
```

`gruff-go` auto-loads `.gruff-go.yaml` from the project root unless `--config <path>` or `--no-config` is supplied. Config validation fails closed on unknown keys, unknown rule IDs, unknown pillars, and invalid thresholds.

```yaml
schemaVersion: gruff-go.config.v0.1

paths:
  ignore:
    - "internal/generated/"

allowlists:
  acceptedAbbreviations: ["ID", "HTTP", "JSON", "AST"]

selection:
  excludeRules: []
  excludePillars: []

rules:
  complexity.cyclomatic:
    enabled: true
    threshold: 15
    severity: error
  naming.package-underscore:
    enabled: true
```

See [`docs/configuration.md`](https://github.com/blundergoat/gruff-go/blob/main/docs/configuration.md) for the full schema and validation rules.

## Rules And Pillars

`gruff-go` ships 82 rules across 10 pillars. The 62 rules enabled by default include all 23 security rules and `test-quality.self-comparison`, which flags Testify assertions that compare a value with itself. You can enable the other 20 rules in `.gruff-go.yaml`. The opt-in set covers the following checks.

- Convention-only naming and modernisation checks, parser-only dead-code candidates, PII/PHI sensitive-data detectors, and test checks for redundant assertions and unread case fields.
- `maintainability.exit-before-deferred-cleanup` warns when a command exits on failure before its deferred temporary file removal can run.
- Five sensitive-data rules turned off in 0.6.0 after scoring below 50% accuracy on small samples (fewer than ten findings each).
- `complexity.cyclomatic`, turned off in 0.6.0 after its upper-band findings measured below the accuracy floor.

| Pillar | Rules |
| --- | ---: |
| `complexity` | 3 |
| `dead-code` | 6 |
| `documentation` | 8 |
| `maintainability` | 5 |
| `modernisation` | 2 |
| `naming` | 7 |
| `security` | 23 |
| `sensitive-data` | 15 |
| `size` | 3 |
| `test-quality` | 10 |

See [`docs/rules.md`](https://github.com/blundergoat/gruff-go/blob/main/docs/rules.md) for rule IDs, severities, thresholds, and remediation guidance.

`list-rules` always shows the built-in defaults (severities, enablement and thresholds), as every gruff port does. It still loads `.gruff-go.yaml` and exits `2` if that file is broken, but it doesn't show the file's overrides.

## Baselines And Changed-Code Scans

Baselines suppress reviewed findings without disabling rules:

```bash
go tool gruff-go analyse --generate-baseline gruff-baseline.json .
go tool gruff-go analyse --baseline gruff-baseline.json .
```

`analyse` also applies a root `gruff-baseline.json` without `--baseline`; pass `--no-baseline` to see every finding. Matching is count-aware and line-insensitive. `gruff.baseline.v4` records each reviewed finding under a 16-hex SHA-256 `identity` (tool language, rule ID, project-relative path, and symbol plus declaration ordinal or normalized message) and an occurrence `count`. Reviewed findings stay quiet after line or metric shifts, while extra duplicates past the recorded count report as new. Older `0.5` baselines fail closed until migrated with `gruff-go baseline --migrate-baseline`. A v3 baseline from `0.8.0` still loads, but [save its replacement to a separate file](UPGRADING.md#upgrade-a-go-v3-baseline). The agent hook uses the same matcher for baseline and git-base new-only filtering.

Run `analyse . --generate-baseline` to save `gruff-baseline.json` at the project root. The next scan loads it automatically. In a folder shared with another Gruff tool, use a separate filename for each tool. For example, save with `--generate-baseline gruff-go-baseline.json` and load with `--baseline gruff-go-baseline.json`. Both paths start in the directory where you run the command.

The receipt counts accepted occurrences. Sensitive findings and findings whose symbol contains `#` stay visible and count towards the exit status. Only these unsaved findings can trip `--fail-on` during a successful save.

A narrower scan that would drop unchecked reviews exits `2` and leaves the file unchanged. Rerun the original scan or use `--force` if you intend to discard those reviews. Changed-line scans cannot save a baseline, even with `--force`.

Scans limited by `--profile security` or by rule or pillar selectors still suppress reviewed findings. They leave unseen entries unresolved because the scan may have skipped the rule that found them.

A diff scan can report a missing package comment on a different file in the same package. The baseline still recognizes the reviewed finding. A package with the same name in another directory needs its own review.

Use `--changed-ranges` to select lines without asking Git for a diff. You can also name a revision or pipe in a patch.

```bash
go tool gruff-go analyse --format json --changed-ranges "3-3,8-10" src/foo.go
go tool gruff-go analyse --format json --since HEAD src/foo.go
git diff | go tool gruff-go analyse --format json --diff -
```

Use `--diff working-tree`, `--diff staged`, `--diff unstaged` or `--diff <ref>` to ask Git for changes. For a base revision, `--diff-base <ref>` is the standard spelling across Gruff tools. `--since <ref>` also works.

- With `--diff staged`, Gruff checks the selected files for unstaged edits before and after parsing. If a file differs from the index, stage or stash the extra edits, or use `--diff working-tree` to scan both sets of changes.
- With `--diff -`, pipe in a patch. Git paths can be relative to the repository or a nested project. Gruff may consult Git to resolve them. If a valid patch selects no project files, Gruff skips parsing.

JSON keeps the `findings` array and reports the filtered count in `diff.filteredFindings` and `summary.suppressedFindings` when changed-region filtering is active.

## Dashboard

```bash
go tool gruff-go dashboard --project .
# Open http://127.0.0.1:8765/ in a browser.
```

The dashboard binds to loopback by default and refuses public hosts unless `--allow-public` is supplied. It has no authentication; treat the bind address as the safety boundary. See [`docs/dashboard.md`](https://github.com/blundergoat/gruff-go/blob/main/docs/dashboard.md) for the security model, postMessage protocol, and scan timeout behavior.

In polyglot repositories, `gruff-go`, `gruff-php`, and `gruff-py` all default to port `8765`; use `--port` when running multiple dashboards at the same time.

## Trust Boundary

Default scans are local source inspections. `gruff-go` parses Go source and selected text or config files; it does not execute target code, run tests, call build scripts, query vulnerability feeds, or replace type-aware tools. Git runs only for explicit diff scans. Sensitive-data findings emit a zero-payload marker — never raw secret bytes — such as `[redacted]`, `[redacted:aws-access-key]`, or a public scheme marker like `[redacted:connection-string:postgres]`. The most specific safe marker always prints automatically, with no preview allowlist to configure.

## Stability Contract

While gruff is pre-1.0, the CLI surface, rule IDs, finding fingerprints, baseline identity, and schemas named in this README are compatibility-sensitive within a patch series. Breaking changes to those surfaces land in a minor release and are called out in [`CHANGELOG.md`](CHANGELOG.md). Rule precision is calibrated by dogfooding this repository and by judging findings on the 12-repository Go corpus behind the 0.6.0 precision measurement.

## How It Compares

| Tool | Relationship |
| --- | --- |
| `go vet` | Type-aware checks for suspicious Go constructs. Run it before or beside `gruff-go`. |
| `staticcheck` | Deeper semantic linting. `gruff-go` focuses on scoring, baselines, reports, and project-level quality signals. |
| `govulncheck` | Vulnerability-feed-backed dependency and call-path checks. `gruff-go` does not query vulnerability feeds. |
| `gofmt` / `go fmt` | Formatting only. `gruff-go` does not format code. |
| Code review and tests | Still required; gruff findings are deterministic review prompts, not runtime proof. |

## Development

```bash
make check                        # gofmt, go vet, go test
bash scripts/preflight-checks.sh  # full release gate
```

`make check` is the edit-time floor. The release gate is `scripts/preflight-checks.sh`, which adds dependency and vulnerability audits, shell checks, docs drift checks, and a dogfood scan that must return grade A with zero findings on this repository. Read [`CONTRIBUTING.md`](https://github.com/blundergoat/gruff-go/blob/main/CONTRIBUTING.md) for workflow and test conventions.

## Documentation

[Upgrading](https://github.com/blundergoat/gruff-go/blob/main/UPGRADING.md) covers what breaks between lines and how to go back. [`docs/`](https://github.com/blundergoat/gruff-go/blob/main/docs/README.md) indexes the full set. The most-used entries:

- [Agent guardrail](https://github.com/blundergoat/gruff-go/blob/main/docs/agent-guardrail.md) - running gruff as a coding-agent hook: the loop, pre-commit, and CI gate.
- [Configuration](https://github.com/blundergoat/gruff-go/blob/main/docs/configuration.md)
- [Output formats](https://github.com/blundergoat/gruff-go/blob/main/docs/output-formats.md)
- [Rules](https://github.com/blundergoat/gruff-go/blob/main/docs/rules.md)
- [Dashboard](https://github.com/blundergoat/gruff-go/blob/main/docs/dashboard.md)
- [CI integration](https://github.com/blundergoat/gruff-go/blob/main/docs/ci-integration.md)
- [Releasing](https://github.com/blundergoat/gruff-go/blob/main/docs/releasing.md)
- [Changelog](CHANGELOG.md)
- [Contributing](https://github.com/blundergoat/gruff-go/blob/main/CONTRIBUTING.md)
- [Security](https://github.com/blundergoat/gruff-go/blob/main/SECURITY.md)

## Author

Built by [Matthew Hansen](https://www.blundergoat.com/about).

## License

[MIT](LICENSE)
