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
| Release line | `0.6.0` package line |
| Runtime | Go `1.25+` |
| Module | `github.com/blundergoat/gruff-go` |
| Binary | `gruff-go` |
| Rule catalogue | 79 rules across 10 pillars; 61 enabled by default |
| Primary config | `.gruff-go.yaml` |
| Analysis schema | `gruff.analysis.v3` |
| Baseline schema | `gruff.baseline.v3` |
| Severity gate | `--fail-on` with `advisory`, `warning`, `error`, `none` |
| Dashboard | `127.0.0.1:8765` by default |

[`CHANGELOG.md`](CHANGELOG.md) records every change under `v0.6.0`, and [`UPGRADING.md`](https://github.com/blundergoat/gruff-go/blob/main/UPGRADING.md) states what each breaking change costs and how to go back.

## Requirements

- Go `1.25` or newer, matching [`go.mod`](https://github.com/blundergoat/gruff-go/blob/main/go.mod).
- Git only for changed-region scans (`--diff-base`, `--since`, or `--diff`).
- No runtime dependencies outside the Go standard library.

gruff-go parses code with the Go it was built with. To scan code that declares generic methods, use a release binary or build with Go `1.27` or newer.

## Install

Install as a project-pinned dev tool:

```bash
go get -tool github.com/blundergoat/gruff-go/cmd/gruff-go@v0.6.0
go tool gruff-go summary .
```

From a source checkout:

```bash
git clone https://github.com/blundergoat/gruff-go.git
cd gruff-go
go build -o ./bin/gruff-go ./cmd/gruff-go
./bin/gruff-go --help
```

Linux, macOS, and Windows archives are attached to each [GitHub Release](https://github.com/blundergoat/gruff-go/releases). Releases include `checksums.txt`.

## Quick Start

Run the first scan from your project root. Gruff uses its built-in defaults when the project has no configuration.

```bash
go tool gruff-go summary .

# Inspect the current module.
go tool gruff-go analyse .

# Raise the failure floor while exploring an existing codebase.
go tool gruff-go analyse --fail-on error .

# Emit SARIF for code scanning.
go tool gruff-go analyse --format sarif --fail-on error . > gruff.sarif

# Generate a fresh-start baseline.
go tool gruff-go analyse --generate-baseline gruff-baseline.json .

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
| `init` | Generate a default `.gruff-go.yaml`. |
| `migrate-config` | Rewrite a 0.5 config for the current schema, writing the result to a different file. |
| `check-ignore` | Report whether `paths.ignore` / gitignore would exclude given paths, and why. |
| `list-rules [rule-id]` | Print rule metadata as text or JSON, or show details for one rule. |
| `dashboard` | Serve the local browser dashboard. |
| `list`, `help` | Show command lists and command-specific help. |
| `completion` | Print a shell completion script. |

`analyze` is accepted as an alias for `analyse`.

Run `go tool gruff-go help <command>` for command-specific flags.

On `analyse` and `report`, `--profile default` keeps the configured rules and score, just like omitting the flag. `--profile security` enables security and sensitive-data rules even when project settings disable them. CLI filters then narrow the selection. Only pillars with active rules count toward the grade. The command exits with code `2` if the filters remove every rule or `--include-rule` names a rule outside the profile.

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

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | No finding met `--fail-on`, and no fatal diagnostic occurred. |
| `1` | At least one finding met `--fail-on`. |
| `2` | Invalid input or a fatal diagnostic such as config, parse, baseline, path, or diff failure. |

`--fail-on` defaults per command: `advisory` (every finding fails) for `analyse`, and `none` (never fails on findings) for `summary`, `report`, and `dashboard` — see [configuration](https://github.com/blundergoat/gruff-go/blob/main/docs/configuration.md#failon). Pass `warning` for a moderate gate or `error` for a strict gate.

**`--min-severity` is refused in 0.6.0.** It controlled the exit gate in 0.5 and returns in 0.7.0 as a display-only filter. Passing it to `analyse`, `summary`, `report`, or `hook` exits `2` and points you to `--fail-on`.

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

`gruff-go` ships 79 rules across 10 pillars. The 61 rules enabled by default include all 23 security rules. You can enable the other 18 rules in `.gruff-go.yaml`. The opt-in set covers the following checks.

- Convention-only naming and modernisation checks, parser-only dead-code candidates, PII/PHI sensitive-data detectors, and the static-analysis-redundant test candidate.
- Five sensitive-data rules turned off in 0.6.0 after scoring below 50% accuracy on small samples (fewer than ten findings each).
- `complexity.cyclomatic`, turned off in 0.6.0 after its upper-band findings measured below the accuracy floor.

| Pillar | Rules |
| --- | ---: |
| `complexity` | 3 |
| `dead-code` | 6 |
| `documentation` | 8 |
| `maintainability` | 4 |
| `modernisation` | 2 |
| `naming` | 7 |
| `security` | 23 |
| `sensitive-data` | 15 |
| `size` | 3 |
| `test-quality` | 8 |

See [`docs/rules.md`](https://github.com/blundergoat/gruff-go/blob/main/docs/rules.md) for rule IDs, severities, thresholds, and remediation guidance.

`list-rules` always shows the built-in defaults (severities, enablement and thresholds), as every gruff port does. It still loads `.gruff-go.yaml` and exits `2` if that file is broken, but it doesn't show the file's overrides.

## Baselines And Changed-Code Scans

Baselines suppress reviewed findings without disabling rules:

```bash
go tool gruff-go analyse --generate-baseline gruff-baseline.json .
go tool gruff-go analyse --baseline gruff-baseline.json .
```

`analyse` also applies a root `gruff-baseline.json` without `--baseline`; pass `--no-baseline` to see every finding. Matching is count-aware and line-insensitive. `gruff.baseline.v3` records each reviewed finding under a 16-hex SHA-256 `identity` (tool language, rule ID, project-relative path, and symbol plus declaration ordinal or normalized message) and an occurrence `count`. Reviewed findings stay quiet after line or metric shifts, while extra duplicates past the recorded count report as new. Older `0.5` baselines fail closed until migrated with `gruff-go baseline --migrate-baseline`. The agent hook uses the same matcher for baseline and git-base new-only filtering.

Changed-region scans use Git only when requested:

```bash
go tool gruff-go analyse --format json --changed-ranges "3-3,8-10" src/foo.go
go tool gruff-go analyse --format json --since HEAD src/foo.go
git diff | go tool gruff-go analyse --format json --diff -
```

`--diff` also accepts `working-tree`, `staged`, `unstaged`, or a base ref. JSON output keeps the normal `findings` array and reports the filtered count as `diff.filteredFindings` and `summary.suppressedFindings` when changed-region filtering is active. `--diff-base` is the family-canonical spelling of the same base-ref scoping; gruff-go accepts it and `--since` alike.

Display filters such as `--show-pillar`, `--hide-rule`, and `--show-rule` reduce report noise without changing which rules execute.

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
