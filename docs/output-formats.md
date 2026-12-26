# Output Formats

`gruff-go analyse --format <fmt>` accepts seven formats. Pick the one that matches the consumer - terminals get `text`, CI annotators get `github` or `sarif`, dashboards and report archives get `html`, GitHub PR comments and CI logs get `markdown`, automation gets `json` or `summary-json`. All formats share the same underlying `analysis.Report` data, so a JSON pipeline and a SARIF pipeline see the same findings, scores, and metadata.

The default is `text` if you omit `--format`.

## `text` (default)

Compact terminal-friendly output:

```text
gruff-go 0.8.0 analyse
Composite: A (95.83 / 100)
Findings: 1 total · 0 error · 0 warning · 1 advisory
Status: complete
Files: 1 checked · 0 skipped · list: paths.extensions.go.paths.scanned
Review: 1 active · 0 baselined
schema: gruff.analysis.v3
files: 1 scanned, 0 skipped
score coverage: complexity
score caveat: Composite grade is driven by 1 score-impacting pillar; clean pillars mean no above-threshold findings from configured rules, not broad risk coverage. Grade A averages higher-scoring pillars alongside failing (F) pillar: complexity.
complexity distribution: finding-only
findings:
- [advisory] complex.go:6 complexity.cognitive - function cognitive complexity is 26, above threshold 25
exit: 1
```

The text format is intentionally terse. For human review of a full run, prefer `--format html` and open it in a browser.

### Reading a scan

Both `analyse` and `summary` use the project’s `gruff-baseline.json`. To see reviewed findings, run `gruff-go summary --no-baseline .`. To use another file, run `gruff-go summary --baseline reviews.json .`. The grade excludes baselined findings. An incompatible baseline exits with code 2.

Read the status below the finding counts. A complete scan checked the selected files. An empty selection has no grade and can still have project findings. A partial scan grades only the files it checked. A failed scan has no grade. Both incomplete states exit with code 2. See `paths.extensions.go.paths.scanned` in the JSON report for the paths counted by `analysedFiles`.

The terminal lists security and sensitive-data findings first, then other errors, then the remaining findings. It shows up to ten examples per selected missing-documentation rule and counts the rest. Use `gruff-go analyse --format json .` for every active finding. SARIF and hook results also retain all rows.

### Summary scan surface

`gruff-go summary --format text` separates the files that reached Go parsing from files read for raw-text rules:

```text
files: 61 Go parsed, 4 text scanned, 0 failed, 6 skipped
```

`Go parsed` excludes Go files with parse or read diagnostics. `text scanned` counts successfully read configuration, workflow, module, and plain-text inputs used by sensitive-data, workflow-security, and dependency-posture rules. `failed` counts discovered inputs that could not be read or parsed.

Full analysis JSON keeps `summary.analysedFiles` as the combined discovered
Go-and-text count. Use `paths.extensions.go.paths.scanned` when a machine
consumer needs the exact file set.

## `json`

Use `json` for automation. Full reports use `gruff.analysis.v3`:

```sh
gruff-go analyse --format json --fail-on none . > analysis.json
```

Version 3 is the coordinated family machine contract. Paths are project-relative
POSIX paths, `run.projectRoot` is `.`, and unavailable optional fields are
omitted rather than encoded as `null` - except the scoring fields, which are
published as `null` rather than dropped. `score.composite.score`,
`score.composite.grade`, and each `score.pillars[].score` and
`score.pillars[].grade` are `null` when the run evaluated nothing at all: an
empty directory, or one whose every Go file failed to parse. A per-file row in
`score.topOffenders` always carries a number and a letter, because a run that
evaluated nothing produces no rows.

The canonical top-level sections are `schemaVersion`, `tool`, `run`,
`summary`, `score`, `diagnostics`, `findings`, `paths`, and
`suppressions`. `baseline`, `diff`, and `displayFilter` appear only when their
feature is present. `extensions` sits at three levels - top level, inside
`summary`, and inside `paths` - and gruff-go publishes Go-owned data at each one, so a
consumer that reads only the top-level key misses two of them. The example below
shows the top-level and `paths` keys; `summary.extensions` has the same shape.
The important shared shape is:

```jsonc
{
  "schemaVersion": "gruff.analysis.v3",
  "tool": { "name": "gruff-go", "version": "0.8.0" },
  "run": {
    "projectRoot": ".",
    "inputs": ["."],
    "format": "json",
    "failOn": "advisory"
  },
  "summary": {
    "analysedFiles": 65,
    "skippedFiles": 6,
    "ignoredPaths": 6,
    "missingPaths": 0,
    "diagnostics": 0,
    "findings": {
      "advisory": 0,
      "warning": 3,
      "error": 0,
      "total": 3
    },
    "findingsByPillar": { "complexity": 3 },
    "exitCode": 1
  },
  "score": {
    "composite": { "score": 95.87, "grade": "A" },
    "pillars": [],
    "topOffenders": []
  },
  "paths": {
    "analysedFiles": 65,
    "ignoredPaths": [],
    "details": [],
    "missingPaths": [],
    "extensions": { "go": { "paths": { "scanned": ["internal/foo/bar.go"] } } }
  },
  "diagnostics": [],
  "findings": [],
  "suppressions": []
}
```

A canonical finding uses one path key:

```jsonc
{
  "ruleId": "complexity.cyclomatic",
  "message": "function cyclomatic complexity is 31, above threshold 20",
  "file": "internal/foo/bar.go",
  "line": 42,
  "endLine": 78,
  "symbol": "DoTheThing",
  "severity": "warning",
  "pillar": "complexity",
  "secondaryPillars": [],
  "tier": "v0.1",
  "confidence": "high",
  "remediation": "Simplify the execution path: return early, merge branches that lead to the same result, and drop flags that steer later branches; moving branches into helpers leaves the path as hard to follow.",
  "fingerprint": "a3b1c2d4e5f6a7b8",
  "stableIdentity": "b8a7f6e5d4c2b1a3",
  "metadata": {
    "complexity": 31,
    "limitBand": "upper",
    "threshold": 20,
    "locationPrecision": "line-only"
  }
}
```

`column`, `endLine`, and `symbol` are omitted when unavailable. Metadata
declares `locationPrecision` as `scanner-pinpointed` when a column is known
and `line-only` otherwise. The v3 adapter preserves every fingerprint,
`stableIdentity`, score, grade, baseline result, and exit-code decision
produced by the native analyser.

Go-specific data stays in named extension containers:
`summary.extensions.go.summary` carries parser mode,
`paths.extensions.go.paths.scanned` carries the exact scanned set, and
`extensions.go.topLevel.rules` carries the active rule catalogue. Native score
honesty fields such as `coverage`, `complexityDistribution`, and
`complexityDistributionScope` remain inside `score`.

`paths.details` records each skipped path with `path`, canonical `reason`,
`source`, and `pattern` when a pattern caused the skip.
`paths.ignoredPaths` is its ordered path projection. `--include-ignored` can
include Git- or default-ignored files, while config `paths.ignore` still wins.

Changed-region runs report the removed count as
`diff.filteredFindings` and `summary.suppressedFindings`; the two values are
equal. Full scans omit both fields and omit `diff`.

`suppressions` is always present and contains one
`{index, rule, paths, symbol?, reason, suppressed}` row per configured
`sensitiveExclusions` entry, including entries that matched nothing.

The family's built-in test-path skip also publishes rows, after the configured ones,
numbered from `0` among themselves and marked `source: "built-in"`, which a
configured row never carries. It adds one row per file and rule it removed,
because every sensitive-data and security rule skips test, fixture and example files. Text
output labels them `builtInTestPath[<path>]`. The lockfile skip was removed in
0.6.0 with the entropy rule it existed for.

Another tool's suppression comment that names the same check as a gruff-go rule
suppresses that finding where it was written (FAMILY-CONTRACT.md section 13c):
gosec `#nosec G112`, `G402` or `G204`, gosec `G101` for every sensitive-data
rule, golangci-lint `//nolint:funlen`, zizmor
`# zizmor: ignore[unpinned-uses]` or `ignore[dangerous-triggers]`, and a bare
`#nosec`, `//nolint`, `//nolint:all` or `//nolint:gosec` for every security and
sensitive-data rule. Gruff checks comment syntax in Go, YAML, and dotenv files,
including dotenv variants such as `.env.local`. The comment must be on the
reported line or alone on the line above it. A `#nosec` naming only other checks,
such as `G304`, leaves the finding visible. Each suppression is counted in one row per file and rule,
after the built-in rows and numbered on from them, with `source: "inline"` and
the reason "Another tool's suppression comment names this check, so the finding
is suppressed where it was written." Text output labels these rows
`inline[<path>]`, and SARIF keeps each in-scope suppressed finding as a result carrying
`"suppressions": [{"kind": "inSource", "justification": <reason>}]`.

### Migrating v2 consumers

Version 3 is a hard break with no v2 writer or compatibility flag:

| v2 | v3 |
|---|---|
| `run.workingDirectory` | `run.projectRoot` with value `.` |
| `summary.filesScanned` and `summary.filesSkipped` | `summary.analysedFiles` and `summary.skippedFiles` |
| `summary.findingsCount` and `summary.countsBySeverity` | `summary.findings.total` and `summary.findings` |
| `summary.countsByPillar` | `summary.findingsByPillar` |
| `findings[].location` | flat `line`, optional `endLine`, and optional `column` |
| `score.composite` plus `score.grade` | `score.composite.score` plus `score.composite.grade` |
| `paths.scanned` | `paths.extensions.go.paths.scanned` |
| `paths.skipped` and `paths.missing` | `paths.details` and `paths.missingPaths` |
| top-level `rules` | `extensions.go.topLevel.rules` |
| top-level `suppressedCount` | `diff.filteredFindings` and `summary.suppressedFindings` |

## `summary-json`

Both `analyse --format summary-json` and `summary --format json` emit the
findings-free projection of analysis v3. The schema changes to
`gruff.summary.v3`, and only the top-level `findings` array is removed.

```sh
gruff-go analyse --format summary-json .
gruff-go summary --format json .
```

Counts, scores, diagnostics, paths, suppressions, baseline, diff, and extensions
therefore retain the analysis values for the same run.

## `sarif`

SARIF 2.1.0, compatible with [GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning), [GitLab SARIF reports](https://docs.gitlab.com/user/application_security/detect/sarif/), and any other SARIF consumer.

```bash
gruff-go analyse --format sarif . > gruff-go.sarif
```

The output includes:

- `runs[].tool.driver` with the resolved rule registry (one `rules[]` entry per active rule, carrying pillar, severity, confidence, capability, and tags under `properties`).
- `runs[].properties.suppressions` carrying configured exclusion and built-in/inline suppression audit rows.
- `runs[].results` with one entry per finding, mapping severity to SARIF `level`:
  - `error` → `error`
  - `warning` → `warning`
  - `advisory` → `note`
- `partialFingerprints.gruffFingerprint` carrying the durable gruff-go identity so consumers match findings across runs. `sensitive-data.*` results omit `partialFingerprints` and `properties.fingerprint` so code-scanning systems never store a durable fingerprint for a secret.

Upload via GitHub Actions:

```yaml
- name: Upload gruff-go SARIF
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: gruff-go.sarif
```

## `github`

GitHub Actions [workflow command](https://docs.github.com/en/actions/using-workflows/workflow-commands-for-github-actions#setting-an-error-message) annotations. One line per finding, emitted to stdout:

```text
::warning file=internal/foo/bar.go,line=42,endLine=78,title=complexity.cyclomatic::function cyclomatic complexity is 23, above threshold 20
```

Map of severity to GitHub level:

| gruff-go severity | GitHub level |
|-------------------|--------------|
| `error` | `error` |
| `warning` | `warning` |
| `advisory` | `notice` |

This format works whether the workflow uses `actions/checkout` directly or an annotated runner - GitHub pulls the annotations from stdout/stderr without any extra step. For richer Code Scanning integration, prefer `sarif`.

## `html`

Self-contained HTML inspection report. Inline CSS, no external resources, no fonts loaded over the network. Open it in any browser, attach it to a PR comment, archive it as a CI artefact, or load it via the local dashboard.

```bash
# Static report on disk.
gruff-go analyse --format html . > gruff-report.html

# With editor links.
gruff-go analyse --format html --report-editor-link vscode . > gruff-report.html

# With the interactive filter UI.
gruff-go analyse --format html --report-interactive . > gruff-report.html
```

### `--report-editor-link none|vscode|phpstorm`

Controls how file:line references render in the report:

- `none` *(default)* - selectable copyable `<span data-path="…">` with no `href`. Safe to ship as an artefact that opens on any machine.
- `vscode` - `<a href="vscode://file/{absPath}:{line}">` anchors. Clicking opens VS Code at the right line on a machine that has the editor installed.
- `phpstorm` - `<a href="phpstorm://open?file={absPath}&line={line}">` anchors. Same idea for JetBrains.

The absolute path is built relative to the working directory at render time, or to the `dashboard` command's `--project` when the report is served from there. The visible text always shows the project-relative path so it's portable; only the `href` carries the absolute path.

### `--report-interactive`

Adds an inline filter form above the findings list:

- **Severity** multi-select (canonical order `error → warning → advisory`).
- **Pillar** multi-select (alphabetically sorted, deduplicated from the actual findings in the report).
- **Path** text input (case-insensitive substring match against `data-file`).
- **Search** text input (case-insensitive substring match against rule ID + message).
- **Group by** radios: `none` (default), `file`, `rule`.
- **Clear all** button + live count via `aria-live="polite"`.

Filter state is mirrored into the URL hash with stable canonical ordering so deep-links and reload survive. Without `--report-interactive`, the report still emits `data-severity / data-pillar / data-file / data-rule / data-search` attributes on every finding row - only the form + script are omitted.

### What the report contains

Even without flags, the HTML report includes:

- Masthead with the run inputs, scope, format, fail-on threshold, and tool version.
- Verdict block with the tilted grade stamp (`A` through `F` plus numeric composite) and a data-driven subtitle.
- Score coverage caveat when the grade is clean, driven by one or two score-impacting pillars, or an `A`/`B` composite averaging any failing (`F`) pillar.
- Per-pillar grade grid with severity breakdowns.
- Top-offender file table with cyclomatic, finding count, score, and grade per file.
- Cyclomatic distribution histogram with a one-line finding-only summary.
- Findings list grouped by document order.
- Footer with version and schema metadata.

## `markdown`

CommonMark-flavoured markdown digest tuned for CI logs and GitHub PR comments. Use `--format markdown` (or the `md` alias) to emit a short header, severity totals, the canonical Pillars table, a compact top-rules block, and (when exclusions apply) a **Suppressions** section.

```bash
gruff-go analyse --format markdown . > gruff-report.md
gruff-go analyse --format md .
```

Output shape:

```markdown
# gruff-go report

Composite: **A (100.00 / 100)**
**Schema:** `gruff.analysis.v3`
**Files:** 148 scanned, 13 skipped
Findings: 0 total · 0 error · 0 warning · 0 advisory

## Pillars

| Pillar | Grade | Score | Findings | Advisory | Warning | Error |
|---|---|---:|---:|---:|---:|---:|
| complexity | A | 100.00 | 0 | 0 | 0 | 0 |
| ...
```

The Pillars table mirrors the cross-port summary harmonisation shape used by the text and HTML reporters: every applicable pillar is shown with grade, two-decimal score, finding count, and per-severity counts, sorted by findings descending then pillar ascending. Clean scans surface as grade A rows with score `100.00` and zero counts. The optional `## Top rules` section is omitted when no findings fired.

Pipe characters inside pillar names or rule IDs are escaped (`\|`) so the surrounding table row stays valid.

## Exit codes (shared across formats)

The chosen format does **not** change the exit code. All formats use:

| Exit | Meaning |
|------|---------|
| `0` | No findings at or above `--fail-on` and no run-invalidating diagnostics. |
| `1` | At least one finding at or above `--fail-on`. |
| `2` | Run-invalidating diagnostics (`invalidatesRun: true`: path missing, parse error, config error, baseline error, diff error) **or** invalid CLI input. |

Use `--fail-on` to set the exit threshold. The default for `analyse` is `advisory`.
Passing `--min-severity` exits with code `2`. To hide lower-severity findings without changing the exit code, set [`minimumSeverity`](configuration.md#minimumseverity) in `.gruff-go.yaml`.

The threshold applies only to findings: `--fail-on none` disables exit `1`,
but it cannot hide a missing path, parse failure, baseline load failure, diff
failure, invalid configuration, or invalid CLI input. Those failures always exit
`2`. Analysis diagnostics retain severity `error` as descriptive output; the
presence of any run-invalidating diagnostic (`invalidatesRun: true`), not a second severity threshold, determines exit `2`.
Non-fatal caveats such as `bounded-deep-scan` (`invalidatesRun: false`) inform the caller without flipping a clean scan to exit `2`.

On both `analyse` and `report`, display-only filters (`--show-rule`, `--hide-rule`, `--show-pillar`, `--hide-pillar`) narrow the printed findings without changing rule execution, full-scan headline totals, scores, or the exit code.

Agent `hook` mode has one intentional advisory exception: ignored or skipped
explicit paths are reported in-band and exit `0`. Genuine hook configuration,
analysis, or internal failures remain exit `2`.

## Schemas

| Schema | Used by | File |
|--------|---------|------|
| `gruff.analysis.v3`      | `json` | `internal/analysis/report.go` |
| `gruff.summary.v3`       | `summary-json`, `summary --format json` | `internal/analysis/report.go` |
| `gruff-go.config.v0.1`   | `.gruff-go.yaml` config loader | `internal/config/config.go` |
| `gruff.baseline.v3` | `baseline` subcommand, `--generate-baseline` | `internal/baseline/baseline.go` |
| `sarif-2.1.0`            | `sarif` | `internal/report/machine.go` |
