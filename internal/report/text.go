// Package report renders gruff-go analysis results into output formats.
//
// Plain-text output favours deterministic sections and one-line findings for terminal review.
// WriteText lays out an analyse report in a fixed order: header, diagnostics, findings, suppressions, baseline lines and the exit code line.
package report

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/blundergoat/gruff-go/internal/analysis"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/rule"
)

// WriteText renders the complete report in the human-readable CLI format.
//
// writer receives each section of report in order: header, diagnostics, findings, suppressions, baseline lines, and the exit code line.
// It stops at the first write that fails and returns that error, leaving partial output; it returns nil once the exit line is written.
func WriteText(writer io.Writer, report analysis.Report) error {
	if err := writeTextHeader(writer, report); err != nil {
		return err
	}
	if err := writeTextDiagnostics(writer, report.Diagnostics); err != nil {
		return err
	}
	if err := writeTextFindings(writer, report.Findings); err != nil {
		return err
	}
	if err := writeTextSuppressions(writer, report.Suppressions); err != nil {
		return err
	}
	if err := writeTextAppliedBaseline(writer, report.Baseline); err != nil {
		return err
	}
	if err := writeTextBaselineStatus(writer, report.Baseline); err != nil {
		return err
	}
	return writeTextExit(writer, report)
}

// writeTextSuppressions writes the family suppression total with one clause per suppression row, so no accepted suppression is invisible.
//
// Both text surfaces that apply the exclusions, analyse here and summary in WriteSummaryText, share this writer, so the audit reads the same.
// A run with no sensitiveExclusions, built-in or inline suppression rows writes nothing, leaving default output unchanged.
//
// writer receives the suppressed findings line; summaries holds one row per suppression, including entries that suppressed nothing.
//
// Each row adds its Suppressed count to the total and one clause to the line.
// Built-in rows are labelled by class and first path, inline rows by the commenting file, and every other row by its sensitiveExclusions index.
//
// It returns nil without writing when summaries is empty; otherwise it returns the writer's error if the write fails.
func writeTextSuppressions(writer io.Writer, summaries []analysis.SuppressionSummary) error {
	if len(summaries) == 0 {
		return nil
	}
	total := 0
	clauses := make([]string, 0, len(summaries))
	for _, summary := range summaries {
		total += summary.Suppressed
		// A built-in row names the file it skipped, because it has no configured entry to point at.
		if summary.Source == analysis.SuppressionSourceBuiltIn && len(summary.Paths) > 0 {
			label := "builtInLockfile"
			// The reason tells a test-path skip from a lockfile skip, so the label names the class the user is reading.
			if analysis.IsBuiltInTestPathReason(summary.Reason) {
				label = "builtInTestPath"
			}
			clauses = append(clauses, fmt.Sprintf("%s[%s] %s: %d (%s)", label, singleLineReportText(summary.Paths[0]), summary.Rule, summary.Suppressed, singleLineReportText(summary.Reason)))
			continue
		}
		// An inline row names the file whose comment suppressed the findings, as `inline[main.go] security.shell-command: 1`.
		if summary.Source == analysis.SuppressionSourceInline && len(summary.Paths) > 0 {
			clauses = append(clauses, fmt.Sprintf("inline[%s] %s: %d (%s)", singleLineReportText(summary.Paths[0]), summary.Rule, summary.Suppressed, singleLineReportText(summary.Reason)))
			continue
		}
		clauses = append(clauses, fmt.Sprintf("sensitiveExclusions[%d] %s: %d (%s)", summary.Index, summary.Rule, summary.Suppressed, singleLineReportText(summary.Reason)))
	}
	_, err := fmt.Fprintf(writer, "suppressed findings: %d via %s\n", total, strings.Join(clauses, "; "))
	return err
}

// singleLineReportText returns text with control characters quoted so it occupies one output line.
func singleLineReportText(text string) string {
	// A multiline reason must stay inside its report row so the reader can tell it belongs to one exclusion.
	if strings.IndexFunc(text, unicode.IsControl) >= 0 {
		return strconv.QuoteToGraphic(text)
	}
	return text
}

// writeTextAppliedBaseline names an applied baseline and its source label, so a run that hid accepted findings never reads as a clean scan.
//
// A typical line is `baseline: default gruff-baseline.json; suppressed 2 findings` (ADR-006).
//
// writer receives the one baseline line, and summary supplies its Source, Path and SuppressedFindings count.
// When summary.Applied is false it writes nothing and returns nil; otherwise it returns the error from the write, nil when it succeeds.
func writeTextAppliedBaseline(writer io.Writer, summary analysis.BaselineSummary) error {
	if !summary.Applied {
		return nil
	}
	_, err := fmt.Fprintf(writer, "baseline: %s %s; suppressed %d findings\n", summary.Source, summary.Path, summary.SuppressedFindings)
	return err
}

// writeTextBaselineStatus appends the three-state baseline summary and the unchanged and resolved lists, only when --baseline-show set Show.
//
// Without the flag this emits nothing, so default output stays byte-identical (ADR-012).
//
// writer receives the counts line, then one unchanged line per finding in summary.Unchanged and one resolved line per entry in summary.Resolved.
// It returns nil without writing when summary has Show false, and the error of the first write that fails, if any.
func writeTextBaselineStatus(writer io.Writer, summary analysis.BaselineSummary) error {
	if !summary.Show {
		return nil
	}
	if _, err := fmt.Fprintf(writer, "baseline status: %d new, %d unchanged, %d resolved\n",
		summary.NewFindings, summary.UnchangedFindings, summary.ResolvedFindings); err != nil {
		return err
	}
	for _, item := range summary.Unchanged {
		location := ""
		if item.Location != nil && item.Location.Line > 0 {
			location = fmt.Sprintf(":%d", item.Location.Line)
		}
		if _, err := fmt.Fprintf(writer, "  unchanged: %s%s %s\n", item.File, location, item.RuleID); err != nil {
			return err
		}
	}
	for _, entry := range summary.Resolved {
		if _, err := fmt.Fprintf(writer, "  resolved: %s %s\n", entry.File, entry.RuleID); err != nil {
			return err
		}
	}
	return nil
}

// writeTextHeader emits the leading metadata block of an analyse text report.
//
// It holds the masthead, the canonical composite and findings score block, schema, file counts, score coverage, and scope.
// writer receives the lines; report supplies the tool name and version, the score blocks, schema, file counts and skipped paths.
//
// Lines for gitignored skips, a display filter, a score caveat and the complexity scope appear only when report carries them.
// It returns the first error from a write or from writeCompositeBlock, stopping there; nil means the whole header was written.
func writeTextHeader(writer io.Writer, report analysis.Report) error {
	if _, err := fmt.Fprintf(writer, "%s %s analyse\n", report.Tool.Name, report.Tool.Version); err != nil {
		return err
	}
	if err := writeCompositeBlock(writer, report); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "schema: %s\n", report.SchemaVersion); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "files: %d scanned, %d skipped\n", report.Summary.FilesScanned, report.Summary.FilesSkipped); err != nil {
		return err
	}
	if gitignored := countGitignored(report.Paths.Skipped); gitignored > 0 {
		if _, err := fmt.Fprintf(writer, "  ignored by .gitignore: %d\n", gitignored); err != nil {
			return err
		}
	}
	if err := writeAllIgnoredHint(writer, report); err != nil {
		return err
	}
	if report.DisplayFilter.Applied {
		if _, err := fmt.Fprintf(writer, "display filter: %d findings hidden; score and exit use full scan\n", report.DisplayFilter.HiddenFindings); err != nil {
			return err
		}
	}
	if len(report.Score.Coverage.ContributingPillars) > 0 {
		if _, err := fmt.Fprintf(writer, "score coverage: %s\n", strings.Join(report.Score.Coverage.ContributingPillars, ", ")); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(writer, "score coverage: no score-impacting findings"); err != nil {
		return err
	}
	if report.Score.Coverage.Caveat != "" {
		if _, err := fmt.Fprintf(writer, "score caveat: %s\n", report.Score.Coverage.Caveat); err != nil {
			return err
		}
	}
	if report.Score.ComplexityDistributionScope != "" {
		if _, err := fmt.Fprintf(writer, "complexity distribution: %s\n", report.Score.ComplexityDistributionScope); err != nil {
			return err
		}
	}
	return nil
}

// writeTextDiagnostics emits a one-line entry per diagnostic when any exist.
//
// writer receives a diagnostics heading and one indented line per entry in diagnostics, giving its label, file, line when known, and message.
// It returns nil without writing when diagnostics is empty, and otherwise the error of the first write that fails, or nil.
func writeTextDiagnostics(writer io.Writer, diagnostics []analysis.Diagnostic) error {
	if len(diagnostics) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(writer, "diagnostics:"); err != nil {
		return err
	}
	for _, diagnostic := range diagnostics {
		location := ""
		if diagnostic.Location != nil && diagnostic.Location.Line > 0 {
			location = fmt.Sprintf(":%d", diagnostic.Location.Line)
		}
		if _, err := fmt.Fprintf(writer, "  [%s] %s%s %s\n", diagnosticLabel(diagnostic), diagnostic.File, location, diagnostic.Message); err != nil {
			return err
		}
	}
	return nil
}

// writeTextFindings prints prioritized examples and a count for each limited documentation rule.
//
// writer receives a findings heading and one dash line per entry in findings, giving severity, file, line when known, rule ID and message.
// An empty findings slice writes findings: none instead; the error of the first write that fails is returned, otherwise nil.
func writeTextFindings(writer io.Writer, findings []finding.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(writer, "findings: none")
		return err
	}
	if _, err := fmt.Fprintln(writer, "findings:"); err != nil {
		return err
	}
	visible, omitted := terminalFindings(findings)
	for _, item := range visible {
		location := ""
		if item.Location != nil && item.Location.Line > 0 {
			location = fmt.Sprintf(":%d", item.Location.Line)
		}
		// FAMILY-CONTRACT section 1 fixes this dash line for every port: dash, severity in brackets, file:line, rule ID, dash, message.
		// The shared shape lets a reader compare findings across gruff ports.
		if _, err := fmt.Fprintf(writer, "- [%s] %s%s %s - %s\n", item.Severity, item.File, location, item.RuleID, item.Message); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(omitted)) {
		if _, err := fmt.Fprintf(writer, "Omitted: %s · %d more. Full list: analyse --format json\n", id, omitted[id]); err != nil {
			return err
		}
	}
	return nil
}

// countGitignored returns the number of skipped paths whose reason is "gitignored", for the header's ignored by .gitignore line.
// skipped is the report's skipped-path list; a result of 0 means .gitignore hid nothing and the header leaves that line out.
func countGitignored(skipped []analysis.SkippedPath) int {
	gitignoredCount := 0
	for _, item := range skipped {
		if item.Reason == "gitignored" {
			gitignoredCount++
		}
	}
	return gitignoredCount
}

// writeAllIgnoredHint writes a recovery hint to writer when report evaluated zero files because ignore rules skipped every target.
// It prints nothing when any file was scanned or no skip came from .gitignore or paths.ignore, returning any write error.
func writeAllIgnoredHint(writer io.Writer, report analysis.Report) error {
	if report.Summary.FilesScanned > 0 || report.Summary.FilesSkipped == 0 || !hasIgnoreRuleSkip(report.Paths.Skipped) {
		return nil
	}
	_, err := fmt.Fprintln(writer, "  hint: every target path was skipped by ignore rules; run from the target directory, pass --include-ignored, or inspect with gruff-go check-ignore")
	return err
}

// hasIgnoreRuleSkip reports whether any skipped path in skipped was excluded by .gitignore or paths.ignore.
func hasIgnoreRuleSkip(skipped []analysis.SkippedPath) bool {
	for _, item := range skipped {
		if item.Reason == "gitignored" || item.Reason == "config-ignore" {
			return true
		}
	}
	return false
}

// WriteRuleText writes one line per registered rule with id, pillar, severity, capability, and title.
//
// writer receives one tab-separated line per entry in definitions, in the order given; empty definitions write a No rules registered line.
// It stops at the first write that fails and returns that error, and returns nil once every line is written.
func WriteRuleText(writer io.Writer, definitions []rule.Definition) error {
	if len(definitions) == 0 {
		_, err := fmt.Fprintln(writer, "No rules registered.")
		return err
	}
	for _, definition := range definitions {
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", definition.ID, definition.Pillar, definition.Severity, definition.Capability, definition.Title); err != nil {
			return err
		}
	}
	return nil
}
