// Package report renders Gruff scan results. Terminal limits never change the machine report.
package report

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/blundergoat/gruff-go/internal/analysis"
	"github.com/blundergoat/gruff-go/internal/finding"
)

// scanStatus classifies report using successfully checked files, including readable text inputs.
// Returns the status line value. Setup failures invalidate even a partially populated report.
func scanStatus(report analysis.Report, checked int) string {
	partial := false
	for _, diagnostic := range report.Diagnostics {
		if diagnostic.InvalidatesRun != nil && !*diagnostic.InvalidatesRun {
			continue
		}
		if checked == 0 || diagnostic.Stage != "parse" {
			return "failed"
		}
		partial = true
	}
	if partial {
		return "partial (grade covers checked files only)"
	}
	if checked == 0 {
		return "empty selection"
	}
	return "complete"
}

// writeScanStatus appends coverage and baseline counts from report to writer below the canonical tally.
// The status and checked count describe successfully parsed inputs. Returns the first write error, or nil on success.
func writeScanStatus(writer io.Writer, report analysis.Report, status string, checked int) error {
	var lines strings.Builder
	fmt.Fprintf(&lines, "Status: %s\n", status)
	if report.Diff.Base == "stdin" && len(report.Diff.ChangedFiles) == 0 && status == "empty selection" {
		lines.WriteString("Empty patch: no files checked.\n")
	}
	reasons := map[string]int{}
	for _, skip := range report.Paths.Skipped {
		reasons[skip.Reason]++
	}
	fmt.Fprintf(&lines, "Files: %d checked · %d skipped", checked, report.Summary.FilesSkipped)
	for _, reason := range slices.Sorted(maps.Keys(reasons)) {
		fmt.Fprintf(&lines, " · %s: %d", reason, reasons[reason])
	}
	lines.WriteString(" · list: paths.extensions.go.paths.scanned\n")
	hidden := report.Baseline.SuppressedFindings
	fmt.Fprintf(&lines, "Review: %d active · %d baselined", report.Summary.FindingsCount, hidden)
	if hidden > 0 {
		fmt.Fprintf(&lines, " (grade excludes %d baselined findings)", hidden)
	}
	lines.WriteByte('\n')
	var unassessed []string
	for _, row := range BuildPillarSummaryRows(report) {
		if !row.Applicable || status == "failed" {
			unassessed = append(unassessed, row.Pillar)
		}
	}
	if len(unassessed) > 0 {
		fmt.Fprintf(&lines, "Unassessed: %s\n", strings.Join(unassessed, ", "))
	}
	_, err := io.WriteString(writer, lines.String())
	return err
}

// writeTextExit prints the exit code and repeats report failures after long lists so the retry action stays visible.
// Returns a writer error or nil. A finding gate alone needs no retry.
func writeTextExit(writer io.Writer, report analysis.Report) error {
	if _, err := fmt.Fprintf(writer, "exit: %d\n", report.Summary.ExitCode); err != nil {
		return err
	}
	if report.Summary.ExitCode != 2 {
		return nil
	}
	if err := writeTextDiagnostics(writer, report.Diagnostics); err != nil {
		return err
	}
	_, err := fmt.Fprintln(writer, "Scan incomplete. Fix the reported errors and rerun the same command.")
	return err
}

// terminalGroup returns the rank of pillar for terminal output. Zero signals a missing family rank.
func terminalGroup(pillar finding.Pillar) int {
	switch pillar {
	case "security", "sensitive-data":
		return 1
	case "correctness", "test-quality", "mutation":
		return 2
	case "dead-code", "design", "complexity", "size", "maintainability":
		return 3
	case "modernisation", "naming", "documentation":
		return 4
	}
	return 0
}

// terminalPass returns the priority pass for item. Security warnings precede even unrelated errors.
func terminalPass(item finding.Finding) int {
	if terminalGroup(item.Pillar) == 1 {
		return 0
	}
	if item.Severity == finding.SeverityError {
		return 1
	}
	return 2
}

// terminalLine returns the location of item, with file-wide findings before line one.
func terminalLine(item finding.Finding) int {
	if item.Location == nil {
		return 0
	}
	return item.Location.Line
}

// compareTerminalFindings compares left and right in the three passes of FAMILY-CONTRACT section 1.
// Returns zero on exact ties so stable sorting preserves the original order.
func compareTerminalFindings(left, right finding.Finding) int {
	return cmp.Or(
		cmp.Compare(terminalPass(left), terminalPass(right)),
		cmp.Compare(terminalGroup(left.Pillar), terminalGroup(right.Pillar)),
		cmp.Compare(terminalSeverity[left.Severity], terminalSeverity[right.Severity]),
		strings.Compare(left.File, right.File),
		cmp.Compare(terminalLine(left), terminalLine(right)),
		strings.Compare(left.RuleID, right.RuleID),
	)
}

// terminalSeverity places errors before warnings and advisory findings in each group.
var terminalSeverity = map[finding.Severity]int{"error": 0, "warning": 1, "advisory": 2}

// terminalFindings returns a sorted copy of findings with at most ten examples per contracted rule,
// plus counts of omitted examples. All machine outputs continue to see the complete input.
func terminalFindings(findings []finding.Finding) ([]finding.Finding, map[string]int) {
	remaining := map[string]int{
		"docs.config-field-comment": 10, "docs.exported-symbol-comment": 10,
		"docs.missing-param-doc": 10, "docs.missing-return-doc": 10,
		"docs.package-comment": 10, "docs.unexported-function-comment": 10,
	}
	rows := slices.Clone(findings)
	slices.SortStableFunc(rows, compareTerminalFindings)
	omitted := map[string]int{}
	visible := rows[:0]
	for _, row := range rows {
		if n, capped := remaining[row.RuleID]; capped {
			if n == 0 {
				omitted[row.RuleID]++
				continue
			}
			remaining[row.RuleID]--
		}
		visible = append(visible, row)
	}
	return visible, omitted
}
