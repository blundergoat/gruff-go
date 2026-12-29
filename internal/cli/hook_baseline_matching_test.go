// Package cli tests count-aware baseline filtering in the agent hook.
//
// Its journeys mirror duplicate and shifted findings a user can create while editing code.
// They keep hook JSON aligned with ordinary baseline analysis.
package cli

import (
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/diff"
	"github.com/blundergoat/gruff-go/internal/finding"
)

// TestHookBaselineConsumesIdentityPairsOneToOne checks that one prior hook finding hides only one current occurrence.
//
// A count is spent rather than matched by membership, so one prior finding against two exact duplicates leaves one visible.
// A failure means gruff-go hook would hide a new duplicate, or resurface a finding the user already reviewed.
// Returns no value.
func TestHookBaselineConsumesIdentityPairsOneToOne(t *testing.T) {
	exactFinding := hookBaselineTestFinding("duplicate finding", 10)
	shiftedFinding := hookBaselineTestFinding("duplicate finding", 20)
	secondShiftedFinding := hookBaselineTestFinding("duplicate finding", 30)
	metricBaselineFinding := finding.Finding{
		RuleID:   "size.file-length",
		File:     "metric.go",
		Message:  "file has 510 lines, above threshold 500",
		Location: &finding.Location{Line: 510},
		Metadata: map[string]any{"lines": 510, "threshold": 500},
	}.WithFingerprint()
	metricCurrentFinding := finding.Finding{
		RuleID:   "size.file-length",
		File:     "metric.go",
		Message:  "file has 820 lines, above threshold 500",
		Location: &finding.Location{Line: 820},
		Metadata: map[string]any{"lines": 820, "threshold": 500},
	}.WithFingerprint()
	// A fresh scan would recompute the fingerprint after rewording; this fixture keeps the old one, so that change is outside this case.
	rewordedSymbolFinding := exactFinding
	rewordedSymbolFinding.Message = "the same duplicate finding, reworded"

	testCases := []struct {
		journeyName            string
		priorFindings          []finding.Finding
		currentFindings        []finding.Finding
		expectedVisibleFinding int
	}{
		{
			journeyName:            "one prior occurrence leaves one of two exact duplicates visible",
			priorFindings:          []finding.Finding{exactFinding},
			currentFindings:        []finding.Finding{exactFinding, exactFinding},
			expectedVisibleFinding: 1,
		},
		{
			// Three declarations of one symbol rank first, second, third; two were reviewed.
			journeyName:            "two prior declarations leave a third declaration visible",
			priorFindings:          []finding.Finding{exactFinding, shiftedFinding},
			currentFindings:        []finding.Finding{shiftedFinding, secondShiftedFinding, exactFinding},
			expectedVisibleFinding: 1,
		},
		{
			// A symbol-bearing finding is named by its symbol, so a reworded message changes nothing.
			journeyName:            "message rewording on a symbol-bearing finding stays hidden",
			priorFindings:          []finding.Finding{exactFinding},
			currentFindings:        []finding.Finding{rewordedSymbolFinding},
			expectedVisibleFinding: 0,
		},
		{
			// A file-level finding is named by its message with the measurement stripped, so the file growing from 510 to 820 lines stays hidden.
			journeyName:            "a file-level metric change stays hidden",
			priorFindings:          []finding.Finding{metricBaselineFinding},
			currentFindings:        []finding.Finding{metricCurrentFinding},
			expectedVisibleFinding: 0,
		},
		{
			journeyName:            "an empty prior base hides nothing",
			priorFindings:          []finding.Finding{},
			currentFindings:        []finding.Finding{exactFinding},
			expectedVisibleFinding: 1,
		},
	}

	// Exercise every duplicate journey before changed-region filtering is applied.
	for _, testCase := range testCases {
		t.Run(testCase.journeyName, func(t *testing.T) {
			hookBaseline, err := hookFindingBaselineFromFindings(testCase.priorFindings)
			if err != nil {
				t.Fatalf("prior base: %v", err)
			}
			visibleFindings, _, _, err := hookFindings(testCase.currentFindings, nil, diff.ChangedLines{}, false, hookBaseline)
			// The hook must complete classification before the user can inspect duplicate findings.
			if err != nil {
				t.Fatal(err)
			}
			// Only occurrences beyond the reviewed count may stay visible in gruff-go hook output.
			if len(visibleFindings) != testCase.expectedVisibleFinding {
				t.Fatalf("visible findings = %d, want %d: %#v", len(visibleFindings), testCase.expectedVisibleFinding, visibleFindings)
			}
		})
	}
}

// TestHookNeverHidesASensitiveFinding checks that a sensitive finding remains visible after a baseline is built from the same finding.
// Returns no value.
func TestHookNeverHidesASensitiveFinding(t *testing.T) {
	secret := finding.Finding{
		RuleID:   "sensitive-data.secret-pattern",
		File:     "secrets.env",
		Pillar:   finding.PillarSensitiveData,
		Message:  "secret-like assignment detected",
		Location: &finding.Location{Line: 1},
	}.WithFingerprint()
	hookBaseline, err := hookFindingBaselineFromFindings([]finding.Finding{secret})
	if err != nil {
		t.Fatal(err)
	}
	visibleFindings, _, _, err := hookFindings([]finding.Finding{secret}, nil, diff.ChangedLines{}, false, hookBaseline)
	// An ineligible finding stays visible in a successful hook response.
	if err != nil {
		t.Fatal(err)
	}
	if len(visibleFindings) != 1 {
		t.Fatalf("visible findings = %d, want the sensitive finding to stay visible", len(visibleFindings))
	}
}

// hookBaselineTestFinding creates one same-subject finding at a chosen line.
// Different lines model separate declarations of one symbol name.
//
// message becomes the finding message and lineNumber its location line, while rule ID test.duplicate, file duplicate.go and symbol Run stay fixed.
// It returns that finding after WithFingerprint, always with a non-nil Location.
func hookBaselineTestFinding(message string, lineNumber int) finding.Finding {
	return finding.Finding{
		RuleID:   "test.duplicate",
		File:     "duplicate.go",
		Symbol:   "Run",
		Message:  message,
		Location: &finding.Location{Line: lineNumber},
	}.WithFingerprint()
}

// growingInits returns a Go file holding one init function for each entry in lines, with that many lines of code in it.
func growingInits(lines ...int) string {
	source := "package main\n\nvar total int\n"
	for _, count := range lines {
		source += "\n// init counts at start-up.\nfunc init() {\n" + strings.Repeat("\ttotal++\n", count-2) + "}\n"
	}
	return source
}

// TestHookPairsSameNamedFunctions grows the second of two init functions past the 120-line gate, then adds or deletes a short one before it.
// Position identifies a function only while the file holds as many init functions as before. Returns no value.
func TestHookPairsSameNamedFunctions(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "config", "user.email", "test@example.test")
	hookRunGit(t, root, "config", "user.name", "test")
	writeFile(t, root, "growth.go", growingInits(5, 90, 130))
	hookRunGit(t, root, "add", "growth.go")
	hookRunGit(t, root, "commit", "-q", "-m", "three init functions")
	for name, example := range map[string]struct {
		lines []int
		want  int
	}{
		"same number, one grown":         {lines: []int{5, 125, 130}, want: 1},
		"same number, short one edited":  {lines: []int{6, 90, 130}, want: 0},
		"short one deleted, long edited": {lines: []int{90, 131}, want: 0},
		"short one added":                {lines: []int{5, 5, 90, 130}, want: 0},
	} {
		writeFile(t, root, "growth.go", growingInits(example.lines...))
		report, _ := runHookReport(t, "hook", "--no-config", "--report-size-crossings", "--diff", "working-tree", "growth.go")
		crossed := 0
		for _, row := range report.Findings {
			if row.RuleID == "size.function-length" {
				crossed++
			}
		}
		if crossed != example.want {
			t.Errorf("%s: %d size findings, want %d: %+v", name, crossed, example.want, report.Findings)
		}
	}
}
