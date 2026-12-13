// Package analysis tests baseline classification inside the scan runner.
//
// These journeys check the counts and detail arrays a user gets when duplicate or line-shifted findings meet a saved baseline.
// They also check that a scan of part of the project never reports a reviewed finding in an unread file as resolved.
package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/baseline"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/rule"
)

// TestApplyBaselineReportsOneToOneCardinality checks that summaries count every current finding and duplicate baseline entry exactly once.
//
// A failure points at wrong new, unchanged or resolved totals, mismatched compatibility counts or detail lists, or a fixture setup error.
// Returns no value.
func TestApplyBaselineReportsOneToOneCardinality(t *testing.T) {
	// Both findings share one subject and differ only by line, as when a user adds code above an existing issue.
	exactFinding := runnerBaselineTestFinding(10)
	shiftedFinding := runnerBaselineTestFinding(20)
	testCases := []struct {
		journeyName       string
		baselineFindings  []finding.Finding
		currentFindings   []finding.Finding
		expectedNew       int
		expectedUnchanged int
		expectedResolved  int
	}{
		{
			journeyName:       "one prior duplicate leaves one of two current occurrences new",
			baselineFindings:  []finding.Finding{exactFinding},
			currentFindings:   []finding.Finding{exactFinding, exactFinding},
			expectedNew:       1,
			expectedUnchanged: 1,
			expectedResolved:  0,
		},
		{
			journeyName:       "two prior duplicates leave one resolved when one remains current",
			baselineFindings:  []finding.Finding{exactFinding, exactFinding},
			currentFindings:   []finding.Finding{exactFinding},
			expectedNew:       0,
			expectedUnchanged: 1,
			expectedResolved:  1,
		},
		{
			journeyName:       "a line shift remains unchanged through contract identity",
			baselineFindings:  []finding.Finding{exactFinding},
			currentFindings:   []finding.Finding{shiftedFinding},
			expectedNew:       0,
			expectedUnchanged: 1,
			expectedResolved:  0,
		},
	}

	// Run each user journey through the same loader and summary path as analyse.
	for _, testCase := range testCases {
		t.Run(testCase.journeyName, func(t *testing.T) {
			projectRoot := t.TempDir()
			baselinePath := filepath.Join(projectRoot, "baseline.json")
			baselineFile, err := baseline.FromFindings(testCase.baselineFindings)
			// A FromFindings error means the baseline package rejected the fixture findings before the runner was reached.
			if err != nil {
				t.Fatal(err)
			}
			// A write failure means the runner never received a usable user baseline.
			if err := baseline.Write(baselinePath, baselineFile); err != nil {
				t.Fatal(err)
			}
			// A v3 entry carries a count, so the reviewed total is the sum of counts, not the row count.
			reviewedOccurrences := 0
			for _, occurrence := range baselineFile.Occurrences {
				reviewedOccurrences += occurrence.Count
			}
			newFindings, summary, diagnostics := applyBaseline(projectRoot, testCase.currentFindings, nil, Options{BaselinePath: "baseline.json", BaselineShow: true}, true)
			// A valid baseline should not create a user-facing diagnostic.
			if len(diagnostics) != 0 {
				t.Fatalf("diagnostics = %#v, want none", diagnostics)
			}
			// Current findings must be split exactly between visible new and unchanged.
			if len(newFindings)+summary.UnchangedFindings != len(testCase.currentFindings) {
				t.Fatalf("new %d + unchanged %d != current %d", len(newFindings), summary.UnchangedFindings, len(testCase.currentFindings))
			}
			// Prior entries must be split exactly between unchanged and resolved.
			if summary.UnchangedFindings+summary.ResolvedFindings != reviewedOccurrences {
				t.Fatalf("unchanged %d + resolved %d != reviewed %d", summary.UnchangedFindings, summary.ResolvedFindings, reviewedOccurrences)
			}
			// Compatibility counts must equal the new ones; a mismatch means existing summary consumers would see different numbers.
			if summary.SuppressedFindings != summary.UnchangedFindings || summary.StaleEntries != summary.ResolvedFindings || summary.Entries != len(baselineFile.Occurrences) {
				t.Fatalf("summary compatibility counts drifted: %#v", summary)
			}
			// The row-specific result is what the user should see in baseline status.
			if len(newFindings) != testCase.expectedNew || summary.UnchangedFindings != testCase.expectedUnchanged || summary.ResolvedFindings != testCase.expectedResolved {
				t.Fatalf("new/unchanged/resolved = %d/%d/%d, want %d/%d/%d", len(newFindings), summary.UnchangedFindings, summary.ResolvedFindings, testCase.expectedNew, testCase.expectedUnchanged, testCase.expectedResolved)
			}
			// --baseline-show details should match the counts rendered beside them.
			if len(summary.Unchanged) != summary.UnchangedFindings || len(summary.Resolved) != summary.ResolvedFindings {
				t.Fatalf("detail lengths = %d/%d, want %d/%d", len(summary.Unchanged), len(summary.Resolved), summary.UnchangedFindings, summary.ResolvedFindings)
			}
		})
	}
}

// TestPartialScanReportsNoReviewedFindingResolved checks that a scan of one file leaves the reviewed findings in other files unresolved.
//
// A failure means a scan of part of the project counted debt in a file it never read as fixed, which makes pruning the baseline unsafe.
// Returns no value.
func TestPartialScanReportsNoReviewedFindingResolved(t *testing.T) {
	root, reg, basePath := writeTwoFileBaselineProject(t)

	report, err := Analyze(Options{Root: root, Paths: []string{"a.go"}, Registry: reg, BaselinePath: basePath, FailOn: finding.FailThresholdNone})
	if err != nil {
		t.Fatal(err)
	}
	// b.go was never read, so its reviewed finding is unknown rather than resolved.
	if report.Baseline.ResolvedFindings != 0 || report.Baseline.StaleEntries != 0 || report.Baseline.UnchangedFindings != 1 {
		t.Fatalf("resolved/stale/unchanged = %d/%d/%d, want 0/0/1", report.Baseline.ResolvedFindings, report.Baseline.StaleEntries, report.Baseline.UnchangedFindings)
	}
}

// TestFullScanReportsRemovedReviewedFindingResolved checks that a whole-project scan still reports a reviewed finding the code no longer has.
//
// The "./" spelling and a link to the project root each count as a whole-project scan, as does the default empty path list.
// A failure means the partial-scan rule also hid real resolved debt.
// Returns no value.
func TestFullScanReportsRemovedReviewedFindingResolved(t *testing.T) {
	for _, target := range []string{"", "./", "link"} {
		root, reg, basePath := writeTwoFileBaselineProject(t)
		// Renaming B's GetName to Name removes one reviewed finding, which only a whole-project scan may report resolved.
		writeFile(t, root, "b.go", "// Package p tests partial-scan baselines.\npackage p\n\n// B is a type.\ntype B struct{ name string }\n\n// Name returns the name.\nfunc (b B) Name() string { return b.name }\n")

		var paths []string
		if target == "link" {
			target = filepath.Join(t.TempDir(), "linked-project")
			if err := os.Symlink(root, target); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
		}
		if target != "" {
			paths = []string{target}
		}
		report, err := Analyze(Options{Root: root, Paths: paths, Registry: reg, BaselinePath: basePath, FailOn: finding.FailThresholdNone})
		if err != nil {
			t.Fatal(err)
		}
		if report.Baseline.ResolvedFindings != 1 || report.Baseline.UnchangedFindings != 1 {
			t.Fatalf("paths %q: resolved/unchanged = %d/%d, want 1/1", paths, report.Baseline.ResolvedFindings, report.Baseline.UnchangedFindings)
		}
	}
}

// TestIgnoredLinkDoesNotCountAsAWholeProjectScan checks exclusions on the root link itself and its descendants.
//
// A scan through the link must leave unread findings unresolved.
// Returns no value.
func TestIgnoredLinkDoesNotCountAsAWholeProjectScan(t *testing.T) {
	root, registry, basePath := writeTwoFileBaselineProject(t)
	if err := os.Symlink(".", filepath.Join(root, "alias")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, test := range []struct {
		ignore        string
		wantUnchanged int
	}{
		{"alias", 0},
		{"alias/b.go", 1},
	} {
		report, err := Analyze(Options{
			Root: root, Registry: registry, BaselinePath: basePath, FailOn: finding.FailThresholdNone,
			Paths: []string{"alias"}, IgnorePaths: []string{test.ignore},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !report.Baseline.Applied || report.Baseline.UnchangedFindings != test.wantUnchanged || report.Baseline.ResolvedFindings != 0 || report.Baseline.StaleEntries != 0 {
			t.Fatalf("ignore %q: scanned = %v, baseline = %#v, want a partial scan with no resolutions", test.ignore, report.Paths.Scanned, report.Baseline)
		}
	}
}

// writeTwoFileBaselineProject writes a project whose two files each hold one reviewed naming.get-prefix finding.
//
// It returns the project root, the registry that reports the finding, and the path of the baseline written from a whole-project scan.
func writeTwoFileBaselineProject(t *testing.T) (string, rule.Registry, string) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "a.go", "// Package p tests partial-scan baselines.\npackage p\n\n// A is a type.\ntype A struct{ name string }\n\n// GetName returns the name.\nfunc (a A) GetName() string { return a.name }\n")
	writeFile(t, root, "b.go", "// Package p tests partial-scan baselines.\npackage p\n\n// B is a type.\ntype B struct{ name string }\n\n// GetName returns the name.\nfunc (b B) GetName() string { return b.name }\n")
	reg, err := rule.DefaultsConfigured(rule.Config{Enabled: map[string]bool{"naming.get-prefix": true}})
	if err != nil {
		t.Fatal(err)
	}
	firstReport, err := Analyze(Options{Root: root, Registry: reg, FailOn: finding.FailThresholdNone})
	if err != nil {
		t.Fatal(err)
	}
	// The baseline must review both files' findings, or the partial scan has nothing outside its scope to miscount.
	if len(firstReport.Findings) != 2 {
		t.Fatalf("first scan findings = %d, want one per file", len(firstReport.Findings))
	}
	baseFile, err := baseline.FromFindings(firstReport.Findings)
	if err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(root, "gruff-baseline.json")
	if err := baseline.Write(basePath, baseFile); err != nil {
		t.Fatal(err)
	}
	return root, reg, basePath
}

// runnerBaselineTestFinding creates one same-subject finding at a selected line.
//
// Moving the line changes its fingerprint but not the user's semantic issue.
// Returns a nonzero finding at lineNumber with its fingerprint computed by WithFingerprint; rule ID, file, symbol and message stay fixed.
func runnerBaselineTestFinding(lineNumber int) finding.Finding {
	return finding.Finding{
		RuleID:   "test.duplicate",
		File:     "duplicate.go",
		Symbol:   "Run",
		Message:  "duplicate finding",
		Location: &finding.Location{Line: lineNumber},
	}.WithFingerprint()
}

// TestIncompleteSourceKeepsReviewedEntries checks that failed or bounded structural analysis preserves reviewed occurrences.
// A suppression spelling warning still permits resolving a genuinely removed occurrence.
// Returns no value.
func TestIncompleteSourceKeepsReviewedEntries(t *testing.T) {
	// Exercise the three outcomes a baseline reviewer can see after rescanning a previously reviewed file.
	for _, tc := range []struct {
		name           string
		suffix         string
		removed        bool
		exit, resolved int
	}{
		{"go file with NUL", "\n// \x00" + strings.Repeat("x", 512), false, 2, 0},
		{"valid over-budget Go file", "\n// " + strings.Repeat("x", 512), false, 0, 0},
		{"unknown suppression with reviewed declaration removed", "\n// gruff: disable=docs.package-coment -- fixture typo\n", true, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, registry, basePath := writeTwoFileBaselineProject(t)
			source, err := os.ReadFile(filepath.Join(root, "b.go"))
			// The fixture starts with a readable reviewed declaration so the later change determines the result.
			if err != nil {
				t.Fatal(err)
			}
			// Only the warning case actually removes the declaration and should resolve its review.
			if tc.removed {
				source = []byte("package p\n")
			}
			writeFile(t, root, "b.go", string(source)+tc.suffix)
			report, err := Analyze(Options{
				Root: root, Registry: registry, BaselinePath: basePath, BaselineShow: true, FailOn: finding.FailThresholdNone,
				DeepScanBudget: DeepScanBudget{Enabled: true, MaxBytes: 512, MaxLines: 50, Override: "test"},
			})
			// A failed scan must still return its report so the test can inspect the baseline counts.
			if err != nil {
				t.Fatal(err)
			}
			// The typo must remain a nonfatal suppression warning or it would invalidate this comparison.
			if tc.removed && (len(report.Diagnostics) != 1 || report.Diagnostics[0].DiagnosticType != "suppression-unknown-rule") {
				t.Fatalf("expected the nonfatal suppression warning, got %v", report.Diagnostics)
			}
			// Check the exit code and resolved entries together so a clean exit cannot hide a lost review.
			if report.Summary.ExitCode != tc.exit || report.Baseline.UnchangedFindings != 1 || report.Baseline.ResolvedFindings != tc.resolved || len(report.Baseline.Resolved) != tc.resolved {
				t.Fatalf("exit %d, baseline %+v; want exit %d, one unchanged, %d resolved", report.Summary.ExitCode, report.Baseline, tc.exit, tc.resolved)
			}
		})
	}
}
