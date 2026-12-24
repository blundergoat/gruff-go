// Package cli tests baseline behavior at the command-line gate users run in CI.
//
// These tests check which findings fail CI and which reviewed counts appear in analyse and report.
// A rule or file omitted from a focused scan can hide an existing problem without fixing it.
package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestAnalyseBaselineUnchangedOnlyExitsZero verifies reviewed debt remains hidden and lets the user's CI command succeed.
// Returns no value.
func TestAnalyseBaselineUnchangedOnlyExitsZero(t *testing.T) {
	projectRoot := t.TempDir()
	writeFile(t, projectRoot, "complex.go", complexFixture())
	t.Chdir(projectRoot)
	generateUserBaseline(t, "baseline.json", "complex.go")

	report, exitCode := runBaselineGateAnalyse(t, "analyse", "--format", "json", "--baseline", "baseline.json", "complex.go")
	// A fully reviewed scan should leave no visible finding or failure exit.
	if exitCode != 0 || len(report.Findings) != 0 {
		t.Fatalf("exit = %d, findings = %#v; want exit 0 and none", exitCode, report.Findings)
	}
	// The baseline block should count the reviewed finding as exactly one unchanged item.
	if report.Baseline.NewFindings != 0 || report.Baseline.UnchangedFindings != 1 || report.Baseline.ResolvedFindings != 0 {
		t.Fatalf("baseline counts = %#v, want 0/1/0", report.Baseline)
	}
}

// TestRestrictedRulesKeepBaselineDebt checks that a focused scan cannot resolve a finding it never checked.
// Returns no value.
func TestRestrictedRulesKeepBaselineDebt(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "complex.go", complexFixture())
	generateUserBaseline(t, "baseline.json", ".")
	for _, args := range [][]string{
		{"analyse", "--profile", "security"},
		{"report", "--profile", "security"},
		{"analyse", "--include-pillar", "security"},
	} {
		report, code := runBaselineGateAnalyse(t, append(args, "--format", "json", "--baseline", "baseline.json", ".")...)
		if code != 0 || !report.Baseline.Applied || report.Baseline.Entries == 0 || report.Baseline.ResolvedFindings != 0 || report.Baseline.StaleEntries != 0 {
			t.Errorf("%v: exit %d, baseline %+v", args, code, report.Baseline)
		}
	}
}

// TestAnalyseBaselineMixedFindingsExitOne verifies a newly introduced issue still fails CI while the reviewed sibling remains unchanged.
// Returns no value.
func TestAnalyseBaselineMixedFindingsExitOne(t *testing.T) {
	projectRoot := t.TempDir()
	writeFile(t, projectRoot, "reviewed.go", complexFixture())
	t.Chdir(projectRoot)
	generateUserBaseline(t, "baseline.json", "reviewed.go")
	writeFile(t, projectRoot, "new.go", complexFixture())

	report, exitCode := runBaselineGateAnalyse(t, "analyse", "--format", "json", "--baseline", "baseline.json", ".")
	// A new warning should retain the existing finding-gate exit code.
	if exitCode != 1 || report.Summary.ExitCode != 1 {
		t.Fatalf("CLI/report exits = %d/%d, want 1/1", exitCode, report.Summary.ExitCode)
	}
	// One old and one new issue should be visible in the baseline status counts.
	if report.Baseline.NewFindings != 1 || report.Baseline.UnchangedFindings != 1 || len(report.Findings) != 1 {
		t.Fatalf("baseline/report = %#v/%#v, want one new and one unchanged", report.Baseline, report.Findings)
	}
}

// TestAnalyseBaselineSeverityFloorStillApplies verifies baseline matching does
// not invent a second new-findings gate above the user's severity choice.
// Returns no value.
func TestAnalyseBaselineSeverityFloorStillApplies(t *testing.T) {
	projectRoot := t.TempDir()
	writeFile(t, projectRoot, "reviewed.go", complexFixture())
	t.Chdir(projectRoot)
	generateUserBaseline(t, "baseline.json", "reviewed.go")
	writeFile(t, projectRoot, "new.go", complexFixture())

	report, exitCode := runBaselineGateAnalyse(t, "analyse", "--format", "json", "--fail-on", "error", "--baseline", "baseline.json", ".")
	// A new warning remains visible but cannot cross the configured error floor.
	if exitCode != 0 || report.Summary.ExitCode != 0 || len(report.Findings) != 1 {
		t.Fatalf("exit/report/findings = %d/%d/%d, want 0/0/1", exitCode, report.Summary.ExitCode, len(report.Findings))
	}
	// Baseline counts should still distinguish the reviewed and new findings.
	if report.Baseline.NewFindings != 1 || report.Baseline.UnchangedFindings != 1 {
		t.Fatalf("baseline counts = %#v, want one new and one unchanged", report.Baseline)
	}
}

// TestAnalyseDiffAndBaselineSuppressShiftedFinding checks that --changed-ranges leaves a shifted finding in the unchanged baseline count.
// Returns no value.
func TestAnalyseDiffAndBaselineSuppressShiftedFinding(t *testing.T) {
	projectRoot := t.TempDir()
	writeFile(t, projectRoot, "complex.go", complexFixture())
	t.Chdir(projectRoot)
	generateUserBaseline(t, "baseline.json", "complex.go")
	// A blank line and a comment inserted under the package clause move the reviewed finding without changing its code.
	shiftedSource := strings.Replace(complexFixture(), "package sample\n", "package sample\n\n// A user added context before the existing function.\n", 1)
	writeFile(t, projectRoot, "complex.go", shiftedSource)

	report, exitCode := runBaselineGateAnalyse(t, "analyse", "--format", "json", "--baseline", "baseline.json", "--changed-ranges", "2-3", "complex.go")
	// A harmless line shift should remain reviewed and keep the diff scan green.
	if exitCode != 0 || len(report.Findings) != 0 {
		t.Fatalf("exit = %d, findings = %#v; want shifted finding suppressed", exitCode, report.Findings)
	}
	// The report should show one unchanged baseline match and an active diff scope.
	if report.Baseline.UnchangedFindings != 1 || report.Baseline.NewFindings != 0 || !report.Diff.Enabled {
		t.Fatalf("baseline/diff = %#v/%#v, want one unchanged in diff mode", report.Baseline, report.Diff)
	}
}

// TestDiffBaselineFollowsPackageFindings checks that editing b.go keeps both package findings reviewed on a.go.
// A diff scan reports the changed file and still uses a.go as package context. Returns no value.
func TestDiffBaselineFollowsPackageFindings(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\nrules:\n"+
		"  naming.package-underscore:\n    enabled: true\n"+
		"  docs.comment-rubric:\n    enabled: true\n    threshold: 2\n    options:\n      requirePackageSummary: true\n")
	writeFile(t, root, "a.go", "// Package pkg_bad handles orders.\npackage pkg_bad\n")
	writeFile(t, root, "b.go", "package pkg_bad\n")
	hookRunGit(t, root, "add", "a.go", "b.go")
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"baseline", "--out", "baseline.json", "."}, &stdout, &stderr); code != 0 {
		t.Fatalf("baseline exit %d: %s", code, &stderr)
	}

	writeFile(t, root, "b.go", "package pkg_bad // edited\n")
	report, code := runBaselineGateAnalyse(t, "analyse", "--format", "json", "--baseline", "baseline.json", "--diff", "unstaged", "--fail-on-new", ".")
	if code != 0 || report.Summary.AnalysedFiles != 1 || report.Baseline.UnchangedFindings != 2 || len(report.Findings) != 0 {
		t.Fatalf("exit %d, scanned %d, baseline %+v, findings %+v", code, report.Summary.AnalysedFiles, report.Baseline, report.Findings)
	}
}

// generateUserBaseline runs the same baseline command documented for users, with --no-config, before each gate journey.
//
// It writes baselinePath from a scan of sourcePaths; sourcePaths is never empty here because each journey names its reviewed file.
// It fails the test on a non-zero baseline exit.
// Returns no value.
func generateUserBaseline(t *testing.T, baselinePath string, sourcePaths ...string) {
	t.Helper()
	commandArguments := []string{"baseline", "--no-config", "--out", baselinePath}
	commandArguments = append(commandArguments, sourcePaths...)
	var standardOutput, standardError bytes.Buffer
	// A setup failure would make the following gate result meaningless.
	if exitCode := Main(commandArguments, &standardOutput, &standardError); exitCode != 0 {
		t.Fatalf("baseline exit = %d, stderr = %s, stdout = %s", exitCode, standardError.String(), standardOutput.String())
	}
}

// runBaselineGateAnalyse runs analyse and decodes its JSON report even when a finding correctly makes the run exit 1.
//
// commandArguments is the full argument list passed to Main; callers start it with the analyse subcommand.
// It returns the decoded report with the raw exit code, which is left unchecked so callers can assert 0 or 1 themselves.
// It fails the test when standard output does not decode as report JSON.
func runBaselineGateAnalyse(t *testing.T, commandArguments ...string) (machineAnalysisReport, int) {
	t.Helper()
	var standardOutput, standardError bytes.Buffer
	exitCode := Main(commandArguments, &standardOutput, &standardError)
	var report machineAnalysisReport
	// Valid gate journeys must always return parseable report JSON.
	if err := json.Unmarshal(standardOutput.Bytes(), &report); err != nil {
		t.Fatalf("analyse %v JSON: %v\nstdout=%s\nstderr=%s", commandArguments, err, standardOutput.String(), standardError.String())
	}
	return report, exitCode
}
