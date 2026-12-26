// Package cli implements the gruff-go command-line interface.
//
// This file pins analyse and hook refusals of unusable --changed-ranges values, plus analyse's --changed-scope symbol filtering.
// It also pins how --no-baseline and a discovered gruff-baseline.json change the finding list a user sees.
package cli

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/analysis"
)

// TestAnalyseNoBaselineOverridesBaseline confirms --no-baseline is accepted and wins over a --baseline path on the same command line.
//
// The report must show no applied baseline and exactly one unsuppressed finding.
// Returns no value.
func TestAnalyseNoBaselineOverridesBaseline(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "complex.go", complexFixture())
	t.Chdir(root)

	var baselineOut, baselineErr bytes.Buffer
	if code := Main([]string{"baseline", "--out", "baseline.json", "complex.go"}, &baselineOut, &baselineErr); code != 0 {
		t.Fatalf("baseline exit = %d, stderr = %s, stdout = %s", code, baselineErr.String(), baselineOut.String())
	}

	report := runAnalyseReport(t, "analyse", "--format", "json", "--fail-on", "none", "--baseline", "baseline.json", "--no-baseline", "complex.go")
	if report.Baseline.Applied {
		t.Fatalf("--no-baseline should prevent baseline application; baseline = %#v", report.Baseline)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("--no-baseline findings = %#v, want unsuppressed finding", report.Findings)
	}
}

// TestBinaryEditReportsNUL checks that Git's binary marker still sends the edited source to the parser.
// Both commands must report the invalid file even though Git supplies no line numbers. Returns no value.
func TestBinaryEditReportsNUL(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")
	writeFile(t, root, "sample.go", "package sample\n")
	hookRunGit(t, root, "add", "sample.go")
	writeFile(t, root, "sample.go", "package sample\n// raw: \x00\n")

	report, code := runBaselineGateAnalyse(t, "analyse", "--no-config", "--format", "json", "--diff", "unstaged", ".")
	if code != 2 || len(report.Diagnostics) != 1 || report.Diagnostics[0].Type != "parse" || !strings.Contains(report.Diagnostics[0].Message, "NUL byte") {
		t.Errorf("analyse exit %d, diagnostics %+v", code, report.Diagnostics)
	}
	hook, code := runHookReport(t, "hook", "--no-config", "--diff", "unstaged", ".")
	if code != 2 || len(hook.Diagnostics) != 1 || hook.Diagnostics[0].Type != "parse" ||
		hook.Diagnostics[0].File != "sample.go" || hook.Diagnostics[0].Severity != "fatal" {
		t.Errorf("hook exit %d, diagnostics %+v", code, hook.Diagnostics)
	}
}

// TestAnalyseRangesOverrideStaged runs outside Git so an accidental index check would fail the scan.
// Several rules can report the same symbol. Every finding must belong to the function selected by line 5.
// Returns no value.
func TestAnalyseRangesOverrideStaged(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "two.go", doubleComplexFixture())
	t.Chdir(root)

	report := runAnalyseReport(t, "analyse", "--format", "json", "--fail-on", "none", "--no-config", "--no-baseline", "--changed-ranges", "5-5", "--diff", "staged", "two.go")
	if report.Diff.Base != "explicit" || len(report.Findings) == 0 || len(report.Diagnostics) != 0 {
		t.Fatalf("range scan: diff=%+v, findings=%v, diagnostics=%v", report.Diff, report.Findings, report.Diagnostics)
	}
	for _, finding := range report.Findings {
		if finding.Symbol != "RiskyOne" {
			t.Fatalf("unexpected finding outside the requested symbol: %+v", finding)
		}
	}
}

// TestAnalyseRefusesChangedRangesItCannotScope pins that analyse exits 2, not a whole-tree scan, on a --changed-ranges value it cannot use.
//
// An empty value is malformed for the same reason a garbled one is: the caller asked for a scoped run and named nothing.
// Stdout must still hold a readable JSON envelope with exactly one changed-region diagnostic and no findings.
// Returns no value.
func TestAnalyseRefusesChangedRangesItCannotScope(t *testing.T) {
	// =abc is a garbled range and the empty string names nothing; both must be refused the same way.
	for _, ranges := range []string{"=abc", ""} {
		root := t.TempDir()
		writeFile(t, root, "complex.go", complexFixture())
		t.Chdir(root)

		var out, errOut bytes.Buffer
		code := Main([]string{"analyse", "--format", "json", "--fail-on", "none", "--no-baseline", "--changed-ranges", ranges, "complex.go"}, &out, &errOut)
		if code != 2 {
			t.Fatalf("--changed-ranges %q exit = %d, want 2; stdout = %s", ranges, code, out.String())
		}
		var report machineAnalysisReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("--changed-ranges %q published no readable envelope: %v\n%s", ranges, err, out.String())
		}
		if len(report.Diagnostics) != 1 || report.Diagnostics[0].Type != analysis.ChangedRegionDiagnosticType {
			t.Fatalf("--changed-ranges %q diagnostics = %#v, want one %s", ranges, report.Diagnostics, analysis.ChangedRegionDiagnosticType)
		}
		if len(report.Findings) != 0 {
			t.Fatalf("--changed-ranges %q published %d findings beside an unusable scope", ranges, len(report.Findings))
		}
	}
}

// TestHookRefusesChangedRangesItCannotScope pins the hook half of the analyse contract: a --changed-ranges value it cannot scope to exits 2.
//
// An empty value is malformed for the same reason a garbled one is, and the run must not widen to the whole tree.
// Reading it as no filter would hand an agent a whole-tree finding list attributed to the edit it just made.
// Returns no value.
func TestHookRefusesChangedRangesItCannotScope(t *testing.T) {
	for _, ranges := range []string{"=abc", ""} {
		root := t.TempDir()
		writeFile(t, root, "complex.go", complexFixture())
		t.Chdir(root)

		payload, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--changed-ranges", ranges, "complex.go")
		if code != 2 {
			t.Fatalf("hook --changed-ranges %q exit = %d, want 2", ranges, code)
		}
		if len(payload.Diagnostics) != 1 || payload.Diagnostics[0].Type != analysis.ChangedRegionDiagnosticType {
			t.Fatalf("hook --changed-ranges %q diagnostics = %#v, want one %s", ranges, payload.Diagnostics, analysis.ChangedRegionDiagnosticType)
		}
		if len(payload.Findings) != 0 {
			t.Fatalf("hook --changed-ranges %q published %d findings beside an unusable scope", ranges, len(payload.Findings))
		}
	}
}

// TestAnalyseChangedRangesNoBaselineSuppressedMath pins the agent-hook invocation, where --no-baseline is accepted.
//
// Symbol scope must leave a nonempty list shorter than the full scan's, and summary.suppressedFindings must account for the difference.
// The diff caveat must also warn the user that the report is changed-region scoped.
// Returns no value.
func TestAnalyseChangedRangesNoBaselineSuppressedMath(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "two.go", doubleComplexFixture())
	t.Chdir(root)

	full := runAnalyseReport(t, "analyse", "--format", "json", "--fail-on", "none", "two.go")
	// Line 5 of doubleComplexFixture is the func RiskyOne line, so symbol scope targets RiskyOne; the checks below compare counts only.
	scoped := runAnalyseReport(t, "analyse", "--format", "json", "--fail-on", "none", "--no-baseline", "--changed-ranges", "5-5", "--changed-scope", "symbol", "two.go")

	if len(full.Findings) < 2 {
		t.Fatalf("full scan findings = %#v, want at least two findings for scoping math", full.Findings)
	}
	if scoped.Summary.SuppressedFindings == nil {
		t.Fatalf("scoped report missing suppressedCount: %#v", scoped)
	}
	if len(scoped.Findings) == 0 || len(scoped.Findings) >= len(full.Findings) {
		t.Fatalf("scoped findings = %#v, full findings = %#v; want a strict subset", scoped.Findings, full.Findings)
	}
	if len(scoped.Findings)+*scoped.Summary.SuppressedFindings != len(full.Findings) {
		t.Fatalf("scoped findings %d + suppressedCount %d != full count %d", len(scoped.Findings), *scoped.Summary.SuppressedFindings, len(full.Findings))
	}
	if !strings.Contains(scoped.Diff.Caveat, "changed-region scoped") {
		t.Fatalf("diff caveat = %q, want changed-region scoped warning", scoped.Diff.Caveat)
	}
}

// doubleComplexFixture returns one Go file with two separately over-complex exported functions, RiskyOne and RiskyTwo.
//
// Changed-region tests use it to check that narrowing to one function suppresses some findings, by comparing finding counts.
// The func RiskyOne line is line 5, which TestAnalyseChangedRangesNoBaselineSuppressedMath targets with --changed-ranges 5-5.
func doubleComplexFixture() string {
	return `// Package sample is a test package.
package sample

// RiskyOne is intentionally over the cognitive threshold for fixture use, with independent branches. Returns no value.
func RiskyOne(a int) {
	if a == 1 {
		_ = a
	}
	if a == 2 {
		_ = a
	}
	if a == 3 {
		_ = a
	}
	if a == 4 {
		_ = a
	}
	if a == 5 {
		_ = a
	}
	if a == 6 {
		_ = a
	}
	if a == 7 {
		_ = a
	}
	if a == 8 {
		_ = a
	}
	if a == 9 {
		_ = a
	}
	if a == 10 {
		_ = a
	}
	if a == 11 {
		_ = a
	}
	if a == 12 {
		_ = a
	}
	if a == 13 {
		_ = a
	}
	if a == 14 {
		_ = a
	}
	if a == 15 {
		_ = a
	}
	if a == 16 {
		_ = a
	}
	if a == 17 {
		_ = a
	}
	if a == 18 {
		_ = a
	}
	if a == 19 {
		_ = a
	}
	if a == 20 {
		_ = a
	}
	if a == 21 {
		_ = a
	}
	if a == 22 {
		_ = a
	}
	if a == 23 {
		_ = a
	}
	if a == 24 {
		_ = a
	}
	if a == 25 {
		_ = a
	}
	if a == 26 {
		_ = a
	}
}

// RiskyTwo is intentionally over the cognitive threshold for fixture use, with independent branches. Returns no value.
func RiskyTwo(a int) {
	if a == 1 {
		_ = a
	}
	if a == 2 {
		_ = a
	}
	if a == 3 {
		_ = a
	}
	if a == 4 {
		_ = a
	}
	if a == 5 {
		_ = a
	}
	if a == 6 {
		_ = a
	}
	if a == 7 {
		_ = a
	}
	if a == 8 {
		_ = a
	}
	if a == 9 {
		_ = a
	}
	if a == 10 {
		_ = a
	}
	if a == 11 {
		_ = a
	}
	if a == 12 {
		_ = a
	}
	if a == 13 {
		_ = a
	}
	if a == 14 {
		_ = a
	}
	if a == 15 {
		_ = a
	}
	if a == 16 {
		_ = a
	}
	if a == 17 {
		_ = a
	}
	if a == 18 {
		_ = a
	}
	if a == 19 {
		_ = a
	}
	if a == 20 {
		_ = a
	}
	if a == 21 {
		_ = a
	}
	if a == 22 {
		_ = a
	}
	if a == 23 {
		_ = a
	}
	if a == 24 {
		_ = a
	}
	if a == 25 {
		_ = a
	}
	if a == 26 {
		_ = a
	}
}
`
}

// TestAnalyseAppliesADiscoveredBaselineAndNamesIt pins ADR-006: a gruff-baseline.json at the project root applies
// without --baseline, the text report names it and its source, and --no-baseline declines it.
// Returns no value.
func TestAnalyseAppliesADiscoveredBaselineAndNamesIt(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "complex.go", complexFixture())
	t.Chdir(root)

	var baselineOut, baselineErr bytes.Buffer
	if code := Main([]string{"baseline", "--out", analysis.DefaultBaselineFileName, "complex.go"}, &baselineOut, &baselineErr); code != 0 {
		t.Fatalf("baseline exit = %d, stderr = %s, stdout = %s", code, baselineErr.String(), baselineOut.String())
	}

	report := runAnalyseReport(t, "analyse", "--format", "json", "--fail-on", "none", "complex.go")
	if !report.Baseline.Applied || report.Baseline.Source != "default" || len(report.Findings) != 0 {
		t.Fatalf("discovered baseline = %#v, findings = %#v; want it applied with source default", report.Baseline, report.Findings)
	}
	var text, textErr bytes.Buffer
	if code := Main([]string{"analyse", "--fail-on", "none", "complex.go"}, &text, &textErr); code != 0 {
		t.Fatalf("text exit = %d, stderr = %s", code, textErr.String())
	}
	if !strings.Contains(text.String(), "baseline: default gruff-baseline.json; suppressed 1 findings") {
		t.Fatalf("text report does not name the discovered baseline:\n%s", text.String())
	}
	declined := runAnalyseReport(t, "analyse", "--format", "json", "--fail-on", "none", "--no-baseline", "complex.go")
	if declined.Baseline.Applied || len(declined.Findings) != 1 {
		t.Fatalf("--no-baseline baseline = %#v, findings = %#v; want the finding back", declined.Baseline, declined.Findings)
	}
}

// TestConflictedFileIsCheckedOrRefused resolves a conflict by hand but leaves it unmerged, including with one side's exact text.
// Unstaged runs check the whole file on analyse and hook, and staged runs refuse it by name.
// The open conflict must not make the hook report what is already staged in another file. Returns no value.
func TestConflictedFileIsCheckedOrRefused(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q", "-b", "ours")
	hookRunGit(t, root, "config", "user.email", "test@example.test")
	hookRunGit(t, root, "config", "user.name", "test")
	source := complexFixture()
	commit := func(suffix string) {
		writeFile(t, root, "complex.go", source+suffix)
		hookRunGit(t, root, "add", "complex.go")
		hookRunGit(t, root, "commit", "-q", "-m", "side"+suffix)
	}
	commit("")
	hookRunGit(t, root, "checkout", "-q", "-b", "theirs")
	commit("\n// theirs\n")
	hookRunGit(t, root, "checkout", "-q", "ours")
	commit("\n// ours\n")
	if output, err := exec.Command("git", "-C", root, "merge", "-q", "theirs").CombinedOutput(); err == nil {
		t.Fatalf("merge should conflict: %s", output)
	}
	for _, resolved := range []string{"\n// ours\n", "\n// both\n"} {
		writeFile(t, root, "complex.go", source+resolved)
		report := runAnalyseReport(t, "analyse", "--no-config", "--format", "json", "--fail-on", "none", "--diff", "unstaged", ".")
		if len(report.Findings) == 0 {
			t.Errorf("analyse skipped the conflicted file for %q", resolved)
		}
		if hook, code := runHookReport(t, "hook", "--no-config", "--diff", "unstaged", "."); code == 2 || len(hook.Diagnostics) != 0 {
			t.Errorf("unstaged hook for %q: exit %d, diagnostics %+v", resolved, code, hook.Diagnostics)
		}
		refused, code := runBaselineGateAnalyse(t, "analyse", "--no-config", "--format", "json", "--diff", "staged", ".")
		if code != 2 || len(refused.Findings) != 0 || len(refused.Diagnostics) != 1 || !strings.Contains(refused.Diagnostics[0].Message, "merge conflicts remain in complex.go") {
			t.Errorf("staged analyse for %q: exit %d, diagnostics %+v", resolved, code, refused.Diagnostics)
		}
		hook, code := runHookReport(t, "hook", "--no-config", "--diff", "staged", ".")
		if code != 2 || len(hook.Findings) != 0 || len(hook.Diagnostics) != 1 || !strings.Contains(hook.Diagnostics[0].Message, "merge conflicts remain in complex.go") {
			t.Errorf("staged hook for %q: exit %d, diagnostics %+v", resolved, code, hook.Diagnostics)
		}
	}
	long := "package sample\n" + strings.Repeat("var _ = 1\n", 1005)
	writeFile(t, root, "long.go", long)
	hookRunGit(t, root, "add", "long.go")
	writeFile(t, root, "long.go", long+"// edited\n")
	// Git lists an announced file as empty, and an empty file does not parse.
	writeFile(t, root, "announced.go", source)
	hookRunGit(t, root, "add", "-N", "announced.go")
	if hook, code := runHookReport(t, "hook", "--no-config", "--diff", "unstaged", "long.go"); code != 0 || len(hook.Findings) != 0 || len(hook.Diagnostics) != 0 {
		t.Errorf("staged file beside a conflict: exit %d, findings %+v, diagnostics %+v", code, hook.Findings, hook.Diagnostics)
	}
}

// TestPipedPatchReportsIntroducedFileLength pipes patches for one overlong file. Its length is news only when the patch adds or renames it.
// An ordinary edit keeps hiding the finding, because the patch has no earlier version to compare. Returns no value.
func TestPipedPatchReportsIntroducedFileLength(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	lines := "package sample\n" + strings.Repeat("var _ = 1\n", 1005)
	writeFile(t, root, "long.go", lines)
	edit := "--- a/%s\n+++ b/long.go\n@@ -3 +3 @@\n-var _ = 2\n+var _ = 1\n"
	renamed := "diff --git a/old.go b/long.go\nsimilarity index 99%\nrename from old.go\nrename to long.go\n"
	added := "diff --git a/long.go b/long.go\nnew file mode 100644\n--- /dev/null\n+++ b/long.go\n@@ -0,0 +1,1006 @@\n+"
	for name, example := range map[string]struct {
		patch string
		want  bool
	}{
		"added":              {patch: added + strings.ReplaceAll(strings.TrimSuffix(lines, "\n"), "\n", "\n+") + "\n", want: true},
		"renamed":            {patch: strings.Replace(renamed, "99%", "100%", 1), want: true},
		"renamed and edited": {patch: renamed + strings.Replace(edit, "%s", "old.go", 1), want: true},
		"edited":             {patch: "diff --git a/long.go b/long.go\n" + strings.Replace(edit, "%s", "long.go", 1), want: false},
	} {
		report, code := runHookReportWithStdin(t, example.patch, "hook", "--no-config", "--diff", "-", ".")
		if code == 2 || (findHookFinding(report, "size.file-length") != nil) != example.want {
			t.Errorf("%s: exit %d, want file length %t, diagnostics %+v", name, code, example.want, report.Diagnostics)
		}
	}
}
