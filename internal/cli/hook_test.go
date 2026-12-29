// Package cli tests the gruff-go hook command that coding agents run after editing a file.
//
// Fixtures cover capability negotiation, changed-region and diff scoping, baselines, ignored paths, config errors and gruff.hook.v2 JSON fields.
// A failure here means an agent would get wrong, missing or resurfaced findings in its feedback loop after an edit.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// TestHookCapabilitiesAdvertiseContract pins the §4 negotiation payload from both gruff-go --capabilities and gruff-go hook --capabilities.
// A failure means an agent would trust a contract version, flag spelling or feature this port does not honour.
// Returns no value.
func TestHookCapabilitiesAdvertiseContract(t *testing.T) {
	for _, args := range [][]string{
		{"--capabilities"},
		{"hook", "--capabilities", "--format", "json"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := Main(args, &out, &errOut); code != 0 {
				t.Fatalf("%v exit = %d, stderr = %s", args, code, errOut.String())
			}
			var got hookCapabilities
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("capabilities json: %v\n%s", err, out.String())
			}
			if got.ContractVersion != hookContractVersion || !got.Supports.NewOnly || !got.Supports.ScopeField {
				t.Fatalf("capabilities = %#v, want gruff.hook.v2 with newOnly/scope support", got)
			}
			// v2 adds four advertisements, and each must be true of this port rather than merely present.
			if !got.Supports.BaselineV3 || !got.Supports.ConfidenceGate || !got.Supports.DeepScanBudget || !got.Supports.Diagnostics {
				t.Fatalf("capabilities = %#v, want the four gruff.hook.v2 additions advertised", got)
			}
			if !got.Supports.SizeBandCrossings || got.Flags.SizeBandCrossings != "--report-size-crossings" {
				t.Fatalf("missing size crossing advertisement: %#v", got)
			}
			if got.Flags.ChangedRanges != "--changed-ranges" || got.Flags.Diff != "--diff" || got.Flags.Baseline != "--baseline" {
				t.Fatalf("flags = %#v", got.Flags)
			}
			// TestPathCommandsAcceptFlagsAfterPaths compares exit code and stdout with flags before and after the path for each listed command.
			// FlagOrder must advertise any, so an agent knows it may place flags before or after a scan path.
			if got.FlagOrder != "any" {
				t.Fatalf("flagOrder = %q, want any; flag_order_test.go proves flags after the path behave identically", got.FlagOrder)
			}
		})
	}
}

// TestHookPublishesBoundedDeepScanDiagnostic keeps the degradation visible without a fatal exit.
// It runs gruff-go hook --deep-scan-budget 1:1 and wants exit 0 with exactly one bounded-deep-scan diagnostic whose InvalidatesRun is false.
// Returns no value.
func TestHookPublishesBoundedDeepScanDiagnostic(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main\nfunc main() {}\n")
	t.Chdir(root)
	payload, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--deep-scan-budget", "1:1", "main.go")
	if code != 0 {
		t.Fatalf("hook exit = %d, want 0", code)
	}
	if len(payload.Diagnostics) != 1 || payload.Diagnostics[0].Type != "bounded-deep-scan" || payload.Diagnostics[0].InvalidatesRun == nil || *payload.Diagnostics[0].InvalidatesRun {
		t.Fatalf("diagnostics = %#v, want one non-fatal bounded-deep-scan", payload.Diagnostics)
	}
}

// TestHookChangedRegionOmitsFileScopeWithoutAnchorResidual covers B1 and B2 on a fixture of 1010 substantive lines.
//
// A full run reports size.file-length at file scope; --changed-ranges 501-501 hides it and yields a nonzero suppressed.count.
// --changed-ranges 5-5 keeps security.shell-command at line scope on line 5, where the fixture's exec.Command call sits.
// Returns no value.
func TestHookChangedRegionOmitsFileScopeWithoutAnchorResidual(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "long.go", hookLongFixture(1010))
	t.Chdir(root)

	full, code := runHookReport(t, "hook", "--format", "json", "--no-config", "long.go")
	if code != 0 {
		t.Fatalf("full hook exit = %d", code)
	}
	size := requireHookFinding(t, full, "size.file-length")
	if size.Scope != "file" {
		t.Fatalf("size.file-length scope = %q, want file", size.Scope)
	}

	anchor, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--changed-ranges", "501-501", "long.go")
	if code != 0 {
		t.Fatalf("changed hook exit = %d", code)
	}
	if findHookFinding(anchor, "size.file-length") != nil {
		t.Fatalf("file-scope finding survived changed-region anchor edit: %#v", anchor.Findings)
	}
	if anchor.Suppressed.Count == 0 {
		t.Fatalf("suppressed.count = 0, want file-scope drop counted")
	}

	line, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--changed-ranges", "5-5", "long.go")
	if code != 0 {
		t.Fatalf("line hook exit = %d", code)
	}
	shell := requireHookFinding(t, line, "security.shell-command")
	if shell.Scope != "line" || shell.Line == nil || *shell.Line != 5 {
		t.Fatalf("shell finding = %#v, want line-scope at line 5", shell)
	}
}

// TestHookFindingFieldsMetadataEnumsAndAdvisoryExit covers B4, B5, B6, and B10 on the 1010-line fixture.
//
// The hook must exit 0 despite findings, and every finding needs remediation text, a stable identity and a valid severity and scope.
// size.file-length must also report measured 1010 above threshold 1000, in lines.
// Returns no value.
func TestHookFindingFieldsMetadataEnumsAndAdvisoryExit(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "long.go", hookLongFixture(1010))
	t.Chdir(root)

	payload, code := runHookReport(t, "hook", "--format", "json", "--no-config", "long.go")
	if code != 0 {
		t.Fatalf("hook with findings exit = %d, want advisory exit 0", code)
	}
	if len(payload.Findings) == 0 {
		t.Fatal("hook findings empty, want conformance fixture findings")
	}
	for _, item := range payload.Findings {
		if item.Remediation == "" {
			t.Fatalf("%s remediation is empty", item.RuleID)
		}
		// This fixture holds no sensitive or otherwise unidentifiable finding, so every finding here must carry the ratified identity.
		if item.StableIdentity == nil || *item.StableIdentity == "" {
			t.Fatalf("%s stableIdentity is missing", item.RuleID)
		}
		if !validHookSeverity(item.Severity) || !validHookScope(item.Scope) {
			t.Fatalf("finding has invalid enums: %#v", item)
		}
	}
	size := requireHookFinding(t, payload, "size.file-length")
	if size.Metadata["measured"] != float64(1010) || size.Metadata["threshold"] != float64(1000) ||
		size.Metadata["unit"] != "lines" || size.Metadata["direction"] != "above" {
		t.Fatalf("size metadata = %#v, want measured/threshold/unit/direction", size.Metadata)
	}
}

// TestHookStableIdentityAndBaselineNewOnly checks that a growing file keeps its stableIdentity even when its fingerprint changes.
// A saved baseline hides the existing size finding. A file crossing 1000 lines for the first time still triggers it. Returns no value.
func TestHookStableIdentityAndBaselineNewOnly(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)

	writeFile(t, root, "long.go", hookLongFixture(1010))
	first, _ := runHookReport(t, "hook", "--format", "json", "--no-config", "long.go")
	firstSize := requireHookFinding(t, first, "size.file-length")
	writeFile(t, root, "long.go", hookLongFixture(1011))
	grown, _ := runHookReport(t, "hook", "--format", "json", "--no-config", "long.go")
	grownSize := requireHookFinding(t, grown, "size.file-length")
	if hookIdentityOf(t, firstSize) != hookIdentityOf(t, grownSize) {
		t.Fatalf("stableIdentity changed with measured value: %q != %q", hookIdentityOf(t, firstSize), hookIdentityOf(t, grownSize))
	}
	if firstSize.Fingerprint == grownSize.Fingerprint {
		t.Fatalf("fingerprint should remain allowed to move when message/count changes")
	}

	var baselineOut, baselineErr bytes.Buffer
	if code := Main([]string{"baseline", "--no-config", "--out", "baseline.json", "long.go"}, &baselineOut, &baselineErr); code != 0 {
		t.Fatalf("baseline exit = %d, stderr = %s", code, baselineErr.String())
	}
	// The measured length never enters the identity, so a file that grew stays hidden behind its reviewed entry.
	writeFile(t, root, "long.go", hookLongFixture(1012))
	baselined, _ := runHookReport(t, "hook", "--format", "json", "--no-config", "--baseline", "baseline.json", "long.go")
	if findHookFinding(baselined, "size.file-length") != nil {
		t.Fatalf("baseline new-only re-surfaced a grown file-length finding: %#v", baselined.Findings)
	}

	writeFile(t, root, "short.go", hookLongFixture(1000))
	var shortBaseOut, shortBaseErr bytes.Buffer
	if code := Main([]string{"baseline", "--no-config", "--out", "short-baseline.json", "short.go"}, &shortBaseOut, &shortBaseErr); code != 0 {
		t.Fatalf("short baseline exit = %d, stderr = %s", code, shortBaseErr.String())
	}
	writeFile(t, root, "short.go", hookLongFixture(1001))
	newOnly, _ := runHookReport(t, "hook", "--format", "json", "--no-config", "--baseline", "short-baseline.json", "short.go")
	if findHookFinding(newOnly, "size.file-length") == nil {
		t.Fatalf("newly crossing file-length finding not returned: %#v", newOnly.Findings)
	}
}

// TestDiffPackageReview checks that saved and Git baselines recognize the same missing package comment when a new sibling reports it.
// A package with the same name in another directory must still fail the gate. Returns no value.
func TestDiffPackageReview(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")
	writeFile(t, root, "pkg/a.go", "package pkg\n")
	hookRunGit(t, root, "add", "pkg")
	hookRunGit(t, root, "-c", "user.name=test", "-c", "user.email=test@example.test", "commit", "-qm", "base")
	generateUserBaseline(t, "baseline.json", "pkg")
	writeFile(t, root, "pkg/b.go", "package pkg\n")
	report, code := runBaselineGateAnalyse(t, "analyse", "--format", "json", "--diff", "HEAD", "--baseline", "baseline.json", "--fail-on-new", "pkg")
	if code != 0 || report.Baseline.UnchangedFindings != 1 || report.Summary.AnalysedFiles != 1 {
		t.Errorf("saved baseline: exit %d, scanned %d, baseline %+v", code, report.Summary.AnalysedFiles, report.Baseline)
	}
	for _, target := range []string{"pkg", "pkg/b.go"} {
		hook, code := runHookReport(t, "hook", "--diff", "HEAD", "--fail-on-new", target)
		if code != 0 || hook.Run.AnalysedFiles != 1 || len(hook.Findings) != 0 {
			t.Errorf("git baseline for %s: exit %d, scanned %d, findings %+v", target, code, hook.Run.AnalysedFiles, hook.Findings)
		}
	}
	writeFile(t, root, "other/b.go", "package pkg\n")
	hook, code := runHookReport(t, "hook", "--diff", "HEAD", "--fail-on-new", "other")
	if code != 1 || findHookFinding(hook, "docs.package-comment") == nil {
		t.Fatalf("new package: exit %d, findings %+v", code, hook.Findings)
	}
}

// TestHookDiffNewOnlyUsesStableIdentity checks that hook --diff HEAD hides an existing file length finding as the file grows.
// A change from 1000 to 1001 lines crosses the threshold for the first time and must be reported. Returns no value.
func TestHookDiffNewOnlyUsesStableIdentity(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "config", "user.email", "test@example.test")
	hookRunGit(t, root, "config", "user.name", "test")

	writeFile(t, root, "long.go", hookLongFixture(1010))
	hookRunGit(t, root, "add", "long.go")
	hookRunGit(t, root, "commit", "-q", "-m", "long baseline")
	// A grown file states a new length in its message, and the length never enters the identity, so it stays hidden.
	writeFile(t, root, "long.go", hookLongFixture(1011))
	grown, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--diff", "HEAD", "long.go")
	if code != 0 {
		t.Fatalf("grown diff hook exit = %d", code)
	}
	if findHookFinding(grown, "size.file-length") != nil {
		t.Fatalf("diff new-only re-surfaced an existing file-length finding: %#v", grown.Findings)
	}

	writeFile(t, root, "short.go", hookLongFixture(1000))
	hookRunGit(t, root, "add", "short.go")
	hookRunGit(t, root, "commit", "-q", "-m", "short baseline")
	writeFile(t, root, "short.go", hookLongFixture(1001))
	newlyCrossed, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--diff", "HEAD", "short.go")
	if code != 0 {
		t.Fatalf("new diff hook exit = %d", code)
	}
	if findHookFinding(newlyCrossed, "size.file-length") == nil {
		t.Fatalf("diff new-only did not return newly crossing file-length finding: %#v", newlyCrossed.Findings)
	}
}

// TestHookSizeCrossings checks refusals before the first commit and the warning gate on either side of the 120-line boundary.
// It returns no value.
func TestHookSizeCrossings(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "config", "user.email", "test@example.test")
	hookRunGit(t, root, "config", "user.name", "test")
	const request = "--report-size-crossings"
	for _, options := range [][]string{
		{"--diff", "staged"}, {"--diff", "unstaged"}, {"--diff", "-"},
		{"--diff", "staged", "--diff", "HEAD"}, {"--diff=HEAD", "--diff=staged"},
		{"--diff", "HEAD~1..HEAD"}, {"--diff", "HEAD...other"},
		{"--diff", "HEAD^!"}, {"--diff", "HEAD^@"}, {"--diff", "HEAD^-"},
		{"--diff", "HEAD^-1"}, {"--diff", "HEAD^-12"},
		{"--diff", "HEAD", "--baseline="},
	} {
		report, code := runHookReport(t, append([]string{"hook", request}, options...)...)
		if code != 2 || len(report.Findings) != 0 || len(report.Diagnostics) != 1 || report.Diagnostics[0].Type != "usage-error" {
			t.Fatalf("options %v: %d %#v", options, code, report)
		}
	}
	// A valid request before the first commit fails when Git resolves HEAD.
	missing, code := runHookReport(t, "hook", request, "--diff", "HEAD", ".")
	if code != 2 || len(missing.Findings) != 0 || len(missing.Diagnostics) != 1 || missing.Diagnostics[0].Type != "changed-region" {
		t.Fatalf("missing HEAD: %d %#v", code, missing)
	}
	write := func(lines int) {
		source := "package main\n\n// Grow changes the input.\nfunc Grow(value int) int {\n"
		writeFile(t, root, "growth.go", source+strings.Repeat("\tvalue++\n", lines-3)+"\treturn value\n}\n")
	}
	// Start above the 80-line limit so the edit tests growth of an existing violation.
	write(90)
	hookRunGit(t, root, "add", "growth.go")
	hookRunGit(t, root, "commit", "-q", "-m", "function in lower band")
	hookRunGit(t, root, "config", "core.warnAmbiguousRefs", "false")
	hookRunGit(t, root, "branch", "collision")
	hookRunGit(t, root, "tag", "collision")
	if report, code := runHookReport(t, "hook", request, "--diff", "collision", "."); code != 2 || len(report.Diagnostics) != 1 || report.Diagnostics[0].Type != "changed-region" || len(report.Findings) != 0 {
		t.Fatalf("ambiguous ref: exit %d, diagnostics %v, findings %v", code, report.Diagnostics, report.Findings)
	}
	for _, lines := range []int{119, 120, 121} {
		write(lines)
		args := []string{"hook", "--no-config", "--diff", "working-tree", "--fail-on", "warning", "growth.go"}
		legacy, _ := runHookReport(t, args...)
		if findHookFinding(legacy, "size.function-length") != nil {
			t.Fatal("unrequested crossing")
		}
		report, code := runHookReport(t, append(args, request)...)
		if (code == 1) != (lines >= 120) || code == 2 || (findHookFinding(report, "size.function-length") != nil) != (lines >= 120) {
			t.Fatalf("%d lines: %d %#v", lines, code, report)
		}
	}
	// A method has its receiver in its name, so adding one called Grow does not hide the growth of the function Grow.
	grown, err := os.ReadFile("growth.go")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "growth.go", string(grown)+"\ntype plant struct{}\n\nfunc (plant) Grow() {}\n")
	if report, _ := runHookReport(t, "hook", "--no-config", request, "--diff", "working-tree", "growth.go"); findHookFinding(report, "size.function-length") == nil {
		t.Fatalf("growth beside a new method: %#v", report)
	}
	// Exceeding the scan budget prevents a size comparison, but the user first needs to hear that a file is unreadable.
	writeFile(t, root, "nul.go", "package main\n\x00\n")
	broken, code := runHookReport(t, "hook", "--no-config", request, "--diff", "working-tree", "--deep-scan-budget", "1:1", ".")
	if code != 2 || !slices.ContainsFunc(broken.Diagnostics, func(row hookDiagnostic) bool { return row.Type == "parse" }) {
		t.Fatalf("unreadable file: %d %#v", code, broken.Diagnostics)
	}
}

// TestHookReportsIgnoredPathsAndConfigErrors covers B7 and B8.
//
// A path matched by paths.ignore in .gruff-go.yaml is listed under ignored paths with source config and the matching pattern.
// An unknown schemaVersion makes the hook exit 2 while still printing JSON with schemaOk false and a gruff-go init --force remediation.
// Returns no value.
func TestHookReportsIgnoredPathsAndConfigErrors(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore:\n    - \"ignored/**\"\n")
	writeFile(t, root, "ignored/skip.go", "// Package ignored is a test fixture.\npackage ignored\n")
	t.Chdir(root)

	ignored, code := runHookReport(t, "hook", "--format", "json", "ignored/skip.go")
	if code != 0 {
		t.Fatalf("ignored hook exit = %d", code)
	}
	if len(ignored.Ignored.Paths) != 1 || ignored.Ignored.Paths[0].Path != "ignored/skip.go" ||
		ignored.Ignored.Paths[0].Source != "config" || ignored.Ignored.Paths[0].Pattern != "ignored/**" {
		t.Fatalf("ignored paths = %#v", ignored.Ignored.Paths)
	}

	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v9\n")
	invalid, code := runHookReport(t, "hook", "--format", "json", ".")
	if code != 2 {
		t.Fatalf("invalid config exit = %d, want 2", code)
	}
	if invalid.Config.SchemaOK || invalid.Config.Error == nil || !strings.Contains(invalid.Config.Error.Message, "gruff-go init --force") {
		t.Fatalf("config state = %#v, want schemaOk false with remediation", invalid.Config)
	}
}

// runHookReport executes the CLI and decodes gruff.hook.v2 JSON.
//
// args is the full argument list passed to Main unchanged.
// It returns the decoded report and Main's exit code, and fails the test when stdout is empty or does not decode; stderr is discarded.
func runHookReport(t *testing.T, args ...string) (hookReport, int) {
	t.Helper()
	payload, code, _ := runHookReportWithStderr(t, args...)
	return payload, code
}

// runHookReportWithStderr executes hook mode and returns decoded JSON plus stderr for tests that assert diagnostic surfaces.
// args go to Main unchanged, and Main's exit code is the second result; the test fails when stdout is empty or does not decode into a hookReport.
func runHookReportWithStderr(t *testing.T, args ...string) (hookReport, int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Main(args, &out, &errOut)
	if out.Len() == 0 {
		t.Fatalf("hook %v produced no stdout; exit=%d stderr=%s", args, code, errOut.String())
	}
	var payload hookReport
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("hook json %v: %v\nstdout=%s\nstderr=%s", args, err, out.String(), errOut.String())
	}
	return payload, code, errOut.String()
}

// hookIdentityOf reads the ratified identity a fixture finding must carry, failing the test when it carries none.
//
// These fixtures contain no sensitive or otherwise unidentifiable findings, so a nil identity here is a defect rather than a case to tolerate.
//
// item is the decoded finding, and t fails the test when item carries a nil identity.
// It returns the stableIdentity value unchanged, which may be an empty string because only a nil identity fails the test.
func hookIdentityOf(t *testing.T, item hookFinding) string {
	t.Helper()

	if item.StableIdentity == nil {
		t.Fatalf("%s carries no stableIdentity", item.RuleID)
	}

	return *item.StableIdentity
}

// requireHookFinding returns a named finding or fails the test.
// payload is the decoded hook report and ruleID the rule whose first finding is returned by value, as findHookFinding locates it.
func requireHookFinding(t *testing.T, payload hookReport, ruleID string) hookFinding {
	t.Helper()
	item := findHookFinding(payload, ruleID)
	if item == nil {
		t.Fatalf("missing finding %s in %#v", ruleID, payload.Findings)
	}
	return *item
}

// findHookFinding returns the first finding for a rule ID.
// payload is the decoded hook report, searched in order, and ruleID the exact rule ID to match; the result is nil when no finding matches.
func findHookFinding(payload hookReport, ruleID string) *hookFinding {
	for index := range payload.Findings {
		if payload.Findings[index].RuleID == ruleID {
			return &payload.Findings[index]
		}
	}
	return nil
}

// validHookSeverity checks the closed severity enum.
// It reports true only for finding.SeverityAdvisory, SeverityWarning and SeverityError, and false for any other severity value.
func validHookSeverity(severity finding.Severity) bool {
	switch severity {
	case finding.SeverityAdvisory, finding.SeverityWarning, finding.SeverityError:
		return true
	default:
		return false
	}
}

// validHookScope checks the closed scope enum.
// It reports true only for line, symbol, file and project, and false for any other scope string, including empty.
func validHookScope(scope string) bool {
	switch scope {
	case "line", "symbol", "file", "project":
		return true
	default:
		return false
	}
}

// hookLongFixture builds Go source with a line-scope shell-command finding and a chosen substantive line count.
//
// Above 1000 substantive lines, the default size.file-length threshold, it also draws a file-scope finding; at 1000 or fewer it does not.
// lines is the substantive line count wanted; filler starts at line 6, so a value below 6 yields only the five substantive header lines.
// It returns Go source for package sample, opening with a doc comment and a Risky function whose exec.Command call sits on line 5.
func hookLongFixture(lines int) string {
	// The fixture emits at least five substantive lines; code filler raises the count to the lines argument when it exceeds five.
	// file-length counts non-blank, non-comment lines, so the filler must be code and the doc comment on top does not count.
	var builder strings.Builder
	builder.WriteString("// Package sample is a test package.\n")
	builder.WriteString("package sample\n")
	builder.WriteString("import \"os/exec\"\n")
	builder.WriteString("func Risky() {\n")
	builder.WriteString("    exec.Command(\"sh\", \"-c\", os.Getenv(\"SCRIPT\")).Run()\n")
	builder.WriteString("}\n")
	for line := 6; line <= lines; line++ {
		fmt.Fprintf(&builder, "var _ = \"filler %03d\"\n", line)
	}
	return builder.String()
}

// hookRunGit runs git commands for diff new-only tests.
// root is the working directory for git and args its arguments; a failing command fails the test with git's combined output.
// Returns no value.
func hookRunGit(t *testing.T, root string, args ...string) {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = root
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, output)
	}
}

// TestHookFixtureLineCount checks that hookLongFixture(1010) writes 1011 lines: 1010 substantive lines plus the doc comment on top.
//
// t fails the test when that physical line total changes, which can shift the line numbers and lengths other hook tests expect.
// Returns no value.
func TestHookFixtureLineCount(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "long.go", hookLongFixture(1010))
	data, err := os.ReadFile(filepath.Join(root, "long.go"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "\n"); got != 1011 {
		t.Fatalf("hookLongFixture lines = %d, want 1011 (1010 substantive plus the doc comment)", got)
	}
}

// TestHookMetadataDirection pins B5 direction: ceiling rules report above and the floor rule, the comment-rubric package summary, reports below.
// A wrong direction inverts the remediation signal for any metadata consumer.
// Returns no value.
func TestHookMetadataDirection(t *testing.T) {
	above := hookMetadata("size.file-length", map[string]any{"lines": 1010, "threshold": 1000})
	if above["direction"] != "above" || above["measured"] != 1010 || above["threshold"] != 1000 || above["unit"] != "lines" {
		t.Fatalf("ceiling metadata = %#v, want measured 1010 above threshold 1000 lines", above)
	}
	below := hookMetadata("docs.comment-rubric", map[string]any{"kind": "package", "lines": 1, "threshold": 2})
	if below["direction"] != "below" {
		t.Fatalf("floor metadata = %#v, want direction below (measured 1 < threshold 2)", below)
	}
}

// TestHookMetadataKeepsLimitBand checks that size.function-length metadata retains its lower limit band and measured line count.
// Returns no value.
func TestHookMetadataKeepsLimitBand(t *testing.T) {
	notice := hookMetadata("size.function-length", map[string]any{"lines": 94, "threshold": 80, "limitBand": "lower"})
	if notice["limitBand"] != "lower" || notice["measured"] != 94 {
		t.Fatalf("banded metadata = %#v, want measured 94 with limitBand lower", notice)
	}
}

// TestHookScopeAndDirectionRuleIDsExist guards the hook layer's hardcoded rule-ID tables against registry drift.
// A renamed or removed rule must not silently leave hookScope or hookThresholdDirection pointing at a dead ID.
// Returns no value.
func TestHookScopeAndDirectionRuleIDsExist(t *testing.T) {
	registry, _, _, err := configuredRegistry("", true, nil, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("configuredRegistry: %v", err)
	}
	known := map[string]bool{}
	for _, definition := range registry.Definitions() {
		known[definition.ID] = true
	}
	for id := range hookFileScopeRuleIDs {
		if !known[id] {
			t.Errorf("hookFileScopeRuleIDs references unknown rule %q", id)
		}
	}
	for id := range hookBelowThresholdRuleIDs {
		if !known[id] {
			t.Errorf("hookBelowThresholdRuleIDs references unknown rule %q", id)
		}
	}
}

// TestHookDiffUnstagedBaseIsIndexNotHead verifies --diff unstaged measures new-only against the index, the working tree's true base, not HEAD.
// An unstaged edit that newly crosses a file-level threshold surfaces, while a crossing already staged into the index does not resurface.
// Returns no value.
func TestHookDiffUnstagedBaseIsIndexNotHead(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "config", "user.email", "test@example.test")
	hookRunGit(t, root, "config", "user.name", "test")

	writeFile(t, root, "f.go", hookLongFixture(1000))
	hookRunGit(t, root, "add", "f.go")
	hookRunGit(t, root, "commit", "-q", "-m", "short baseline")

	// An unstaged edit crosses the threshold: new vs the index, so it surfaces.
	writeFile(t, root, "f.go", hookLongFixture(1010))
	surfaced, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--diff", "unstaged", "f.go")
	if code != 0 {
		t.Fatalf("unstaged surface hook exit = %d", code)
	}
	if findHookFinding(surfaced, "size.file-length") == nil {
		t.Fatalf("unstaged edit that newly crossed file-length did not surface: %#v", surfaced.Findings)
	}

	// Stage that crossing, then edit further unstaged: the crossing now lives in the index, so an unstaged-scoped run must not resurface it.
	// A HEAD base would resurface it, since HEAD is still the short version.
	hookRunGit(t, root, "add", "f.go")
	writeFile(t, root, "f.go", hookLongFixture(1011))
	staged, code := runHookReport(t, "hook", "--format", "json", "--no-config", "--diff", "unstaged", "f.go")
	if code != 0 {
		t.Fatalf("unstaged staged-base hook exit = %d", code)
	}
	if findHookFinding(staged, "size.file-length") != nil {
		t.Fatalf("unstaged new-only used HEAD not the index; staged file-length resurfaced: %#v", staged.Findings)
	}
}

// TestHookDiffNoHeadDegradesToJSON proves a git repository with no commits still gets hook JSON and exit 0 under --diff HEAD.
// stderr must explain that the run went without diff or new-only filtering, so the agent consumes findings instead of the hook failing first.
// Returns no value.
func TestHookDiffNoHeadDegradesToJSON(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	hookRunGit(t, root, "init", "-q")

	writeFile(t, root, "long.go", hookLongFixture(1010))
	payload, code, stderr := runHookReportWithStderr(t, "hook", "--format", "json", "--no-config", "--diff", "HEAD", "long.go")
	if code != 0 {
		t.Fatalf("no-HEAD hook exit = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stderr, "git diff base unavailable") || !strings.Contains(stderr, "without diff/new-only filtering") {
		t.Fatalf("stderr = %q, want actionable no-HEAD degrade diagnostic", stderr)
	}
	if !payload.Config.SchemaOK || len(payload.Findings) == 0 {
		t.Fatalf("payload = %#v, want normal hook JSON findings", payload)
	}
}

// TestExportGitTreeScopesToRequestedPackageContext proves base export for an explicit Go file in a subdirectory stays within its package context.
// Returns no value.
func TestExportGitTreeScopesToRequestedPackageContext(t *testing.T) {
	root := t.TempDir()
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "config", "user.email", "test@example.test")
	hookRunGit(t, root, "config", "user.name", "test")
	writeFile(t, root, "pkg/a.go", "package pkg\n")
	writeFile(t, root, "pkg/b.go", "package pkg\n")
	writeFile(t, root, "other/other.go", "package other\n")
	hookRunGit(t, root, "add", ".")
	hookRunGit(t, root, "commit", "-q", "-m", "baseline")

	baseRoot, cleanup, err := exportGitTree(context.Background(), root, "HEAD", []string{"pkg/a.go"})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(baseRoot, "pkg/a.go")); err != nil {
		t.Fatalf("requested file missing from base export: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseRoot, "pkg/b.go")); err != nil {
		t.Fatalf("package sibling missing from base export: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseRoot, "other/other.go")); !os.IsNotExist(err) {
		t.Fatalf("unrelated file exported, err=%v", err)
	}
}

// TestExportGitTreeIgnoresExportIgnoreAttributes proves committed files under .gitattributes export-ignore (such as .github/workflows) stay exported.
// Returns no value.
func TestExportGitTreeIgnoresExportIgnoreAttributes(t *testing.T) {
	root := t.TempDir()
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "config", "user.email", "test@example.test")
	hookRunGit(t, root, "config", "user.name", "test")
	writeFile(t, root, ".gitattributes", ".github/ export-ignore\n")
	writeFile(t, root, ".github/workflows/ci.yml", "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n")
	hookRunGit(t, root, "add", ".")
	hookRunGit(t, root, "commit", "-q", "-m", "baseline")

	baseRoot, cleanup, err := exportGitTree(context.Background(), root, "HEAD", []string{".github/workflows/ci.yml"})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(baseRoot, ".github/workflows/ci.yml")); err != nil {
		t.Fatalf("export-ignored workflow missing from base export: %v", err)
	}
}

// openRedirectHandler returns a handler file for package web whose one handler, called name, runs body.
// body is spliced verbatim with w and r in scope, and isAllowedDestination is declared for the guarded journey.
func openRedirectHandler(name string, body string) string {
	return "// Package web serves the redirects a visitor asks for.\npackage web\n\nimport \"net/http\"\n\n" +
		"// isAllowedDestination reports whether target is on the site's allowlist.\nfunc isAllowedDestination(target string) bool { return target == \"/home\" }\n\n" +
		"// " + name + " redirects the visitor.\nfunc " + name + "(w http.ResponseWriter, r *http.Request) {\n\t" + body + "\n}\n"
}

// TestOpenRedirectReportsByDefaultInScanAndHook checks that both entry points use the default rule pack.
//
// Both report the submitted destination. The advisory finding makes analyse exit 1.
// The hook keeps gruff.hook.v2 and its exit rule: exit 0 by default, exit 1 with --fail-on advisory.
// The HTTPS upgrade, safe relative prefix and allowlist guard the rule recognises stay quiet in both. Returns no value.
func TestOpenRedirectReportsByDefaultInScanAndHook(t *testing.T) {
	root := t.TempDir()
	const ruleID = "security.open-redirect-candidate"
	writeFile(t, root, "next.go", openRedirectHandler("Next", `http.Redirect(w, r, r.FormValue("next"), http.StatusFound)`))
	writeFile(t, root, "upgrade.go", openRedirectHandler("Upgrade", `http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)`))
	writeFile(t, root, "relative.go", openRedirectHandler("Account", `http.Redirect(w, r, "/account/"+r.FormValue("page"), http.StatusFound)`))
	writeFile(t, root, "guarded.go", openRedirectHandler("Guarded", "target := r.FormValue(\"next\")\n\tif !isAllowedDestination(target) {\n\t\treturn\n\t}\n\thttp.Redirect(w, r, target, http.StatusFound)"))
	t.Chdir(root)
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"analyse", "--format", "json", "."}, &stdout, &stderr); code != 1 {
		t.Fatalf("analyse exit = %d, want 1 from the advisory gate; stderr = %s", code, stderr.String())
	}
	var analysed struct {
		Findings []struct {
			RuleID string `json:"ruleId"`
			File   string `json:"file"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &analysed); err != nil {
		t.Fatalf("decode analyse report: %v\n%s", err, stdout.String())
	}
	analyseFiles := []string{}
	for _, item := range analysed.Findings {
		if item.RuleID == ruleID {
			analyseFiles = append(analyseFiles, item.File)
		}
	}
	if len(analyseFiles) != 1 || analyseFiles[0] != "next.go" {
		t.Fatalf("analyse %s files = %v, want only next.go", ruleID, analyseFiles)
	}

	payload, code := runHookReport(t, "hook", "--format", "json", "next.go", "upgrade.go", "relative.go", "guarded.go")
	if code != 0 || payload.ContractVersion != "gruff.hook.v2" {
		t.Fatalf("hook exit = %d contract = %q, want advisory exit 0 and gruff.hook.v2", code, payload.ContractVersion)
	}
	hookFiles := []string{}
	for _, item := range payload.Findings {
		if item.RuleID == ruleID {
			hookFiles = append(hookFiles, item.File)
		}
	}
	if len(hookFiles) != 1 || hookFiles[0] != "next.go" {
		t.Fatalf("hook %s files = %v, want only next.go", ruleID, hookFiles)
	}
	if _, gated := runHookReport(t, "hook", "--format", "json", "--fail-on", "advisory", "next.go"); gated != 1 {
		t.Fatalf("hook --fail-on advisory exit = %d, want 1", gated)
	}
}

// securityFindingFiles returns four files of package shop, keyed by file name, that each hold one security finding:
// an open redirect, an HMAC compared with ==, unverified JWT claims and a plaintext http:// request.
// The plaintext URL carries secret as its password, so a caller can check that no output repeats it.
func securityFindingFiles(secret string) map[string]string {
	return map[string]string{
		"redirect.go": `// Package shop serves a small storefront.
package shop

import "net/http"

// Next redirects the visitor.
func Next(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
}
`,
		"webhook.go": `package shop

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// validWebhook reports whether signature matches body.
func validWebhook(body []byte, signature string, key []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil)) == signature
}
`,
		"session.go": `package shop

import "github.com/golang-jwt/jwt/v5"

// subject returns the token's subject claim.
func subject(tokenString string) (string, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(tokenString, claims); err != nil {
		return "", err
	}
	return claims.GetSubject()
}
`,
		"billing.go": "package shop\n\nimport \"net/http\"\n\n// charge asks the billing service.\nfunc charge() (*http.Response, error) {\n" +
			"\treturn http.Get(\"http://svc:" + secret + "@billing.example.net:8443/charge\")\n}\n",
	}
}

// securityScanReport holds the findings and suppression audit rows from analyse JSON reports.
type securityScanReport struct {
	Findings []struct {
		RuleID string `json:"ruleId"`
		File   string `json:"file"`
	} `json:"findings"`
	Suppressions []struct {
		Rule       string   `json:"rule"`
		Paths      []string `json:"paths"`
		Suppressed int      `json:"suppressed"`
		Source     string   `json:"source"`
	} `json:"suppressions"`
}

// runSecretFreeScan runs Main with args and fails the test when stdout or stderr repeats secret.
// When decode is true it decodes stdout as a JSON report; it returns that report, empty otherwise, and Main's exit code.
func runSecretFreeScan(t *testing.T, secret string, decode bool, args ...string) (securityScanReport, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Main(args, &stdout, &stderr)
	if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
		t.Fatalf("%v repeats the URL password:\n%s\n%s", args, stdout.String(), stderr.String())
	}
	var report securityScanReport
	if decode {
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatalf("decode %v: %v\n%s", args, err, stdout.String())
		}
	}
	return report, code
}

// TestDefaultSecurityRulesFollowBaselineSkipAndRedaction checks the defaults and explicit project opt-outs.
//
// Each reports once and stays quiet under examples/, where the three rules with no path check of their own leave an audit row.
// A #nosec comment hides one inline, a generated baseline holds all four and the next run reports none.
// No report or baseline repeats the URL's password. Returns no value.
func TestDefaultSecurityRulesFollowBaselineSkipAndRedaction(t *testing.T) {
	const secret = "sentinel-billing-password"
	fileByRule := map[string]string{
		"security.jwt-verify-bypass":           "session.go",
		"security.open-redirect-candidate":     "redirect.go",
		"security.plaintext-transport-literal": "billing.go",
		"security.timing-safe-comparison":      "webhook.go",
	}
	root := t.TempDir()
	for name, source := range securityFindingFiles(secret) {
		writeFile(t, root, name, source)
		writeFile(t, root, "examples/"+name, source)
	}
	writeFile(t, root, "status.go", "package shop\n\nimport \"net/http\"\n\n// status asks the status page.\nfunc status() (*http.Response, error) {\n"+
		"\treturn http.Get(\"http://status.example.net/health\") // #nosec\n}\n")
	t.Chdir(root)

	run := func(decode bool, args ...string) (securityScanReport, int) {
		t.Helper()
		return runSecretFreeScan(t, secret, decode, args...)
	}

	report, _ := run(true, "analyse", "--format", "json", ".")
	reported := map[string][]string{}
	for _, item := range report.Findings {
		reported[item.RuleID] = append(reported[item.RuleID], item.File)
	}
	skipped := map[string]int{}
	for _, row := range report.Suppressions {
		if len(row.Paths) == 1 {
			skipped[row.Source+" "+row.Rule+" "+row.Paths[0]] = row.Suppressed
		}
	}
	for ruleID, file := range fileByRule {
		if files := reported[ruleID]; len(files) != 1 || files[0] != file {
			t.Errorf("%s reported in %v, want only %s", ruleID, files, file)
		}
		// The open-redirect rule leaves example paths out itself, as the older request rules do, so the skip never sees its finding.
		if ruleID == "security.open-redirect-candidate" {
			continue
		}
		if count := skipped["built-in "+ruleID+" examples/"+file]; count != 1 {
			t.Errorf("%s built-in test-path row for examples/%s counts %d, want 1; rows = %+v", ruleID, file, count, report.Suppressions)
		}
	}
	if count := skipped["inline security.plaintext-transport-literal status.go"]; count != 1 {
		t.Errorf("#nosec row for status.go counts %d, want 1; rows = %+v", count, report.Suppressions)
	}
	run(false, "analyse", ".")

	if _, code := run(false, "analyse", "--generate-baseline", "baseline.json", "."); code != 0 {
		t.Fatalf("generate-baseline exit = %d, want 0", code)
	}
	baselineText, err := os.ReadFile(filepath.Join(root, "baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(baselineText), secret) {
		t.Fatalf("baseline repeats the URL password:\n%s", baselineText)
	}
	for ruleID := range fileByRule {
		if !strings.Contains(string(baselineText), ruleID) {
			t.Errorf("generated baseline has no %s entry", ruleID)
		}
	}
	baselined, code := run(true, "analyse", "--format", "json", "--baseline", "baseline.json", ".")
	if code != 0 || len(baselined.Findings) != 0 {
		t.Fatalf("baselined analyse exit = %d with %d findings, want exit 0 and none", code, len(baselined.Findings))
	}

	writeFile(t, root, ".gruff-go.yaml", `schemaVersion: gruff-go.config.v0.1
rules:
  security.jwt-verify-bypass:
    enabled: false
  security.open-redirect-candidate:
    enabled: false
  security.plaintext-transport-literal:
    enabled: false
  security.timing-safe-comparison:
    enabled: false
`)
	disabled, code := run(true, "analyse", "--format", "json", "--fail-on", "none", ".")
	if code != 0 {
		t.Fatalf("opt-out analyse exit = %d, want 0", code)
	}
	for _, item := range disabled.Findings {
		if _, optedOut := fileByRule[item.RuleID]; optedOut {
			t.Errorf("%s reported in %s despite explicit opt-out", item.RuleID, item.File)
		}
	}
}

// TestHookDirectoryDiffStdinSkipsBrokenFileWhenDiffSelectsNothing proves hook <dir> --diff - skips unrelated broken files when zero files match.
// Returns no value.
func TestHookDirectoryDiffStdinSkipsBrokenFileWhenDiffSelectsNothing(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "pkg/clean.go", "package pkg\n")
	writeFile(t, root, "pkg/broken.go", "package (\n")
	writeFile(t, root, "other/outside.go", "package other\n")

	unscopedReport, unscopedCode := runHookReport(t, "hook", "--no-config", "--format", "json", "pkg")
	if unscopedCode != 2 || len(unscopedReport.Diagnostics) == 0 {
		t.Fatalf("unscoped hook pkg: code=%d diagnostics=%+v, want exit 2 with parse diagnostic", unscopedCode, unscopedReport.Diagnostics)
	}

	deletionPatch := "diff --git a/pkg/removed.go b/pkg/removed.go\ndeleted file mode 100644\n--- a/pkg/removed.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-package pkg\n"
	outsidePatch := "diff --git a/other/outside.go b/other/outside.go\n--- a/other/outside.go\n+++ b/other/outside.go\n@@ -1 +1 @@\n-package other\n+package other\n"
	mnemonicDeletion := strings.NewReplacer("a/pkg/", "i/pkg/", "b/pkg/", "w/pkg/").Replace(deletionPatch)
	for name, patch := range map[string]string{"empty": "", "deletion": deletionPatch, "mnemonic": mnemonicDeletion, "outside": outsidePatch} {
		report, code := runHookReportWithStdin(t, patch, "hook", "--no-config", "--diff", "-", "--format", "json", "--fail-on-diagnostics", "pkg")
		if code != 0 || report.Run.AnalysedFiles != 0 || len(report.Findings) != 0 || len(report.Diagnostics) != 0 {
			t.Fatalf("%s zero-match hook: code=%d analysed=%d findings=%d diagnostics=%+v", name, code, report.Run.AnalysedFiles, len(report.Findings), report.Diagnostics)
		}
	}

	malformedReport, malformedCode := runHookReportWithStdin(t, "upstream patch unavailable\n", "hook", "--no-config", "--diff", "-", "--format", "json", "pkg")
	if malformedCode != 2 || len(malformedReport.Findings) != 0 || len(malformedReport.Diagnostics) != 1 || malformedReport.Diagnostics[0].Type != "changed-region" {
		t.Fatalf("malformed stdin hook: code=%d findings=%d diagnostics=%+v", malformedCode, len(malformedReport.Findings), malformedReport.Diagnostics)
	}

	// A stdin patch adding a path whose name matches a directory prefix must not expand to files inside that directory.
	prefixPatch := "diff --git a/pkg b/pkg\nnew file mode 100644\n--- /dev/null\n+++ b/pkg\n@@ -0,0 +1 @@\n+notes\n"
	prefixReport, prefixCode := runHookReportWithStdin(t, prefixPatch, "hook", "--no-config", "--diff", "-", "--format", "json", "--fail-on-diagnostics", "pkg")
	if prefixCode != 0 || prefixReport.Run.AnalysedFiles != 0 || len(prefixReport.Diagnostics) != 0 {
		t.Fatalf("stdin directory-name collision hook: code=%d analysed=%d diagnostics=%+v", prefixCode, prefixReport.Run.AnalysedFiles, prefixReport.Diagnostics)
	}
}

// TestHookSymlinkDirOperandWorkingTreeDiffDoesNotPassBeyondSymlinkPathspec verifies `hook link/a.go --diff working-tree` avoids Git symlink errors.
// Returns no value.
func TestHookSymlinkDirOperandWorkingTreeDiffDoesNotPassBeyondSymlinkPathspec(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "real/a.go", "package real\n\n// Value returns one.\nfunc Value() int { return 1 }\n")
	runGit(t, root, "init", "-q")
	runGit(t, root, "config", "user.email", "test@example.com")
	runGit(t, root, "config", "user.name", "Test")
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-q", "-m", "init")
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	writeFile(t, root, "real/a.go", "package real\n\n// Value returns two.\nfunc Value() int { return 2 }\n")
	t.Chdir(root)

	report, code := runHookReport(t, "hook", "--no-config", "--diff", "working-tree", "--format", "json", "--fail-on-diagnostics", "link/a.go")
	if code != 0 || report.Run.AnalysedFiles != 1 || len(report.Diagnostics) != 0 {
		t.Fatalf("symlink dir operand hook: code=%d analysed=%d diagnostics=%+v", code, report.Run.AnalysedFiles, report.Diagnostics)
	}
}

// runHookReportWithStdin runs gruff-go with stdinText piped to os.Stdin using CLI arguments args and reports fatal pipe errors on t.
// Returns the decoded hookReport payload and the process exit code.
func runHookReportWithStdin(t *testing.T, stdinText string, args ...string) (hookReport, int) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteString(stdinText); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	previousStdin := os.Stdin
	os.Stdin = reader
	defer func() {
		os.Stdin = previousStdin
		_ = reader.Close()
	}()
	return runHookReport(t, args...)
}
