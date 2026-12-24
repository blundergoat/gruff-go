// Package cli tests cover 0.6.0 review regression scenarios across execution selectors, help text, hooks, root resolution, and migration.
//
// Each test invokes the real CLI entry point or helper with temporary workspaces so regressions fail at the observable contract boundary.
// Keeping these scenarios alongside unit tests protects the user-visible exit codes, error text, and migrated YAML output.
package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/baseline"
	"github.com/blundergoat/gruff-go/internal/config"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/rule"
)

// TestIncludeRuleOverridesInitDisabledRules ensures --include-rule executes an opt-in rule disabled in gruff-go init config.
// Returns no value.
func TestIncludeRuleOverridesInitDisabledRules(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if code := Main([]string{"init"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("init exit = %d, want 0", code)
	}
	complexSrc := "// Package p holds a complex function.\npackage p\n\n// Heavy branches repeatedly.\nfunc Heavy(x int) int {\n" +
		strings.Repeat("\tif x > 0 { x++ }\n", 25) + "\treturn x\n}\n"
	if err := os.WriteFile(filepath.Join(root, "heavy.go"), []byte(complexSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := Main([]string{"analyse", "--format", "json", "--include-rule", "complexity.cyclomatic", "--fail-on", "none", "."}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("analyse exit = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"complexity.cyclomatic"`) {
		t.Fatalf("expected complexity.cyclomatic finding under --include-rule, got:\n%s", stdout.String())
	}

	// Excluding the same rule via --exclude-rule must still win over --include-pillar.
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"analyse", "--format", "json", "--include-pillar", "complexity", "--exclude-rule", "complexity.cyclomatic", "--fail-on", "none", "."}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("analyse with exclude exit = %d, stderr=%s", code, stderr.String())
	}
	var payload struct {
		Findings []struct {
			RuleID string `json:"ruleId"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	for _, f := range payload.Findings {
		if f.RuleID == "complexity.cyclomatic" {
			t.Fatalf("expected --exclude-rule to beat --include-pillar, but complexity.cyclomatic fired")
		}
	}
}

// TestSummaryAndReportHelpOmitRefusedMinSeverity ensures summary --help and report --help exit 0 and never advertise --min-severity.
// Returns no value.
func TestSummaryAndReportHelpOmitRefusedMinSeverity(t *testing.T) {
	for _, cmd := range []string{"summary", "report"} {
		t.Run(cmd, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Main([]string{cmd, "--help"}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("%s --help exit = %d, stderr=%s", cmd, code, stderr.String())
			}
			combined := stdout.String() + stderr.String()
			if strings.Contains(combined, "min-severity") {
				t.Fatalf("%s --help advertised refused --min-severity:\n%s", cmd, combined)
			}
			if !strings.Contains(combined, "--fail-on") {
				t.Fatalf("%s --help omitted --fail-on:\n%s", cmd, combined)
			}
		})
	}
}

// TestRefuseMinSeverityWithMigrationMessage checks that old scripts stop before scanning and get a working replacement.
// Returns no value.
func TestRefuseMinSeverityWithMigrationMessage(t *testing.T) {
	for _, command := range []string{"analyse", "summary", "report", "hook"} {
		var stdout, stderr bytes.Buffer
		code := Main([]string{command, "--min-severity", "error", "."}, &stdout, &stderr)
		message := stderr.String()
		if code != 2 || stdout.Len() != 0 || !strings.Contains(message, "--fail-on") ||
			!strings.Contains(message, "minimumSeverity") || strings.Contains(message, "0.7.0") {
			t.Errorf("%s --min-severity: exit %d, stdout=%q, stderr=%q", command, code, stdout.String(), message)
		}
	}

	// Passing --help as the value to --min-severity must not trigger help exit 0.
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"hook", "--min-severity", "--help"}, &stdout, &stderr); code != 2 {
		t.Fatalf("hook --min-severity --help exit = %d, want 2", code)
	}
}

// TestHookRejectsLeadingDashDiffRef ensures git option injection via --diff=--list is rejected before invoking git archive.
// Returns no value.
func TestHookRejectsLeadingDashDiffRef(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("// Package main is a fixture.\npackage main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	var stdout, stderr bytes.Buffer
	code := Main([]string{"hook", "--changed-ranges", "1-1", "--diff=--list", "."}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("hook --diff=--list exit = %d, want 2; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

// TestMigrateConfigHandlesSelectionRetiredRulesAndEmptyMinimumSeverity verifies migrate-config strips retired selection IDs and renames empty maps.
// A failure means a retired ID, such as maintainability.defer-in-loop under rules, survives into the migrated YAML.
// Returns no value.
func TestMigrateConfigHandlesSelectionRetiredRulesAndEmptyMinimumSeverity(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "old.yaml")
	outPath := filepath.Join(dir, "new.yaml")
	legacy := "minimumSeverity:\r\n" +
		"excludeRules: [naming.negated-boolean, docs.package-comment]\r\n" +
		"selection:\r\n" +
		"  excludeRules:\r\n" +
		"    - design.hotspot-file\r\n" +
		"rules:\r\n" +
		"  maintainability.defer-in-loop:\r\n" +
		"    enabled: false\r\n" +
		"  naming-negated-boolean:\r\n" +
		"    enabled: false\r\n"
	if err := os.WriteFile(inPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := Main([]string{"migrate-config", "--config", inPath, "--output", outPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("migrate-config exit = %d, stderr=%s", code, stderr.String())
	}
	written, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defaults := rule.Defaults()
	if _, err := config.Parse(written, defaults.Definitions()); err != nil {
		t.Fatalf("migrated config failed config.Parse: %v\n%s", err, written)
	}
	text := string(written)
	if strings.Contains(text, "naming.negated-boolean") || strings.Contains(text, "design.hotspot-file") || strings.Contains(text, "naming-negated-boolean") || strings.Contains(text, "maintainability.defer-in-loop") {
		t.Fatalf("retired rule remained in migrated config:\n%s", text)
	}
	if !strings.Contains(text, "docs.package-comment") {
		t.Fatalf("surviving rule docs.package-comment was dropped:\n%s", text)
	}
}

// TestAnalyseIgnoresRetiredRules checks that an old config still scans and explains each retirement once.
// A selection containing only retired rules runs zero rules.
// Returns no value.
func TestAnalyseIgnoresRetiredRules(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	input := "package sample\n\nfunc work() {\n\tfor range 2 {\n\t\tdefer cleanup()\n\t}\n}\n"
	if err := os.WriteFile("sample.go", []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	yaml := "schemaVersion: gruff-go.config.v0.1\nselection:\n" +
		"  rules: [maintainability.defer-in-loop, dependency.go-mod-local-replace, security-insecure-random-secret]\n" +
		"  excludeRules: [maintainability-defer-in-loop, dependency-go-mod-local-replace]\n" +
		"rules:\n  security.insecure-random-secret:\n    enabled: true\n"
	if err := os.WriteFile(".gruff-go.yaml", []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := Main([]string{"analyse", ".", "--format", "json"}, &stdout, &stderr)
	if code != 0 || !json.Valid(stdout.Bytes()) {
		t.Fatalf("analyse exit = %d; stderr = %s; stdout = %s", code, &stderr, &stdout)
	}
	for _, id := range []string{"maintainability.defer-in-loop", "dependency.go-mod-local-replace", "security.insecure-random-secret"} {
		if strings.Count(stderr.String(), id+" was retired") != 1 {
			t.Fatalf("stderr = %q, want one retirement notice for %s", stderr.String(), id)
		}
	}
	if strings.Contains(stdout.String(), "\"ruleId\":") {
		t.Fatalf("retired-only selection emitted findings: %s", &stdout)
	}
}

// TestHookRejectsNULBeforeBudget checks hook reports a NUL byte in Go source as a fatal parse error before the deep-scan budget applies.
//
// A failure means --deep-scan-budget 1:1 lets the file through as skipped raw text instead of exiting 2.
// Returns no value.
func TestHookRejectsNULBeforeBudget(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "sample.go", "package sample\n// raw: \x00\n")
	var stdout, stderr bytes.Buffer
	args := []string{"hook", "sample.go", "--no-config", "--format", "json", "--deep-scan-budget", "1:1"}
	if code := Main(args, &stdout, &stderr); code != 2 {
		t.Fatalf("hook exit = %d; stderr = %s", code, &stderr)
	}
	var report hookReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Diagnostics) != 1 || report.Diagnostics[0].Type != "parse" || report.Diagnostics[0].File != "sample.go" ||
		report.Diagnostics[0].Line != 2 || report.Diagnostics[0].Severity != "fatal" {
		t.Fatalf("diagnostics = %#v, want one fatal parse error on the NUL line", report.Diagnostics)
	}
}

// TestHookChecksGruffSuppressionIDs checks hook warns for each unknown or retired rule ID named in a gruff: disable comment.
//
// An ID inside a string literal or a malformed list gives no warning; the warnings exit 0 until --fail-on-diagnostics makes them exit 1.
// Returns no value.
func TestHookChecksGruffSuppressionIDs(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "sample.go", "// Package sample holds the suppression fixtures.\npackage sample\n"+
		"// gruff: disable=maintainability.defer-in-loop, docs.package-comment, docs.package-coment -- checked fixture\n"+
		"// gruff: disable=docs.malformed-list, -- invalid list fixture\n"+
		"const example = \"// gruff: disable=docs.decoy-rule\"\n")

	args := []string{"hook", "sample.go", "--no-config", "--format", "json"}
	var stdout, stderr bytes.Buffer
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("ungated hook exit = %d; stderr = %s", code, &stderr)
	}
	var report hookReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Diagnostics) != 2 {
		t.Fatalf("diagnostics = %#v, want the retired and misspelled rule warnings", report.Diagnostics)
	}
	seen := make(map[string]bool)
	for _, diagnostic := range report.Diagnostics {
		if diagnostic.Type != "suppression-unknown-rule" || diagnostic.Severity != "warning" || diagnostic.File != "sample.go" || diagnostic.Line != 3 {
			t.Fatalf("diagnostic = %#v, want a warning on the actual directive", diagnostic)
		}
		seen[diagnostic.Message] = true
	}
	if !seen["Unknown gruff rule ID \"maintainability.defer-in-loop\" in suppression comment."] ||
		!seen["Unknown gruff rule ID \"docs.package-coment\" in suppression comment."] {
		t.Fatalf("warning messages = %#v", seen)
	}
	stdout.Reset()
	if code := Main(append(args, "--fail-on-diagnostics"), &stdout, &stderr); code != 1 {
		t.Fatalf("diagnostic gate exit = %d; stderr = %s", code, &stderr)
	}
}

// TestProjectRootRejectsUnrelatedExternalProjects ensures summary/report/baseline reject multiple targets from unrelated projects.
// Returns no value.
func TestProjectRootRejectsUnrelatedExternalProjects(t *testing.T) {
	workspace := t.TempDir()
	launch := filepath.Join(workspace, "launch")
	projA := filepath.Join(workspace, "proj-a")
	projB := filepath.Join(workspace, "proj-b")
	for _, dir := range []string{launch, projA, projB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(projA, "go.mod"), []byte("module example.com/a\n\ngo 1.25.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projB, "go.mod"), []byte("module example.com/b\n\ngo 1.25.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projA, "a.go"), []byte("// Package a.\npackage a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projB, "b.go"), []byte("// Package b.\npackage b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(launch)

	var stdout, stderr bytes.Buffer
	if code := Main([]string{"summary", projA, projB}, &stdout, &stderr); code != 2 {
		t.Fatalf("summary on two unrelated external projects exit = %d, want 2; stderr=%s", code, stderr.String())
	}

	loose := filepath.Join(workspace, "loose")
	if err := os.MkdirAll(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(loose, "c.go"), []byte("// Package c.\npackage c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := Main([]string{"summary", projA, loose}, &stdout, &stderr); code != 2 {
		t.Fatalf("summary mixing external project and unmarked folder exit = %d, want 2; stderr=%s", code, stderr.String())
	}
}

// TestHookBaselineCleansEscapingAbsolutePath ensures an uncleaned absolute baseline path outside projectRoot omits run.baseline.path.
// Returns no value.
func TestHookBaselineCleansEscapingAbsolutePath(t *testing.T) {
	workspace := t.TempDir()
	proj := filepath.Join(workspace, "proj")
	outside := filepath.Join(workspace, "outside")
	for _, dir := range []string{proj, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	baseFile, err := baseline.FromFindings([]finding.Finding{})
	if err != nil {
		t.Fatal(err)
	}
	outsidePath := filepath.Join(outside, "base.json")
	if err := baseline.Write(outsidePath, baseFile); err != nil {
		t.Fatal(err)
	}
	// Construct an uncleaned absolute path starting with proj/.. that escapes proj.
	tricky := proj + string(filepath.Separator) + ".." + string(filepath.Separator) + "outside" + string(filepath.Separator) + "base.json"
	loaded, err := hookFindingBaselineFromFile(proj, tricky)
	if err != nil {
		t.Fatalf("hookFindingBaselineFromFile error = %v", err)
	}
	if loaded.path != "" {
		t.Fatalf("loaded.path = %q, want empty for external baseline outside projectRoot", loaded.path)
	}
}

// TestCLIRegressionsForReleaseBlockers covers empty changed-ranges baseline refusal, report display flags, migrate safety, and hook fatals.
// Returns no value.
func TestCLIRegressionsForReleaseBlockers(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\n// main is the empty fixture entry point and returns no value.\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	// --generate-baseline combined with empty --changed-ranges= must fail with exit 2.
	var out, errBuf bytes.Buffer
	if code := Main([]string{"analyse", "--generate-baseline", "base.json", "--changed-ranges=", "."}, &out, &errBuf); code != 2 {
		t.Fatalf("analyse --generate-baseline --changed-ranges= exit = %d, want 2; stderr=%s", code, errBuf.String())
	}

	// report accepts canonical --hide-rule and warns on superseded --include-rules, actually applying the filter in JSON output.
	out.Reset()
	errBuf.Reset()
	if code := Main([]string{"report", "--format", "json", "--hide-rule", "docs.package-comment", "."}, &out, &errBuf); code != 0 {
		t.Fatalf("report --hide-rule exit = %d, want 0; stderr=%s", code, errBuf.String())
	}
	var hiddenPayload struct {
		Findings []struct {
			RuleID string `json:"ruleId"`
		} `json:"findings"`
		DisplayFilter struct {
			HiddenFindings int `json:"hiddenFindings"`
		} `json:"displayFilter"`
	}
	if err := json.Unmarshal(out.Bytes(), &hiddenPayload); err != nil {
		t.Fatalf("unmarshal report --hide-rule json: %v", err)
	}
	if hiddenPayload.DisplayFilter.HiddenFindings != 1 || len(hiddenPayload.Findings) != 0 {
		t.Fatalf("report --hide-rule filtered payload = %+v, want 1 hidden and 0 shown", hiddenPayload)
	}
	out.Reset()
	errBuf.Reset()
	if code := Main([]string{"report", "--format", "json", "--include-rules", "docs.package-comment", "."}, &out, &errBuf); code != 0 {
		t.Fatalf("report --include-rules exit = %d, want 0; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "--show-rule") {
		t.Fatalf("expected superseded warning naming --show-rule, got stderr=%q", errBuf.String())
	}
	var shownPayload struct {
		Findings []struct {
			RuleID string `json:"ruleId"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &shownPayload); err != nil || len(shownPayload.Findings) != 1 || shownPayload.Findings[0].RuleID != "docs.package-comment" {
		t.Fatalf("report --include-rules payload = %+v (err=%v), want docs.package-comment shown", shownPayload, err)
	}

	// migrate-config removes bare sensitiveData:, writes nothing to stdout on error, and recognizes quoted "schemaVersion".
	t.Run("migrate-config and baseline safety", func(t *testing.T) {
		assertMigrateAndBaselineSafety(t, dir)
	})

	// hookFatalReport stamps invalidatesRun=true on fatal diagnostics.
	fatal := hookFatalReport("baseline", "bad baseline")
	if len(fatal.Diagnostics) != 1 || fatal.Diagnostics[0].InvalidatesRun == nil || !*fatal.Diagnostics[0].InvalidatesRun {
		t.Fatalf("hookFatalReport diagnostic = %+v, want InvalidatesRun=true", fatal.Diagnostics)
	}
}

// assertMigrateAndBaselineSafety tests migrate-config error isolation, bare/quoted cleanup, and default-baseline overwrite checks in dir.
// Returns no value.
func assertMigrateAndBaselineSafety(t *testing.T, dir string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	oldCfg := filepath.Join(dir, "old.yaml")
	existingOut := filepath.Join(dir, "existing.yaml")
	newOut := filepath.Join(dir, "migrated.yaml")
	quotedCfg := filepath.Join(dir, "quoted.yaml")
	if err := os.WriteFile(oldCfg, []byte("sensitiveData:\nallowlists: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existingOut, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(quotedCfg, []byte("\"schemaVersion\": \"gruff-go.config.v0.1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := Main([]string{"migrate-config", "--config", oldCfg, "--output", existingOut}, &out, &errBuf); code != 2 {
		t.Fatalf("migrate-config existing output exit = %d, want 2", code)
	}
	if out.Len() != 0 {
		t.Fatalf("migrate-config wrote stdout on failure: %q", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Main([]string{"migrate-config", "--config", oldCfg, "--output", newOut}, &out, &errBuf); code != 0 {
		t.Fatalf("migrate-config bare sensitiveData exit = %d, want 0; stderr=%s", code, errBuf.String())
	}
	migratedBytes, err := os.ReadFile(newOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migratedBytes), "sensitiveData") || strings.Contains(string(migratedBytes), "allowlists") {
		t.Fatalf("migrated config retained removed sections:\n%s", migratedBytes)
	}
	out.Reset()
	errBuf.Reset()
	if code := Main([]string{"migrate-config", "--config", quotedCfg, "--dry-run"}, &out, &errBuf); code != 0 {
		t.Fatalf("migrate-config quoted schemaVersion exit = %d, stderr=%s", code, errBuf.String())
	}

	// baseline --migrate-baseline targeting an existing non-v3 gruff-baseline.json refuses without --force.
	legacyBytes := []byte(`{"schemaVersion":"gruff-go.baseline.v0.1","findings":[]}`)
	legacyPath := filepath.Join(dir, "legacy.json")
	defaultBase := filepath.Join(dir, baseline.DefaultFilename)
	if err := os.WriteFile(legacyPath, legacyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defaultBase, legacyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Main([]string{"baseline", "--migrate-baseline", legacyPath, "--out", defaultBase, "."}, &out, &errBuf); code != 2 {
		t.Fatalf("baseline --migrate-baseline over default non-v3 exit = %d, want 2", code)
	}
	if !strings.Contains(errBuf.String(), "--migrate-baseline") {
		t.Fatalf("refusal message should recommend --migrate-baseline, got %q", errBuf.String())
	}
}

// TestProjectRootKeepsEnclosingRootForMultipleExternalFiles ensures two external files in one repo resolve to the repo root, not their subdir.
// Returns no value.
func TestProjectRootKeepsEnclosingRootForMultipleExternalFiles(t *testing.T) {
	workspace := t.TempDir()
	launch := filepath.Join(workspace, "other")
	app := filepath.Join(workspace, "app")
	pkgDir := filepath.Join(app, "pkg")
	for _, d := range []string{launch, pkgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(app, "go.mod"), []byte("module example.com/app\n\ngo 1.25.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileA := filepath.Join(pkgDir, "a.go")
	fileB := filepath.Join(pkgDir, "b.go")
	if err := os.WriteFile(fileA, []byte("package pkg\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("package pkg\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(launch)

	got, err := projectRootFromTargets([]string{fileA, fileB})
	if err != nil {
		t.Fatalf("projectRootFromTargets error = %v", err)
	}
	if got != app {
		t.Fatalf("projectRootFromTargets = %q, want enclosing project root %q", got, app)
	}
}
