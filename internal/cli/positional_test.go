// Package cli tests the command-line behavior exposed by gruff-go.
//
// These tests check that list-rules, dashboard, completion and migrate-config reject surplus positional arguments with exit 2.
// A target the user names on those commands is never accepted and then silently ignored.
//
// They also check results, config discovery and project-relative paths when a scan is launched from the project, a sibling or a subdirectory.
// Runs launched through a symlink to the project must report the same project-relative findings and baseline path as a direct run.
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/analysis"
)

// TestCommandsRejectUnusedPositionalArguments verifies surplus operands cause exit 2 with an explanation on stderr and no stdout.
// The fixture path is real: rejection must come from the argument contract, not from a missing file.
// Returns no value.
func TestCommandsRejectUnusedPositionalArguments(t *testing.T) {
	projectRoot := t.TempDir()
	writeFile(t, projectRoot, "main.go", "// Package main is a test fixture.\npackage main\n\nfunc main() {}\n")
	writeFile(t, projectRoot, "old.yaml", "schemaVersion: gruff-go.config.v0.1\n")
	t.Chdir(projectRoot)

	testCases := []struct {
		name            string
		arguments       []string
		expectedMessage string
	}{
		{
			name:            "list-rules",
			arguments:       []string{"list-rules", "--no-config", "main.go"},
			expectedMessage: "unknown rule",
		},
		{
			name:            "extra rule ID",
			arguments:       []string{"list-rules", "size.file-length", "size.file-length"},
			expectedMessage: "list-rules takes at most one rule ID",
		},
		{
			// The dashboard names scan targets through flags, so an operand here is a target the
			// user asked for and the server would never scan.
			name:            "dashboard",
			arguments:       []string{"dashboard", "--no-config", "main.go"},
			expectedMessage: "dashboard takes no positional arguments",
		},
		{
			name:            "completion second shell",
			arguments:       []string{"completion", "bash", "zsh"},
			expectedMessage: "completion takes at most one shell argument",
		},
		{
			// The stray operand once ended flag parsing, so the trailing -dry-run was dropped and the
			// command wrote new.yaml when the user had asked it to write nothing.
			name:            "migrate-config",
			arguments:       []string{"migrate-config", "-config", "old.yaml", "-output", "new.yaml", "main.go", "-dry-run"},
			expectedMessage: "migrate-config takes no positional arguments",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			exitCode, stdout, stderr := captureCLIResult(testCase.arguments)
			if _, err := os.Stat(filepath.Join(projectRoot, "new.yaml")); err == nil {
				t.Fatal("new.yaml exists, want a rejected command to write nothing")
			}
			if exitCode != 2 {
				t.Fatalf("exit = %d, want 2; stdout=%s stderr=%s", exitCode, stdout, stderr)
			}
			if !strings.Contains(stderr, testCase.expectedMessage) {
				t.Fatalf("stderr = %q, want it to contain %q", stderr, testCase.expectedMessage)
			}
			if len(stdout) != 0 {
				t.Fatalf("stdout = %q, want empty so machine consumers never receive prose", stdout)
			}
		})
	}
}

// TestSecurityProfile checks which pillars analyse and report score and how the profile overrides project exclusions.
// CLI selectors can narrow the profile. Including an unrelated rule or excluding every pillar is a usage error. Returns no value.
func TestSecurityProfile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main\n\nfunc main() {}\n")
	t.Chdir(root)
	for _, command := range []string{"analyse", "report"} {
		code, out, stderr := captureCLIResult([]string{command, "main.go", "--no-config", "--profile", "security", "--format", "json"})
		var envelope struct {
			Score struct {
				ScoredPillars []string `json:"scoredPillars"`
			} `json:"score"`
		}
		if err := json.Unmarshal(out, &envelope); err != nil || code != 0 {
			t.Fatalf("%s: exit %d, %s (%v)", command, code, stderr, err)
		}
		if got := strings.Join(envelope.Score.ScoredPillars, ","); got != "security,sensitive-data" {
			t.Fatalf("%s scored %s", command, got)
		}
	}
	code, _, stderr := captureCLIResult([]string{"analyse", "--profile", "security", "--include-rule", "size.file-length"})
	if code != 2 || !strings.Contains(stderr, "--include-rule") {
		t.Fatalf("incompatible rule: exit %d, %s", code, stderr)
	}
	writeFile(t, root, ".gruff-go.yaml", `schemaVersion: gruff-go.config.v0.1
selection:
  excludePillars: [security]
rules:
  security.github-actions-unpinned-action:
    enabled: false
`)
	writeFile(t, root, ".github/workflows/check.yml", "jobs:\n  test:\n    steps:\n      - uses: somevendor/action@main\n")
	args := []string{"analyse", "--format", "json", "--profile", "security", "--exclude-pillar"}
	result, code := runBaselineGateAnalyse(t, append(args, "sensitive-data", ".")...)
	if code != 1 || len(result.Findings) != 1 || result.Findings[0].RuleID != "security.github-actions-unpinned-action" ||
		len(result.Score.Pillars) != 1 || result.Score.Pillars[0].Pillar != "security" {
		t.Fatalf("profile overrides: exit %d, findings %+v, pillars %+v", code, result.Findings, result.Score.Pillars)
	}
	if code, _, _ := captureCLIResult(append(args, "security,sensitive-data", ".")); code != 2 {
		t.Fatalf("excluding both profile pillars: exit %d, want 2", code)
	}
}

// TestRuleDetail checks that the operand opens a detailed definition in each output format.
// Returns no value.
func TestRuleDetail(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		code, out, stderr := captureCLIResult([]string{"list-rules", "size.file-length", "--format", format, "--no-config"})
		if code != 0 || !strings.Contains(string(out), "size.file-length") {
			t.Fatalf("detail: %s %s", out, stderr)
		}
		if format == "text" && !strings.Contains(string(out), "Default severity:") {
			t.Fatalf("missing rule detail: %s", out)
		}
		if format == "json" {
			var detail ruleListDefinition
			if err := json.Unmarshal(out, &detail); err != nil || detail.ID != "size.file-length" || detail.Description == "" {
				t.Fatalf("rule detail: %s (%v)", out, err)
			}
		}
	}
}

// TestCommandsStillAcceptTheirSupportedForms verifies the guards reject only surplus operands.
// The dashboard is absent: its accepted form binds a listener and keeps serving until a signal shuts it down.
// Returns no value.
func TestCommandsStillAcceptTheirSupportedForms(t *testing.T) {
	projectRoot := t.TempDir()
	writeFile(t, projectRoot, "old.yaml", "schemaVersion: gruff-go.config.v0.1\n")
	t.Chdir(projectRoot)

	testCases := []struct {
		name      string
		arguments []string
	}{
		{name: "list-rules text", arguments: []string{"list-rules", "--no-config", "--format", "text"}},
		{name: "completion explicit shell", arguments: []string{"completion", "bash"}},
		{name: "completion default shell", arguments: []string{"completion"}},
		{name: "migrate-config dry run", arguments: []string{"migrate-config", "-dry-run", "-config", "old.yaml"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			exitCode, stdout, stderr := captureCLIResult(testCase.arguments)
			if exitCode != 0 {
				t.Fatalf("exit = %d, want 0; stderr=%s", exitCode, stderr)
			}
			if len(stdout) == 0 {
				t.Fatal("stdout empty, want the command's normal output")
			}
		})
	}
}

// TestCompletionDefaultShellMatchesExplicitBash verifies the operand guard left the default intact.
// A guard written as NArg() > 0 instead of > 1 would reject explicit bash, and this comparison would then fail.
// Returns no value.
func TestCompletionDefaultShellMatchesExplicitBash(t *testing.T) {
	t.Chdir(t.TempDir())

	defaultExit, defaultStdout, defaultStderr := captureCLIResult([]string{"completion"})
	explicitExit, explicitStdout, explicitStderr := captureCLIResult([]string{"completion", "bash"})

	if defaultExit != 0 || explicitExit != 0 {
		t.Fatalf("exits = %d and %d, want 0; stderr=%q and %q",
			defaultExit, explicitExit, defaultStderr, explicitStderr)
	}
	if string(defaultStdout) != string(explicitStdout) {
		t.Fatalf("bare completion and explicit bash differ: %d vs %d bytes",
			len(defaultStdout), len(explicitStdout))
	}
}

// TestJSONReportSurvivesADiagnosticAboutAFileOutsideTheProject checks a refused run still publishes its JSON envelope.
//
// Launched from a sibling, an invalid baseline outside the project gives one baseline diagnostic with no non-null file value, and the run exits 2.
// Section 5 of the decided contract requires a refusal after argument parsing to publish the envelope; the other four ports omit the key too.
// Returns no value.
func TestJSONReportSurvivesADiagnosticAboutAFileOutsideTheProject(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	launch := filepath.Join(root, "launch")
	for _, directory := range []string{project, launch} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", directory, err)
		}
	}
	writeFile(t, project, "main.go", "// Package main is a test fixture.\npackage main\n\nfunc main() {}\n")
	writeFile(t, root, "unreadable.json", "{\"schemaVersion\": \"gruff.baseline.v3\", \"toolLanguage\": \"go\", \"nope\": []}\n")

	t.Chdir(launch)
	exitCode, stdout, stderr := captureCLIResult([]string{"analyse", "--no-config", "--baseline", "../unreadable.json", "--fail-on", "none", "--format", "json", "../project"})
	if exitCode != 2 {
		t.Fatalf("outside diagnostic: exit %d, want 2; stderr=%q", exitCode, stderr)
	}
	if len(stdout) == 0 {
		t.Fatalf("outside diagnostic: stdout is empty, so the envelope was suppressed; stderr=%q", stderr)
	}
	var report struct {
		SchemaVersion string `json:"schemaVersion"`
		Diagnostics   []struct {
			Type string  `json:"type"`
			File *string `json:"file"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(stdout, &report); err != nil {
		t.Fatalf("outside diagnostic: stdout is not JSON: %v\n%s", err, stdout)
	}
	if report.SchemaVersion != "gruff.analysis.v3" {
		t.Fatalf("schemaVersion = %q, want gruff.analysis.v3", report.SchemaVersion)
	}
	if len(report.Diagnostics) != 1 || report.Diagnostics[0].Type != "baseline" {
		t.Fatalf("diagnostics = %#v, want one baseline diagnostic", report.Diagnostics)
	}
	if report.Diagnostics[0].File != nil {
		t.Fatalf("diagnostic file = %q, want it left out for a file outside the project", *report.Diagnostics[0].File)
	}
}

// TestLaunchKeepsReviewedFindings applies a baseline to the same source from its parent project and its own directory.
// Returns no value.
func TestLaunchKeepsReviewedFindings(t *testing.T) {
	parent := t.TempDir()
	project := filepath.Join(parent, "sample")
	writeFile(t, project, "go.mod", "module example.com/sample\n\ngo 1.23\n")
	writeFile(t, project, "pkg/main.go", "package sample\n\nfunc Example() int { return 1 }\n")
	if err := os.Mkdir(filepath.Join(project, "pkg", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(project)
	flags := []string{"analyse", "--format", "json", "--fail-on", "none"}
	if code, _, stderr := captureCLIResult(append(flags, "--generate-baseline", "reviewed.json", "pkg/main.go")); code != 0 {
		t.Fatalf("generate: exit %d, stderr=%s", code, stderr)
	}
	writeFile(t, project, "other/other.go", "package other\n\nfunc Unreviewed() {}\n")
	applyFlags := append(flags, "--baseline")
	for directory, operands := range map[string][]string{
		parent:                        {"sample/reviewed.json", "sample/pkg/main.go"},
		filepath.Join(project, "pkg"): {"../reviewed.json"},
	} {
		t.Chdir(directory)
		code, stdout, stderr := captureCLIResult(append(applyFlags, operands...))
		if code != 0 {
			t.Fatalf("apply: exit %d, stderr=%s", code, stderr)
		}
		var report struct {
			Baseline analysis.BaselineSummary `json:"baseline"`
		}
		if err := json.Unmarshal(stdout, &report); err != nil {
			t.Fatal(err)
		}
		if report.Baseline.Path != "reviewed.json" || report.Baseline.Entries == 0 ||
			report.Baseline.UnchangedFindings != report.Baseline.Entries || report.Baseline.NewFindings != 0 {
			t.Fatalf("baseline from %s: %+v", directory, report.Baseline)
		}
	}
}

// TestLaunchDirectoryDoesNotChangeTheResult compares stable report fields and baseline occurrences across three launch directories.
//
// The launches are the project, a sibling naming ../project and a subdirectory naming ..; analyse, summary and report must match on each.
// The compared baseline occurrences must match and omit the temporary root path.
// Returns no value.
func TestLaunchDirectoryDoesNotChangeTheResult(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	launches := map[string]string{filepath.Join(root, "launch"): "../project", filepath.Join(project, "sub"): ".."}
	for directory := range launches {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", directory, err)
		}
	}
	writeFile(t, project, "main.go", "package main\n\nfunc Exported(unused int) {}\n\nfunc main() {}\n")
	writeFile(t, root, "stray.go", "package stray\n\nfunc Stray(unused int) {}\n")

	run := func(directory string, commandArguments []string) (int, string) {
		t.Chdir(directory)
		exitCode, stdout, stderr := captureCLIResult(commandArguments)
		if len(stdout) == 0 {
			t.Fatalf("%v from %s: empty stdout, exit %d, stderr=%q", commandArguments, directory, exitCode, stderr)
		}
		return exitCode, string(stdout)
	}
	stable := func(label, stdout string) string {
		var envelope struct {
			Findings []map[string]any `json:"findings"`
			Score    map[string]any   `json:"score"`
			Summary  map[string]any   `json:"summary"`
		}
		if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
			t.Fatalf("%s: stdout is not JSON: %v", label, err)
		}
		encoded, _ := json.Marshal(envelope)
		return string(encoded)
	}
	for _, command := range []string{"analyse", "summary", "report"} {
		insideExit, insideStdout := run(project, []string{command, "--no-config", "--fail-on", "none", "--format", "json", "."})
		inside := stable(command+" inside", insideStdout)
		for directory, target := range launches {
			outsideExit, outsideStdout := run(directory, []string{command, "--no-config", "--fail-on", "none", "--format", "json", target})
			outside := stable(command+" "+target, outsideStdout)
			if insideExit != outsideExit || inside != outside {
				t.Fatalf("%s %s differs by launch directory:\ninside  exit %d %s\noutside exit %d %s", command, target, insideExit, inside, outsideExit, outside)
			}
		}
	}

	baselineOf := func(directory, target, name string) string {
		run(directory, []string{"analyse", "--no-config", "--generate-baseline", filepath.Join(root, name), target})
		contents, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var baseline struct {
			Occurrences []map[string]any `json:"occurrences"`
		}
		if err := json.Unmarshal(contents, &baseline); err != nil {
			t.Fatalf("%s is not JSON: %v", name, err)
		}
		encoded, _ := json.Marshal(baseline)
		return string(encoded)
	}
	inside := baselineOf(project, ".", "inside.json")
	for directory, target := range launches {
		outside := baselineOf(directory, target, "outside.json")
		// A baseline that names the temp root has leaked a host path, so it would not match when generated on another machine.
		if outside != inside || strings.Contains(outside, root) {
			t.Fatalf("baseline from %s differs by launch directory:\noutside %s\ninside  %s", target, outside, inside)
		}
	}
}

// TestBaselinePathThroughLinkedWorkingDirectory generates b.json in the project, then runs analyse --baseline b.json from a symlink to it.
// The JSON report must still give baseline.path as the project-relative b.json.
// Returns no value.
func TestBaselinePathThroughLinkedWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	alias := filepath.Join(root, "alias")
	writeFile(t, project, "orders.go", "package orders\n")
	if err := os.Symlink(project, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	t.Chdir(project)
	t.Setenv("PWD", project)
	if exit, stdout, stderr := captureCLIResult([]string{"analyse", "--no-config", "--generate-baseline", "b.json"}); exit != 0 {
		t.Fatalf("baseline generation exit = %d; stdout=%s stderr=%s", exit, stdout, stderr)
	}
	t.Chdir(alias)
	t.Setenv("PWD", alias) // os.Getwd trusts $PWD when it names this directory, as a shell leaves it after cd through the link.
	_, stdout, stderr := captureCLIResult([]string{"analyse", "--no-config", "--baseline", "b.json", "--format", "json"})
	var report struct {
		Baseline struct {
			Path string `json:"path"`
		} `json:"baseline"`
	}
	if err := json.Unmarshal(stdout, &report); err != nil {
		t.Fatalf("decode report: %v; stderr=%s", err, stderr)
	}
	if report.Baseline.Path != "b.json" {
		t.Fatalf("baseline path = %q, want b.json", report.Baseline.Path)
	}
}

// TestAnalyseThroughProjectLink checks that analyse through a symlink to the project gives the same JSON findings and summary as a direct run.
//
// It covers a launch inside the link, and ../alias named from a sibling with and without --diff staged.
// Every run must exit 1 under --fail-on advisory and name orders.go by its project-relative path.
// Returns no value.
func TestAnalyseThroughProjectLink(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	alias := filepath.Join(root, "alias")
	launch := filepath.Join(root, "launch")
	writeFile(t, project, "orders.go", "package orders\n")
	if err := os.Mkdir(launch, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	runGit(t, project, "init", "-q")
	runGit(t, project, "add", "--", "orders.go")

	direct := map[string]string{}
	cases := []struct{ name, directory, target, diffMode string }{
		{"direct", project, ".", ""},
		{"linked working directory", alias, ".", ""},
		{"linked target", launch, "../alias", ""},
		{"staged direct", project, ".", "staged"},
		{"staged linked target", launch, "../alias", "staged"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(tc.directory)
			t.Setenv("PWD", tc.directory) // os.Getwd trusts $PWD when it names this directory, so a linked launch keeps its logical path.
			args := []string{"analyse", "--no-config", "--fail-on", "advisory", "--format", "json"}
			if tc.diffMode != "" {
				args = append(args, "--diff", tc.diffMode)
			}
			exit, stdout, stderr := captureCLIResult(append(args, tc.target))
			if exit != 1 {
				t.Fatalf("exit = %d, want 1; stdout=%s stderr=%s", exit, stdout, stderr)
			}
			var report struct {
				Findings json.RawMessage `json:"findings"`
				Summary  json.RawMessage `json:"summary"`
			}
			if err := json.Unmarshal(stdout, &report); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(report.Findings), `"file": "orders.go"`) {
				t.Fatalf("findings = %s, want a project-relative path", report.Findings)
			}
			stable := string(report.Findings) + string(report.Summary)
			// Direct cases come first in the table and record the expected output for their diff mode; linked cases must match it.
			if tc.directory == project {
				direct[tc.diffMode] = stable
			} else if stable != direct[tc.diffMode] {
				t.Fatalf("linked findings or summary differ from direct scan:\n%s\n%s", stable, direct[tc.diffMode])
			}
		})
	}
}

// TestProjectConfigIsReadFromTheProjectRoot verifies .gruff-go.yaml applies to scans launched from the project, a sibling or its subdirectory.
//
// A scan launched elsewhere must still honour the project's disabled docs.exported-symbol-comment rule.
// Returns no value.
func TestProjectConfigIsReadFromTheProjectRoot(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	launches := map[string]string{project: ".", filepath.Join(root, "launch"): "../project", filepath.Join(project, "sub"): ".."}
	for directory := range launches {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", directory, err)
		}
	}
	writeFile(t, project, "main.go", "package main\n\nfunc Exported() {}\n\nfunc main() {}\n")
	writeFile(t, project, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\nrules:\n  docs.exported-symbol-comment:\n    enabled: false\n")

	for directory, target := range launches {
		t.Chdir(directory)
		exitCode, stdout, stderr := captureCLIResult([]string{"analyse", "--no-baseline", "--fail-on", "none", "--format", "json", target})
		if exitCode != 0 {
			t.Fatalf("%s from %s: exit %d, stderr=%q", target, directory, exitCode, stderr)
		}
		var envelope struct {
			Findings []struct {
				RuleID string `json:"ruleId"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(stdout, &envelope); err != nil {
			t.Fatalf("%s from %s: stdout is not JSON: %v", target, directory, err)
		}
		for _, finding := range envelope.Findings {
			if finding.RuleID == "docs.exported-symbol-comment" {
				t.Fatalf("%s from %s: the project config disables docs.exported-symbol-comment, but it reported", target, directory)
			}
		}
	}
}

// TestBaselinePathsAreReadFromTheLaunchDirectory verifies --generate-baseline and --baseline resolve paths from the launch directory.
//
// From two levels inside the project, the read must find the file the write put at the typed path, not join it to the project root and miss it.
// The last check rejects the temporary root path anywhere in stdout from the missing-baseline run.
// Returns no value.
func TestBaselinePathsAreReadFromTheLaunchDirectory(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	nested := filepath.Join(project, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", nested, err)
	}
	writeFile(t, project, "main.go", "package main\n\nfunc Exported() {}\n\nfunc main() {}\n")
	t.Chdir(nested)

	if exitCode, _, stderr := captureCLIResult([]string{"analyse", "--no-config", "--fail-on", "none", "--generate-baseline", "../../base.json", "../.."}); exitCode != 0 {
		t.Fatalf("generate: exit %d, stderr=%q", exitCode, stderr)
	}
	if _, err := os.Stat(filepath.Join(project, "base.json")); err != nil {
		t.Fatalf("the baseline was not written at the project root: %v", err)
	}
	exitCode, stdout, stderr := captureCLIResult([]string{"analyse", "--no-config", "--fail-on", "none", "--format", "json", "--baseline", "../../base.json", "../.."})
	if exitCode != 0 {
		t.Fatalf("apply: exit %d, stderr=%q", exitCode, stderr)
	}
	var envelope struct {
		Baseline map[string]any `json:"baseline"`
	}
	if err := json.Unmarshal(stdout, &envelope); err != nil {
		t.Fatalf("apply: stdout is not JSON: %v", err)
	}
	if envelope.Baseline["applied"] != true || envelope.Baseline["path"] != "base.json" {
		t.Fatalf("baseline = %v, want applied with path base.json", envelope.Baseline)
	}

	_, stdout, _ = captureCLIResult([]string{"analyse", "--no-config", "--fail-on", "none", "--format", "json", "--baseline", "../../missing.json", "../.."})
	// A missing baseline still yields a diagnostic, and it must never name the host path under the temp root.
	if strings.Contains(string(stdout), root) {
		t.Fatalf("a missing baseline's diagnostic names the host path: %s", stdout)
	}
}

// TestJSONReportSurvivesATargetAndABaselineOutsideTheLaunchDirectory verifies a scan launched from a sibling directory still publishes its report.
//
// The operand ../project names the project itself, so the report lists its one input as a single dot.
// A baseline kept outside the project is applied and simply has no project-relative path to publish.
// Returns no value.
func TestJSONReportSurvivesATargetAndABaselineOutsideTheLaunchDirectory(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	launch := filepath.Join(root, "launch")
	for _, directory := range []string{project, launch} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", directory, err)
		}
	}
	writeFile(t, project, "main.go", "// Package main is a test fixture.\npackage main\n\nfunc main() {}\n")

	t.Chdir(launch)
	exitCode, stdout, stderr := captureCLIResult([]string{"analyse", "--no-config", "--no-baseline", "--fail-on", "none", "--format", "json", "../project"})
	if exitCode != 0 {
		t.Fatalf("relative target: exit %d, stderr=%q", exitCode, stderr)
	}
	var fromSibling struct {
		Run struct {
			Inputs []string `json:"inputs"`
		} `json:"run"`
	}
	if err := json.Unmarshal([]byte(stdout), &fromSibling); err != nil {
		t.Fatalf("relative target: stdout is not JSON: %v", err)
	}
	if len(fromSibling.Run.Inputs) != 1 || fromSibling.Run.Inputs[0] != "." {
		t.Fatalf("run.inputs = %v, want [.]", fromSibling.Run.Inputs)
	}

	t.Chdir(project)
	if exitCode, _, stderr := captureCLIResult([]string{"baseline", "--no-config", "--out", "../reviewed.json"}); exitCode != 0 {
		t.Fatalf("baseline generation: exit %d, stderr=%q", exitCode, stderr)
	}
	exitCode, stdout, stderr = captureCLIResult([]string{"analyse", "--no-config", "--baseline", "../reviewed.json", "--fail-on", "none", "--format", "json", "."})
	if exitCode != 0 {
		t.Fatalf("outside baseline: exit %d, stderr=%q", exitCode, stderr)
	}
	var withBaseline struct {
		Baseline map[string]any `json:"baseline"`
	}
	if err := json.Unmarshal([]byte(stdout), &withBaseline); err != nil {
		t.Fatalf("outside baseline: stdout is not JSON: %v", err)
	}
	if withBaseline.Baseline["applied"] != true {
		t.Fatalf("baseline.applied = %v, want true", withBaseline.Baseline["applied"])
	}
	if _, published := withBaseline.Baseline["path"]; published {
		t.Fatalf("baseline.path = %v, want it left out for a baseline outside the project", withBaseline.Baseline["path"])
	}
}

// TestLaunchIgnoresApplyBeforeChangingProject checks excluded lexical operands and an allowed independent project.
//
// An excluded link into another project must not stop the scan of a launch-project file named beside it.
// A file of another project named beside the excluded link must still exit 2, as must the link under --no-config, which reads no exclusion.
// Returns no value.
func TestLaunchIgnoresApplyBeforeChangingProject(t *testing.T) {
	root := t.TempDir()
	launch := filepath.Join(root, "launch")
	target := filepath.Join(root, "external")
	writeFile(t, launch, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [hidden/**, alias/**]\n")
	writeFile(t, launch, "own.go", "package launch\n")
	// Give the ignored, allowed and external targets their own module markers so each could otherwise become the scan root.
	for _, project := range []string{target, filepath.Join(launch, "hidden"), filepath.Join(launch, "allowed")} {
		writeFile(t, project, "go.mod", "module example.test/nested\n")
		writeFile(t, project, "app.go", "package app\n")
	}
	// The alias case requires a filesystem that lets the test create a symbolic link.
	if err := os.Symlink(target, filepath.Join(launch, "alias")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	t.Chdir(launch)
	// Naming an excluded directory or a file inside it must produce the same skip verdict.
	for _, path := range []string{"alias", "alias/app.go", "hidden", "hidden/app.go"} {
		t.Run(path, func(t *testing.T) {
			// The launch project owns the exclusion whether the CLI discovers its config or the user supplies it.
			for _, config := range [][]string{nil, {"--config", ".gruff-go.yaml"}} {
				args := append([]string{"hook", "--format", "json", path}, config...)
				code, stdout, stderr := captureCLIResult(args)
				// A config skip reports its source and emits no finding for the excluded operand.
				if code != 0 || !strings.Contains(string(stdout), `"source": "config"`) || strings.Contains(string(stdout), `"ruleId"`) {
					t.Errorf("%v: exit %d stdout=%s stderr=%s", args, code, stdout, stderr)
				}
			}
		})
	}
	code, stdout, stderr := captureCLIResult([]string{"hook", "--format", "json", "allowed"})
	// The allowed nested module still produces findings under its own relative path.
	if code != 0 || !strings.Contains(string(stdout), `"file": "app.go"`) {
		t.Fatalf("allowed nested project: exit %d, stdout=%s, stderr=%s", code, stdout, stderr)
	}
	assertLaunchFileScannedBesideExcludedLink(t)
	// A file of another project beside the excluded link, or --no-config leaving the link unexcluded, keeps the targets in two projects.
	for _, args := range [][]string{
		{"hook", "--format", "json", "own.go", "alias/app.go", "../external/app.go"},
		{"hook", "--format", "json", "alias/app.go", "../external/app.go"},
		{"hook", "--format", "json", "--no-config", "own.go", "alias/app.go"},
	} {
		code, stdout, stderr = captureCLIResult(args)
		// No single root can report files from two projects.
		if code != 2 || !strings.Contains(string(stdout), "scan targets do not share a project root") {
			t.Fatalf("%v: exit %d, stdout=%s, stderr=%s", args, code, stdout, stderr)
		}
	}
}

// assertLaunchFileScannedBesideExcludedLink checks that the hook scans own.go and skips only alias/app.go under the alias/** pattern.
// It uses t to check both automatic config discovery and an explicit --config. Returns no value.
func assertLaunchFileScannedBesideExcludedLink(t *testing.T) {
	t.Helper()
	for _, config := range [][]string{nil, {"--config", ".gruff-go.yaml"}} {
		args := append([]string{"hook", "--format", "json", "own.go", "alias/app.go"}, config...)
		report, code := runHookReport(t, args...)
		ignored := report.Ignored.Paths
		// The excluded link is the only skipped path, and the launch config is what skipped it.
		if code != 0 || len(ignored) != 1 || ignored[0] != (hookIgnoredPath{Path: "alias/app.go", Source: "config", Pattern: "alias/**"}) {
			t.Fatalf("%v: exit %d, ignored=%#v", args, code, ignored)
		}
		// The launch-project file beside the link still gets its findings.
		if len(report.Findings) == 0 {
			t.Fatalf("%v: no findings for own.go", args)
		}
		for _, finding := range report.Findings {
			// A finding in any other file means the module behind the excluded link was scanned.
			if finding.File != "own.go" {
				t.Fatalf("%v: finding in %q, want only own.go", args, finding.File)
			}
		}
	}
}

// TestNestedLaunchPolicy checks both the launch exclusions and the nested module configuration.
// Returns no value.
func TestNestedLaunchPolicy(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [hidden/**, 'mod*/generated/**']\n")
	for _, dir := range []string{"hidden", "module"} {
		writeFile(t, root, dir+"/go.mod", "module example.test/member\n")
		writeFile(t, root, dir+"/app.go", "package member\n")
	}
	writeFile(t, root, "module/generated/bad.go", "package (\n")
	writeFile(t, root, "module/.gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [other.go]\n")
	writeFile(t, root, "module/other.go", "package (\n")
	code, out, stderr := captureCLIResult([]string{"hook", "--format", "json", "module"})
	if code != 0 || !strings.Contains(string(out), `"file": "app.go"`) {
		t.Errorf("nested scan: %d %s %s", code, out, stderr)
	}
	if err := os.Symlink("hidden", "link"); err != nil {
		t.Skip(err)
	}
	for _, args := range [][]string{{"hook", "--format", "json", "link"}, {"check-ignore", "--format", "json", "link"}} {
		code, out, stderr = captureCLIResult(args)
		if code != 0 || !strings.Contains(string(out), `"source": "config"`) || strings.Contains(string(out), `"ruleId"`) {
			t.Errorf("%v: %d %s %s", args, code, out, stderr)
		}
	}
}

// TestExplicitLaunchConfigExclusions keeps each project's globs anchored to its own root.
// Returns no value.
func TestExplicitLaunchConfigExclusions(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [module/generated/**]\n")
	writeFile(t, root, "module/go.mod", "module example.test/member\n")
	writeFile(t, root, "module/.gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [other.go]\n")
	writeFile(t, root, "module/generated/bad.go", "package (\n")
	writeFile(t, root, "module/other.go", "package (\n")
	const live = "module/module/generated/live.go"
	writeFile(t, root, live, "package member\nfunc Visible() int { return 1 }\n")
	files := []string{"module/generated/bad.go", "module/other.go", live}
	for _, flags := range [][]string{nil, {"--config", ".gruff-go.yaml"}, {"--config", filepath.Join(root, ".gruff-go.yaml")}} {
		for _, command := range []string{"analyse", "hook"} {
			// Naming an outer-excluded file must not drop the module's own exclusions.
			for _, targets := range [][]string{{"module"}, files} {
				args := append([]string{command, "--format", "json", "--fail-on", "none"}, targets...)
				args = append(args, flags...)
				code, out, stderr := captureCLIResult(args)
				if code != 0 || !strings.Contains(string(out), "\"file\": \"module/generated/live.go\"") {
					t.Errorf("%v: wanted only the live source, exit %d, stderr=%s", args, code, stderr)
				}
			}
		}
		for _, targets := range [][]string{files[1:], files} {
			args := append([]string{"check-ignore", "--format", "json"}, targets...)
			args = append(args, flags...)
			code, out, stderr := captureCLIResult(args)
			var results []checkIgnoreResult
			if code != 0 || json.Unmarshal(out, &results) != nil || len(results) != len(targets) {
				t.Fatalf("%v: exit %d, stdout=%s stderr=%s", args, code, out, stderr)
			}
			for i, result := range results {
				if wantIgnored := targets[i] != live; result.Ignored != wantIgnored {
					t.Errorf("%v: unexpected verdict for %s: %+v", args, targets[i], result)
				}
			}
		}
	}
}

// TestLinkedModuleExclusions compares explanations with both scan commands when only a descendant of the link is ignored.
// Returns no value.
func TestLinkedModuleExclusions(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [alias/generated/**]\n")
	writeFile(t, root, "module/go.mod", "module example.test/member\n")
	writeFile(t, root, "module/app.go", "package member\n")
	writeFile(t, root, "module/generated/bad.go", "package (\n")
	if err := os.Symlink("module", "alias"); err != nil {
		t.Skip(err)
	}
	for _, flags := range [][]string{nil, {"--config", ".gruff-go.yaml"}} {
		for _, args := range [][]string{{"hook", "alias"}, {"analyse", "alias", "--fail-on", "none"}, {"check-ignore", "alias/generated/bad.go"}} {
			args = append(append(args, "--format", "json"), flags...)
			code, out, stderr := captureCLIResult(args)
			if code != 0 || !strings.Contains(string(out), `"source": "config"`) {
				t.Errorf("%v: exit %d, stdout=%s stderr=%s", args, code, out, stderr)
			}
		}
	}
}

// TestLinkedDirectoryWithinProject checks that a same-project link preserves descendant exclusions in both hook trees.
// The malformed file must never reach the parser, even when Git exports only the real directory.
// Returns no value.
func TestLinkedDirectoryWithinProject(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [alias/hidden.go]\n")
	writeFile(t, root, "real/app.go", "package sample\n")
	writeFile(t, root, "real/hidden.go", "package (\n")
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "add", ".")
	hookRunGit(t, root, "-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-qm", "base")
	if err := os.Symlink("real", "alias"); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	assertAnalyseConfigSkip(t, []string{"alias"}, "alias/hidden.go", "alias/hidden.go", 0)
	// The first input drops out before Git export. The remaining directory must keep its alias.
	report, code := runHookReport(t, "hook", "--config", ".gruff-go.yaml", "--diff", "HEAD", "alias/hidden.go", "alias")
	if code != 0 || !report.Run.Baseline.Applied || report.Run.AnalysedFiles != 1 {
		t.Fatalf("hook through link: exit %d, run=%+v, diagnostics=%+v", code, report.Run, report.Diagnostics)
	}
	want := hookIgnoredPath{Path: "alias/hidden.go", Source: "config", Pattern: "alias/hidden.go"}
	if got := report.Ignored.Paths; len(got) != 1 || got[0] != want {
		t.Fatalf("ignored = %+v, want only %+v", got, want)
	}
}

// TestHookBaseRetainsIgnoredAlias keeps an excluded link and an implicit ignored target out of Git analysis.
// Returns no value.
func TestHookBaseRetainsIgnoredAlias(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [alias.go]\n")
	writeFile(t, root, "target.go", "package (\n")
	hookRunGit(t, root, "init", "-q")
	hookRunGit(t, root, "add", ".")
	hookRunGit(t, root, "-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-qm", "base")
	// An unsupported symlink would leave the test without the ignored path it intends to exercise.
	if err := os.Symlink("target.go", filepath.Join(root, "alias.go")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	writeFile(t, root, "pkg/own.go", "package own\n")
	if code, _, stderr := captureCLIResult([]string{"baseline", "--out", "base.json", "pkg/own.go"}); code != 0 {
		t.Fatal(string(stderr))
	}
	code, stdout, stderr := captureCLIResult([]string{"hook", "--format", "json", "--diff", "missing-ref", "--baseline", "base.json", "alias.go"})
	if code != 2 || !strings.Contains(string(stdout), "changed-region") {
		t.Errorf("missing revision: exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = captureCLIResult([]string{"hook", "--format", "json", "--diff", "HEAD", "alias.go"})
	// The broken file behind the alias must remain excluded even when the hook also checks HEAD.
	if code != 0 || !strings.Contains(string(stdout), `"source": "config"`) {
		t.Fatalf("ignored alias: exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore: [sub/**]\n")
	writeFile(t, root, "sub/ignored.go", "package (\n")
	t.Chdir(filepath.Join(root, "sub"))
	code, stdout, stderr = captureCLIResult([]string{"hook", "--format", "json", "--diff", "HEAD"})
	if code != 0 || !strings.Contains(string(stdout), `"source": "config"`) {
		t.Fatalf("implicit directory: exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
}
