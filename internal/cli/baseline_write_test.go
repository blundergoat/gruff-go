// Package cli tests what happens to a user's saved reviews across successive CLI runs.
package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBaselineWriteCoverage starts every attempted replacement with the same full review.
// Returns no value.
func TestBaselineWriteCoverage(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	const config = "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.function-length:\n    threshold: 5\n    severity: warning\n"
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, "loose.yaml", strings.Replace(config, "threshold: 5", "threshold: 100", 1))
	writeFile(t, root, "legacy.json", `{"schemaVersion":"gruff-go.baseline.v0.1","findings":[]}`)
	writeFile(t, root, "one/a.go", complexFixture())
	writeFile(t, root, "two/b.go", complexFixture())
	const dest = "reviews.json"
	save := []string{"analyse", "--generate-baseline", dest}
	if out, err, code := runGoldenCLI(save...); code != 0 {
		t.Fatal(code, out, err)
	}
	original, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"analyse", "one", "--generate-baseline", dest},
		{"baseline", "--out", dest, "two"},
		{"baseline", "--migrate-baseline", "legacy.json", "--out", dest, "two"},
		{"analyse", "--profile", "security", "--generate-baseline", dest},
		{"analyse", "--include-rule", "complexity.cognitive", "--generate-baseline", dest},
		{"analyse", "--no-config", "--generate-baseline", dest},
		{"analyse", "--config", "loose.yaml", "--generate-baseline", dest},
		{"analyse", "--deep-scan-budget", "2:2000000", "--generate-baseline", dest},
	} {
		out, diagnostic, status := runGoldenCLI(args...)
		after, readErr := os.ReadFile(dest)
		if status != 2 || !strings.Contains(diagnostic, "--force") || !bytes.Equal(original, after) || readErr != nil {
			t.Fatalf("%v: exit %d, output %q %q, read %v", args, status, out, diagnostic, readErr)
		}
	}
	writeFile(t, root, ".gruff-go.yaml", config+"paths:\n  ignore:\n    - two\n")
	if out, err, code := runGoldenCLI(save...); code != 0 {
		t.Fatal(code, out, err)
	}
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, dest, string(original))
	for _, args := range [][]string{append(save, "one", "--force"), append(save, "one")} {
		if out, err, code := runGoldenCLI(args...); code != 0 {
			t.Fatal(args, code, out, err)
		}
	}
	if _, status := runBaselineGateAnalyse(t, "analyse", "--baseline", dest, "--format", "json"); status != 1 {
		t.Fatal("the omitted file must surface after a forced replacement")
	}
}

// TestBoundedProjectComparison protects a saved review when a looser override hides it
// and the project's ordinary scan skips deep analysis. Returns nothing.
func TestBoundedProjectComparison(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	const config = "schemaVersion: gruff-go.config.v0.1\nrules:\n  complexity.cognitive:\n    threshold: 5\n"
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, "loose.yaml", strings.Replace(config, "threshold: 5", "threshold: 200", 1))
	writeFile(t, root, "sample.go", complexFixture())
	save := []string{"analyse", "--include-rule", "complexity.cognitive", "--generate-baseline", "reviews.json"}
	if out, diagnostic, status := runGoldenCLI(save...); status != 0 || !strings.Contains(out, "1 accepted") {
		t.Fatal(status, out, diagnostic)
	}
	before, err := os.ReadFile("reviews.json")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, ".gruff-go.yaml", config+"deepScanBudget:\n  enabled: true\n  maxLines: 1\n  maxBytes: 99\n")
	_, diagnostic, status := runGoldenCLI(append(save, "--config", "loose.yaml")...)
	after, err := os.ReadFile("reviews.json")
	if status != 2 || !strings.Contains(diagnostic, "--force") || err != nil || !bytes.Equal(before, after) {
		t.Fatal(status, diagnostic, err)
	}
}

// TestBaselineInputOperands checks both flag orders with force. The CLI must preserve the
// source bytes and write the default baseline. It returns nothing.
func TestBaselineInputOperands(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	for name, contents := range map[string]string{"go.mod": "module example.org/sample\n\ngo 1.24\n", "settings.yaml": "workers: 2\n"} {
		writeFile(t, root, name, contents)
		for _, args := range [][]string{{"--generate-baseline", name}, {name, "--generate-baseline"}} {
			out, diagnostic, status := runGoldenCLI(append([]string{"analyse", "--no-config", "--force"}, args...)...)
			after, err := os.ReadFile(name)
			if status != 0 || !strings.Contains(out, "gruff-baseline.json") || err != nil || string(after) != contents {
				t.Fatal(args, status, out, diagnostic, err)
			}
		}
	}
}

// TestChildCannotRetireParentReview verifies that a different file with the same relative name
// cannot discharge a parent review. It returns nothing and checks the refusal and retained bytes through t.
func TestChildCannotRetireParentReview(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	const config = "schemaVersion: gruff-go.config.v0.1\n"
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, "src/sample.go", complexFixture())
	generateUserBaseline(t, "reviews.json")
	before, err := os.ReadFile("reviews.json")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "child/.gruff-go.yaml", config)
	writeFile(t, root, "child/src/sample.go", "package example\n")
	t.Chdir(filepath.Join(root, "child"))
	_, diagnostic, code := runGoldenCLI("analyse", "--generate-baseline", "../reviews.json")
	after, err := os.ReadFile("../reviews.json")
	if code != 2 || !strings.Contains(diagnostic, "--force") || err != nil || !bytes.Equal(before, after) {
		t.Fatalf("child save returned %d, diagnostic %q, read error %v", code, diagnostic, err)
	}
}

// TestBaselineWriteFailures checks both writer entry points and the unconditional changed-line refusal.
// Returns no value.
func TestBaselineWriteFailures(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "a.go", complexFixture())
	const dest = "gruff-baseline.json"
	generateUserBaseline(t, dest)
	before, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"baseline", "--out"},
		{"analyse", "--generate-baseline", "--diff", "-", "--force"},
		{"analyse", "--generate-baseline", dest, "--force", "missing.go"},
		{"baseline", "--out", dest, "--force", "missing.go"},
	} {
		out, diagnostic, code := runGoldenCLI(args...)
		after, err := os.ReadFile(dest)
		if code != 2 || err != nil || !bytes.Equal(before, after) || strings.Contains(out, "wrote") {
			t.Fatalf("%v: exit %d, %s %s", args, code, out, diagnostic)
		}
	}
	if _, err := os.Stat("--"); !os.IsNotExist(err) {
		t.Fatal("missing value became a filename")
	}
}

// TestBaselineDestinations verifies discovery from below the root and typed paths inside and outside it.
// Returns no value.
func TestBaselineDestinations(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\n")
	writeFile(t, root, "one/a.go", complexFixture())
	t.Chdir(filepath.Join(root, "one"))
	out, err, code := runGoldenCLI("analyse", ".", "--fail-on", "advisory", "--generate-baseline")
	if code != 0 || !strings.Contains(out, "gruff-baseline.json") || !strings.Contains(out, "1 accepted") {
		t.Fatal(code, out, err)
	}
	if _, err := os.Stat(filepath.Join(root, "gruff-baseline.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("--"); !os.IsNotExist(err) {
		t.Fatal("synthetic terminator written")
	}
	report, status := runBaselineGateAnalyse(t, "analyse", "--format", "json")
	if status != 0 || report.Baseline.SuppressedFindings != 1 {
		t.Fatalf("plain rescan: %+v", report.Baseline)
	}
	for _, dest := range []string{"typed.json", filepath.Join(t.TempDir(), "outside.json")} {
		out, err, code = runGoldenCLI("analyse", "--generate-baseline", dest)
		if code != 0 || !strings.Contains(out, "--baseline "+dest) {
			t.Fatal(code, out, err)
		}
		loaded := analyseJSONReport(t, "--baseline", dest)["baseline"].(map[string]any)
		_, hasPath := loaded["path"]
		if loaded["suppressedFindings"] != float64(1) || hasPath == filepath.IsAbs(dest) {
			t.Fatal(loaded)
		}
	}
}

// TestBaselineWriteGate keeps an ineligible finding visible without printing its value.
// Returns no value.
func TestBaselineWriteGate(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\nrules:\n  sensitive-data.aws-access-key:\n    enabled: true\n")
	writeFile(t, root, "fixture.go", sensitiveExclusionFixture())
	writeFile(t, root, "other/a.go", complexFixture())
	for _, gate := range []struct {
		flags []string
		exit  int
	}{{nil, 1}, {[]string{"--fail-on", "none"}, 0}, {[]string{"--fail-on", "advisory"}, 1}, {[]string{"--fail-on", "none", "--fail-on-new"}, 1}} {
		out, err, code := runGoldenCLI(append([]string{"analyse", "--generate-baseline"}, gate.flags...)...)
		if code != gate.exit || !strings.Contains(out, "1 sensitive") || !strings.Contains(out, "0 with #") || strings.Contains(out+err, strings.Repeat("Q", 16)) {
			t.Fatalf("%v: exit %d, %s %s", gate, code, out, err)
		}
	}
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\nfailOn:\n  analyse: none\nrules:\n  sensitive-data.aws-access-key:\n    enabled: true\n")
	if out, err, code := runGoldenCLI("baseline", "--out", "reviewed.json"); code != 0 || !strings.Contains(out, "1 sensitive") {
		t.Fatal(code, out, err)
	}
}
