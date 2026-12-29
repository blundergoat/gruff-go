package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestTerminalScanStatus exercises both commands on the same empty and invalid selections.
// Returns no value.
func TestTerminalScanStatus(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	runGit(t, root, "init", "-q")
	for _, command := range []string{"analyse", "summary"} {
		out, _, code := runGoldenCLI(command, ".")
		if code != 0 || !strings.Contains(out, "Status: empty selection") {
			t.Fatalf("%s empty: %d %s", command, code, out)
		}
	}
	writeFile(t, root, "vendor/ignored.go", "package ignored\n")
	if out, _, exit := runGoldenCLI("analyse", "."); exit != 0 || !strings.Contains(out, "Composite: n/a") {
		t.Fatalf("ignored child: %d %s", exit, out)
	}
	if _, _, exit := runGoldenCLI("analyse", "vendor"); exit != 2 {
		t.Fatalf("explicitly ignored path: %d", exit)
	}
	writeFile(t, root, "broken.go", "package test\nfunc Broken( {")
	writeFile(t, root, "good.go", "package test\nfunc Good() {}\n")
	for _, command := range []string{"analyse", "summary"} {
		out, _, code := runGoldenCLI(command, ".")
		if code != 2 || !strings.Contains(out, "Status: partial (grade covers checked files only)") || !strings.Contains(out, "Files: 1 checked") || !strings.Contains(out, "broken.go") {
			t.Fatalf("%s partial: %d %s", command, code, out)
		}
		out, _, code = runGoldenCLI(command, "broken.go")
		if code != 2 || !strings.Contains(out, "Status: failed") || !strings.Contains(out, "Composite: n/a") {
			t.Fatalf("%s failed: %d %s", command, code, out)
		}
	}
}

// TestTerminalEmptyPatchAndOldBaseline checks that an empty stdin patch succeeds and a retired baseline fails.
// Returns no value.
func TestTerminalEmptyPatchAndOldBaseline(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	runGit(t, root, "init", "-q")
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = stdin
	defer func() {
		os.Stdin = previous
		_ = stdin.Close()
	}()
	writeFile(t, root, "sample.go", "package sample\n")
	if out, stderr, exit := runGoldenCLI("analyse", "--diff", "-"); exit != 0 || !strings.Contains(out, "Empty patch: no files checked.") {
		t.Fatalf("empty stdin: %d %s %s", exit, out, stderr)
	}
	writeFile(t, root, "gruff-baseline.json", `{"schemaVersion":"gruff.baseline.v1"}`)
	if _, _, exit := runGoldenCLI("summary", "."); exit != 2 {
		t.Fatalf("old baseline: %d", exit)
	}
}

// TestTerminalBaselineAndHook separates presentation limits from review counts and the summary gate.
// Returns no value.
func TestTerminalBaselineAndHook(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	source := "// Package sample demonstrates reporting.\npackage sample\n"
	for index := range 11 {
		source += fmt.Sprintf("func Example%d() {}\n", index)
	}
	writeFile(t, root, "main.go", source)
	const rule = "docs.exported-symbol-comment"
	text, _, _ := runGoldenCLI("analyse", ".")
	hook, _, code := runGoldenCLI("hook", ".")
	var payload struct{ Findings []struct{ RuleID string } }
	if err := json.Unmarshal([]byte(hook), &payload); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, item := range payload.Findings {
		if item.RuleID == rule {
			count++
		}
	}
	if code != 0 || strings.Count(text, " "+rule+" - ") != 10 || !strings.Contains(text, "1 more") || count != 11 {
		t.Fatalf("hook count %d, text: %s", count, text)
	}
	if out, stderr, exit := runGoldenCLI("analyse", "--generate-baseline"); exit != 0 {
		t.Fatalf("save: %s %s", out, stderr)
	}
	for _, cmd := range []string{"analyse", "summary"} {
		out, _, exit := runGoldenCLI(cmd, ".", "--fail-on", "advisory")
		if exit != 0 || !strings.Contains(out, "0 active · 11 baselined (grade excludes 11") {
			t.Fatalf("%s reviewed: %d %s", cmd, exit, out)
		}
	}
	for _, row := range []struct {
		flags []string
		exit  int
	}{
		{[]string{"--no-baseline"}, 1}, {[]string{"--baseline", "gruff-baseline.json"}, 0}, {[]string{"--baseline", "missing.json"}, 2},
	} {
		out, stderr, exit := runGoldenCLI(append([]string{"summary", "--fail-on", "advisory"}, row.flags...)...)
		if exit != row.exit {
			t.Fatalf("%v: %d %s %s", row.flags, exit, out, stderr)
		}
	}
}
