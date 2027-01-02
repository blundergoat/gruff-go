// Package rule tests command exits that bypass a deferred temporary-file removal.
package rule

import (
	"strings"
	"testing"
)

// TestExitBeforeDeferredCleanup keeps the failing installer exit distinct from ordinary returns and uncertain file lifetimes.
// Returns no value.
func TestExitBeforeDeferredCleanup(t *testing.T) {
	const create = "file, err := os.CreateTemp(\"\", \"installer\")\nif err != nil { return }\n"
	const remove = "defer os.Remove(file.Name())\n"
	const pending = create + remove
	for _, scenario := range []struct {
		name string
		body string
		line int
	}{
		{"failed installer", pending + "file.Close()\nif err := cmd.Run(); err != nil {\nprintln(err)\nos.Exit(1)\n}", 10},
		{"other failure status", pending + "os.Exit(0x2)", 7},
		{"ordinary return", pending + "return", 0},
		{"successful exit", pending + "os.Exit(0)", 0},
		{"computed exit", pending + "os.Exit(status)", 0},
		{"exit before defer", create + "os.Exit(1)\n" + remove, 0},
		{"different file", create + "defer os.Remove(other.Name())\nos.Exit(1)", 0},
		{"different cleanup", create + "defer file.Close()\nos.Exit(1)", 0},
		{"explicit removal", pending + "_ = os.Remove(file.Name())\nos.Exit(1)", 0},
		{"possible removal", pending + "if cleanup { os.Remove(file.Name()) }\nos.Exit(1)", 0},
		{"opposite arms", create + "if ok { defer os.Remove(file.Name()) } else { os.Exit(1) }", 0},
		{"cleanup on other path", pending + "if ok { os.Remove(file.Name()) } else { os.Exit(1) }", 7},
		{"reassigned before defer", create + "file = replacement\n" + remove + "os.Exit(1)", 0},
		{"file address escapes", create + "replace(&file)\n" + remove + "os.Exit(1)", 0},
		{"range reassigns file", create + "for _, file = range files {}\n" + remove + "os.Exit(1)", 0},
		{"reassigned after defer", pending + "file, err = open()\nos.Exit(1)", 0},
		{"shadowed import", pending + "os := local\nos.Exit(1)", 0},
		{"shadowed removal", create + "{ os := local; defer os.Remove(file.Name()) }\nos.Exit(1)", 0},
		{"shadowed creation", "{ os := local; " + pending + "os.Exit(1) }", 0},
		{"shadowed file", create + "{ file := other; defer os.Remove(file.Name()); os.Exit(1) }", 0},
		{"separate goroutine", pending + "go func() { os.Exit(1) }()", 0},
		{"callback", pending + "handle(func() { os.Exit(1) })", 0},
		{"exit after return", pending + "return\nos.Exit(1)", 0},
		{"child takes file", pending + "if err := cmd.Start(); err != nil { return }\nos.Exit(1)", 0},
		{"fatal logger", pending + "log.Fatal(err)", 0},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			source := "package main\nimport \"os\"\nfunc install() {\n" + scenario.body + "\n}\n"
			unit := parseOne(t, "cmd/install/main.go", source)
			findings := (ExitBeforeDeferredCleanupRule{}).AnalyzeUnit(unit, Context{})
			if scenario.line == 0 {
				if len(findings) != 0 {
					t.Fatalf("unexpected exit advice: %#v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].Location.Line != scenario.line || findings[0].Symbol != "install" {
				t.Fatalf("want one warning at exit on line %d, got %#v", scenario.line, findings)
			}
			if !strings.Contains(findings[0].Message, "os.Remove(file.Name())") {
				t.Errorf("missing deferred removal in %q", findings[0].Message)
			}
		})
	}
}

// TestExitBeforeDeferredCleanupBinding requires the standard import in the same command function.
// Returns no value.
func TestExitBeforeDeferredCleanupBinding(t *testing.T) {
	const installer = `package main
import files "os"
func install() {
	script, err := files.CreateTemp("", "installer")
	if err != nil { return }
	defer files.Remove(script.Name())
	files.Exit(1)
}`
	for _, scenario := range []struct {
		name   string
		source string
		want   int
	}{
		{"alias", installer, 1},
		{"library", strings.Replace(installer, "package main", "package updater", 1), 0},
		{"other import", strings.Replace(installer, `"os"`, `"example.org/os"`, 1), 0},
		{"shadowed exit", strings.Replace(installer, "files.Exit(1)", "files := other; files.Exit(1)", 1), 0},
		{"another function", strings.Replace(installer, "files.Exit(1)", "}\nfunc stop() { files.Exit(1)", 1), 0},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			unit := parseOne(t, "main.go", scenario.source)
			if got := (ExitBeforeDeferredCleanupRule{}).AnalyzeUnit(unit, Context{}); len(got) != scenario.want {
				t.Errorf("got %d findings, want %d", len(got), scenario.want)
			}
		})
	}
}
