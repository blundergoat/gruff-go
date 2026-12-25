// Package rule tests additional parser-only test-quality rules.
//
// This file covers FatalInGoroutineRule, which flags t.Fatal or t.FailNow called from a goroutine a test starts, and TempDirMisuseRule.
// TempDirMisuseRule flags an empty-parent temp directory made in a test or in a helper that takes a testing handle.
package rule

import "testing"

// TestFatalInGoroutineRule checks for two findings in a fixture with t.Fatal, t.Error and a subtest's t.FailNow called in goroutines.
// Returns no value.
func TestFatalInGoroutineRule(t *testing.T) {
	unit := parseOne(t, "async_test.go", `package sample

import "testing"

func TestAsync(t *testing.T) {
	go func() {
		t.Fatal("failed")
	}()
	go func() {
		t.Error("reported")
	}()
}

func TestSubtest(t *testing.T) {
	t.Run("case", func(t *testing.T) {
		go func() {
			t.FailNow()
		}()
	})
}
`)
	findings := FatalInGoroutineRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 2 {
		t.Fatalf("findings = %#v, want two fatal-in-goroutine findings", findings)
	}
}

// TestFatalInGoroutineRuleIgnoresNonTestingReceivers verifies Fatal on a fakeT that shadows t in a goroutine is not reported.
// Returns no value.
func TestFatalInGoroutineRuleIgnoresNonTestingReceivers(t *testing.T) {
	unit := parseOne(t, "async_test.go", `package sample

import "testing"

type fakeT struct{}

func (fakeT) Fatal(args ...any) {}

func TestAsync(t *testing.T) {
	go func(t fakeT) {
		t.Fatal("not testing")
	}(fakeT{})
}
`)
	findings := FatalInGoroutineRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none", findings)
	}
}

// TestTempDirMisuseRule checks for two findings in a fixture containing os.MkdirTemp and ioutil.TempDir calls.
// The fixture includes empty-parent calls, t.TempDir usage, a testing.TB helper and a function without a testing handle.
// Returns no value.
func TestTempDirMisuseRule(t *testing.T) {
	unit := parseOne(t, "tempdir_test.go", `package sample

import (
	"io/ioutil"
	"os"
	"testing"
)

func TestTemp(t *testing.T) {
	_, _ = os.MkdirTemp("", "case")
	_, _ = os.MkdirTemp(t.TempDir(), "nested")
	_ = t.TempDir()
}

func helper(t testing.TB) {
	_, _ = ioutil.TempDir("", "helper")
}

func noTestingHandle() {
	_, _ = os.MkdirTemp("", "manual")
}
`)
	findings := TempDirMisuseRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 2 {
		t.Fatalf("findings = %#v, want test and helper tempdir findings", findings)
	}
}

// TestTempDirMisuseRuleSkipsUnixSocketDirectories covers short directories made because t.TempDir paths can exceed the socket path limit.
//
// The quiet shapes come from the crypto, Prometheus and Vault tests. A directory holding a config file, or one whose socket lives elsewhere, still reports.
// Returns no value.
func TestTempDirMisuseRuleSkipsUnixSocketDirectories(t *testing.T) {
	cases := map[string]struct {
		body string
		want int
	}{
		"name prefix":     {body: "\tdir, _ := os.MkdirTemp(\"\", \"socket\")\n\tuse(dir)", want: 0},
		"kept in a field": {body: "\ts.dir, _ = os.MkdirTemp(\"\", \"plugin-socket\")", want: 0},
		"comment above":   {body: "\t// Unix socket paths are limited to 104 bytes on macOS.\n\tdir, _ := os.MkdirTemp(\"\", \"prom\")\n\tuse(dir)", want: 0},
		"TempDir comment": {body: "\t// t.TempDir() is too long here.\n\tdir, _ := os.MkdirTemp(\"\", \"prom\")\n\tuse(dir)", want: 0},
		"socket file":     {body: "\tdir, _ := os.MkdirTemp(\"\", \"moby\")\n\tlisten(\"unix\", filepath.Join(dir, \"moby.sock\"))", want: 0},
		"unix listener":   {body: "\tdir, _ := os.MkdirTemp(\"\", \"x\")\n\tlisten(\"unix\", filepath.Join(dir, \"s\"))", want: 0},
		"config file":     {body: "\tdir, _ := os.MkdirTemp(\"\", \"sshtest\")\n\twrite(filepath.Join(dir, \"ssh_config\"))", want: 1},
		"websocket":       {body: "\tdir, _ := os.MkdirTemp(\"\", \"websockets\")\n\tuse(dir)", want: 1},
		"SOCKS proxy":     {body: "\tdir, _ := os.MkdirTemp(\"\", \"socks5-proxy\")\n\tuse(dir)", want: 1},
		"TODO comment":    {body: "\t// TODO: switch this to t.TempDir().\n\tdir, _ := os.MkdirTemp(\"\", \"data\")\n\tuse(dir)", want: 1},
		"other socket":    {body: "\tdir, _ := os.MkdirTemp(\"\", \"data\")\n\tuse(dir)\n\tlisten(\"unix\", socketPath)", want: 1},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			unit := parseOne(t, "tempdir_test.go", "package sample\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestDir(t *testing.T) {\n"+testCase.body+"\n}\n")
			if got := (TempDirMisuseRule{}).AnalyzeUnit(unit, Context{}); len(got) != testCase.want {
				t.Fatalf("findings = %#v, want %d", got, testCase.want)
			}
		})
	}
}

// TestTempDirMisuseRuleHandlesNestedSubtests verifies nested testing receivers stay in scope.
// Returns no value.
func TestTempDirMisuseRuleHandlesNestedSubtests(t *testing.T) {
	unit := parseOne(t, "tempdir_test.go", `package sample

import (
	"os"
	"testing"
)

func TestTemp(t *testing.T) {
	t.Run("case", func(t *testing.T) {
		_, _ = os.MkdirTemp("", "case")
	})
}
`)
	findings := TempDirMisuseRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want nested subtest tempdir finding", findings)
	}
}
