// Package rule tests fatal exits in library code and addresses of loop variables.
//
// Each test parses an inline fixture and counts the findings the rule reports for it.
// The loop-variable tests also write go.mod files: from Go 1.22 a := range loop gets fresh variables, so only = loops still report.
package rule

import (
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// TestLogFatalLibraryRule covers fatal exits in reusable code and command exemptions.
// Returns no value.
func TestLogFatalLibraryRule(t *testing.T) {
	library := parseOne(t, "pkg/service.go", `// Package sample is a test package.
package sample

import (
	"log"
	"os"
)

func Load() {
	log.Fatal("failed")
	os.Exit(1)
}
`)
	if findings := (LogFatalLibraryRule{}).AnalyzeUnit(library, Context{}); len(findings) != 2 {
		t.Fatalf("library findings = %#v, want two fatal exits", findings)
	}

	// The same log.Fatal in package main under cmd/tool is the command's own exit, so it must not be reported.
	mainFile := parseOne(t, "cmd/tool/main.go", `package main

import "log"

func main() {
	log.Fatal("failed")
}
`)
	if findings := (LogFatalLibraryRule{}).AnalyzeUnit(mainFile, Context{}); len(findings) != 0 {
		t.Fatalf("main findings = %#v, want none", findings)
	}
}

// TestLogFatalLibraryRuleSkipsPurposefulExits covers functions whose job is to end the process, beside ordinary ones that must still report.
//
// Caddy's exitProcess and signal traps, Logrus's Exit and Vault's gRPC logger have these shapes. Each would lose its purpose if it returned an error.
// Returns no value.
func TestLogFatalLibraryRuleSkipsPurposefulExits(t *testing.T) {
	unit := parseOne(t, "pkg/service.go", `// Package sample is a test package.
package sample

import (
	"os"
	"os/signal"
)

func exitProcess(code int) { os.Exit(code) }

func (l *logger) Fatalf(format string) { os.Exit(1) }

func trapSignals() {
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt)
	<-shutdown
	os.Exit(2)
}

func trapInBackground() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	go func() {
		for range signals {
			os.Exit(5)
		}
	}()
}

func Serve(shutdown chan os.Signal) {
	signal.Notify(shutdown, os.Interrupt)
	go func() {
		<-shutdown
		cleanUp()
	}()
	if listen() != nil {
		os.Exit(6)
	}
}

func Drain(shutdown, done chan os.Signal) {
	signal.Notify(shutdown, os.Interrupt)
	<-done
	os.Exit(7)
}

func Wait(shutdown chan os.Signal) {
	signal.Notify(shutdown, os.Interrupt)
	if listen() != nil {
		os.Exit(8)
	}
	<-shutdown
	os.Exit(9)
}

func Run(failed chan error) {
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt)
	select {
	case <-shutdown:
		os.Exit(10)
	case <-failed:
		os.Exit(11)
	}
}

func Stop(shutdown chan os.Signal) error {
	signal.Notify(shutdown, os.Interrupt)
	go func() {
		<-shutdown
		os.Exit(12)
	}()
	<-shutdown
	if closeServer() != nil {
		os.Exit(13)
	}
	return nil
}

func existing() { os.Exit(3) }

func Load() {
	exitProcess(1)
	os.Exit(4)
}
`)
	symbols := []string{}
	for _, current := range (LogFatalLibraryRule{}).AnalyzeUnit(unit, Context{}) {
		symbols = append(symbols, current.Symbol)
	}
	if strings.Join(symbols, " ") != "Serve Drain Wait Run Stop existing Load" {
		t.Fatalf("symbols = %q, want one exit each that no signal handler makes: Serve, Drain, Wait, Run, Stop, existing and Load", symbols)
	}
}

// TestLoopVariableAddressRuleLegacyEscapesAndSafeAlternatives expects two findings across escaping and safe-address fixtures.
// The fixture has append and field-store escapes under a go 1.21 module, and a return, which ends the loop before the variable changes again.
// Returns no value.
func TestLoopVariableAddressRuleLegacyEscapesAndSafeAlternatives(t *testing.T) {
	unit := parseOne(t, "range.go", `// Package sample is a test package.
package sample

type Holder struct {
	Value *int
}

func Append(values []int) []*int {
	var out []*int
	for _, v := range values {
		out = append(out, &v)
	}
	return out
}

func Return(values []int) *int {
	for _, v := range values {
		return &v
	}
	return nil
}

func Store(values []int, holders []Holder) {
	for i, v := range values {
		holders[i].Value = &v
	}
}

func Safe(values []int) []*int {
	var out []*int
	for i, v := range values {
		p := &v
		_ = *p
		out = append(out, &values[i])
	}
	return out
}
`)
	// A go 1.21 module predates per-iteration loop variables, so every &v here aliases one variable shared across iterations.
	root := writeGoModForUnit(t, unit, ".", "module sample\n\ngo 1.21\n")
	findings := LoopVariableAddressRule{}.AnalyzeUnit(unit, Context{Root: root})
	if len(findings) != 2 {
		t.Fatalf("findings = %#v, want append and store findings", findings)
	}
}

// TestLoopVariableAddressRuleSyntaxVersionMatrix checks := and = loops with legacy, modern, missing and implicit module versions.
// It also checks nested module overrides for := loops.
// Returns no value.
func TestLoopVariableAddressRuleSyntaxVersionMatrix(t *testing.T) {
	tests := []struct {
		name                 string
		rangeToken           string
		path                 string
		rootVersion          string
		rootWithoutDirective bool
		nestedVersion        string
		wantFindingCount     int
		wantRangeVariables   bool
	}{
		{name: "declaration go 1.21", rangeToken: ":=", rootVersion: "1.21", wantFindingCount: 2, wantRangeVariables: true},
		{name: "declaration go 1.22", rangeToken: ":=", rootVersion: "1.22", wantFindingCount: 0},
		{name: "declaration later go 1.25", rangeToken: ":=", rootVersion: "1.25.0", wantFindingCount: 0},
		{name: "declaration no module", rangeToken: ":=", wantFindingCount: 0},
		{name: "declaration module without go directive uses implicit 1.16", rangeToken: ":=", rootWithoutDirective: true, wantFindingCount: 2, wantRangeVariables: true},
		{name: "assignment go 1.21", rangeToken: "=", rootVersion: "1.21", wantFindingCount: 2, wantRangeVariables: true},
		{name: "assignment go 1.22", rangeToken: "=", rootVersion: "1.22", wantFindingCount: 2, wantRangeVariables: true},
		{name: "assignment later go 1.25", rangeToken: "=", rootVersion: "1.25.0", wantFindingCount: 2, wantRangeVariables: true},
		{name: "assignment no module", rangeToken: "=", wantFindingCount: 2, wantRangeVariables: true},
		{name: "assignment module without go directive", rangeToken: "=", rootWithoutDirective: true, wantFindingCount: 2, wantRangeVariables: true},
		{name: "declaration nested legacy overrides modern root", rangeToken: ":=", path: "legacy/pkg/range.go", rootVersion: "1.25.0", nestedVersion: "1.21", wantFindingCount: 2, wantRangeVariables: true},
		{name: "declaration nested modern overrides legacy root", rangeToken: ":=", path: "modern/pkg/range.go", rootVersion: "1.21", nestedVersion: "1.22", wantFindingCount: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path
			if path == "" {
				path = "pkg/range.go"
			}
			unit := parseOne(t, path, loopVariableAddressMatrixFixture(tt.rangeToken))
			ctx := Context{}
			if tt.rootVersion != "" {
				ctx.Root = writeGoModForUnit(t, unit, ".", loopVariableAddressGoMod("root", tt.rootVersion))
			} else if tt.rootWithoutDirective {
				ctx.Root = writeGoModForUnit(t, unit, ".", "module root\n")
			}
			// The nested go.mod goes in the directory above pkg, so a nestedVersion row needs a path ending in /pkg/range.go; an empty path panics here.
			if tt.nestedVersion != "" {
				writeGoModForUnit(t, unit, tt.path[:len(tt.path)-len("/pkg/range.go")], loopVariableAddressGoMod("nested", tt.nestedVersion))
			}

			findings := LoopVariableAddressRule{}.AnalyzeUnit(unit, ctx)
			if len(findings) != tt.wantFindingCount {
				t.Fatalf("finding count = %d, want %d", len(findings), tt.wantFindingCount)
			}
			if tt.wantRangeVariables {
				assertLoopVariableAddressVariables(t, findings, "i", "v")
			}
		})
	}
}

// TestLoopVariableAddressRuleGatesEachRangeStatement proves the Go version gate applies to each range statement, not the whole file.
// Under a go 1.22 module the := loop is suppressed while the = loop in the same unit still reports assignedIndex and assignedValue.
// Returns no value.
func TestLoopVariableAddressRuleGatesEachRangeStatement(t *testing.T) {
	unit := parseOne(t, "pkg/range.go", `// Package sample is a test package.
package sample

func collect(values []int) []*int {
	var out []*int
	for declaredIndex, declaredValue := range values {
		out = append(out, &declaredIndex, &declaredValue)
	}
	var assignedIndex int
	var assignedValue int
	for assignedIndex, assignedValue = range values {
		out = append(out, &assignedIndex, &assignedValue)
	}
	return out
}
`)
	root := writeGoModForUnit(t, unit, ".", loopVariableAddressGoMod("sample", "1.22"))
	findings := LoopVariableAddressRule{}.AnalyzeUnit(unit, Context{Root: root})
	if len(findings) != 2 {
		t.Fatalf("findings = %#v, want only two assignment-form findings", findings)
	}
	assertLoopVariableAddressVariables(t, findings, "assignedIndex", "assignedValue")
}

// loopVariableAddressMatrixFixture returns a Go file whose one range loop appends &i and &v, escaping both the key and the value.
// rangeToken goes between the i, v loop variables and range, so := gives the declaration form; with =, the fixture predeclares i and v as int.
func loopVariableAddressMatrixFixture(rangeToken string) string {
	predeclared := ""
	if rangeToken == "=" {
		predeclared = "\tvar i int\n\tvar v int\n"
	}
	return `// Package sample is a test package.
package sample

func collect(values []int) []*int {
	var out []*int
` + predeclared + "\tfor i, v " + rangeToken + ` range values {
		out = append(out, &i, &v)
	}
	return out
}
`
}

// loopVariableAddressGoMod returns a minimal versioned module fixture.
// The text names module on its module line and sets version on its go directive, with no other directives.
func loopVariableAddressGoMod(module string, version string) string {
	return "module " + module + "\n\ngo " + version + "\n"
}

// assertLoopVariableAddressVariables checks each key or value name in variables is the variable metadata of exactly one entry in findings.
// It calls t.Fatalf for the first name not seen exactly once; other names, and findings without variable metadata, go unchecked.
// Returns no value.
func assertLoopVariableAddressVariables(t *testing.T, findings []finding.Finding, variables ...string) {
	t.Helper()
	seen := map[string]int{}
	for _, item := range findings {
		variable, _ := item.Metadata["variable"].(string)
		seen[variable]++
	}
	for _, variable := range variables {
		if seen[variable] != 1 {
			t.Fatalf("variable %q finding count = %d, want 1; findings = %#v", variable, seen[variable], findings)
		}
	}
}
