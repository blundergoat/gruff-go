// Package rule tests the project-level dead-code.unused-private-function rule.
//
// The analysis tests parse inline Go fixtures into units and run AnalyzeProject over them, so calls in sibling files count.
// A failure means the rule mishandles references or exclusions, such as reporting an exported function, or its default metadata has changed.
package rule

import (
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// TestUnusedPrivateFunctionFlagsAbandonedHelper is the rule's happy path: a private function nobody calls, in a single-file package.
//
// It expects exactly one finding, on abandoned; helper stays quiet because Used calls it.
// Returns no value.
func TestUnusedPrivateFunctionFlagsAbandonedHelper(t *testing.T) {
	unit := parseOne(t, "pkg/foo/foo.go", `package foo

func Used() {
	helper()
}

func helper() {}

func abandoned() {}
`)
	findings := UnusedPrivateFunctionRule{}.AnalyzeProject([]parser.Unit{unit}, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want one abandoned-function finding", findings)
	}
	if findings[0].Symbol != "abandoned" {
		t.Errorf("symbol = %q, want %q", findings[0].Symbol, "abandoned")
	}
}

// TestUnusedPrivateFunctionResolvesAcrossFiles confirms a call in a sibling file of the same package suppresses the finding.
//
// This is the case the rule exists to handle that a unit-scoped rule could not.
// Returns no value.
func TestUnusedPrivateFunctionResolvesAcrossFiles(t *testing.T) {
	declUnit := parseOne(t, "pkg/foo/a.go", `package foo

func helper() {}
`)
	callerUnit := parseOne(t, "pkg/foo/b.go", `package foo

func Public() {
	helper()
}
`)
	findings := UnusedPrivateFunctionRule{}.AnalyzeProject([]parser.Unit{declUnit, callerUnit}, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for cross-file caller", findings)
	}
}

// TestUnusedPrivateFunctionIgnoresExported confirms exported names are out of scope.
// Returns no value.
func TestUnusedPrivateFunctionIgnoresExported(t *testing.T) {
	unit := parseOne(t, "pkg/foo/foo.go", `package foo

func Exported() {}
`)
	findings := UnusedPrivateFunctionRule{}.AnalyzeProject([]parser.Unit{unit}, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for exported function", findings)
	}
}

// TestUnusedPrivateFunctionIgnoresMethods confirms methods, functions with receivers, are out of scope.
//
// Method reachability needs interface and embedding analysis that parser-only inspection cannot do safely.
// Returns no value.
func TestUnusedPrivateFunctionIgnoresMethods(t *testing.T) {
	unit := parseOne(t, "pkg/foo/foo.go", `package foo

type T struct{}

func (T) helper() {}
`)
	findings := UnusedPrivateFunctionRule{}.AnalyzeProject([]parser.Unit{unit}, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for private method", findings)
	}
}

// TestUnusedPrivateFunctionIgnoresInitAndMain confirms reserved entrypoints are not flagged even when no caller references them syntactically.
// Returns no value.
func TestUnusedPrivateFunctionIgnoresInitAndMain(t *testing.T) {
	unit := parseOne(t, "cmd/sample/main.go", `package main

func init() {}

func main() {}
`)
	findings := UnusedPrivateFunctionRule{}.AnalyzeProject([]parser.Unit{unit}, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for init/main", findings)
	}
}

// TestUnusedPrivateFunctionSkipsReflectivePackages verifies the rule steps aside when a package imports reflect.
//
// Runtime dispatch by name would otherwise produce systemic false positives.
// Returns no value.
func TestUnusedPrivateFunctionSkipsReflectivePackages(t *testing.T) {
	unit := parseOne(t, "pkg/foo/foo.go", `package foo

import "reflect"

var _ = reflect.TypeOf

func dispatched() {}
`)
	findings := UnusedPrivateFunctionRule{}.AnalyzeProject([]parser.Unit{unit}, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none when package imports reflect", findings)
	}
}

// TestUnusedPrivateFunctionSeparatesExternalTestPackage proves the external _test package is treated as its own group.
//
// A private helper in a foo_test file does not satisfy a foo package's private declaration,
// because the two cannot reference each other across the visibility boundary.
// Returns no value.
func TestUnusedPrivateFunctionSeparatesExternalTestPackage(t *testing.T) {
	mainUnit := parseOne(t, "pkg/foo/foo.go", `package foo

func helper() {}
`)
	testUnit := parseOne(t, "pkg/foo/foo_test.go", `package foo_test

import "testing"

func TestPlaceholder(t *testing.T) {
	_ = t
}

func helper() {}
`)
	findings := UnusedPrivateFunctionRule{}.AnalyzeProject([]parser.Unit{mainUnit, testUnit}, Context{})
	// foo.helper is referenced nowhere in foo, and the external foo_test cannot satisfy it.
	// Both helpers are flagged independently because neither package has any other reference to its helper.
	if len(findings) != 2 {
		t.Fatalf("findings = %#v, want one finding per package", findings)
	}
}

// TestUnusedPrivateFunctionIsDefaultEnabled asserts the rule ships enabled, with parser capability and advisory severity.
//
// A failure means the rule's default enablement, parser capability or advisory severity has changed.
// Returns no value.
func TestUnusedPrivateFunctionIsDefaultEnabled(t *testing.T) {
	def := UnusedPrivateFunctionRule{}.Definition()
	if !def.DefaultEnabled {
		t.Error("dead-code.unused-private-function must be default-enabled")
	}
	if def.Capability != CapabilityParser {
		t.Errorf("capability = %q, want parser", def.Capability)
	}
	if def.Severity != finding.SeverityAdvisory {
		t.Errorf("severity = %q, want advisory", def.Severity)
	}
}
