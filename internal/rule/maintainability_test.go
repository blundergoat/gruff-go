// Package rule tests parser-only maintainability rules.
//
// Each test parses inline Go fixtures with parseOne and counts one rule's findings; a count failure prints those findings.
package rule

import (
	"slices"
	"testing"
)

// TestIgnoredErrorRule checks IgnoredErrorRule on a fixture that discards three errors with _ = and also discards a plain int value.
//
// It expects exactly two findings for direct ignored errors, with calls handled conservatively; any other count fails and prints the findings.
// Returns no value.
func TestIgnoredErrorRule(t *testing.T) {
	unit := parseOne(t, "maintain.go", `// Package sample is a test package.
package sample

import (
	"errors"
	"fmt"
)

func sample(file interface{ Close() error }) {
	err := errors.New("failed")
	_ = err
	_ = fmt.Errorf("wrapped: %w", err)
	_ = file.Close()
	value := 1
	_ = value
}
`)
	findings := IgnoredErrorRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 2 {
		t.Fatalf("findings = %#v, want two direct ignored errors", findings)
	}
}

// TestIgnoredErrorRuleAcceptsAReason checks that a discard explained on its own line or the line above is not reported.
//
// The remediation asks for a reason, so repeating the finding once one is there helps nobody. A bare marker, a distant comment or a TODO is not a reason.
// Returns no value.
func TestIgnoredErrorRuleAcceptsAReason(t *testing.T) {
	unit := parseOne(t, "fuzz_test.go", `package sample

func sample(err error) {
	// The parser may reject the input; only panics matter here.
	_ = err
	_ = err // best effort during shutdown
	_ = err //nolint:errcheck
	_ = err // ignored

	// This comment explains the next block.

	_ = err
	// TODO: handle this error properly.
	_ = err
	// todo: handle this error properly.
	_ = err
	// --- cleanup ---
	_ = err
}
`)
	lines := []int{}
	for _, current := range (IgnoredErrorRule{}).AnalyzeUnit(unit, Context{}) {
		lines = append(lines, current.Location.Line)
	}
	if !slices.Equal(lines, []int{7, 8, 12, 14, 16, 18}) {
		t.Fatalf("finding lines = %v, want only the unexplained discards on lines 7, 8, 12, 14, 16 and 18", lines)
	}
}

// TestIgnoredErrorRuleReadsRealLinesInGeneratedParsers confirms a //line directive, as goyacc writes, never lends a discard another statement's comment.
// Returns no value.
func TestIgnoredErrorRuleReadsRealLinesInGeneratedParsers(t *testing.T) {
	unit := parseOne(t, "parser.go", `package sample

func sample(err error) {
//line parser.y:5
	// Explains the call below, not the discard.
	report()
//line parser.y:6
	_ = err
//line parser.y:20
	// The parser may reject the input; only panics matter here.
	_ = err
}
`)
	if findings := (IgnoredErrorRule{}).AnalyzeUnit(unit, Context{}); len(findings) != 1 || findings[0].Location.Line != 6 {
		t.Fatalf("findings = %#v, want only the unexplained discard on parser.y line 6", findings)
	}
}

// TestContextTODOProductionRule expects one finding from a production fixture with TODO and Background, and none from a test file or test helper.
// A count failure prints the production or test-file findings that were reported.
// Returns no value.
func TestContextTODOProductionRule(t *testing.T) {
	production := parseOne(t, "service.go", `// Package sample is a test package.
package sample

import "context"

func sample() {
	_ = context.TODO()
	_ = context.Background()
}
`)
	if findings := (ContextTODOProductionRule{}).AnalyzeUnit(production, Context{}); len(findings) != 1 {
		t.Fatalf("production findings = %#v, want one context.TODO finding", findings)
	}

	testFile := parseOne(t, "service_test.go", `package sample

import "context"

func sample() {
	_ = context.TODO()
}
`)
	if findings := (ContextTODOProductionRule{}).AnalyzeUnit(testFile, Context{}); len(findings) != 0 {
		t.Fatalf("test findings = %#v, want none", findings)
	}

	// Shared test helpers live outside _test.go files so other packages can import them, as Vault's helper/testhelpers does.
	testHelper := parseOne(t, "helper/testhelpers/cluster.go", `package testhelpers

import (
	"context"
	"testing"
)

func Start(t *testing.T) {
	_ = context.TODO()
}
`)
	if findings := (ContextTODOProductionRule{}).AnalyzeUnit(testHelper, Context{}); len(findings) != 0 {
		t.Fatalf("test helper findings = %#v, want none", findings)
	}
}
