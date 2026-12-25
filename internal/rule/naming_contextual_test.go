// Package rule defines gruff-go's rule registry and analysers.
//
// This file tests naming.contextual-generic, which flags a generic range name such as item once its loop body passes the body-line gate.
// Accumulators such as out and result need the function-line gate and, by default, at least two of them in one function.
//
// The gates count code lines only; test files stay quiet, and generated files are checked only when the run includes ignored files.
package rule

import (
	"maps"
	"reflect"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// TestContextualGenericIgnoresShortGenericRange confirms generic range names are tolerated in short loops.
// Returns no value.
func TestContextualGenericIgnoresShortGenericRange(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Render(users []string) {
	for _, item := range users {
		println(item)
	}
}
`)
	findings := (ContextualGenericRule{MinBodyLines: 3}).AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("short loop should pass, got %#v", findings)
	}
}

// TestContextualGenericFlagsLongGenericRange checks that a six-line loop body over a five-line gate flags item.
// The finding's range metadata must name users, the collection the loop variable could be named after.
// Returns no value.
func TestContextualGenericFlagsLongGenericRange(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Render(users []string) {
	for _, item := range users {
		println(item)
		println(item)
		println(item)
		println(item)
		println(item)
		println(item)
	}
}
`)
	findings := (ContextualGenericRule{MinBodyLines: 5}).AnalyzeUnit(unit, Context{})
	if len(findings) != 1 || findings[0].Symbol != "item" {
		t.Fatalf("findings = %#v, want one item finding", findings)
	}
	if findings[0].Metadata["range"] != "users" {
		t.Fatalf("metadata = %#v, want range users", findings[0].Metadata)
	}
}

// TestContextualGenericHonoursConfiguredGenericNames checks that record is flagged when configured and unflagged with the default names.
// Returns no value.
func TestContextualGenericHonoursConfiguredGenericNames(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Render(records []string) {
	for _, record := range records {
		println(record)
		println(record)
	}
}
`)
	defaultFindings := (ContextualGenericRule{MinBodyLines: 1}).AnalyzeUnit(unit, Context{})
	if len(defaultFindings) != 0 {
		t.Fatalf("record is not a default generic name, got %#v", defaultFindings)
	}
	configured := (ContextualGenericRule{
		GenericNames: []string{"record"},
		MinBodyLines: 1,
	}).AnalyzeUnit(unit, Context{})
	if len(configured) != 1 || configured[0].Symbol != "record" {
		t.Fatalf("configured findings = %#v, want record", configured)
	}
}

// TestContextualGenericFlagsAccumulatorsOnlyWhenGatesPass checks that out and result are the only reported symbols with MinFunctionLines set to 3.
// With RequireMultiple false, it checks for three findings.
// Returns no value.
func TestContextualGenericFlagsAccumulatorsOnlyWhenGatesPass(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Build(users []string) []string {
	out := []string{}
	result := []string{}
	for _, user := range users {
		out = append(out, user)
		result = append(result, user)
	}
	return append(out, result...)
}

func Single(users []string) []string {
	out := []string{}
	for _, user := range users {
		out = append(out, user)
	}
	return out
}
`)
	findings := (ContextualGenericRule{
		MinFunctionLines: 3,
	}).AnalyzeUnit(unit, Context{})
	got := findingSymbols(findings)
	if len(got) != 2 || !got["out"] || !got["result"] {
		t.Fatalf("findings = %#v, want out and result from Build only", findings)
	}

	allowSingle := false
	singleFindings := (ContextualGenericRule{
		MinFunctionLines: 3,
		RequireMultiple:  &allowSingle,
	}).AnalyzeUnit(unit, Context{})
	if len(singleFindings) != 3 {
		t.Fatalf("single-allowed findings = %#v, want three accumulator findings", singleFindings)
	}
}

// TestContextualGenericIgnoresSingleAnswers checks that a result or out which only holds one call's answer is not called an accumulator.
//
// Gin's route tree and Vault's MFA login have these shapes. A variable of the same name that is built up in the same function still reports.
// Returns no value.
func TestContextualGenericIgnoresSingleAnswers(t *testing.T) {
	allowSingle := false
	rule := ContextualGenericRule{MinFunctionLines: 3, RequireMultiple: &allowSingle}
	quiet := parseOne(t, "pkg/file.go", `package pkg

func find(node *Node) string {
	if out := node.child(); out != nil {
		return out.path
	}
	result, err := node.lookup()
	if err != nil {
		return ""
	}
	return result.path
}
`)
	if findings := rule.AnalyzeUnit(quiet, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for one-shot answers", findings)
	}
	built := parseOne(t, "pkg/file.go", `package pkg

func collect(node *Node) *Result {
	if out := node.child(); out != nil {
		return nil
	}
	result := newResult()
	result.Path = node.path
	out := make([]string, 0)
	return result.with(out)
}

func clone(value reflect.Value) (any, any) {
	out := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
	result := reflect.New(value.Type()).Elem()
	result.Field(0).Set(value.Field(0))
	return out, result
}

func render(names []string) string {
	out := new(strings.Builder)
	result := &strings.Builder{}
	write(out, result, names)
	return out.String() + result.String()
}
`)
	findings := rule.AnalyzeUnit(built, Context{})
	if got := findingSymbols(findings); len(findings) != 6 || !got["result"] || !got["out"] {
		t.Fatalf("findings = %#v, want result and out from all three functions", findings)
	}
}

// TestContextualGenericNamesOnlyRealRangeSources checks that ranging over a literal does not quote an invented source name.
// Returns no value.
func TestContextualGenericNamesOnlyRealRangeSources(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Run() {
	for _, item := range []string{"a", "b"} {
		one(item)
		two(item)
		three(item)
		four(item)
		five(item)
		six(item)
	}
}
`)
	findings := ContextualGenericRule{MinBodyLines: 5}.AnalyzeUnit(unit, Context{})
	want := `range variable "item" is generic in a 6-line loop; rename it to describe what it holds`
	if len(findings) != 1 || findings[0].Message != want {
		t.Fatalf("findings = %#v, want message %q", findings, want)
	}
}

// TestContextualGenericCountsCodeLinesInLoopBody checks that the loop-body gate counts code lines only.
//
// Comments and blank lines in the body are free, and a body one code line over the gate still reports with bodyLines 6 in its metadata.
// The rule comes from FAMILY-CONTRACT section 12; search for "Code lines in every line count".
// Returns no value.
func TestContextualGenericCountsCodeLinesInLoopBody(t *testing.T) {
	padded := parseOne(t, "pkg/file.go", `package pkg

func Render(users []string) {
	for _, item := range users {
		// Each user prints on its own line.
		println(item)

		println(item)
		// The second pass repeats the first.
		println(item)

		println(item)
		/* The last call closes the group. */
		println(item)
	}
}
`)
	if got := (ContextualGenericRule{MinBodyLines: 5}).AnalyzeUnit(padded, Context{}); len(got) != 0 {
		t.Fatalf("five code lines with padding stay at the gate, got %#v", got)
	}

	over := parseOne(t, "pkg/file.go", `package pkg

func Render(users []string) {
	for _, item := range users {
		// Each user prints on its own line.
		println(item)

		println(item)
		println(item)
		println(item)
		println(item)
		println(item)
	}
}
`)
	findings := (ContextualGenericRule{MinBodyLines: 5}).AnalyzeUnit(over, Context{})
	if len(findings) != 1 || findings[0].Metadata["bodyLines"] != 6 {
		t.Fatalf("findings = %#v, want one finding on a six-code-line body", findings)
	}
}

// TestContextualGenericCountsCodeLinesInFunction checks the function gate counts code lines only: the doc comment,
// body comments and blank lines are free, and a function one code line over the gate still reports.
// Returns no value.
func TestContextualGenericCountsCodeLinesInFunction(t *testing.T) {
	padded := parseOne(t, "pkg/file.go", `package pkg

// Build returns every user twice, once per list.
func Build(users []string) []string {
	// The first list keeps the input order.
	out := []string{}

	// The second list repeats it.
	result := []string{}
	return append(out, result...)
}
`)
	if got := (ContextualGenericRule{MinFunctionLines: 5}).AnalyzeUnit(padded, Context{}); len(got) != 0 {
		t.Fatalf("five code lines with padding stay at the gate, got %#v", got)
	}

	over := parseOne(t, "pkg/file.go", `package pkg

// Build returns every user twice, once per list.
func Build(users []string) []string {
	// The first list keeps the input order.
	out := []string{}
	result := []string{}
	result = append(result, users...)
	return append(out, result...)
}
`)
	findings := (ContextualGenericRule{MinFunctionLines: 5}).AnalyzeUnit(over, Context{})
	got := findingSymbols(findings)
	if len(got) != 2 || !got["out"] || !got["result"] || findings[0].Metadata["functionLines"] != 6 {
		t.Fatalf("findings = %#v, want out and result on a six-code-line function", findings)
	}
}

// TestContextualGenericSkipsTestAndGeneratedFiles ensures the rule ignores test and machine-generated files.
// A generated file is still analysed when the run includes ignored files, so it must then report its one finding.
// Returns no value.
func TestContextualGenericSkipsTestAndGeneratedFiles(t *testing.T) {
	testUnit := parseOne(t, "pkg/file_test.go", `package pkg

func TestRender() {
	for _, item := range []string{"a"} {
		println(item)
		println(item)
	}
}
`)
	if got := (ContextualGenericRule{MinBodyLines: 1}).AnalyzeUnit(testUnit, Context{}); len(got) != 0 {
		t.Fatalf("test file should pass, got %#v", got)
	}

	generatedUnit := parseOne(t, "pkg/generated.go", `// Generated by tool. DO NOT EDIT.
package pkg

func Render(users []string) {
	for _, item := range users {
		println(item)
		println(item)
	}
}
`)
	if got := (ContextualGenericRule{MinBodyLines: 1}).AnalyzeUnit(generatedUnit, Context{}); len(got) != 0 {
		t.Fatalf("generated file should pass, got %#v", got)
	}

	if got := (ContextualGenericRule{MinBodyLines: 1}).AnalyzeUnit(generatedUnit, Context{IncludeIgnored: true}); len(got) != 1 {
		t.Fatalf("include-ignored generated file should be analysed, got %#v", got)
	}
}

// TestContextualGenericIsDefaultEnabled asserts the rule ships on by default and runs at parser capability.
// Returns no value.
func TestContextualGenericIsDefaultEnabled(t *testing.T) {
	definition := ContextualGenericRule{}.Definition()
	if !definition.DefaultEnabled {
		t.Error("naming.contextual-generic must be default-enabled")
	}
	if definition.Capability != CapabilityParser {
		t.Error("naming.contextual-generic must be parser-capability")
	}
}

// TestFunctionLengthAndContextualNamingComputeCodeLinesOnce counts the code-line computations for a file both rules measure.
//
// With shared facts in the Context the two rules compute the lines once between them, and each still reports what it reports alone.
// Returns no value.
func TestFunctionLengthAndContextualNamingComputeCodeLinesOnce(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Render(users []string) {
	for _, item := range users {
		// Each user prints on its own line.
		println(item)

		println(item)
		println(item)
		println(item)
		println(item)
		println(item)
	}
}
`)
	length := FunctionLengthRule{MaxLines: 3}
	naming := ContextualGenericRule{MinBodyLines: 5}
	lengthAlone := length.AnalyzeUnit(unit, Context{})
	namingAlone := naming.AnalyzeUnit(unit, Context{})
	if len(lengthAlone) != 1 || len(namingAlone) != 1 {
		t.Fatalf("the fixture must trip both rules, got %d function-length and %d naming findings", len(lengthAlone), len(namingAlone))
	}

	// Each rule goes first once, so a rule that computed its own lines would leave the count at zero after its turn.
	for _, lengthFirst := range []bool{true, false} {
		computations := 0
		shared := Context{unitFacts: newUnitFacts(unit.Source, func(src string) map[int]bool {
			computations++
			return codeBearingLines(src)
		})}
		var lengthShared, namingShared []finding.Finding
		if lengthFirst {
			lengthShared = length.AnalyzeUnit(unit, shared)
		} else {
			namingShared = naming.AnalyzeUnit(unit, shared)
		}
		if computations != 1 {
			t.Fatalf("function-length first = %v: %d computations after the first rule, want 1", lengthFirst, computations)
		}
		if lengthFirst {
			namingShared = naming.AnalyzeUnit(unit, shared)
		} else {
			lengthShared = length.AnalyzeUnit(unit, shared)
		}
		if computations != 1 {
			t.Fatalf("function-length first = %v: %d computations after both rules, want 1", lengthFirst, computations)
		}
		if !reflect.DeepEqual(lengthShared, lengthAlone) {
			t.Errorf("function-length findings changed with shared lines: %#v, want %#v", lengthShared, lengthAlone)
		}
		if !reflect.DeepEqual(namingShared, namingAlone) {
			t.Errorf("naming findings changed with shared lines: %#v, want %#v", namingShared, namingAlone)
		}

		// Facts prepared for one file must never answer for another file's text.
		other := parser.Unit{Source: "package other\n\nvar total = 1\n"}
		if got, want := shared.sharedCodeBearingLines(other), codeBearingLines(other.Source); !maps.Equal(got, want) {
			t.Errorf("lines for another file's text = %v, want %v", got, want)
		}
		if computations != 1 {
			t.Errorf("asking about another file's text ran the shared computation again: %d", computations)
		}
	}
}
