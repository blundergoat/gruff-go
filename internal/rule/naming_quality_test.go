// Package rule defines gruff-go's rule registry and analysers.
//
// This file exercises the naming.identifier-quality and empty-test rules against inline fixture sources.
// A failure here means users would see placeholder or empty-test findings on the wrong code, or miss them on the right code.
package rule

import (
	"slices"
	"testing"
)

// TestIdentifierQualityFlagsPlaceholders verifies short-variable declarations matching the default placeholder list are flagged.
// foo and tmp must fire while user must not; a failure means placeholder findings land on real names or miss throwaway ones.
// Returns no value.
func TestIdentifierQualityFlagsPlaceholders(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Run() {
	foo := compute()
	tmp := lookup()
	user := load()
	_ = foo
	_ = tmp
	_ = user
}

func compute() int { return 1 }
func lookup() int  { return 2 }
func load() int    { return 3 }
`)
	findings := IdentifierQualityRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2 (foo, tmp); got %#v", len(findings), findings)
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Symbol] = true
	}
	if !names["foo"] || !names["tmp"] {
		t.Errorf("expected foo + tmp flagged, got %#v", names)
	}
	if names["user"] {
		t.Errorf("user should not be flagged")
	}
}

// TestIdentifierQualityAcceptsNamesThatRepeatTheValue expects no finding where the value or its type says the same word, as in Kubernetes objects.
// What goes into a call does not say what comes out, so converting oldObj still leaves obj unexplained.
// Returns no value.
func TestIdentifierQualityAcceptsNamesThatRepeatTheValue(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Accepted(dir string, items []Item) {
	obj := decoder.Object()
	var tmp *TempStore
	temp := sensor.ReadTemperature()
	bar := progressbar.New(len(items))
	todo := todos[0]
	func() {
		obj := &unstructured.Object{}
		tmp := filepath.Join(dir, "tmp")
	}()
}

func Reported(oldObj Object, dir string) {
	obj := convert(oldObj)
	tmp := lookup(dir)
}
`)
	lines := []int{}
	for _, current := range (IdentifierQualityRule{}).AnalyzeUnit(unit, Context{}) {
		lines = append(lines, current.Location.Line)
	}
	if !slices.Equal(lines, []int{16, 17}) {
		t.Fatalf("lines = %v, want only the two in Reported, 16 and 17", lines)
	}
}

// TestIdentifierQualityAllowsRemovedDefaultPlaceholders confirms data, info, and qux are not default placeholders.
// A failure means data, info or qux draws an unwanted finding under the default placeholder list.
// Returns no value.
func TestIdentifierQualityAllowsRemovedDefaultPlaceholders(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Run() {
	data := compute()
	info := lookup()
	qux := load()
	_ = data
	_ = info
	_ = qux
}

func compute() int { return 1 }
func lookup() int  { return 2 }
func load() int    { return 3 }
`)
	findings := IdentifierQualityRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("data, info, and qux should no longer be default placeholders, got %#v", findings)
	}
}

// TestIdentifierQualityIgnoresTestFiles runs the rule on a file_test.go fixture and expects no findings.
// Its only local is data, which is not a default placeholder, so the test passes whether or not test files are skipped.
// Returns no value.
func TestIdentifierQualityIgnoresTestFiles(t *testing.T) {
	unit := parseOne(t, "pkg/file_test.go", `package pkg

	import (
		"testing"

		expect "github.com/onsi/gomega"
		assert "github.com/stretchr/testify/assert"
		require "github.com/stretchr/testify/require"
		check "gotest.tools/v3/assert"
		must "gotest.tools/v3/assert/cmp"
	)

func TestSomething(t *testing.T) {
	data := 1
	_ = data
}
`)
	findings := IdentifierQualityRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("test file should be ignored, got %#v", findings)
	}
}

// TestIdentifierQualityHonoursConfiguredPlaceholders verifies user-supplied placeholder lists replace the defaults.
// A failure means configured names are not flagged, or default names such as tmp still fire alongside them.
// Returns no value.
func TestIdentifierQualityHonoursConfiguredPlaceholders(t *testing.T) {
	unit := parseOne(t, "pkg/file.go", `package pkg

func Run() {
	data := compute()
	info := lookup()
	qux := load()
	tmp := 4
	_ = data
	_ = info
	_ = qux
	_ = tmp
}

func compute() int { return 1 }
func lookup() int  { return 2 }
func load() int    { return 3 }
`)
	// A configured list replaces the defaults, so tmp, a default placeholder, must stop firing.
	rule := IdentifierQualityRule{PlaceholderNames: []string{"data", "info", "qux"}}
	findings := rule.AnalyzeUnit(unit, Context{})
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Symbol] = true
	}
	if len(findings) != 3 || !names["data"] || !names["info"] || !names["qux"] {
		t.Fatalf("expected findings for configured data/info/qux placeholders; got %#v", findings)
	}
	if names["tmp"] {
		t.Fatalf("tmp should not be flagged when it is not configured; got %#v", findings)
	}
}

// TestIdentifierQualityIsDefaultEnabled asserts the rule ships enabled by default.
// A failure means a plain gruff-go analyse run would no longer report placeholder names.
// Returns no value.
func TestIdentifierQualityIsDefaultEnabled(t *testing.T) {
	if !(IdentifierQualityRule{}).Definition().DefaultEnabled {
		t.Error("naming.identifier-quality must be default-enabled")
	}
}

// TestEmptyTestRuleFlagsEmptyBody checks the empty-test rule emits a single finding for an empty test body.
// TestPopulated must stay silent; a failure means users see the finding on real tests or miss it on empty ones.
// Returns no value.
func TestEmptyTestRuleFlagsEmptyBody(t *testing.T) {
	unit := parseOne(t, "pkg/sample_test.go", `package pkg

import "testing"

func TestEmpty(t *testing.T) {
}

func TestPopulated(t *testing.T) {
	if 1+1 != 2 {
		t.Fatal("math broken")
	}
}
`)
	findings := EmptyTestRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 || findings[0].Symbol != "TestEmpty" {
		t.Fatalf("expected single finding for TestEmpty; got %#v", findings)
	}
}

// TestEmptyTestRuleIgnoresNonTestFiles expects no findings for a parameterless TestEmpty in sample.go.
// The fixture lacks a runnable test signature, so the assertion does not isolate the file-name guard.
// Returns no value.
func TestEmptyTestRuleIgnoresNonTestFiles(t *testing.T) {
	unit := parseOne(t, "pkg/sample.go", `package pkg

func TestEmpty() {
}
`)
	if got := (EmptyTestRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
		t.Fatalf("non-test file should be ignored, got %#v", got)
	}
}

// TestTestQualityRulesDefaultEnabled asserts the empty-test and identifier-quality rules both ship enabled by default.
// A failure names the rule ID that a plain gruff-go analyse run would silently skip.
// Returns no value.
func TestTestQualityRulesDefaultEnabled(t *testing.T) {
	for _, definition := range []Definition{
		EmptyTestRule{}.Definition(),
		IdentifierQualityRule{}.Definition(),
	} {
		if !definition.DefaultEnabled {
			t.Errorf("rule %q must be default-enabled", definition.ID)
		}
	}
}
