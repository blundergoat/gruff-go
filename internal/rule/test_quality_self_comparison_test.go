// Package rule tests the parser's Testify operand and import resolution.
package rule

import "testing"

// TestSelfComparisonDetectsSameTypedBinding exercises the k6 readback and controls in the same test.
// t fails if an independent read, unknown equality contract or locally shadowed import produces a finding.
// Returns no value.
func TestSelfComparisonDetectsSameTypedBinding(t *testing.T) {
	unit := parseOne(t, "browser_test.go", `package browser
import (
	"testing"
	check "github.com/stretchr/testify/require"
	"github.com/stretchr/testify/assert"
)
func TestContent(t *testing.T) {
	content := "expected"
	want := content
	content = readPage()
	check.Equal(t, content, content)
	assert.Equal(t, want, content)
	var count = 1
	assert.Equalf(t, (count), count, "read count")
	check.Equal(t, readPage(), readPage())
	value := 0.0
	check.Equal(t, value, value)
	var item any = "text"
	check.Equal(t, item, item)
	{ check := localAssertion{}; check.Equal(t, content, content) }
	assert.Equal(t, marker, marker)
	var typed string = "content"
	assert.Equal(t, typed, typed)
}
const marker = 'x'
func helper() { value := 1; check.Equal(nil, value, value) }
`)
	findings := SelfComparisonRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 3 || findings[0].Location.Line != 11 || findings[1].Location.Line != 14 || findings[2].Location.Line != 21 || findings[0].Symbol != "TestContent" {
		t.Fatalf("self-comparisons = %#v, want only content, count and marker inside TestContent", findings)
	}
}
