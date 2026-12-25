// Package rule tests parser-only cognitive complexity.
//
// This file feeds CognitiveComplexityRule one deeply nested function and checks that a user who sets a low limit sees one finding on it.
// A failure here means an analyse run would miss or misreport the complexity finding for nested if, for and switch code.
package rule

import "testing"

// TestCognitiveComplexityRule verifies thresholding and metadata for nested decisions.
//
// With MaxComplexity at 5, the nested if, for, switch and if inside Complex must give exactly one finding, on Complex.
// Returns no value.
func TestCognitiveComplexityRule(t *testing.T) {
	unit := parseOne(t, "complex.go", `// Package sample is a test package.
package sample

func Complex(a, b, c bool, values []int) {
	if a && b {
		for _, value := range values {
			if value > 0 || c {
				switch value {
				case 1:
					if c {
						println(value)
					}
				}
			}
		}
	}
}
`)
	findings := CognitiveComplexityRule{MaxComplexity: 5}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 || findings[0].Symbol != "Complex" {
		t.Fatalf("findings = %#v, want one finding on Complex", findings)
	}
	if findings[0].Metadata["threshold"] != 5 {
		t.Fatalf("metadata = %#v, want threshold=5", findings[0].Metadata)
	}
}

// TestCognitiveComplexityRuleCountsLabelledLoops verifies that a label on a loop changes nothing about its score.
//
// The same nested search is written with and without a label, and both must report the same complexity.
// Returns no value.
func TestCognitiveComplexityRuleCountsLabelledLoops(t *testing.T) {
	const head = `package sample

func search(rows [][]int, want int) (found int) {
	`
	const body = `for _, row := range rows {
		for _, cell := range row {
			if cell == want {
				found++
			}
		}
	}
	return found
}
`
	rule := CognitiveComplexityRule{MaxComplexity: 1}
	plain := rule.AnalyzeUnit(parseOne(t, "plain.go", head+body), Context{})
	labelled := rule.AnalyzeUnit(parseOne(t, "labelled.go", head+"rows:\n\t"+body), Context{})
	if len(plain) != 1 || len(labelled) != 1 {
		t.Fatalf("findings = %#v without a label and %#v with one, want one each", plain, labelled)
	}
	if got, want := labelled[0].Metadata["complexity"], plain[0].Metadata["complexity"]; got == nil || got != want {
		t.Fatalf("complexity = %v with a label, want %v as without one", got, want)
	}
}
