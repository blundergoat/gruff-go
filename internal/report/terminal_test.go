package report

import (
	"fmt"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// TestTerminalOrder checks every current pillar and the priority boundaries where severity alone would put a less urgent finding first.
// Returns no value.
func TestTerminalOrder(t *testing.T) {
	for _, definition := range defaultDefinitions() {
		if terminalGroup(definition.Pillar) == 0 {
			t.Errorf("unranked pillar: %s", definition.Pillar)
		}
	}
	rows := []finding.Finding{
		{Pillar: "test-quality", Severity: "warning", File: "b", RuleID: "later"},
		{Pillar: "size", Severity: "error", RuleID: "size"},
		{Pillar: "test-quality", Severity: "warning", File: "a", RuleID: "same", Message: "first"},
		{Pillar: "security", Severity: "warning", RuleID: "security"},
		{Pillar: "test-quality", Severity: "warning", File: "a", RuleID: "same", Message: "second"},
	}
	visible, _ := terminalFindings(rows)
	if visible[0].RuleID != "security" || visible[1].RuleID != "size" || visible[2].Message != "first" || visible[3].Message != "second" || visible[4].RuleID != "later" {
		t.Fatalf("wrong priority or tie order: %+v", visible)
	}
	if rows[0].RuleID != "later" {
		t.Fatal("terminal reordered machine findings")
	}
}

// TestTerminalLimit counts omissions independently of uncapped documentation findings.
// Returns no value.
func TestTerminalLimit(t *testing.T) {
	for _, total := range []int{0, 9, 10, 11} {
		t.Run(fmt.Sprint(total), func(t *testing.T) {
			const id = "docs.exported-symbol-comment"
			var rows []finding.Finding
			for range total {
				rows = append(rows, finding.Finding{Pillar: "documentation", RuleID: id}, finding.Finding{Pillar: "documentation", RuleID: "docs.missing-readme"})
			}
			shown, omitted := terminalFindings(rows)
			if len(shown) != total+min(total, 10) || omitted[id] != max(0, total-10) {
				t.Fatalf("shown=%d, omitted=%v", len(shown), omitted)
			}
		})
	}
}
