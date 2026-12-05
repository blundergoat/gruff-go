// Package rule defines gruff-go's rule registry and analysers.
//
// This file covers Definition validation and Registry dispatch semantics.
// The tests keep catalogue errors actionable before a user starts a scan.
package rule

import (
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// TestDefinitionValidationRejectsBadIDs ensures Definition.Validate refuses malformed rule IDs.
// A failure means Validate accepted the malformed rule ID bad_id.
// Returns no value.
func TestDefinitionValidationRejectsBadIDs(t *testing.T) {
	definition := validDefinition("bad_id")
	if err := definition.Validate(); err == nil {
		t.Fatal("expected invalid id error")
	}
}

// TestDefinitionValidateDefaultsCapability confirms an empty Capability defaults to CapabilityParser.
// A failure means Validate rejected the blank Capability or left it blank instead of filling in the parser default.
// Returns no value.
func TestDefinitionValidateDefaultsCapability(t *testing.T) {
	definition := validDefinition("size.file-length")
	definition.Capability = ""

	if err := definition.Validate(); err != nil {
		t.Fatal(err)
	}
	if definition.Capability != CapabilityParser {
		t.Fatalf("capability = %q, want %q", definition.Capability, CapabilityParser)
	}
}

// TestDefinitionValidateRejectsInvalidCapability ensures unknown capability values are rejected.
// A failure means Validate accepted the made-up capability magic.
// Returns no value.
func TestDefinitionValidateRejectsInvalidCapability(t *testing.T) {
	definition := validDefinition("size.file-length")
	definition.Capability = Capability("magic")

	if err := definition.Validate(); err == nil {
		t.Fatal("expected invalid capability error")
	}
}

// TestDefinitionValidateRejectsIncompleteFalsePositiveShapes ensures catalogue
// guidance always tells users both what can misfire and how to mitigate it.
// Returns no value.
func TestDefinitionValidateRejectsIncompleteFalsePositiveShapes(t *testing.T) {
	testCases := []struct {
		name       string
		knownShape FalsePositiveShape
	}{
		{name: "missing shape", knownShape: FalsePositiveShape{Mitigation: "Rephrase the message."}},
		{name: "missing mitigation", knownShape: FalsePositiveShape{Shape: "A leading product token."}},
	}

	// Validate each incomplete catalogue entry independently for a precise startup error.
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			definition := validDefinition("test-quality.skipped-test")
			definition.FalsePositiveShapes = []FalsePositiveShape{testCase.knownShape}
			// An accepted blank would surface unusable guidance in list-rules output.
			if err := definition.Validate(); err == nil {
				t.Fatal("expected incomplete false-positive shape error")
			}
		})
	}
}

// TestRegistryRejectsDuplicateIDs verifies NewRegistry returns an error when two rules share an ID.
// Returns no value.
func TestRegistryRejectsDuplicateIDs(t *testing.T) {
	ruleA := fakeUnitRule{id: "size.file-length"}
	ruleB := fakeUnitRule{id: "size.file-length"}
	if _, err := NewRegistry([]UnitRule{ruleA, ruleB}, nil); err == nil {
		t.Fatal("expected duplicate rule error")
	}
}

// TestRegistrySortsAndDispatchesRuleShapes checks Registry sorts definitions and dispatches both unit and project rules.
// It also checks that every finding leaves Analyze with a non-empty Fingerprint.
// Returns no value.
func TestRegistrySortsAndDispatchesRuleShapes(t *testing.T) {
	unit := parser.Unit{File: source.File{Path: "b.go", Type: source.FileTypeGo}}
	unitRule := fakeUnitRule{id: "size.file-length"}
	projectRule := fakeProjectRule{id: "design.project-shape"}

	registry, err := NewRegistry([]UnitRule{unitRule}, []ProjectRule{projectRule})
	if err != nil {
		t.Fatal(err)
	}

	definitions := registry.Definitions()
	// Definitions sort by rule ID, so design.project-shape comes first even though the unit rule was passed first.
	if len(definitions) != 2 || definitions[0].ID != "design.project-shape" || definitions[1].ID != "size.file-length" {
		t.Fatalf("definitions = %#v, want sorted definitions", definitions)
	}

	findings := registry.Analyze([]parser.Unit{unit}, Context{})
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	if findings[0].Fingerprint == "" || findings[1].Fingerprint == "" {
		t.Fatalf("findings missing fingerprints: %#v", findings)
	}
}

// TestRegistryCachesDefinitionsForDispatch ensures Definition() is invoked only once per rule.
// A failure means NewRegistry did not call Definition exactly once, or Analyze called it again instead of reusing the cached copy.
// Returns no value.
func TestRegistryCachesDefinitionsForDispatch(t *testing.T) {
	calls := 0
	registry, err := NewRegistry([]UnitRule{countedUnitRule{id: "size.file-length", calls: &calls}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Definition calls after construction = %d, want 1", calls)
	}

	unit := parser.Unit{File: source.File{Path: "a.go", Type: source.FileTypeGo}}
	registry.Analyze([]parser.Unit{unit, unit}, Context{})
	if calls != 1 {
		t.Fatalf("Definition calls after dispatch = %d, want cached definition reuse", calls)
	}
}

// TestRegistryDoesNotDispatchDisabledRules confirms rules with DefaultEnabled=false are skipped during Analyze.
// A failure means Analyze, given a zero Context, still ran a rule that is off by default.
// Returns no value.
func TestRegistryDoesNotDispatchDisabledRules(t *testing.T) {
	calls := 0
	registry, err := NewRegistry([]UnitRule{disabledUnitRule{id: "size.parameter-count", calls: &calls}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	unit := parser.Unit{File: source.File{Path: "a.go", Type: source.FileTypeGo}}
	registry.Analyze([]parser.Unit{unit}, Context{})
	if calls != 0 {
		t.Fatalf("disabled rule dispatch calls = %d, want 0", calls)
	}
}

// TestDefaultsCapability asserts every built-in rule advertises CapabilityParser.
// Returns no value.
func TestDefaultsCapability(t *testing.T) {
	defaults := Defaults()
	definitions := defaults.Definitions()
	// An empty catalogue would pass the loop below without checking anything, so it fails here first.
	if len(definitions) == 0 {
		t.Fatal("expected built-in definitions")
	}
	for _, definition := range definitions {
		if definition.Capability != CapabilityParser {
			t.Fatalf("rule %s capability = %q, want %q", definition.ID, definition.Capability, CapabilityParser)
		}
	}
}

// TestDefaultsPrecisionGuidance ensures every medium- or low-confidence rule tells catalogue users how to spot and mitigate its known context limit.
//
// The totals 78 and 43 are pinned, so adding or removing a rule, or moving one across the high-confidence line, fails until they are updated.
// Returns no value.
func TestDefaultsPrecisionGuidance(t *testing.T) {
	defaults := Defaults()
	definitions := defaults.Definitions()
	if len(definitions) != 78 {
		t.Fatalf("definitions = %d, want 78", len(definitions))
	}

	precisionRuleCount := 0
	for _, definition := range definitions {
		if definition.Confidence != finding.ConfidenceMedium && definition.Confidence != finding.ConfidenceLow {
			continue
		}
		precisionRuleCount++
		if len(definition.FalsePositiveShapes) == 0 {
			t.Errorf("rule %s has no false-positive guidance", definition.ID)
			continue
		}
		for shapeIndex, knownShape := range definition.FalsePositiveShapes {
			if strings.TrimSpace(knownShape.Shape) == "" || strings.TrimSpace(knownShape.Mitigation) == "" {
				t.Errorf("rule %s has incomplete false-positive guidance at index %d", definition.ID, shapeIndex)
			}
		}
	}
	if precisionRuleCount != 43 {
		t.Fatalf("medium/low-confidence rules = %d, want 43", precisionRuleCount)
	}
}

// TestRegistryDefinitionsCapabilityInvariant verifies a freshly built Registry exposes parser-capability definitions.
// The stub leaves Capability blank, so a failure means NewRegistry stopped filling in the CapabilityParser default.
// Returns no value.
func TestRegistryDefinitionsCapabilityInvariant(t *testing.T) {
	registry, err := NewRegistry([]UnitRule{fakeUnitRule{id: "size.file-length"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	definitions := registry.Definitions()
	if len(definitions) != 1 {
		t.Fatalf("definitions = %d, want 1", len(definitions))
	}
	if definitions[0].Capability != CapabilityParser {
		t.Fatalf("definition capability = %q, want %q", definitions[0].Capability, CapabilityParser)
	}
}

// fakeUnitRule is a minimal UnitRule stub used to exercise registry plumbing.
type fakeUnitRule struct{ id string }

// Definition returns a valid Definition keyed by the stub's id.
func (r fakeUnitRule) Definition() Definition {
	return validDefinition(r.id)
}

// AnalyzeUnit returns a single canned unit-level finding for the given unit.
func (r fakeUnitRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	return []finding.Finding{{
		Message:  "unit finding",
		File:     unit.File.Path,
		Location: &finding.Location{Line: 1},
	}}
}

// fakeProjectRule is a minimal ProjectRule stub used to exercise registry plumbing.
type fakeProjectRule struct{ id string }

// Definition returns a valid Definition keyed by the stub's id.
func (r fakeProjectRule) Definition() Definition {
	return validDefinition(r.id)
}

// AnalyzeProject returns a single canned project-level finding for the given units.
// The finding takes its file from the first unit, so an empty units slice panics.
func (r fakeProjectRule) AnalyzeProject(units []parser.Unit, _ Context) []finding.Finding {
	return []finding.Finding{{
		Message: "project finding",
		File:    units[0].File.Path,
	}}
}

// countedUnitRule records each Definition invocation in calls so tests can assert caching.
type countedUnitRule struct {
	id    string
	calls *int
}

// Definition increments the call counter and returns a valid Definition for the stub id.
func (r countedUnitRule) Definition() Definition {
	(*r.calls)++
	return validDefinition(r.id)
}

// AnalyzeUnit returns a single canned unit-level finding for the given unit.
func (countedUnitRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	return []finding.Finding{{
		Message:  "unit finding",
		File:     unit.File.Path,
		Location: &finding.Location{Line: 1},
	}}
}

// disabledUnitRule advertises DefaultEnabled=false and records dispatch attempts in calls.
type disabledUnitRule struct {
	id    string
	calls *int
}

// Definition returns a Definition that opts the rule out of default execution.
func (r disabledUnitRule) Definition() Definition {
	definition := validDefinition(r.id)
	definition.DefaultEnabled = false
	return definition
}

// AnalyzeUnit increments the call counter so tests can assert the registry skipped this rule.
// It always returns nil, reporting no findings, because the test only checks how many times the registry called it.
func (r disabledUnitRule) AnalyzeUnit(parser.Unit, Context) []finding.Finding {
	(*r.calls)++
	return nil
}

// validDefinition builds a minimal Definition that passes Validate using the supplied id.
//
// Validate still rejects the result when id is not a well-formed rule ID, as TestDefinitionValidationRejectsBadIDs checks.
//
// It returns a Definition titled Test rule that holds id, the size pillar, warning severity, high confidence and DefaultEnabled true.
// Every other field is left at its zero value, including Capability, which Validate defaults to CapabilityParser.
func validDefinition(id string) Definition {
	return Definition{
		ID:             id,
		Title:          "Test rule",
		Pillar:         finding.PillarSize,
		Severity:       finding.SeverityWarning,
		Confidence:     finding.ConfidenceHigh,
		DefaultEnabled: true,
	}
}
