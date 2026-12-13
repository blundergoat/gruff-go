// Package rule defines gruff-go's rule registry and analysers.
//
// This file exercises the docs.config-field-comment rule across path scoping and field shapes (exported, unexported, embedded, no exported fields).
// Users opt files in with includePaths in the rule's options; a failure here means analyse would flag or skip the wrong config struct fields.
package rule

import (
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// configFieldRuleScoped returns a ConfigFieldCommentRule pinned to the canonical includePaths used
// by the configured-paths fixture tests; tests that need different scopes build the rule inline.
func configFieldRuleScoped() ConfigFieldCommentRule {
	return ConfigFieldCommentRule{IncludePaths: []string{"internal/config/**"}}
}

// TestConfigFieldCommentRuleDocumentedFieldPasses confirms a field with a useful doc comment produces no finding under the rule.
// Returns no value.
func TestConfigFieldCommentRuleDocumentedFieldPasses(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type Config struct {
	// Name explains the configuration identifier used downstream.
	Name string
}
`)
	if findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for documented field", findings)
	}
}

// TestConfigFieldCommentRuleUndocumentedFieldFails confirms an undocumented exported field in scope
// produces a finding with symbol Type.Field and the expected metadata.
// Returns no value.
func TestConfigFieldCommentRuleUndocumentedFieldFails(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type Config struct {
	Name string
}
`)
	findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want one Name finding", findings)
	}
	if findings[0].Symbol != "Config.Name" {
		t.Fatalf("finding symbol = %q, want Config.Name", findings[0].Symbol)
	}
	if findings[0].Metadata["field"] != "Name" || findings[0].Metadata["type"] != "Config" {
		t.Fatalf("finding metadata = %#v, want field=Name type=Config", findings[0].Metadata)
	}
}

// TestConfigFieldCommentRuleInlineCommentPasses confirms a same-line trailing comment counts as field documentation.
//
// Go's AST attaches a trailing comment to field.Comment rather than field.Doc.
// Checking both keeps a field documented with a trailing comment from producing a false finding.
// Returns no value.
func TestConfigFieldCommentRuleInlineCommentPasses(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type Config struct {
	Port    int    // TCP port used by the server
	Address string // bind address for the listener
}
`)
	if findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for inline-commented fields", findings)
	}
}

// TestConfigFieldCommentRuleUnexportedFieldExempt confirms unexported fields are never flagged.
// Returns no value.
func TestConfigFieldCommentRuleUnexportedFieldExempt(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type Config struct {
	secret string
}
`)
	if findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for unexported field", findings)
	}
}

// TestConfigFieldCommentRuleEmbeddedFieldExempt confirms embedded fields (no Names) are exempt
// across the common embedding shapes (bare type, pointer, selector).
// Returns no value.
func TestConfigFieldCommentRuleEmbeddedFieldExempt(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type Base struct{}

type Config struct {
	Base
	*Inner
	external.Imported
}

type Inner struct{}
`)
	findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for embedded fields", findings)
	}
}

// TestConfigFieldCommentRuleIncludePathsGates confirms files outside the configured includePaths
// produce no findings even when they contain undocumented exported fields.
// Returns no value.
func TestConfigFieldCommentRuleIncludePathsGates(t *testing.T) {
	unit := parseOne(t, "internal/other/other.go", `package other

type External struct {
	Name string
}
`)
	if findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none outside includePaths", findings)
	}
}

// TestConfigFieldCommentRuleExcludePathsRemovesPath confirms a path listed in excludePaths is not enforced even when it sits inside includePaths.
// Returns no value.
func TestConfigFieldCommentRuleExcludePathsRemovesPath(t *testing.T) {
	unit := parseOne(t, "internal/config/legacy.go", `package config

type Legacy struct {
	Name string
}
`)
	rule := ConfigFieldCommentRule{
		IncludePaths: []string{"internal/config/**"},
		ExcludePaths: []string{"internal/config/legacy.go"},
	}
	if findings := rule.AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for excluded path", findings)
	}
}

// TestConfigFieldCommentRuleNoExportedFields confirms structs with only unexported fields produce no findings.
// Returns no value.
func TestConfigFieldCommentRuleNoExportedFields(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type private struct {
	hidden string
}

type Holder struct {
	internal int
}
`)
	if findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none when no exported fields exist", findings)
	}
}

// TestConfigFieldCommentRuleNameRestatementFails confirms a comment that just repeats the field
// name fails the same "normalises differently from the symbol" check as docs.comment-rubric.
// Returns no value.
func TestConfigFieldCommentRuleNameRestatementFails(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type Config struct {
	// Name
	Name string
}
`)
	findings := configFieldRuleScoped().AnalyzeUnit(unit, Context{})
	if len(findings) != 1 || findings[0].Symbol != "Config.Name" {
		t.Fatalf("findings = %#v, want one Config.Name finding (name restatement)", findings)
	}
}

// TestConfigFieldCommentRuleNoIncludePathsIsNoop confirms an unconfigured rule stays quiet.
// Projects must set includePaths to opt specific configuration-schema files into field enforcement.
// Returns no value.
func TestConfigFieldCommentRuleNoIncludePathsIsNoop(t *testing.T) {
	unit := parseOne(t, "anywhere.go", `package anywhere

type Open struct {
	Field string
}
`)
	rule := ConfigFieldCommentRule{}
	findings := rule.AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none when includePaths is unset", findings)
	}
}

// TestConfigFieldCommentRuleDefaultsConfigured verifies the rule registers default-enabled but stays
// quiet without includePaths, and that the strict-config path correctly threads includePaths.
// Returns no value.
func TestConfigFieldCommentRuleDefaultsConfigured(t *testing.T) {
	unit := parseOne(t, "internal/config/config.go", `package config

type Config struct {
	Name string
}
`)
	defaults := Defaults()
	// With includePaths unset, docs.config-field-comment must stay silent even for an undocumented field inside internal/config.
	if findings := defaults.Analyze([]parser.Unit{unit}, Context{}); containsRuleID(findings, "docs.config-field-comment") {
		t.Fatalf("default findings = %#v, want docs.config-field-comment quiet without includePaths", findings)
	}

	// Passing includePaths in the rule's options is the user's opt-in; with it set, the same undocumented Config.Name must be reported.
	registry, err := DefaultsConfigured(Config{
		Options: map[string]map[string]any{
			"docs.config-field-comment": {
				"includePaths": []any{"internal/config/**"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	findings := registry.Analyze([]parser.Unit{unit}, Context{})
	if !containsRuleID(findings, "docs.config-field-comment") {
		t.Fatalf("findings = %#v, want docs.config-field-comment when enabled with includePaths", findings)
	}
}
