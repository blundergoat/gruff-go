// Package config tests cover the default-config renderer behind gruff-go init.
//
// A starter must load without overriding the registry, including when a new release changes defaults.
package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestRenderRoundTripsThroughParse checks both the clean starter and its example with the actual loader.
// Returns no value.
func TestRenderRoundTripsThroughParse(t *testing.T) {
	definitions := defaultDefinitions()
	rendered := Render(definitions, RenderOptions{})
	if !strings.Contains(string(rendered), "schemaVersion") {
		t.Fatalf("rendered config missing schemaVersion line:\n%s", rendered)
	}
	if !strings.Contains(string(rendered), "gruff-go analyse --generate-baseline gruff-baseline.json .") {
		t.Fatalf("rendered config missing fresh-start baseline hint:\n%s", rendered)
	}
	cfg, err := Parse(rendered, definitions)
	if err != nil {
		t.Fatalf("rendered config did not parse: %v\nbody:\n%s", err, rendered)
	}
	if len(cfg.Rules) != 0 {
		t.Fatalf("starter pinned %d rules", len(cfg.Rules))
	}
	example := strings.NewReplacer("# rules:", "rules:", "\n#   ", "\n  ").Replace(string(rendered))
	loaded, err := Parse([]byte(example), definitions)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.RuleOptions().Thresholds["size.file-length"]["maxLines"]; got != 800 {
		t.Fatalf("uncommented file length = %v", got)
	}
}

// TestRenderPreservesExistingScaffoldTuning verifies that paths.ignore and allowlists.acceptedAbbreviations survive a regenerate.
//
// This is the safeguard that makes gruff-go init --force merge project-wide tuning from RenderOptions.Existing rather than clobber it.
// Returns no value.
func TestRenderPreservesExistingScaffoldTuning(t *testing.T) {
	definitions := defaultDefinitions()
	existing := &Config{
		IgnorePaths:           []string{".claude/**", "internal/rule/sensitive_test.go"},
		AcceptedAbbreviations: []string{"ID", "HTTP"},
	}
	body := string(Render(definitions, RenderOptions{Existing: existing}))
	for _, want := range []string{".claude/**", "internal/rule/sensitive_test.go", "- ID", "- HTTP"} {
		if !strings.Contains(body, want) {
			t.Fatalf("rendered body missing preserved value %q:\n%s", want, body)
		}
	}
	// An empty ignore list here means Render dropped the user's paths.ignore, so init --force would wipe their tuning.
	if strings.Contains(body, "ignore: []") {
		t.Fatalf("paths.ignore should not be empty when preserved values were supplied:\n%s", body)
	}
}

// TestInitAcceptedAbbreviationsFamilySeed pins a fresh gruff-go init file to the ratified 16-word family abbreviation list.
// Preserving an existing config's list is left to TestRenderPreservesExistingScaffoldTuning.
// Returns no value.
func TestInitAcceptedAbbreviationsFamilySeed(t *testing.T) {
	definitions := defaultDefinitions()
	configBody := Render(definitions, RenderOptions{})
	parsed, err := Parse(configBody, definitions)
	if err != nil {
		t.Fatalf("fresh init config did not parse: %v", err)
	}
	want := []string{"age", "app", "db", "fs", "id", "io", "key", "log", "max", "min", "now", "raw", "rx", "tx", "ui", "url"}
	if got := parsed.AcceptedAbbreviations; !reflect.DeepEqual(got, want) {
		t.Fatalf("fresh init acceptedAbbreviations = %q, want family seed %q", got, want)
	}
}

// TestInitIgnoredPathsAgentSeed pins fresh gruff-go init output to the five cross-port agent-harness ignore globs without ignoring .github/.
// It also verifies that passing a non-nil Existing config with empty IgnorePaths preserves ignore: [] across init --force.
// Returns no value.
func TestInitIgnoredPathsAgentSeed(t *testing.T) {
	definitions := defaultDefinitions()
	configBody := Render(definitions, RenderOptions{})
	if strings.Contains(string(configBody), ".github/") {
		t.Fatalf("fresh init config must not ignore .github/ so workflow security rules run:\n%s", configBody)
	}
	parsed, err := Parse(configBody, definitions)
	if err != nil {
		t.Fatalf("fresh init config did not parse: %v", err)
	}
	want := []string{".agents/**", ".antigravitycli/**", ".claude/**", ".codex/**", ".goat-flow/**"}
	if got := parsed.IgnorePaths; !reflect.DeepEqual(got, want) {
		t.Fatalf("fresh init paths.ignore = %q, want agent seed %q", got, want)
	}

	clearedBody := string(Render(definitions, RenderOptions{Existing: &Config{}}))
	if !strings.Contains(clearedBody, "  ignore: []\n") {
		t.Fatalf("init --force with explicit empty paths.ignore must stay empty:\n%s", clearedBody)
	}
}

// TestRenderOmitsTheRemovedSecretPreviewsKey keeps the generator from writing a key the loader now refuses.
//
// Section 5 made category markers unconditional, so a generated file offering to configure them would produce a
// configuration that fails to load on the very port that wrote it.
// Returns no value.
func TestRenderOmitsTheRemovedSecretPreviewsKey(t *testing.T) {
	definitions := defaultDefinitions()
	body := string(Render(definitions, RenderOptions{}))
	if strings.Contains(body, "secretPreviews") {
		t.Fatalf("rendered config still offers the removed secretPreviews key:\n%s", body)
	}
	if strings.Contains(body, "unconditional") == false {
		t.Fatalf("rendered config does not explain that markers are unconditional:\n%s", body)
	}
	// A failure here means gruff-go init writes a file that the same binary then refuses to load.
	if _, err := Parse([]byte(body), definitions); err != nil {
		t.Fatalf("generated config does not load on the port that wrote it: %v", err)
	}
}

// TestRenderWritesBothSeverityKeys checks that non-default gates and display floors remain independent.
// Returns no value.
func TestRenderWritesBothSeverityKeys(t *testing.T) {
	cfg := Config{FailOn: CommandThresholds{"analyse": "error"}, MinimumSeverity: SeverityFloor{Value: "warning"}}
	body := string(Render(defaultDefinitions(), RenderOptions{Existing: &cfg}))
	if !strings.Contains(body, "  analyse: error") || !strings.Contains(body, "minimumSeverity: warning") {
		t.Fatalf("gate or floor lost:\n%s", body)
	}
}

// TestRenderPreservesPerRuleOverrides checks maxDepth 4, false enablement, requirePackageSummary true and non-nil minWordsBeyondSymbol.
// The fixture also sets a severity override without asserting it.
// Returns no value.
func TestRenderPreservesPerRuleOverrides(t *testing.T) {
	definitions := defaultDefinitions()
	customThreshold := 4.0
	acronymCaseEnabled := false
	existing := &Config{
		Rules: map[string]RuleConfig{
			"complexity.nesting-depth": {
				Severity:  "warning",
				Threshold: &customThreshold,
			},
			"docs.comment-rubric": {
				Options: map[string]any{
					"requirePackageSummary":   true,
					"requireFunctionComments": true,
					"minWordsBeyondSymbol":    3,
				},
			},
			"naming.acronym-case": {
				Enabled: &acronymCaseEnabled,
			},
		},
	}
	body := string(Render(definitions, RenderOptions{Existing: existing}))
	cfg, err := Parse([]byte(body), definitions)
	if err != nil {
		t.Fatalf("rendered body did not parse: %v\nbody:\n%s", err, body)
	}
	options := cfg.RuleOptions()
	if got := options.Thresholds["complexity.nesting-depth"]["maxDepth"]; got != 4 {
		t.Fatalf("complexity.nesting-depth maxDepth = %v, want 4 (preserved)", got)
	}
	if got := options.Enabled["naming.acronym-case"]; got {
		t.Fatalf("naming.acronym-case enabled = true, want false (preserved disable)")
	}
	rubricOptions := options.Options["docs.comment-rubric"]
	if rubricOptions["requirePackageSummary"] != true {
		t.Fatalf("docs.comment-rubric.requirePackageSummary = %v, want true (preserved)", rubricOptions["requirePackageSummary"])
	}
	if rubricOptions["minWordsBeyondSymbol"] == nil {
		t.Fatalf("docs.comment-rubric.minWordsBeyondSymbol missing from preserved options: %#v", rubricOptions)
	}
}

// TestRenderOmitsRedundantLimits keeps the one changed limit on a multi-threshold rule.
// Returns no value.
func TestRenderOmitsRedundantLimits(t *testing.T) {
	definitions := defaultDefinitions()
	cfg, err := Parse([]byte("schemaVersion: "+SchemaVersion+"\nrules:\n  naming.contextual-generic:\n    thresholds:\n      minBodyLines: 21\n      minFunctionLines: 50\n"), definitions)
	if err != nil {
		t.Fatal(err)
	}
	var removed []string
	body := Render(definitions, RenderOptions{Existing: &cfg, Removed: func(key string) { removed = append(removed, key) }})
	reloaded, err := Parse(body, definitions)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reloaded.Rules["naming.contextual-generic"].Thresholds, map[string]float64{"minBodyLines": 21}) || !reflect.DeepEqual(removed, []string{"rules.naming.contextual-generic.thresholds.minFunctionLines"}) {
		t.Fatalf("unexpected settings or removals: %s %v", body, removed)
	}
}

// TestRenderPreservesMapOptionsAndAliasKeyedOverrides ensures init --force keeps naming.misspelling.options.extra and legacy alias rule keys intact.
// Returns no value.
func TestRenderPreservesMapOptionsAndAliasKeyedOverrides(t *testing.T) {
	raw := []byte(`schemaVersion: gruff-go.config.v0.1
rules:
  documentation.package-comment:
    enabled: false
  size-file-length:
    threshold: 500
  naming.misspelling:
    enabled: true
    options:
      extra:
        teh: the
`)
	loaded, err := Parse(raw, defaultDefinitions())
	if err != nil {
		t.Fatalf("Parse original: %v", err)
	}
	rendered := Render(defaultDefinitions(), RenderOptions{Existing: &loaded})
	if strings.Contains(string(rendered), "map[") {
		t.Fatalf("rendered YAML leaked Go map formatting:\n%s", rendered)
	}
	reparsed, err := Parse(rendered, defaultDefinitions())
	if err != nil {
		t.Fatalf("Parse rendered: %v\n%s", err, rendered)
	}
	opts := reparsed.RuleOptions()
	if opts.Enabled["docs.package-comment"] {
		t.Fatalf("expected alias override documentation.package-comment enabled: false to survive Render")
	}
	if got := opts.Thresholds["size.file-length"]["maxLines"]; got != 500 {
		t.Fatalf("size.file-length maxLines = %v, want 500 from legacy size-file-length alias", got)
	}
	extra, ok := opts.Options["naming.misspelling"]["extra"].(map[string]any)
	if !ok || extra["teh"] != "the" {
		t.Fatalf("naming.misspelling.options.extra = %#v, want map with teh:the", opts.Options["naming.misspelling"]["extra"])
	}

	// An empty map option must render as an empty block mapping ("extra:\n"), not unsupported flow "extra: {}".
	emptyRaw := []byte("schemaVersion: gruff-go.config.v0.1\nrules:\n  naming.misspelling:\n    enabled: true\n    options:\n      extra:\n")
	emptyLoaded, err := Parse(emptyRaw, defaultDefinitions())
	if err != nil {
		t.Fatalf("Parse empty map original: %v", err)
	}
	emptyRendered := Render(defaultDefinitions(), RenderOptions{Existing: &emptyLoaded})
	if strings.Contains(string(emptyRendered), "extra: {}") {
		t.Fatalf("rendered empty map emitted unsupported flow syntax:\n%s", emptyRendered)
	}
	if _, err := Parse(emptyRendered, defaultDefinitions()); err != nil {
		t.Fatalf("Parse empty map rendered: %v\n%s", err, emptyRendered)
	}
}
