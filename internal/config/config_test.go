// Package config tests cover YAML parsing, rule validation, and discovery.
//
// They guard the strict schema, rule overrides, and legacy alias compatibility.
// A failure means a .gruff-go.yaml a user already has would load differently, or a broken one would stop being rejected with its error.
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/rule"
)

// defaultDefinitions returns rule definitions from the default registry for tests.
// The list is never empty; Parse, ParseFile and LoadAuto check each rule ID, threshold and option in a test config against it.
func defaultDefinitions() []rule.Definition {
	defaults := rule.Defaults()
	return defaults.Definitions()
}

// TestParseValidatesStrictConfig checks the strict schema accepts a typical config.
// t checks that size.file-length is enabled and size.function-length is not, maxLines stays 120, and acceptedAbbreviations sort as HTTP then ID.
// Returns no value.
func TestParseValidatesStrictConfig(t *testing.T) {
	cfg, err := Parse([]byte(`
schemaVersion: gruff-go.config.v0.1
select: [size.file-length]
ignorePaths:
  - fixtures/**
acceptedAbbreviations: [ID, HTTP]
rules:
  size.file-length:
    enabled: true
    thresholds:
      maxLines: 120
  size.function-length:
    enabled: false
`), defaultDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	options := cfg.RuleOptions()
	if !options.Enabled["size.file-length"] || options.Enabled["size.function-length"] {
		t.Fatalf("enabled map = %#v, want selected rule only", options.Enabled)
	}
	if options.Thresholds["size.file-length"]["maxLines"] != 120 {
		t.Fatalf("thresholds = %#v, want configured maxLines", options.Thresholds)
	}
	if options.AcceptedAbbreviations[0] != "HTTP" || options.AcceptedAbbreviations[1] != "ID" {
		t.Fatalf("accepted abbreviations = %#v, want sorted HTTP/ID", options.AcceptedAbbreviations)
	}
}

// TestParseYAMLGruffShape verifies the gruff-go YAML shape maps to rule options.
// t checks paths.ignore on cfg.IgnorePaths, selection and abbreviations in RuleOptions, and threshold: 100 mapped to maxComplexity.
// Returns no value.
func TestParseYAMLGruffShape(t *testing.T) {
	cfg, err := ParseFile(".gruff-go.yaml", []byte(`
schemaVersion: gruff-go.config.v0.1
paths:
  ignore:
    - 'fixtures/**'
allowlists:
  acceptedAbbreviations:
    - ID
selection:
  rules:
    - dead-code.empty-block
  excludeRules:
    - size.file-length
rules:
  complexity.cyclomatic:
    enabled: true
    threshold: 100
    severity: error
  size.function-length:
    enabled: false
`), defaultDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	options := cfg.RuleOptions()
	if !options.Enabled["dead-code.empty-block"] || options.Enabled["size.file-length"] || options.Enabled["size.function-length"] {
		t.Fatalf("enabled map = %#v, want selected dead-code rule and excluded size rules", options.Enabled)
	}
	if options.Thresholds["complexity.cyclomatic"]["maxComplexity"] != 100 {
		t.Fatalf("thresholds = %#v, want singular threshold mapped", options.Thresholds)
	}
	if options.Severities["complexity.cyclomatic"] != "error" {
		t.Fatalf("severities = %#v, want error stored verbatim", options.Severities)
	}
	if len(cfg.IgnorePaths) != 1 || cfg.IgnorePaths[0] != "fixtures/**" {
		t.Fatalf("ignore paths = %#v, want fixtures ignore", cfg.IgnorePaths)
	}
	if len(options.AcceptedAbbreviations) != 1 || options.AcceptedAbbreviations[0] != "ID" {
		t.Fatalf("accepted abbreviations = %#v, want normalized ID", options.AcceptedAbbreviations)
	}
}

// TestParseMergesLegacyAndGruffShapeLists verifies gruff-family aliases extend rather than replace legacy top-level list fields.
// t checks that nested paths, allowlists and selection blocks extend select, excludeRules, ignorePaths and acceptedAbbreviations.
// Returns no value.
func TestParseMergesLegacyAndGruffShapeLists(t *testing.T) {
	cfg, err := ParseFile(".gruff-go.yaml", []byte(`
schemaVersion: gruff-go.config.v0.1
select: [size.file-length]
excludeRules: [complexity.cyclomatic]
ignorePaths: ['legacy/**']
acceptedAbbreviations: [HTTP]
paths:
  ignore:
    - 'nested/**'
allowlists:
  acceptedAbbreviations:
    - ID
selection:
  rules:
    - dead-code.empty-block
  excludeRules:
    - size.function-length
`), defaultDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(cfg.Select, ","), "dead-code.empty-block,size.file-length"; got != want {
		t.Fatalf("select = %q, want %q", got, want)
	}
	if got, want := strings.Join(cfg.ExcludeRules, ","), "complexity.cyclomatic,size.function-length"; got != want {
		t.Fatalf("exclude rules = %q, want %q", got, want)
	}
	if got, want := strings.Join(cfg.IgnorePaths, ","), "legacy/**,nested/**"; got != want {
		t.Fatalf("ignore paths = %q, want %q", got, want)
	}
	if got, want := strings.Join(cfg.AcceptedAbbreviations, ","), "HTTP,ID"; got != want {
		t.Fatalf("accepted abbreviations = %q, want %q", got, want)
	}
}

// TestResolvePathLoadsOnlyGruffGoYAML checks that auto-discovery loads .gruff-go.yaml from the scan root.
// t checks that LoadAuto finds .gruff-go.yaml in the root and keeps its path and enabled: true, so a user's config is not missed.
// Returns no value.
func TestResolvePathLoadsOnlyGruffGoYAML(t *testing.T) {
	root := t.TempDir()
	definitions := defaultDefinitions()
	writeConfig(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.file-length:\n    enabled: true\n")

	loaded, err := LoadAuto(root, "", false, definitions)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Path != filepath.ToSlash(filepath.Join(root, ".gruff-go.yaml")) {
		t.Fatalf("path = %q, want .gruff-go.yaml", loaded.Path)
	}
	// A nil Enabled here means the enabled: true written in .gruff-go.yaml never reached the loaded config.
	if loaded.Config.Rules["size.file-length"].Enabled == nil || !*loaded.Config.Rules["size.file-length"].Enabled {
		t.Fatalf("loaded config = %#v, want preferred .gruff-go.yaml", loaded.Config.Rules)
	}
}

// TestResolvePathIgnoresNonDefaultConfigFiles asserts non-default filenames are skipped.
// t checks that config.yaml is not discovered: Path stays empty and no rule overrides load, even though the file disables a rule.
// Returns no value.
func TestResolvePathIgnoresNonDefaultConfigFiles(t *testing.T) {
	root := t.TempDir()
	definitions := defaultDefinitions()
	writeConfig(t, root, "config.yaml", "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.file-length:\n    enabled: false\n")

	loaded, err := LoadAuto(root, "", false, definitions)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Path != "" {
		t.Fatalf("path = %q, want no auto-discovered config", loaded.Path)
	}
	if len(loaded.Config.Rules) != 0 {
		t.Fatalf("loaded config = %#v, want empty config", loaded.Config)
	}
}

// TestResolvePathSkipsDevices checks that discovery leaves a .gruff-go.yaml that links to a device alone, because reading one may never end.
// The null device stands in for an endless one, so a failing test still ends. A path the user names stays their choice.
// Returns no value.
func TestResolvePathSkipsDevices(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(root, ".gruff-go.yaml")); err != nil {
		t.Skip("this system does not allow links")
	}
	if path, found, err := ResolvePath(root, ""); err != nil || found {
		t.Fatalf("discovery = %q, %t, %v, want no config", path, found, err)
	}
	if _, found, err := ResolvePath(root, ".gruff-go.yaml"); err != nil || !found {
		t.Fatalf("explicit path: found = %t, error = %v, want it accepted", found, err)
	}
}

// TestParseFileRejectsUnsupportedConfigExtension checks rejection of .yml and .txt config paths.
// t checks that .yml and .txt paths fail with an unsupported config file extension error.
// Returns no value.
func TestParseFileRejectsUnsupportedConfigExtension(t *testing.T) {
	for _, path := range []string{"config.txt", "config.yml"} {
		t.Run(path, func(t *testing.T) {
			_, err := ParseFile(path, []byte(`rules: {}`), defaultDefinitions())
			if err == nil || !strings.Contains(err.Error(), "unsupported config file extension") {
				t.Fatalf("err = %v, want unsupported extension", err)
			}
		})
	}
}

// TestParseAcceptsExpansionRuleConfig covers expansion documentation and naming rule options.
// t parses one config for eight rules; a failure means a threshold, severity or option written for one of them is rejected or read back wrong.
// Returns no value.
func TestParseAcceptsExpansionRuleConfig(t *testing.T) {
	cfg, err := ParseFile(".gruff-go.yaml", []byte(`
schemaVersion: gruff-go.config.v0.1
rules:
  size.parameter-count:
    enabled: true
    threshold: 8
    severity: warning
  complexity.nesting-depth:
    enabled: true
    thresholds:
      maxDepth: 6
  docs.exported-symbol-comment:
    enabled: true
    severity: error
    options:
      ignoreInternalPackages: true
  docs.comment-rubric:
    enabled: true
    threshold: 2
    options:
      includePaths:
        - internal/analysis/report.go
      excludePaths:
        - internal/analysis/*_test.go
      requirePackageSummary: true
      requireFunctionComments: true
      requireNamedTypeComments: true
      requireConstComments: true
      requireVarComments: true
      ignoreTests: false
  naming.acronym-case:
    enabled: true
    options:
      acronyms:
        - UUID
      allow:
        - ThirdPartyHttpName
  naming.receiver-consistency:
    enabled: true
    options:
      allowMixed:
        - Registry
      inspectGroup: pointer
  naming.get-prefix:
    enabled: true
    options:
      excludePaths:
        - '**/*.pb.go'
      excludeNames:
        - GetProtoUser
  naming.contextual-generic:
    enabled: true
    thresholds:
      minBodyLines: 9
      minFunctionLines: 40
    options:
      genericNames:
        - record
      accumulatorNames:
        - buffer
      requireMultiple: false
	`), defaultDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	options := cfg.RuleOptions()
	assertExpansionRuleEnablement(t, options)
	assertExpansionRuleThresholds(t, options)
	assertExpansionRuleOptions(t, options)
}

// assertExpansionRuleEnablement checks the expansion rules are enabled in options.
// t fails the test, printing the enabled map, if any of the eight rules TestParseAcceptsExpansionRuleConfig turns on is not enabled.
// Returns no value.
func assertExpansionRuleEnablement(t *testing.T, options rule.Config) {
	t.Helper()
	if !options.Enabled["size.parameter-count"] || !options.Enabled["complexity.nesting-depth"] || !options.Enabled["docs.exported-symbol-comment"] || !options.Enabled["docs.comment-rubric"] || !options.Enabled["naming.acronym-case"] || !options.Enabled["naming.receiver-consistency"] || !options.Enabled["naming.get-prefix"] || !options.Enabled["naming.contextual-generic"] {
		t.Fatalf("enabled map = %#v, want expansion documentation and naming rules enabled", options.Enabled)
	}
}

// assertExpansionRuleThresholds checks numeric thresholds and verbatim severities for the expansion rules, such as maxDepth=6 and minBodyLines=9.
//
// The options argument is the rule.Config that TestParseAcceptsExpansionRuleConfig parsed; t stops the test at the first value that differs.
// It also checks the ignoreInternalPackages option, maxParameters=8, and docs.comment-rubric minPackageCommentLines=2.
// Returns no value.
func assertExpansionRuleThresholds(t *testing.T, options rule.Config) {
	t.Helper()
	if options.Thresholds["size.parameter-count"]["maxParameters"] != 8 {
		t.Fatalf("thresholds = %#v, want size.parameter-count maxParameters=8", options.Thresholds)
	}
	if options.Thresholds["complexity.nesting-depth"]["maxDepth"] != 6 {
		t.Fatalf("thresholds = %#v, want complexity.nesting-depth maxDepth=6", options.Thresholds)
	}
	if options.Severities["size.parameter-count"] != "warning" {
		t.Fatalf("severities = %#v, want warning stored verbatim for size.parameter-count", options.Severities)
	}
	if options.Severities["docs.exported-symbol-comment"] != "error" {
		t.Fatalf("severities = %#v, want error stored verbatim for docs.exported-symbol-comment", options.Severities)
	}
	if options.Options["docs.exported-symbol-comment"]["ignoreInternalPackages"] != true {
		t.Fatalf("options = %#v, want ignoreInternalPackages=true", options.Options)
	}
	if options.Thresholds["docs.comment-rubric"]["minPackageCommentLines"] != 2 {
		t.Fatalf("thresholds = %#v, want docs.comment-rubric minPackageCommentLines=2", options.Thresholds)
	}
	if options.Thresholds["naming.contextual-generic"]["minBodyLines"] != 9 {
		t.Fatalf("thresholds = %#v, want naming.contextual-generic minBodyLines=9", options.Thresholds)
	}
	if options.Thresholds["naming.contextual-generic"]["minFunctionLines"] != 40 {
		t.Fatalf("thresholds = %#v, want naming.contextual-generic minFunctionLines=40", options.Thresholds)
	}
}

// assertExpansionRuleOptions checks parsed option maps for expansion rules.
//
// The options argument is the rule.Config that TestParseAcceptsExpansionRuleConfig parsed; t stops the test at the first value that differs.
// An empty allow, excludeNames, genericNames or accumulatorNames list panics on its first-element index instead of failing the test.
// Returns no value.
func assertExpansionRuleOptions(t *testing.T, options rule.Config) {
	t.Helper()
	if options.Options["docs.comment-rubric"]["requireFunctionComments"] != true {
		t.Fatalf("options = %#v, want docs.comment-rubric requireFunctionComments=true", options.Options)
	}
	if options.Options["naming.acronym-case"]["allow"].([]any)[0] != "ThirdPartyHttpName" {
		t.Fatalf("options = %#v, want naming.acronym-case allow list", options.Options)
	}
	if options.Options["naming.receiver-consistency"]["inspectGroup"] != "pointer" {
		t.Fatalf("options = %#v, want naming.receiver-consistency inspectGroup=pointer", options.Options)
	}
	if options.Options["naming.get-prefix"]["excludeNames"].([]any)[0] != "GetProtoUser" {
		t.Fatalf("options = %#v, want naming.get-prefix excludeNames", options.Options)
	}
	if options.Options["naming.contextual-generic"]["genericNames"].([]any)[0] != "record" {
		t.Fatalf("options = %#v, want naming.contextual-generic genericNames", options.Options)
	}
	if options.Options["naming.contextual-generic"]["accumulatorNames"].([]any)[0] != "buffer" {
		t.Fatalf("options = %#v, want naming.contextual-generic accumulatorNames", options.Options)
	}
	if options.Options["naming.contextual-generic"]["requireMultiple"] != false {
		t.Fatalf("options = %#v, want naming.contextual-generic requireMultiple=false", options.Options)
	}
}

// TestParseAcceptsMultiThresholdRuleConfig verifies a rule with two thresholds parses and validates.
// t checks that naming.contextual-generic is enabled with minFunctionLines 40 and minBodyLines 12, so both of a user's thresholds apply.
// Returns no value.
func TestParseAcceptsMultiThresholdRuleConfig(t *testing.T) {
	cfg, err := ParseFile(".gruff-go.yaml", []byte(`
schemaVersion: gruff-go.config.v0.1
rules:
  naming.contextual-generic:
    enabled: true
    thresholds:
      minFunctionLines: 40
      minBodyLines: 12
`), defaultDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	options := cfg.RuleOptions()
	if !options.Enabled["naming.contextual-generic"] {
		t.Fatalf("enabled map = %#v, want naming.contextual-generic enabled", options.Enabled)
	}
	if options.Thresholds["naming.contextual-generic"]["minFunctionLines"] != 40 {
		t.Fatalf("thresholds = %#v, want naming.contextual-generic minFunctionLines=40", options.Thresholds)
	}
	if options.Thresholds["naming.contextual-generic"]["minBodyLines"] != 12 {
		t.Fatalf("thresholds = %#v, want naming.contextual-generic minBodyLines=12", options.Thresholds)
	}
}

// TestParseAcceptsLegacyRuleIDAliases covers hyphenated and renamed legacy rule IDs.
// t checks that old IDs such as size-file-length and documentation.package-comment reach their current rules, so older configs keep working.
// Returns no value.
func TestParseAcceptsLegacyRuleIDAliases(t *testing.T) {
	cfg, err := ParseFile(".gruff-go.yaml", []byte(`
schemaVersion: gruff-go.config.v0.1
selection:
  rules:
    - size-file-length
rules:
  documentation.package-comment:
    enabled: false
  documentation-exported-symbol-comment:
    enabled: true
`), defaultDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	options := cfg.RuleOptions()
	if !options.Enabled["size.file-length"] {
		t.Fatalf("enabled map = %#v, want legacy hyphen alias mapped to size.file-length", options.Enabled)
	}
	if options.Enabled["docs.package-comment"] {
		t.Fatalf("enabled map = %#v, want documentation package alias disabled", options.Enabled)
	}
	if !options.Enabled["docs.exported-symbol-comment"] {
		t.Fatalf("enabled map = %#v, want documentation exported alias enabled", options.Enabled)
	}
}

// writeConfig writes a config file under the test root for discovery tests.
// It writes contents to the file rel joined under root, mode 0o644, and fails the test when the write fails; parent directories are not created.
// Returns no value.
func writeConfig(t *testing.T, root, rel, contents string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestParseRejectsInvalidConfigAndPathPatterns table-tests rejection cases for invalid configurations.
//
// Cases cover repository-relative path boundaries, unknown rules and keys, and keys removed in 0.6.0; each error must contain want.
// t fails when an invalid config loads quietly or its error no longer contains the case's want text.
// Returns no value.
func TestParseRejectsInvalidConfigAndPathPatterns(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "unknown top-level key", yaml: `unknown: true`, want: "unknown field"},
		{name: "unknown selected rule", yaml: "schemaVersion: gruff-go.config.v0.1\nselect:\n  - missing-rule\n", want: "unknown selected rule"},
		{name: "unknown rule", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  missing-rule:\n    enabled: true\n", want: "unknown rule"},
		{name: "unknown threshold", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.file-length:\n    thresholds:\n      maxBytes: 1\n", want: "unknown threshold"},
		{name: "invalid threshold", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.file-length:\n    thresholds:\n      maxLines: 0\n", want: "must be positive"},
		{name: "combined threshold forms", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.file-length:\n    threshold: 100\n    thresholds:\n      maxLines: 120\n", want: "cannot combine threshold and thresholds"},
		{name: "invalid ignore", yaml: "schemaVersion: gruff-go.config.v0.1\nignorePaths:\n  - ../outside\n", want: "must stay inside"},
		{name: "Windows drive ignore", yaml: "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore:\n    - 'C:/outside/*.go'\n", want: "Windows drive qualifier"},
		{name: "backslash ignore", yaml: "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore:\n    - 'pkg\\*.go'\n", want: "slash separators"},
		{name: "mid-pattern recursive ignore", yaml: "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore:\n    - 'pkg/**/generated.go'\n", want: "one ** as a trailing recursive suffix"},
		{name: "multiple recursive ignore", yaml: "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore:\n    - 'pkg/**/**'\n", want: "one ** as a trailing recursive suffix"},
		{name: "invalid ignore path", yaml: "schemaVersion: gruff-go.config.v0.1\npaths:\n  ignore:\n    - 'D:/secrets/**'\n", want: "Windows drive qualifier"},
		{name: "blank abbreviation", yaml: "schemaVersion: gruff-go.config.v0.1\nacceptedAbbreviations:\n  - ''\n", want: "must not be blank"},
		{name: "unknown threshold on parameter-count", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.parameter-count:\n    thresholds:\n      maxArgs: 3\n", want: "unknown threshold"},
		{name: "invalid threshold on nesting-depth", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  complexity.nesting-depth:\n    thresholds:\n      maxDepth: 0\n", want: "must be positive"},
		{name: "unknown threshold on contextual generic", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  naming.contextual-generic:\n    thresholds:\n      maxFindings: 3\n", want: "unknown threshold"},
		{name: "unknown option on comment rubric", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  docs.comment-rubric:\n    options:\n      requireEmoji: true\n", want: "unknown option"},
		{name: "unknown threshold on comment rubric", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  docs.comment-rubric:\n    thresholds:\n      minCommentVibes: 3\n", want: "unknown threshold"},
		{name: "unknown option on acronym case", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  naming.acronym-case:\n    options:\n      canonicalOnly: true\n", want: "unknown option"},
		{name: "unknown option on receiver consistency", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  naming.receiver-consistency:\n    options:\n      allowValue: true\n", want: "unknown option"},
		{name: "unknown option on get prefix", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  naming.get-prefix:\n    options:\n      allowGenerated: true\n", want: "unknown option"},
		{name: "unknown option on contextual generic", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  naming.contextual-generic:\n    options:\n      allowShortLoops: true\n", want: "unknown option"},
		{name: "unknown threshold on contextual generic", yaml: "schemaVersion: gruff-go.config.v0.1\nrules:\n  naming.contextual-generic:\n    thresholds:\n      maxGenericNames: 2\n", want: "unknown threshold"},
		{name: "unknown failOn command", yaml: "schemaVersion: gruff-go.config.v0.1\nfailOn:\n  not-a-command: warning\n", want: `failOn has unknown command "not-a-command"`},
		{name: "legacy failOn value", yaml: "schemaVersion: gruff-go.config.v0.1\nfailOn:\n  analyse: medium\n", want: `failOn.analyse: unknown threshold "medium"`},
		{name: "rejected off-switch alias", yaml: "schemaVersion: gruff-go.config.v0.1\nfailOn:\n  report: never\n", want: `failOn.report: unknown threshold "never"`},
		{name: "pre-0.6.0 gate spelling", yaml: "schemaVersion: gruff-go.config.v0.1\nminimumSeverity:\n  analyse: error\n", want: "migrate-config --config '.gruff-go.yaml' --output 'gruff-go.migrated.yaml'"},
		{name: "list display floor", yaml: "schemaVersion: gruff-go.config.v0.1\nminimumSeverity: [warning]\n", want: "minimumSeverity takes one severity: advisory, warning, or error"},
		{name: "display floor outside the vocabulary", yaml: "schemaVersion: gruff-go.config.v0.1\nminimumSeverity: medium\n", want: `minimumSeverity "medium" is not a severity`},
		{name: "removed preview allowlist", yaml: "schemaVersion: gruff-go.config.v0.1\nallowlists:\n  secretPreviews: []\n", want: "Removed in 0.6.0: allowlists.secretPreviews."},
		{name: "removed preview allowlist legacy spelling", yaml: "schemaVersion: gruff-go.config.v0.1\nsensitiveData:\n  previewAllowlist: []\n", want: "Removed in 0.6.0: sensitiveData.previewAllowlist."},
		{name: "both removed preview keys", yaml: "schemaVersion: gruff-go.config.v0.1\nallowlists:\n  secretPreviews: []\nsensitiveData:\n  previewAllowlist: []\n", want: "allowlists.secretPreviews, sensitiveData.previewAllowlist"},
		{name: "zero deep scan lines", yaml: "schemaVersion: gruff-go.config.v0.1\ndeepScanBudget:\n  maxLines: 0\n", want: "deepScanBudget.maxLines must be a positive integer"},
		{name: "negative deep scan bytes", yaml: "schemaVersion: gruff-go.config.v0.1\ndeepScanBudget:\n  maxBytes: -1\n", want: "deepScanBudget.maxBytes must be a positive integer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml), defaultDefinitions())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

// TestParseAcceptsFailOnBlock confirms the four canonical command keys and the four canonical FailThreshold values round-trip through Parse.
//
// Parse must return no validation error, which locks the ADR-010 contract surface under the family's gate key.
// t fails if a failOn entry for analyse, summary, report or dashboard is rejected or reads back changed.
// Returns no value.
func TestParseAcceptsFailOnBlock(t *testing.T) {
	cfg, err := Parse([]byte(`
schemaVersion: gruff-go.config.v0.1
failOn:
  analyse: advisory
  summary: warning
  report: none
  dashboard: error
`), defaultDefinitions())
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	want := map[string]string{
		"analyse":   "advisory",
		"summary":   "warning",
		"report":    "none",
		"dashboard": "error",
	}
	for cmd, expected := range want {
		if got := cfg.FailOn[cmd]; got != expected {
			t.Errorf("FailOn[%q] = %q, want %q", cmd, got, expected)
		}
	}
}

// TestParseAcceptsNoneInFailOn confirms none is a valid failOn value, a regression guard for the off-switch sentinel.
// t checks that failOn.analyse: none reads back as none, the off switch that FailThreshold has and Severity does not.
// Returns no value.
func TestParseAcceptsNoneInFailOn(t *testing.T) {
	cfg, err := Parse([]byte(`
schemaVersion: gruff-go.config.v0.1
failOn:
  analyse: none
`), defaultDefinitions())
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if got := cfg.FailOn["analyse"]; got != "none" {
		t.Errorf("FailOn[analyse] = %q, want \"none\"", got)
	}
}

// TestParseReadsScalarKeysTheFamilyRatified covers the two shapes the family contract introduced.
//
// A bare failOn gates analyse, summary, report and dashboard, and a scalar minimumSeverity only decides what a report shows.
// t fails if any of those four commands misses the error gate or the display floor does not read back as warning.
// Returns no value.
func TestParseReadsScalarKeysTheFamilyRatified(t *testing.T) {
	cfg, err := Parse([]byte(`
schemaVersion: gruff-go.config.v0.1
failOn: error
minimumSeverity: warning
`), defaultDefinitions())
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	for _, command := range []string{"analyse", "summary", "report", "dashboard"} {
		if got := cfg.FailOn[command]; got != "error" {
			t.Errorf("FailOn[%q] = %q, want error from the bare form", command, got)
		}
	}
	floor, configured := cfg.MinimumSeverity.Severity()
	if !configured || floor != "warning" {
		t.Errorf("display floor = %q configured=%t, want warning", floor, configured)
	}
}

// TestYAMLQuotedKeysApostrophesInTokenHashAndDuplicateAlias covers YAML parser edge cases and canonical/alias collision rejection.
// Returns no value.
func TestYAMLQuotedKeysApostrophesInTokenHashAndDuplicateAlias(t *testing.T) {
	raw := []byte(`schemaVersion: gruff-go.config.v0.1
sensitiveExclusions:
  - "rule": sensitive-data.jwt-token
    path: fixtures/sample.go
    reason: Don't flag issue#42 in class of '26 # trailing comment
rules:
  "size.file-length":
    enabled: true
`)
	cfg, err := Parse(raw, defaultDefinitions())
	if err != nil {
		t.Fatalf("Parse error = %v", err)
	}
	if len(cfg.SensitiveExclusions) != 1 || cfg.SensitiveExclusions[0].Reason != "Don't flag issue#42 in class of '26" {
		t.Fatalf("reason = %#v, want \"Don't flag issue#42 in class of '26\"", cfg.SensitiveExclusions)
	}
	if _, ok := cfg.Rules["size.file-length"]; !ok {
		t.Fatalf("quoted rule key size.file-length was not unquoted: %#v", cfg.Rules)
	}

	dupAlias := []byte(`schemaVersion: gruff-go.config.v0.1
rules:
  size.file-length:
    enabled: true
  size-file-length:
    enabled: false
`)
	if _, err := Parse(dupAlias, defaultDefinitions()); err == nil || !strings.Contains(err.Error(), "duplicate rule config") {
		t.Fatalf("expected duplicate canonical+alias error, got %v", err)
	}
}
