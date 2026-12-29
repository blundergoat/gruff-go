// Package rule tests the core findings users receive from gruff-go.
//
// Fixtures cover the default rule catalogue plus size, complexity, documentation, sensitive-data and expansion-rule checks.
// It also defines parseOne, which turns a Go fixture string into the parsed unit most rule tests in the package start from.
// A failure here points to drift in the catalogue, a rule's calculation, finding metadata or a reported location.
package rule

import (
	"go/ast"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// TestDefaultsListRules verifies the default registry exposes the expected rule IDs, in order, with each rule's default on or off state.
// A failure means Defaults and the expected lists in builtin_rule_ids_test.go disagree on a rule's presence, order or default state.
// Returns no value.
func TestDefaultsListRules(t *testing.T) {
	defaults := Defaults()
	definitions := defaults.Definitions()
	got := make([]string, 0, len(definitions))
	enabled := map[string]bool{}
	for _, definition := range definitions {
		got = append(got, definition.ID)
		enabled[definition.ID] = definition.DefaultEnabled
	}
	want := defaultRuleIDs()
	if len(got) != len(want) {
		t.Fatalf("rules = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rules = %#v, want %#v", got, want)
		}
	}
	defaultDisabled := defaultDisabledRuleIDs()
	for _, id := range want {
		// A rule must be on by default exactly when defaultDisabledRuleIDs leaves it out, so equal values mean its default state drifted.
		if enabled[id] == defaultDisabled[id] {
			t.Fatalf("rule %s defaultEnabled = %v, want %v", id, enabled[id], !defaultDisabled[id])
		}
	}
}

// TestSizeRules covers the file-length and function-length rules on long and short units.
// Returns no value.
func TestSizeRules(t *testing.T) {
	unit := parser.Unit{
		File:      source.File{Path: "long.go", Type: source.FileTypeGo},
		LineCount: fileLengthThreshold + 1,
		Source:    strings.Repeat("line\n", fileLengthThreshold+1),
		Functions: []parser.Function{{
			Name:    "Long",
			Line:    1,
			EndLine: functionLengthThreshold + 2,
		}},
	}

	fileFindings := FileLengthRule{}.AnalyzeUnit(unit, Context{})
	if len(fileFindings) != 1 {
		t.Fatalf("file findings = %#v, want one", fileFindings)
	}
	functionFindings := FunctionLengthRule{}.AnalyzeUnit(unit, Context{})
	if len(functionFindings) != 1 || functionFindings[0].Symbol != "Long" {
		t.Fatalf("function findings = %#v, want Long finding", functionFindings)
	}

	shortUnit := parser.Unit{
		File:      source.File{Path: "short.go", Type: source.FileTypeGo},
		LineCount: 10,
		Functions: []parser.Function{{
			Name:    "Short",
			Line:    1,
			EndLine: 5,
		}},
	}
	if got := (FileLengthRule{}).AnalyzeUnit(shortUnit, Context{}); len(got) != 0 {
		t.Fatalf("short file findings = %#v, want none", got)
	}
	if got := (FunctionLengthRule{}).AnalyzeUnit(shortUnit, Context{}); len(got) != 0 {
		t.Fatalf("short function findings = %#v, want none", got)
	}
}

// TestCyclomaticComplexityRule confirms the rule fires for highly branching functions.
// Returns no value.
func TestCyclomaticComplexityRule(t *testing.T) {
	// Twenty-one if statements give risky a cyclomatic score of 22, enough to cross the rule's threshold.
	unit := parseOne(t, "complex.go", `// Package sample is a test package.
package sample

func risky(a bool) {
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
	if a {}
}`)

	findings := CyclomaticComplexityRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 || findings[0].Symbol != "risky" {
		t.Fatalf("findings = %#v, want risky complexity finding", findings)
	}
}

// TestCyclomaticComplexityCases exercises the cyclomatic helper across control-flow shapes.
// A failure means branch counting changed, so functions near the rule's threshold may gain or lose findings when the rule is enabled.
// Returns no value.
func TestCyclomaticComplexityCases(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
	}{
		{name: "straight-line", body: `x := 1
_ = x`, want: 1},
		{name: "nested branches", body: `if a {
	if b {}
}`, want: 3},
		{name: "switch counts once", body: `switch {
case a:
case b:
default:
}`, want: 2},
		{name: "type switch counts once", body: `var v any = a
switch v.(type) {
case int:
case string:
case bool:
}`, want: 2},
		{name: "select counts once", body: `ch := make(chan int)
select {
case <-ch:
case ch <- 1:
default:
}`, want: 2},
		{name: "loops", body: `for i := 0; i < 1; i++ {}
for range []int{} {}`, want: 3},
		{name: "early return", body: `if a {
	return
}
return`, want: 2},
		{name: "anonymous function skipped", body: `_ = func() {
	if a {}
}`, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "case.go", `// Package sample is a test package.
package sample

func sample(a bool, b bool) {
`+tt.body+`
}`)
			// Each fixture has no imports, so the first declaration is always func sample.
			fn := unit.AST.Decls[0].(*ast.FuncDecl)
			if got := cyclomaticComplexity(fn); got != tt.want {
				t.Fatalf("complexity = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestPackageCommentRule verifies the rule fires only on packages without a package comment.
// Returns no value.
func TestPackageCommentRule(t *testing.T) {
	withComment := parseOne(t, "with/comment.go", `// Package withcomment explains itself.
package withcomment
`)
	withoutComment := parseOne(t, "without/comment.go", `package withoutcomment
`)

	findings := PackageCommentRule{}.AnalyzeProject([]parser.Unit{withComment, withoutComment}, Context{})
	if len(findings) != 1 || findings[0].File != "without/comment.go" {
		t.Fatalf("findings = %#v, want missing package comment finding", findings)
	}
}

// TestPackageCommentRuleRequiresProductionDocumentation checks which production-file comments clear the missing package comment finding.
//
// A bare copyright or SPDX header, or package docs only in the _test.go file, still leaves the finding.
// Ordinary prose above the package clause clears it, as do package docs placed after a header.
// Returns no value.
func TestPackageCommentRuleRequiresProductionDocumentation(t *testing.T) {
	cases := []struct {
		name        string
		production  string
		test        string
		wantFinding bool
	}{
		{name: "Copyright header", production: "// Copyright 2026 The authors.\n", wantFinding: true},
		{name: "Apache license header", production: "// Licensed under the Apache License, Version 2.0.\n", wantFinding: true},
		{name: "lint directive alone", production: "//nolint:revive\n", wantFinding: true},
		{name: "lint directive without rule list", production: "//nolint:\n", wantFinding: true},
		{name: "bare lint directive", production: "//nolint\n", wantFinding: true},
		{name: "prose with directive", production: "// Package pkg provides examples.\n//nolint:revive\n"},
		{name: "SPDX header", production: "// Licensed under MIT.\n// SPDX-License-Identifier: MIT\n", wantFinding: true},
		{name: "SPDX block header", production: "/*\n * Licence information.\n * SPDX-License-Identifier: MIT\n */\n", wantFinding: true},
		{name: "test only", test: "// Package pkg provides examples.\n", wantFinding: true},
		{name: "ordinary prose after license", production: "// Licensed under MIT.\n//\n// Shared command helpers.\n"},
		{name: "ordinary prose after copyright", production: "/* Copyright 2026 The authors.\n *\n * Shared command helpers.\n */\n"},
		{name: "license continuation", production: "// Copyright 2026 The authors.\n//\n// Permission is hereby granted, free of charge, to any person obtaining a copy.\n", wantFinding: true},
		{name: "ordinary production comment", production: "// Shared command helpers.\n"},
		{name: "header above separate docs", production: "// Copyright 2026 The authors.\n\n// Package pkg provides command helpers.\n"},
		{name: "header joined to package docs", production: "// Copyright 2026 The authors.\n//\n// Package pkg provides command helpers.\n"},
		{name: "block header joined to docs", production: "/* Copyright 2026 The authors.\n *\n * Package pkg provides command helpers.\n */\n"},
		{name: "header joined to docs with a signed value", production: "// Copyright 2026 The authors.\n//\n// Package pkg handles values such as +Inf.\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prod := parseOne(t, "pkg/prod.go", tc.production+"package pkg\n")
			test := parseOne(t, "pkg/prod_test.go", tc.test+"package pkg\n")
			findings := PackageCommentRule{}.AnalyzeProject([]parser.Unit{prod, test}, Context{})
			if tc.wantFinding {
				if len(findings) != 1 || findings[0].File != prod.File.Path {
					t.Fatalf("findings = %#v, want one on %s", findings, prod.File.Path)
				}
			} else if len(findings) != 0 {
				t.Fatalf("findings = %#v, want none", findings)
			}
		})
	}
}

// TestPackageCommentRuleSkipsExternalTestPackages confirms an external xxx_test package without its own summary is not reported.
// The sibling production package without one still produces exactly one finding, on pkg/prod.go.
// Returns no value.
func TestPackageCommentRuleSkipsExternalTestPackages(t *testing.T) {
	production := parseOne(t, "pkg/prod.go", `package pkg
`)
	externalTest := parseOne(t, "pkg/prod_test.go", `package pkg_test
`)

	findings := PackageCommentRule{}.AnalyzeProject([]parser.Unit{production, externalTest}, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want one production package finding", findings)
	}
	if findings[0].File != "pkg/prod.go" || findings[0].Message != "package pkg has no package comment" {
		t.Fatalf("finding = %#v, want production package comment finding", findings[0])
	}
}

// TestPackageCommentRuleReadsTestOnlyPackageDocs accepts a test-file package comment when the package has no production file.
// The same package without any comment is still reported, on its test file.
// Returns no value.
func TestPackageCommentRuleReadsTestOnlyPackageDocs(t *testing.T) {
	documented := parseOne(t, "pkg/flow_test.go", "// Package pkg holds end-to-end flow tests.\npackage pkg\n")
	if findings := (PackageCommentRule{}).AnalyzeProject([]parser.Unit{documented}, Context{}); len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for a documented test-only package", findings)
	}
	undocumented := parseOne(t, "pkg/flow_test.go", "package pkg\n")
	findings := PackageCommentRule{}.AnalyzeProject([]parser.Unit{undocumented}, Context{})
	if len(findings) != 1 || findings[0].File != "pkg/flow_test.go" {
		t.Fatalf("findings = %#v, want one on pkg/flow_test.go", findings)
	}
}

// syntheticSecretValue is the fake 32-character credential body the keyword-rule tables assign.
// It is joined from two halves so gruff-go's own secret checks never read one 32-character literal in this file as a possible secret.
const syntheticSecretValue = "abcdefghijklmnop" + "qrstuvwxyz123456"

// TestSensitiveDataRule verifies the rule flags common secret-like assignment lines.
//
// Each line in config.env must give exactly one finding, and its preview metadata must not compare equal to the empty string.
// Missing preview metadata is not rejected by this assertion.
// Returns no value.
func TestSensitiveDataRule(t *testing.T) {
	tests := []struct {
		name string
		line string
	}{
		{name: "api key env", line: "api_key = \"12345678901234567890\""},
		{name: "api key short declaration", line: "apiKey := \"12345678901234567890\""},
		{name: "auth token", line: "auth_token = \"" + syntheticSecretValue + "\""},
		{name: "access token", line: "access-token = \"" + syntheticSecretValue + "\""},
		{name: "refresh token camel", line: "refreshToken = \"" + syntheticSecretValue + "\""},
		{name: "client secret", line: "client_secret: \"" + syntheticSecretValue + "\""},
		{name: "bearer value", line: "bearer = \"" + syntheticSecretValue + "\""},
		{name: "authorization bearer value", line: "authorization = \"Bearer " + syntheticSecretValue + "\""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parser.Unit{
				File:   source.File{Path: "config.env", Type: source.FileTypeText},
				Source: tt.line + "\n",
			}
			findings := SensitiveDataRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != 1 {
				t.Fatalf("findings = %#v, want one secret finding", findings)
			}
			if findings[0].Metadata["preview"] == "" {
				t.Fatalf("finding preview missing: %#v", findings[0])
			}
		})
	}
}

// TestSensitiveDataRuleIgnoresInnocuousKeyShapedConfig checks that config lines whose keys only look secret-like produce no finding.
// A failure means users would see a false-positive secret finding on an ordinary setting such as token_ttl or a short bearer value.
// Returns no value.
func TestSensitiveDataRuleIgnoresInnocuousKeyShapedConfig(t *testing.T) {
	tests := []struct {
		name string
		line string
	}{
		{name: "plain non secret", line: "name = \"not-secret\""},
		{name: "token refresh bool", line: "enabled_token_refresh = true"},
		{name: "token refresh long value", line: "enabled_token_refresh = \"" + syntheticSecretValue + "\""},
		{name: "token ttl", line: "token_ttl = 3600"},
		{name: "access token enabled", line: "access_token_enabled = \"" + syntheticSecretValue + "\""},
		{name: "bearer mode", line: "bearer_mode = \"" + syntheticSecretValue + "\""},
		{name: "short bearer authorization", line: "authorization = \"Bearer short\""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parser.Unit{
				File:   source.File{Path: "config.env", Type: source.FileTypeText},
				Source: tt.line + "\n",
			}
			if got := (SensitiveDataRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
				t.Fatalf("findings = %#v, want none", got)
			}
		})
	}
}

// TestSensitiveDataRuleSkipsGoCommentOnlyLines expects no findings for its Go line-comment and block-comment fixtures.
// Returns no value.
func TestSensitiveDataRuleSkipsGoCommentOnlyLines(t *testing.T) {
	tokenValue := secretPatternFixtureValue()
	cases := map[string]string{
		"line comment":  "package pkg\n\n// auth_token = \"" + tokenValue + "\"\nfunc Run() {}\n",
		"block comment": "/*\nclient_secret: \"" + tokenValue + "\"\n*/\npackage pkg\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			unit := parseOne(t, "pkg/comment.go", src)
			if got := (SensitiveDataRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
				t.Fatalf("comment-only secret assignment should not flag, got %#v", got)
			}
		})
	}
}

// TestSensitiveDataRuleStillFlagsCodeBearingAssignments keeps the generic rule strict on real source and config assignments.
//
// The Go fixture contains two interpreted-string constants and a raw-string doc literal and must yield two findings.
// The YAML auth_token line must still flag once.
// Returns no value.
func TestSensitiveDataRuleStillFlagsCodeBearingAssignments(t *testing.T) {
	tokenValue := secretPatternFixtureValue()
	goUnit := parseOne(t, "pkg/secrets.go", "package pkg\n\n"+
		"const authToken = \""+tokenValue+"\"\n"+
		"const accessToken = \""+tokenValue+"\" // fixture comment\n"+
		"const docs = `auth_token = \""+tokenValue+"\"`\n")
	goFindings := SensitiveDataRule{}.AnalyzeUnit(goUnit, Context{})
	if len(goFindings) != 2 {
		t.Fatalf("the two interpreted-string assignments should flag and the raw string should not, got %#v", goFindings)
	}

	textUnit := parser.Unit{
		File:   source.File{Path: "config.yaml", Type: source.FileTypeText},
		Source: "auth_token: " + tokenValue + "\n",
	}
	if got := (SensitiveDataRule{}).AnalyzeUnit(textUnit, Context{}); len(got) != 1 {
		t.Fatalf("text/config assignment should still flag, got %#v", got)
	}
}

// TestSensitiveDataRuleSkipsGoGeneratedSecretValues expects no findings for its two runtime-call assignment examples.
// Returns no value.
func TestSensitiveDataRuleSkipsGoGeneratedSecretValues(t *testing.T) {
	unit := parseOne(t, "pkg/secrets.go", `package pkg

func Run(randomBytes []byte) {
	password := base64.RawURLEncoding.EncodeToString(randomBytes)
	accessToken := buildAuthenticationTokenValue()
	_ = password
	_ = accessToken
}
`)
	if got := (SensitiveDataRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
		t.Fatalf("runtime-generated secret values should not flag as embedded literals, got %#v", got)
	}
}

// TestSensitiveDataRuleSkipsPlaceholderExamples expects zero findings for its OpenAPI placeholder example and one for its raw token example.
// Returns no value.
func TestSensitiveDataRuleSkipsPlaceholderExamples(t *testing.T) {
	placeholder := parser.Unit{
		File:   source.File{Path: "openapi.yaml", Type: source.FileTypeText},
		Source: "examples:\n  token: ${sessionToken}\n",
	}
	if got := (SensitiveDataRule{}).AnalyzeUnit(placeholder, Context{}); len(got) != 0 {
		t.Fatalf("placeholder example should not flag, got %#v", got)
	}

	raw := parser.Unit{
		File:   source.File{Path: "openapi.yaml", Type: source.FileTypeText},
		Source: "examples:\n  auth_token: " + secretPatternFixtureValue() + "\n",
	}
	if got := (SensitiveDataRule{}).AnalyzeUnit(raw, Context{}); len(got) != 1 {
		t.Fatalf("raw example token should still flag, got %#v", got)
	}
}

// secretPatternFixtureValue builds the token body across literals so dogfood scans never read this test file as holding a credential.
// It returns the same 32-character string on every call, the lowercase alphabet followed by six digits, so it is never empty.
func secretPatternFixtureValue() string {
	return "abcdefghijklmnopqrstuvwxyz" + "123456"
}

// TestExpansionRules covers the package-name, empty-block and shell-command expansion rules.
// Returns no value.
func TestExpansionRules(t *testing.T) {
	packageUnit := parseOne(t, "bad/package.go", `// Package bad_name is a test package.
package bad_name
`)
	packageFindings := PackageNameUnderscoreRule{}.AnalyzeProject([]parser.Unit{packageUnit}, Context{})
	// Called directly, the rule leaves RuleID empty; the registry adds it before a user sees the finding.
	if len(packageFindings) != 1 || packageFindings[0].RuleID != "" {
		t.Fatalf("package findings = %#v, want one package-name finding before registry metadata", packageFindings)
	}

	emptyUnit := parseOne(t, "empty.go", `// Package sample is a test package.
package sample

func empty(a bool) {
	if a {}
	for {}
}
`)
	emptyFindings := EmptyBlockRule{}.AnalyzeUnit(emptyUnit, Context{})
	if len(emptyFindings) != 2 {
		t.Fatalf("empty block findings = %#v, want two", emptyFindings)
	}

	shellUnit := parseOne(t, "shell.go", `// Package sample is a test package.
package sample

import "os/exec"

func shell(script string) {
	exec.Command("bash", "-c", script)
	exec.Command("git", "status")
}
`)
	// Only the bash -c call runs a shell; the direct git status call must stay silent.
	shellFindings := ShellCommandRule{}.AnalyzeUnit(shellUnit, Context{})
	if len(shellFindings) != 1 {
		t.Fatalf("shell findings = %#v, want one", shellFindings)
	}
}

// TestPackageNameUnderscoreRuleSkipsExternalTestPackages confirms black-box test packages such as package foo_test are not flagged.
// Genuinely underscored names stay in scope, so package bad_pkg_test and package bad_pkg are both still flagged.
// Returns no value.
func TestPackageNameUnderscoreRuleSkipsExternalTestPackages(t *testing.T) {
	externalTest := parseOne(t, "pkg/api_test.go", `package api_test
`)
	badExternalTest := parseOne(t, "bad/bad_pkg_test.go", `package bad_pkg_test
`)
	production := parseOne(t, "bad/bad_pkg.go", `package bad_pkg
`)

	findings := PackageNameUnderscoreRule{}.AnalyzeProject([]parser.Unit{externalTest, badExternalTest, production}, Context{})
	got := map[string]bool{}
	for _, item := range findings {
		got[item.File] = true
	}
	if got["pkg/api_test.go"] {
		t.Fatalf("external api_test package should not be flagged; got %#v", findings)
	}
	if !got["bad/bad_pkg_test.go"] || !got["bad/bad_pkg.go"] {
		t.Fatalf("bad_pkg packages should still be flagged; got %#v", findings)
	}
}

// TestExpansionRulesFireByDefault confirms dead-code.empty-block fires under Defaults and can be disabled.
// A failure means a default analyse run would miss empty blocks, or setting the rule to false in Config.Enabled would not silence it.
// Returns no value.
func TestExpansionRulesFireByDefault(t *testing.T) {
	unit := parseOne(t, "empty.go", `// Package sample is a test package.
package sample

func empty(a bool) {
	if a {}
}
`)
	defaults := Defaults()
	if findings := defaults.Analyze([]parser.Unit{unit}, Context{}); !containsRuleID(findings, "dead-code.empty-block") {
		t.Fatalf("default findings = %#v, want dead-code.empty-block fired", findings)
	}

	disabledRegistry, err := DefaultsConfigured(Config{
		Enabled: map[string]bool{"dead-code.empty-block": false},
	})
	if err != nil {
		t.Fatal(err)
	}
	findings := disabledRegistry.Analyze([]parser.Unit{unit}, Context{})
	if containsRuleID(findings, "dead-code.empty-block") {
		t.Fatalf("disabled findings = %#v, want dead-code.empty-block silenced", findings)
	}
}

// parseOne writes contents to a temp file and returns the parsed unit; rule tests across the package use it.
//
// rel is the relative path written under a fresh t.TempDir root, parent directories included, and contents is always parsed as Go source.
// rel also becomes the unit's file path, so tests can match it against a finding's File field.
//
// The test fails through t if the file cannot be written, if parsing reports any diagnostic, or if it yields other than one unit.
// So a returned unit always holds the single parsed file, never a zero value.
func parseOne(t *testing.T, rel string, contents string) parser.Unit {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	units, diagnostics := parser.Parse([]source.File{{Path: rel, AbsPath: path, Type: source.FileTypeGo}})
	if len(diagnostics) != 0 {
		t.Fatalf("diagnostics = %#v", diagnostics)
	}
	if len(units) != 1 {
		t.Fatalf("units = %d, want 1", len(units))
	}
	return units[0]
}

// TestFileLengthAnchorsToSubstantiveThresholdLine pins the finding to the physical line where the substantive-line budget is spent.
//
// Counting skips blanks and comments, so a documented file crosses the threshold far below its physical line number.
// Anchoring to the raw count would drop the finding outside a changed-region scan of the code that caused it.
// Returns no value.
func TestFileLengthAnchorsToSubstantiveThresholdLine(t *testing.T) {
	var builder strings.Builder
	builder.WriteString("// Package sample is a test package.\npackage sample\n")
	for index := 0; index < 20; index++ {
		builder.WriteString("// filler comment\n")
	}
	for index := 0; index < 8; index++ {
		builder.WriteString("var V" + string(rune('a'+index)) + " = 1\n")
	}
	unit := parseOne(t, "long.go", builder.String())

	findings := FileLengthRule{MaxLines: 5}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	// package + 5 vars = 6 substantive lines; the 6th sits after the comment block.
	const wantLine = 27
	if got := findings[0].Location.Line; got != wantLine {
		t.Fatalf("finding line = %d, want %d (physical line of the 6th substantive line)", got, wantLine)
	}
}
