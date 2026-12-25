// Package rule tests when a Go developer names a PEM marker to parse or re-wrap a caller's key.
//
// The confirmed gosec declarations are checked with their real syntax, while nearby source shapes must still warn.
// A line holding both a parser-safe and a bare header must still give one finding.
//
// Parser-free units model deep-scan fallback, where the developer must still see the warning.
package rule

import (
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// privateKeyTestSource expands PEM marker placeholders when a test parses Go code for a developer's scan.
//
// Each marker is split across two string literals so this test file never holds a complete PEM header for a private-key scan to report.
//
// The template is test source text whose {{PRIVATE}}, {{RSA}}, {{DSA}}, {{EC}} and {{END_PRIVATE}} placeholders become PEM BEGIN or END markers.
// It returns the expanded text; a template with no placeholders, including an empty one, comes back unchanged.
func privateKeyTestSource(template string) string {
	return strings.NewReplacer(
		"{{PRIVATE}}", "-----BEGIN "+"PRIVATE KEY-----",
		"{{RSA}}", "-----BEGIN "+"RSA PRIVATE KEY-----",
		"{{DSA}}", "-----BEGIN "+"DSA PRIVATE KEY-----",
		"{{EC}}", "-----BEGIN "+"EC PRIVATE KEY-----",
		"{{END_PRIVATE}}", "-----END "+"PRIVATE KEY-----",
	).Replace(template)
}

// TestPrivateKeyRuleRecognizesObservedRegexpMarkers checks that marker-only RSA, DSA and EC regexp fixtures yield no private-key findings.
// Only DSA and EC are adjudicated false-positive cases; RSA is checked because the same predicate reaches it.
// Returns no value.
func TestPrivateKeyRuleRecognizesObservedRegexpMarkers(t *testing.T) {
	unit := parseOne(t, "patterns.go", privateKeyTestSource(`package patterns
import "regexp"
var secretsPatterns = []any{
	regexp.MustCompile(`+"`"+`{{RSA}}`+"`"+`),
	regexp.MustCompile(`+"`"+`{{DSA}}`+"`"+`),
	regexp.MustCompile(`+"`"+`{{EC}}`+"`"+`),
}
`))
	// A scan of these parser definitions must leave the developer with no private-key warning.
	if findings := (PrivateKeyRule{}).AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("parser marker findings = %#v, want none", findings)
	}
}

// TestPrivateKeyRuleAcceptsResolvedNativeMarkerUses covers both regexp spellings and the supported string delimiter calls.
// The fixtures exercise marker-only calls through regexp and strings import aliases.
// Returns no value.
func TestPrivateKeyRuleAcceptsResolvedNativeMarkerUses(t *testing.T) {
	unit := parseOne(t, "parser.go", privateKeyTestSource(`package parser
import (
	rx "regexp"
	text "strings"
)
var a, _ = rx.Compile("{{DSA}}")
var b = rx.MustCompile("{{EC}}\\n")
func clean(value string) string {
	if !text.HasPrefix(value, "{{PRIVATE}}") && !text.Contains(value, "{{EC}}") {
		return value
	}
	value = text.ReplaceAll(value, "{{PRIVATE}}", "")
	value = text.TrimPrefix(value, "{{RSA}}")
	return text.TrimSuffix(value, "{{EC}}")
}
`))
	// Parser and delimiter calls should not interrupt a user's scan with marker-only findings.
	if findings := (PrivateKeyRule{}).AnalyzeUnit(unit, Context{}); len(findings) != 0 {
		t.Fatalf("resolved marker findings = %#v, want none", findings)
	}
}

// TestPrivateKeyRuleKeepsUnprovenGoHeadersVisible covers source contexts that do not prove a matched marker is only a parser delimiter.
// A developer reviewing any of these forms needs the private-key warning.
// Returns no value.
func TestPrivateKeyRuleKeepsUnprovenGoHeadersVisible(t *testing.T) {
	cases := []struct {
		name   string
		source string
	}{
		{
			name:   "bare header",
			source: "package keys\nvar key = \"{{PRIVATE}}\"\n",
		},
		{
			name:   "unrelated regexp on the same line",
			source: "package keys\nimport \"regexp\"\nvar pattern, key = regexp.MustCompile(\"ordinary\"), \"{{EC}}\"\n",
		},
		{
			name: "one safe and one bare header on the same line",
			source: "package keys\nimport \"regexp\"\n" +
				"var pattern, key = regexp.MustCompile(\"{{EC}}\"), \"{{DSA}}\"\n",
		},
		{
			name:   "missing regexp import",
			source: "package keys\nvar pattern = regexp.MustCompile(\"{{EC}}\")\n",
		},
		{
			name: "shadowed regexp import",
			source: "package keys\nimport \"regexp\"\n" +
				"func makePattern(regexp struct{ MustCompile func(string) string }) { _ = regexp.MustCompile(\"{{EC}}\") }\n",
		},
		{
			name: "marker is the input, not the delimiter",
			source: "package keys\nimport \"strings\"\n" +
				"var key = strings.ReplaceAll(\"{{PRIVATE}}\", \"x\", \"\")\n",
		},
		{
			name: "shadowed strings import",
			source: "package keys\nimport \"strings\"\n" +
				"func trim(strings struct{ TrimPrefix func(string, string) string }, value string) string {" +
				" return strings.TrimPrefix(value, \"{{PRIVATE}}\") }\n",
		},
		{
			name: "regexp argument joins authored material",
			source: "package keys\nimport \"regexp\"\n" +
				"var pattern = regexp.MustCompile(\"{{PRIVATE}}\\n\" + \"authored-key-body\")\n",
		},
		{
			name:   "constant that no call looks for",
			source: "package keys\nimport \"bytes\"\nconst begin = \"{{RSA}}\"\nvar key = bytes.TrimSpace([]byte(begin + body))\n",
		},
		{
			name: "variable that could change before the search",
			source: "package keys\nimport \"bytes\"\nvar begin = \"{{RSA}}\"\n" +
				"func hasKey(data []byte) bool { begin += body; return bytes.Contains(data, []byte(begin)) }\n",
		},
		{
			name:   "package variable between markers in a list",
			source: "package keys\nvar key = \"authored-key-body\"\nvar lines = []string{\"{{PRIVATE}}\", key, \"{{END_PRIVATE}}\"}\n",
		},
		{
			name:   "closing marker of another kind in a list",
			source: "package keys\nfunc lines(key string) []string { return []string{\"{{RSA}}\", key, \"{{END_PRIVATE}}\"} }\n",
		},
	}
	// Each nearby source shape must retain the warning even when it resembles the confirmed parser cases.
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			unit := parseOne(t, "keys.go", privateKeyTestSource(testCase.source))
			// Each shape must give exactly one private-key finding; the count alone does not show which header on a mixed line was reported.
			if findings := (PrivateKeyRule{}).AnalyzeUnit(unit, Context{}); len(findings) != 1 {
				t.Fatalf("private-key findings = %#v, want one", findings)
			}
		})
	}
}

// TestPrivateKeyRuleKeepsEmbeddedBodyVisible makes full, escaped and truncated authored key text report even near native calls.
// The body is assembled in the test so the test file itself never carries a reusable PEM block.
// Returns no value.
func TestPrivateKeyRuleKeepsEmbeddedBodyVisible(t *testing.T) {
	body := strings.Repeat("A", 64)
	cases := []struct {
		name   string
		source string
	}{
		{
			name:   "escaped body in regexp",
			source: "package keys\nimport \"regexp\"\nvar pattern = regexp.MustCompile(\"{{PRIVATE}}\\n" + body + "\")\n",
		},
		{
			name: "closed body in raw literal",
			source: "package keys\nimport \"regexp\"\nvar pattern = regexp.MustCompile(`{{PRIVATE}}\n" + body +
				"\n{{END_PRIVATE}}`)\n",
		},
		{
			name:   "truncated body in raw literal",
			source: "package keys\nimport \"regexp\"\nvar pattern = regexp.MustCompile(`{{PRIVATE}}\n" + body + "`)\n",
		},
		{
			name:   "closed body in a joined pattern",
			source: "package keys\nimport \"regexp\"\nvar pattern = regexp.MustCompile(prefix + `{{PRIVATE}}\\s" + body + "\\s{{END_PRIVATE}}`)\n",
		},
		{
			name: "body in the second block of a pattern",
			source: "package keys\nimport \"regexp\"\nvar pattern = regexp.MustCompile(`{{PRIVATE}}\\s+{{END_PRIVATE}}|" +
				"{{PRIVATE}}\\s" + body + "\\s{{END_PRIVATE}}`)\n",
		},
		{
			name:   "body written to the wrapped builder",
			source: builderWrap("builder.WriteString(\"" + body + "\")"),
		},
		{
			name:   "wrapped builder passed on",
			source: builderWrap("fill(&builder)"),
		},
		{
			name:   "wrapped value of another type",
			source: strings.Replace(builderWrap(""), "strings.Builder", "keyStore", 1),
		},
		{
			name: "authored body assigned to wrapper parameter",
			source: "package keys\nfunc wrap(payload string) []byte { payload = \"" + body +
				"\"; return []byte(\"{{PRIVATE}}\\n\" + payload + \"\\n{{END_PRIVATE}}\") }\n",
		},
	}
	// Authored body text means the developer still needs a warning, even when code calls regexp.MustCompile.
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			unit := parseOne(t, "keys.go", privateKeyTestSource(testCase.source))
			// Every header must report, whether the authored body shares its literal or reaches it through an assigned parameter.
			headers := privateKeyPattern.FindAllString(unit.Source, -1)
			if findings := (PrivateKeyRule{}).AnalyzeUnit(unit, Context{}); len(findings) != len(headers) {
				t.Fatalf("embedded-key findings = %#v, want %d", findings, len(headers))
			}
		})
	}
}

// builderWrap returns Go code that puts markers around a builder, which receives the caller's key piece by piece and then runs statement.
func builderWrap(statement string) string {
	return `package alipay
import "strings"
func formatKey(privateKey string) string {
	privateKey = strings.ReplaceAll(privateKey, " ", "")
	var builder strings.Builder
	for i := 0; i < len(privateKey); i += 64 {
		builder.WriteString(privateKey[i:min(i+64, len(privateKey))])
		builder.WriteString("\n")
	}
	` + statement + `
	return "{{PRIVATE}}\n" + builder.String() + "\n{{END_PRIVATE}}"
}
`
}

// TestPrivateKeyRuleAcceptsObservedMarkerShapes replays how slim, trufflehog, gluetun and casdoor look for, describe or wrap a key without holding one.
// Returns no value.
func TestPrivateKeyRuleAcceptsObservedMarkerShapes(t *testing.T) {
	cases := map[string]string{
		"constant that a bytes call looks for": "package certs\nimport \"bytes\"\nconst keyType, beginKey = \"rsa\", \"{{RSA}}\"\n" +
			"func hasKey(data []byte) bool { return bytes.Contains(data, []byte(beginKey)) }\n",
		"joined pattern for a whole key": "package githubapp\nimport regexp \"github.com/wasilibs/go-re2\"\n" +
			"var keyPat = regexp.MustCompile(prefix(\"github\") + `({{PRIVATE}}\\s[A-Za-z0-9+\\/\\s]*\\s{{END_PRIVATE}})`)\n",
		"parameter between markers in a list": "package openvpn\n" +
			"func wrapKey(clientKey string) []string { return []string{\"<key>\", \"{{PRIVATE}}\", clientKey, \"{{END_PRIVATE}}\", \"</key>\"} }\n",
		"builder filled from a parameter": builderWrap(""),
	}
	for name, template := range cases {
		t.Run(name, func(t *testing.T) {
			unit := parseOne(t, "keys.go", privateKeyTestSource(template))
			if findings := (PrivateKeyRule{}).AnalyzeUnit(unit, Context{}); len(findings) != 0 {
				t.Fatalf("private-key findings = %#v, want none", findings)
			}
		})
	}
}

// TestPrivateKeyRuleAcceptsNormalizedCallerRewrap confirms stripping matching BEGIN/END markers and line breaks
// before re-wrapping a caller parameter yields no warning, while non-empty substitution still reports.
// Returns no value.
func TestPrivateKeyRuleAcceptsNormalizedCallerRewrap(t *testing.T) {
	safe := parseOne(t, "service_account.go", privateKeyTestSource(`package vertex
import "strings"
func rewrap(privateKeyPEM string) []byte {
	privateKeyPEM = strings.ReplaceAll(privateKeyPEM, "{{PRIVATE}}", "")
	privateKeyPEM = strings.ReplaceAll(privateKeyPEM, "{{END_PRIVATE}}", "")
	privateKeyPEM = strings.ReplaceAll(privateKeyPEM, "\r", "")
	privateKeyPEM = strings.ReplaceAll(privateKeyPEM, "\n", "")
	privateKeyPEM = strings.ReplaceAll(privateKeyPEM, "\\n", "")
	privateKeyPEM = strings.TrimSpace(privateKeyPEM)
	return []byte("{{PRIVATE}}\n" + privateKeyPEM + "\n{{END_PRIVATE}}")
}
`))
	if findings := (PrivateKeyRule{}).AnalyzeUnit(safe, Context{}); len(findings) != 0 {
		t.Fatalf("normalized caller re-wrap findings = %#v, want none", findings)
	}

	substituted := parseOne(t, "service_account.go", privateKeyTestSource(`package vertex
import "strings"
func rewrap(privateKeyPEM string) []byte {
	privateKeyPEM = strings.ReplaceAll(privateKeyPEM, "\n", "AUTHOREDKEYBYTES")
	return []byte("{{PRIVATE}}\n" + privateKeyPEM + "\n{{END_PRIVATE}}")
}
`))
	if findings := (PrivateKeyRule{}).AnalyzeUnit(substituted, Context{}); len(findings) != 1 {
		t.Fatalf("non-empty replacement findings = %#v, want one", findings)
	}
}

// TestPrivateKeyRuleKeepsWarningWithoutGoSyntax models an over-budget Go scan with source text but no AST.
// A developer still gets the warning because the scanner cannot establish what the regexp-like text means.
// Returns no value.
func TestPrivateKeyRuleKeepsWarningWithoutGoSyntax(t *testing.T) {
	unit := parser.Unit{
		File:   source.File{Path: "patterns.go", Type: source.FileTypeGo},
		Source: privateKeyTestSource("package keys\nimport \"regexp\"\nvar pattern = regexp.MustCompile(\"{{EC}}\")\n"),
	}
	// Fallback text scanning cannot grant an AST-based exemption.
	if findings := (PrivateKeyRule{}).AnalyzeUnit(unit, Context{}); len(findings) != 1 {
		t.Fatalf("parser-free findings = %#v, want one", findings)
	}
}
