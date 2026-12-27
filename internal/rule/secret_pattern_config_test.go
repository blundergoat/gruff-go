// Package rule defines gruff-go's rule registry and analysers.
//
// This file tests how the secret-pattern check in SensitiveDataRule treats non-Go config files such as config.example.toml.
// A failure means users scanning example configs would see credential findings for comments or placeholders, or lose a real one.
package rule

import (
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// TestSensitiveDataRuleSkipsConfigCommentsAndPlaceholders protects example configs from false credential findings.
//
// Commented-out assignments, even a ; comment with a real-looking token, and your-, changeme- or replace-me- placeholders must not flag.
// A real uncommented credential still gives one finding; secretPatternFixtureValue() keeps the dogfood scan from flagging this file.
// Returns no value.
func TestSensitiveDataRuleSkipsConfigCommentsAndPlaceholders(t *testing.T) {
	skip := []struct{ name, line string }{
		{"toml comment placeholder", `# api_key = "your-minimax-api-key"`},
		{"toml comment token", `#   token = "your-telegram-bot-token"`},
		{"slash comment", `// client_secret = "your-dingtalk-client-secret"`},
		{"semicolon comment real value", `; access_token = "` + secretPatternFixtureValue() + `"`},
		{"uncommented your- placeholder", `api_key = "your-minimax-api-key"`},
		{"changeme placeholder", `client_secret = "changeme-please-before-deploy"`},
		{"replace-me placeholder", `auth_token = "replace-me-with-a-real-token"`},
		{"environment lookup in a code sample", `"code": "new Client({ apiKey: process.env.ANTHROPIC_API_KEY })"`},
		{"page about secrets", `- secret: reference/commands/secret.md`},
		{"two environment lookups on one line", `config: { password: "process.env.DATABASE_PASSWORD", secret: "process.env.APP_SECRET" }`},
		{"name of a stored AWS secret", `"valueFrom": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:proxy/database-url-a1b2c3"`},
	}
	for _, tt := range skip {
		t.Run(tt.name, func(t *testing.T) {
			unit := parser.Unit{
				File:   source.File{Path: "config.example.toml", Type: source.FileTypeText},
				Source: tt.line + "\n",
			}
			if got := (SensitiveDataRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
				t.Fatalf("config comment/placeholder should not flag, got %#v", got)
			}
		})
	}

	realCredential := parser.Unit{
		File:   source.File{Path: "config.example.toml", Type: source.FileTypeText},
		Source: `api_key = "` + secretPatternFixtureValue() + "\"\n",
	}
	if got := (SensitiveDataRule{}).AnalyzeUnit(realCredential, Context{}); len(got) != 1 {
		t.Fatalf("real uncommented credential should still flag, got %#v", got)
	}
	// A dotted password still needs review.
	realCredential.Source = `password = "` + strings.Join([]string{"ordinary", "dotted", "sample", "words"}, ".") + "\"\n"
	if got := (SensitiveDataRule{}).AnalyzeUnit(realCredential, Context{}); len(got) != 1 {
		t.Fatalf("dotted words alone do not identify a reference, got %d findings", len(got))
	}
	realCredential.Source = `access_token = "` + secretPatternFixtureValue() + "." + secretPatternFixtureValue() + "\"\n"
	if got := (SensitiveDataRule{}).AnalyzeUnit(realCredential, Context{}); len(got) != 1 {
		t.Fatalf("credential with dots should still flag, got %#v", got)
	}
	// A harmless first value must not hide the key behind it, and two keys on a line still give one finding.
	realKey := `api_key: "` + secretPatternFixtureValue() + `"`
	for _, first := range []string{`password: "process.env.DATABASE_PASSWORD"`, realKey} {
		realCredential.Source = "config: { " + first + ", " + realKey + " }\n"
		if got := (SensitiveDataRule{}).AnalyzeUnit(realCredential, Context{}); len(got) != 1 {
			t.Fatalf("a real key later on the line should flag once, got %#v", got)
		}
	}
}

// TestSensitiveDataRuleFlagsSecretContainingPlaceholderSubstring ensures the placeholder skip is prefix-anchored.
//
// A real secret that merely contains a placeholder word such as dummy mid-value still gives one finding.
// The value is built across literals so the dogfood scan never reads this file as a credential.
// Returns no value.
func TestSensitiveDataRuleFlagsSecretContainingPlaceholderSubstring(t *testing.T) {
	value := "aB3xK9" + "dummy" + "Qz7Mn4Pl2Vr8Wt6Yh"
	unit := parser.Unit{
		File:   source.File{Path: "config.toml", Type: source.FileTypeText},
		Source: "api_key = \"" + value + "\"\n",
	}
	if got := (SensitiveDataRule{}).AnalyzeUnit(unit, Context{}); len(got) != 1 {
		t.Fatalf("a real secret merely containing a placeholder word should still flag, got %#v", got)
	}
}
