// Package rule tests the deny-by-default preview policy across every sensitive-data detector route and category.
//
// A failure means a fixture went unreported, its preview differs from the approved marker, or its metadata holds bytes of the matched value.
package rule

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// sensitivePreviewFixture describes one detector/category output without storing a reusable credential literal contiguously in this source file.
//
// secret is the value metadata must never contain and allowedPreview the exact marker; secondarySecret and secondary cover a second field.
type sensitivePreviewFixture struct {
	name            string
	ruleID          string
	path            string
	source          string
	category        string
	secret          string
	allowedPreview  string
	secondarySecret string
	secondary       string
}

// TestSensitivePreviewPolicyMatrix pins the one marker every sensitive-data rule and every PII/PHI category emits.
//
// Section 5 makes markers unconditional: specific categories name their class, while the generic secret-pattern marker names none.
// The fixtures check exact markers and reusable-value exclusions; the connection-string fixture expects a marker naming postgres.
// Returns no value.
func TestSensitivePreviewPolicyMatrix(t *testing.T) {
	states := []struct {
		name string
	}{
		{name: "unconditional"},
	}

	for _, state := range states {
		t.Run(state.name, func(t *testing.T) {
			registry := sensitivePreviewRegistry(t)
			for _, fixture := range sensitivePreviewFixtures() {
				t.Run(fixture.name, func(t *testing.T) {
					findings := registry.Analyze([]parser.Unit{sensitivePreviewUnit(fixture)}, Context{})
					item, ok := sensitivePreviewFinding(findings, fixture.ruleID, fixture.category)
					if !ok {
						t.Fatalf("missing %s finding for category %q", fixture.ruleID, fixture.category)
					}
					if got, _ := item.Metadata["preview"].(string); got != fixture.allowedPreview {
						t.Fatalf("preview %q is not the approved marker %q", got, fixture.allowedPreview)
					}
					// A rule with a second field, such as a GCP service account, marks it independently.
					if fixture.secondary != "" {
						if got, _ := item.Metadata["secondaryPreview"].(string); got != fixture.secondary {
							t.Fatalf("secondary preview %q is not the approved marker %q", got, fixture.secondary)
						}
					}
					assertSensitivePreviewHasNoReusableBytes(t, item, fixture.secret, fixture.secondarySecret)
				})
			}
		})
	}
}

// sensitivePreviewRegistry enables the opt-in sensitive detectors across the complete default rule family.
//
// It returns the Registry DefaultsConfigured builds from a Config that enables sensitive-data rules, including pii-pattern and phi-pattern.
// An error from DefaultsConfigured fails the test at once through t.Fatal.
func sensitivePreviewRegistry(t *testing.T) Registry {
	t.Helper()
	registry, err := DefaultsConfigured(Config{
		Enabled: map[string]bool{
			"sensitive-data.aws-access-key":      true,
			"sensitive-data.connection-string":   true,
			"sensitive-data.gcp-service-account": true,
			"sensitive-data.github-token":        true,
			"sensitive-data.google-api-key":      true,
			"sensitive-data.pii-pattern":         true,
			"sensitive-data.phi-pattern":         true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

// sensitivePreviewUnit converts a fixture into the text unit used by every line-oriented sensitive detector.
//
// It returns a Unit whose File holds the fixture path typed as text and whose Source is the fixture source; every other field stays zero.
func sensitivePreviewUnit(fixture sensitivePreviewFixture) parser.Unit {
	return parser.Unit{
		File:   source.File{Path: fixture.path, Type: source.FileTypeText},
		Source: fixture.source,
	}
}

// sensitivePreviewFinding selects a rule/category pair from a registry run.
//
// It returns the first of items whose RuleID equals ruleID and, when category is non-empty, whose category metadata equals category, plus true.
// An empty category matches any category; when no item matches, it returns a zero Finding and false.
func sensitivePreviewFinding(items []finding.Finding, ruleID, category string) (finding.Finding, bool) {
	for _, item := range items {
		if item.RuleID != ruleID {
			continue
		}
		if category != "" && item.Metadata["category"] != category {
			continue
		}
		return item, true
	}
	return finding.Finding{}, false
}

// assertSensitivePreviewHasNoReusableBytes rejects whole values and the legacy first-six/last-four fragments without printing them on failure.
//
// It fails the test when item Metadata cannot be JSON-encoded, or when its JSON holds any fragment of a non-empty entry in secrets.
// A fragment failure names only the fragment and secret indexes.
// Returns no value.
func assertSensitivePreviewHasNoReusableBytes(t *testing.T, item finding.Finding, secrets ...string) {
	t.Helper()
	payload, err := json.Marshal(item.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	for secretIndex, secret := range secrets {
		// Fixtures without a second field pass an empty secondarySecret, which has nothing to leak and is skipped.
		if secret == "" {
			continue
		}
		for fragmentIndex, forbidden := range sensitiveReusableFragments(secret) {
			if strings.Contains(string(payload), forbidden) {
				t.Fatalf("finding metadata contains reusable fragment %d for secret %d", fragmentIndex, secretIndex)
			}
		}
	}
}

// sensitiveReusableFragments returns the whole value and the fragments exposed by the legacy redact helper.
//
// The secret itself comes first, then its first six bytes when it has at least six, then its last four bytes when it has at least four.
func sensitiveReusableFragments(secret string) []string {
	fragments := []string{secret}
	if len(secret) >= 6 {
		fragments = append(fragments, secret[:6])
	}
	if len(secret) >= 4 {
		fragments = append(fragments, secret[len(secret)-4:])
	}
	return fragments
}

// sensitivePreviewFixtures inventories the sensitive-data rules and expands the PII/PHI routes so each dynamic category has its approved marker.
//
// It returns one fixture per rule other than pii-pattern and phi-pattern, plus one per category of those two rules.
func sensitivePreviewFixtures() []sensitivePreviewFixture {
	generic := "generic-" + strings.Repeat("Q7", 10)
	privateKey := "-----BEGIN " + "RSA PRIVATE KEY-----"
	aws := "AKIA" + strings.Repeat("Q", 16)
	jwt := "eyJ" + strings.Repeat("A", 10) + "." + strings.Repeat("B", 12) + "." + strings.Repeat("C", 14)
	password := "db-pass-" + strings.Repeat("R8", 8)
	connection := "postgres" + "://app:" + password + "@db.internal:5432/orders"
	github := "ghp_" + strings.Repeat("G", 36)
	slack := "xoxb-" + strings.Repeat("1", 12) + "-" + strings.Repeat("2", 12) + "-" + strings.Repeat("S", 20)
	stripe := "sk_live_" + strings.Repeat("T", 24)
	google := "AIza" + strings.Repeat("U", 35)
	anthropic := "sk-ant-" + strings.Repeat("V", 20)
	npm := "npm_" + strings.Repeat("N", 20)
	gitlab := "glpat-" + strings.Repeat("L", 20)
	email := "audit.person" + "@" + "realcorp.co"
	phone := "+1 (415) 867-5309"
	card := "4539 5787 " + "6362 1486"
	ssn := "536-90-4399"
	medicare := "1EG4TE5MK73"
	mrn := "4827193"

	return []sensitivePreviewFixture{
		{name: "generic", ruleID: "sensitive-data.secret-pattern", path: "secrets/generic.env", source: "auth_token = \"" + generic + "\"\n", secret: generic, allowedPreview: "[redacted]"},
		{name: "private-key", ruleID: "sensitive-data.private-key", path: "secrets/key.env", source: "key = \"" + privateKey + "\"\n", secret: privateKey, allowedPreview: "[redacted:private-key]"},
		{name: "aws", ruleID: "sensitive-data.aws-access-key", path: "secrets/aws.env", source: "value = \"" + aws + "\"\n", secret: aws, allowedPreview: "[redacted:aws-access-key]"},
		{name: "jwt", ruleID: "sensitive-data.jwt-token", path: "secrets/jwt.env", source: "value = \"" + jwt + "\"\n", secret: jwt, allowedPreview: "[redacted:jwt]"},
		{name: "connection", ruleID: "sensitive-data.connection-string", path: "secrets/db.env", source: "value = \"" + connection + "\"\n", secret: password, allowedPreview: "[redacted:connection-string:postgres]"},
		{name: "github", ruleID: "sensitive-data.github-token", path: "secrets/github.env", source: "value = \"" + github + "\"\n", secret: github, allowedPreview: "[redacted:github-token]"},
		{name: "slack", ruleID: "sensitive-data.slack-token", path: "secrets/slack.env", source: "value = \"" + slack + "\"\n", secret: slack, allowedPreview: "[redacted:slack-token]"},
		{name: "stripe", ruleID: "sensitive-data.stripe-key", path: "secrets/stripe.env", source: "value = \"" + stripe + "\"\n", secret: stripe, allowedPreview: "[redacted:stripe-live-key]"},
		{name: "google", ruleID: "sensitive-data.google-api-key", path: "secrets/google.env", source: "value = \"" + google + "\"\n", secret: google, allowedPreview: "[redacted:google-api-key]"},
		{name: "anthropic", ruleID: "sensitive-data.anthropic-api-key", path: "secrets/anthropic.env", source: "value = \"" + anthropic + "\"\n", secret: anthropic, allowedPreview: "[redacted:anthropic-api-key]"},
		{name: "npm", ruleID: "sensitive-data.npm-token", path: "secrets/npm.env", source: "value = \"" + npm + "\"\n", secret: npm, allowedPreview: "[redacted:npm-token]"},
		{name: "gitlab", ruleID: "sensitive-data.gitlab-token", path: "secrets/gitlab.env", source: "value = \"" + gitlab + "\"\n", secret: gitlab, allowedPreview: "[redacted:gitlab-token]"},
		{name: "gcp", ruleID: "sensitive-data.gcp-service-account", path: "secrets/gcp.json", source: "{\n  \"type\": \"service_account\",\n  \"private_key\": \"" + privateKey + "\"\n}\n", secret: "\"type\": \"service_account\"", allowedPreview: "[redacted:gcp-service-account]", secondarySecret: privateKey, secondary: "[redacted:private-key]"},
		{name: "email", ruleID: "sensitive-data.pii-pattern", category: "email", path: "secrets/pii-email.env", source: "value = \"" + email + "\"\n", secret: email, allowedPreview: "[redacted:email]"},
		{name: "phone", ruleID: "sensitive-data.pii-pattern", category: "phone", path: "secrets/pii-phone.env", source: "value = \"" + phone + "\"\n", secret: phone, allowedPreview: "[redacted:phone]"},
		{name: "payment-card", ruleID: "sensitive-data.pii-pattern", category: "payment-card", path: "secrets/pii-card.env", source: "value = \"" + card + "\"\n", secret: card, allowedPreview: "[redacted:payment-card]"},
		{name: "ssn", ruleID: "sensitive-data.phi-pattern", category: "ssn", path: "secrets/phi-ssn.env", source: "value = \"" + ssn + "\"\n", secret: ssn, allowedPreview: "[redacted:ssn]"},
		{name: "medicare", ruleID: "sensitive-data.phi-pattern", category: "medicare", path: "secrets/phi-medicare.env", source: "value = \"" + medicare + "\"\n", secret: medicare, allowedPreview: "[redacted:medicare]"},
		{name: "mrn", ruleID: "sensitive-data.phi-pattern", category: "mrn", path: "secrets/phi-mrn.env", source: "record = \"MRN: " + mrn + "\"\n", secret: mrn, allowedPreview: "[redacted:mrn]"},
	}
}
