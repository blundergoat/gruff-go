// Package report tests that sensitive-data previews stay redacted from raw source through the selected artifact surfaces.
//
// It covers the raw findings JSON, the baseline, the selected report writers, and the HTML report with dashboard scan metadata injected.
// Writers left out of renderSensitiveArtifacts are not exercised, so a leak in one of them would not fail these tests.
package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/analysis"
	"github.com/blundergoat/gruff-go/internal/baseline"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/rule"
)

// TestSensitiveRedactionPolicyAcrossRealArtifacts checks the selected artifact surfaces for the fixture's forbidden substrings.
//
// It runs the one unconditional marker policy: it scans the planted fixture and requires each tracked finding to carry its approved marker.
// The t handle runs each artifact from renderSensitiveArtifacts as a subtest that fails when it contains any forbidden substring.
// Returns no value.
func TestSensitiveRedactionPolicyAcrossRealArtifacts(t *testing.T) {
	states := []struct {
		name string
	}{
		{name: "unconditional"},
	}

	for _, state := range states {
		t.Run(state.name, func(t *testing.T) {
			fixture := sensitiveArtifactFixtureData()
			reportData := analyzeSensitiveArtifactFixture(t, fixture.source)
			assertSensitiveArtifactMarkers(t, reportData.Findings)
			artifacts := renderSensitiveArtifacts(t, reportData)
			for name, artifact := range artifacts {
				// The random digits in the temporary folder's name can equal the last four of a planted secret.
				artifact = strings.ReplaceAll(artifact, reportData.Run.WorkingDirectory, "")
				t.Run(name, func(t *testing.T) {
					for index, forbidden := range fixture.forbidden {
						// A hit means this surface leaked part of a planted secret; the message gives only the index so the test log does not repeat it.
						if strings.Contains(artifact, forbidden) {
							t.Fatalf("artifact contains reusable fragment index %d", index)
						}
					}
				})
			}
		})
	}
}

// sensitiveArtifactFixture holds runtime-built source plus leak substrings.
type sensitiveArtifactFixture struct {
	source    string
	forbidden []string
}

// sensitiveArtifactFixtureData builds one file that trips each sensitive-data rule assertSensitiveArtifactMarkers tracks.
//
// Credential text uses split literals or computed pieces, so no single literal contains a complete credential.
//
// It returns a fixture whose source is the assignment lines joined and terminated by newlines, and whose forbidden list is never empty.
// Forbidden holds the private-key header and its first six characters, then sensitiveArtifactFragments chunks for every secrets entry.
func sensitiveArtifactFixtureData() sensitiveArtifactFixture {
	generic := "abcabcabcabc-" + "defdefdefdef-QZUX"
	privateKey := "-----BEGIN " + "RSA PRIVATE KEY-----"
	keyBody := "MIIE" + strings.Repeat("K7", 32)
	aws := "AKIA" + "Q7W9E2R4T6Y8U1I3"
	jwt := "eyJ" + strings.Repeat("A7", 5) + "." + strings.Repeat("B8", 6) + "." + strings.Repeat("C9", 7)
	password := "db-pass-" + strings.Repeat("R8", 8)
	connection := "postgres" + "://app:" + password + "@db.internal:5432/orders"
	github := "ghp_" + strings.Repeat("G7h9", 9)
	slack := "xoxb-" + strings.Repeat("1", 12) + "-" + strings.Repeat("2", 12) + "-" + strings.Repeat("S8", 10)
	stripe := "sk_live_" + strings.Repeat("T6", 12)
	google := "AIza" + strings.Repeat("U5", 17) + "Z"
	anthropic := "sk-ant-" + strings.Repeat("V4", 10)
	npm := "npm_" + strings.Repeat("N3", 10)
	gitlab := "glpat-" + strings.Repeat("L2", 10)
	email := "audit.person" + "@" + "realcorp.co"
	phone := "+1 (415) 867-9026"
	card := "4000 0000 0000 0002"
	ssn := "536-90-9821"
	medicare := "1EG4TE5MK73"
	mrn := "8642057"

	lines := []string{
		"auth_token = \"" + generic + "\"",
		"private = \"" + privateKey + "\\n" + keyBody + "\"",
		"aws = \"" + aws + "\"", "jwt = \"" + jwt + "\"",
		"database = \"" + connection + "\"", "github = \"" + github + "\"",
		"slack = \"" + slack + "\"", "stripe = \"" + stripe + "\"",
		"google = \"" + google + "\"", "anthropic = \"" + anthropic + "\"",
		"npm = \"" + npm + "\"", "gitlab = \"" + gitlab + "\"",
		"\"type\": \"service_account\"", "\"private_key\": \"" + privateKey + "\"",
		"email = \"" + email + "\"",
		"phone = \"" + phone + "\"", "card = \"" + card + "\"",
		"ssn = \"" + ssn + "\"", "mbi = \"" + medicare + "\"",
		"record = \"MRN: " + mrn + "\"",
	}
	forbidden := []string{privateKey, privateKey[:6]}
	secrets := [][2]string{
		{generic, generic}, {aws, aws[4:]}, {jwt, jwt}, {password, password},
		{github, github[4:]}, {slack, slack[5:]}, {stripe, stripe[8:]},
		{google, google[4:]}, {anthropic, anthropic[7:]}, {npm, npm[4:]},
		{gitlab, gitlab[6:]}, {email, email}, {phone, phone},
		{card, card}, {ssn, ssn}, {medicare, medicare}, {mrn, mrn}, {keyBody, keyBody},
	}
	for _, secret := range secrets {
		forbidden = append(forbidden, sensitiveArtifactFragments(secret[0], secret[1])...)
	}
	return sensitiveArtifactFixture{source: strings.Join(lines, "\n") + "\n", forbidden: forbidden}
}

// sensitiveArtifactFragments returns the raw value and legacy preview chunks.
//
// The raw argument is the complete planted value and payload is its part after any fixed vendor prefix, or the whole value when it has none.
// The result always holds raw, payload, and the first six and last four bytes of payload; it panics when payload is under six bytes.
func sensitiveArtifactFragments(raw, payload string) []string {
	return []string{raw, payload, payload[:6], payload[len(payload)-4:]}
}

// analyzeSensitiveArtifactFixture scans the runtime fixture after explicitly enabling the opt-in sensitive-data rules it lists by ID.
//
// It writes sourceBody to secrets/all.env under a fresh temporary root and analyses only that path with fail-on set to none.
// It returns the analysis report holding the findings for that file; t fails the test immediately when setup or analysis returns an error.
func analyzeSensitiveArtifactFixture(t *testing.T, sourceBody string) analysis.Report {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "secrets", "all.env")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(sourceBody), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := rule.DefaultsConfigured(rule.Config{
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
	reportData, err := analysis.Analyze(analysis.Options{
		Root: root, Paths: []string{"secrets/all.env"}, Format: "json",
		FailOn: finding.FailThresholdNone, Registry: registry,
	})
	if err != nil {
		t.Fatal(err)
	}
	return reportData
}

// assertSensitiveArtifactMarkers checks that the fixture reached every tracked sensitive-data rule and that each marker value is exact.
//
// Each item in findings that belongs to a tracked rule must carry a preview equal to sensitiveArtifactApprovedMarker for that item.
// The t handle fails the test at once on a wrong preview, a wrong GCP secondary preview, or a tracked sensitive-data rule with no finding.
// Returns no value.
func assertSensitiveArtifactMarkers(t *testing.T, findings []finding.Finding) {
	t.Helper()
	wantRules := map[string]bool{
		"sensitive-data.secret-pattern": false, "sensitive-data.private-key": false,
		"sensitive-data.aws-access-key": false, "sensitive-data.jwt-token": false,
		"sensitive-data.connection-string": false, "sensitive-data.github-token": false,
		"sensitive-data.slack-token": false, "sensitive-data.stripe-key": false,
		"sensitive-data.google-api-key": false, "sensitive-data.anthropic-api-key": false,
		"sensitive-data.npm-token": false, "sensitive-data.gitlab-token": false,
		"sensitive-data.gcp-service-account": false,
		"sensitive-data.pii-pattern":         false, "sensitive-data.phi-pattern": false,
	}
	for _, item := range findings {
		// A finding from a rule not in wantRules skips the marker check, so a new sensitive-data rule must be added here to have its marker checked.
		if _, tracked := wantRules[item.RuleID]; !tracked {
			continue
		}
		wantRules[item.RuleID] = true
		if got, _ := item.Metadata["preview"].(string); got != sensitiveArtifactApprovedMarker(item) {
			t.Fatalf("%s preview does not match approved marker", item.RuleID)
		}
		// A GCP service account carries a second secret field, and section 5 marks it independently.
		if item.RuleID == "sensitive-data.gcp-service-account" {
			if got, _ := item.Metadata["secondaryPreview"].(string); got != "[redacted:private-key]" {
				t.Fatal("GCP secondary preview does not match approved marker")
			}
		}
	}
	for ruleID, found := range wantRules {
		// An unfired rule means its redaction went unchecked: the rule stopped matching or its line in sensitiveArtifactFixtureData changed.
		if !found {
			t.Fatalf("fixture did not exercise %s", ruleID)
		}
	}
}

// sensitiveArtifactApprovedMarker derives the fixture's expected marker from a rule ID or the category metadata.
//
// The item argument is the finding to mark; a known RuleID picks its fixed marker, and other rules get a marker naming their category.
// It returns that marker string, or the plain redacted marker when the rule is unknown and the category metadata is not a non-empty string.
func sensitiveArtifactApprovedMarker(item finding.Finding) string {
	markers := map[string]string{
		"sensitive-data.secret-pattern": "[redacted]", "sensitive-data.private-key": "[redacted:private-key]",
		"sensitive-data.aws-access-key": "[redacted:aws-access-key]", "sensitive-data.jwt-token": "[redacted:jwt]",
		"sensitive-data.connection-string": "[redacted:connection-string:postgres]", "sensitive-data.github-token": "[redacted:github-token]",
		"sensitive-data.slack-token": "[redacted:slack-token]", "sensitive-data.stripe-key": "[redacted:stripe-live-key]",
		"sensitive-data.google-api-key": "[redacted:google-api-key]", "sensitive-data.anthropic-api-key": "[redacted:anthropic-api-key]",
		"sensitive-data.npm-token": "[redacted:npm-token]", "sensitive-data.gitlab-token": "[redacted:gitlab-token]",
		"sensitive-data.gcp-service-account": "[redacted:gcp-service-account]",
	}
	if marker, ok := markers[item.RuleID]; ok {
		return marker
	}
	if category, _ := item.Metadata["category"].(string); category != "" {
		return "[redacted:" + category + "]"
	}
	return "[redacted]"
}

// renderSensitiveArtifacts serializes the raw findings, a baseline, selected report formats, and the HTML report with scan metadata injected.
//
// The reportData findings feed the raw findings JSON and the baseline, and the whole reportData value feeds each selected writer.
// It returns each serialized artifact keyed by surface name; t fails the test when any marshal, baseline, or writer call errors.
func renderSensitiveArtifacts(t *testing.T, reportData analysis.Report) map[string]string {
	t.Helper()
	artifacts := map[string]string{}
	findingJSON, err := json.Marshal(reportData.Findings)
	if err != nil {
		t.Fatal(err)
	}
	artifacts["analysis-findings"] = string(findingJSON)
	baselineFile, err := baseline.FromFindings(reportData.Findings)
	if err != nil {
		t.Fatal(err)
	}
	baselineJSON, err := baseline.Marshal(baselineFile)
	if err != nil {
		t.Fatal(err)
	}
	artifacts["baseline"] = string(baselineJSON)
	// Only these writers are leak-checked; a report writer missing from this list can leak without failing the test.
	formats := []struct {
		name string
		emit func(*bytes.Buffer) error
	}{
		{name: "text", emit: func(buf *bytes.Buffer) error { return WriteText(buf, reportData) }},
		{name: "json", emit: func(buf *bytes.Buffer) error { return WriteJSON(buf, reportData) }},
		{name: "summary-json", emit: func(buf *bytes.Buffer) error { return WriteSummaryJSON(buf, reportData) }},
		{name: "sarif", emit: func(buf *bytes.Buffer) error { return WriteSARIF(buf, reportData) }},
		{name: "github", emit: func(buf *bytes.Buffer) error { return WriteGitHub(buf, reportData) }},
		{name: "html", emit: func(buf *bytes.Buffer) error { return WriteHTML(buf, reportData, HTMLOptions{Interactive: true}) }},
		{name: "markdown", emit: func(buf *bytes.Buffer) error { return WriteMarkdown(buf, reportData) }},
	}
	for _, format := range formats {
		var buf bytes.Buffer
		if err := format.emit(&buf); err != nil {
			t.Fatalf("emit %s: %v", format.name, err)
		}
		artifacts[format.name] = buf.String()
	}
	artifacts["dashboard-html"] = InjectScanMetadata(artifacts["html"], ScanMetadata{
		ExitCode: reportData.Summary.ExitCode, DurationMs: 12,
		ProjectRoot: reportData.Run.WorkingDirectory, Command: "gruff-go analyse secrets/all.env",
	})
	return artifacts
}
