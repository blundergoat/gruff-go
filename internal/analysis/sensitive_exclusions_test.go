// Package analysis tests cover the ratified sensitive-exclusion matcher.
//
// The cases mirror gruff-spec/fixtures/sensitive-exclusions/cases.v1.json, including its sibling rule.
// An exclusion may remove only the findings whose rule and path, and symbol when set, match a declared entry, and nothing else.
// The direct JSON encoding of a suppression summary row is pinned here too.
package analysis

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// corpusFindings builds the synthetic finding set the acceptance cases run their exclusions against.
//
// It returns the AWS key rule twice in secrets/aws.env and once in a sibling file, plus a JWT rule in its own file.
// The same aws.env file also carries a GitHub token finding and a non-sensitive size finding that no case may suppress.
func corpusFindings() []finding.Finding {
	return []finding.Finding{
		{RuleID: "sensitive-data.aws-access-key", File: "secrets/aws.env", Message: "[redacted:aws-access-key]", Pillar: finding.PillarSensitiveData},
		{RuleID: "sensitive-data.aws-access-key", File: "secrets/aws.env", Message: "[redacted:aws-access-key]", Pillar: finding.PillarSensitiveData},
		{RuleID: "sensitive-data.aws-access-key", File: "secrets/aws-sibling.env", Message: "[redacted:aws-access-key]", Pillar: finding.PillarSensitiveData},
		{RuleID: "sensitive-data.jwt-token", File: "secrets/jwt.env", Message: "[redacted:jwt]", Pillar: finding.PillarSensitiveData},
		{RuleID: "sensitive-data.github-token", File: "secrets/aws.env", Message: "[redacted:github-token]", Pillar: finding.PillarSensitiveData},
		{RuleID: "size.file-length", File: "secrets/aws.env", Message: "file is too long", Pillar: finding.PillarSize},
	}
}

// findingKeys renders findings as rule+path pairs for set comparison.
//
// It returns one key per finding, its RuleID and File joined by a single space, in input order with duplicates kept.
// An empty or nil findings slice gives an empty, non-nil result.
func findingKeys(findings []finding.Finding) []string {
	keys := make([]string, 0, len(findings))
	for _, item := range findings {
		keys = append(keys, item.RuleID+" "+item.File)
	}
	return keys
}

// assertRemovedExactly fails the test through t unless the exclusions removed the expected rule+path pairs and nothing else.
//
// This is the spec's sibling rule: an unintended suppression is a failure even when the intended one also happened.
//
// kept is the finding list left after the exclusions ran over corpusFindings; the removed keys are the corpus key counts minus those in kept.
// wantRemoved lists the expected findingKeys entries, one per removed occurrence in any order; nil or empty means nothing may be removed.
// Returns no value.
func assertRemovedExactly(t *testing.T, kept []finding.Finding, wantRemoved []string) {
	t.Helper()
	keptCounts := map[string]int{}
	for _, key := range findingKeys(kept) {
		keptCounts[key]++
	}
	corpusCounts := map[string]int{}
	for _, key := range findingKeys(corpusFindings()) {
		corpusCounts[key]++
	}
	removed := []string{}
	for key, count := range corpusCounts {
		for index := 0; index < count-keptCounts[key]; index++ {
			removed = append(removed, key)
		}
	}
	if len(removed) != len(wantRemoved) {
		t.Fatalf("removed %v, want %v", removed, wantRemoved)
	}
	wanted := map[string]int{}
	for _, key := range wantRemoved {
		wanted[key]++
	}
	for _, key := range removed {
		wanted[key]--
		// A negative count means the exclusions removed this key more often than the case expects, an unintended sibling suppression.
		if wanted[key] < 0 {
			t.Fatalf("unintended sibling suppression of %q; removed %v, want %v", key, removed, wantRemoved)
		}
	}
}

// TestExactRuleAndPathSuppressesEveryOccurrence covers the exact-rule-and-path case.
//
// Both occurrences of one rule in one file go, its sibling file keeps reporting, and another rule in the same file keeps reporting.
// Returns no value.
func TestExactRuleAndPathSuppressesEveryOccurrence(t *testing.T) {
	exclusions := []SensitiveExclusion{{
		Rule:   "sensitive-data.aws-access-key",
		Path:   "secrets/aws.env",
		Reason: "Synthetic AWS key used by the redaction corpus; not a live credential.",
	}}

	kept, summaries := ApplySensitiveExclusions(corpusFindings(), exclusions)

	assertRemovedExactly(t, kept, []string{
		"sensitive-data.aws-access-key secrets/aws.env",
		"sensitive-data.aws-access-key secrets/aws.env",
	})
	if summaries[0].Suppressed != 2 {
		t.Fatalf("suppressed = %d, want 2", summaries[0].Suppressed)
	}
}

// TestScopeMatchingNothingReportsZero covers the scope-matching-nothing case.
//
// An entry whose file carries no such finding is not an error and reports 0 suppressed, so fixing the underlying problem never breaks a build.
// Returns no value.
func TestScopeMatchingNothingReportsZero(t *testing.T) {
	exclusions := []SensitiveExclusion{{
		Rule:   "sensitive-data.aws-access-key",
		Path:   "secrets/clean.env",
		Reason: "Retained while the fixture is being removed.",
	}}

	kept, summaries := ApplySensitiveExclusions(corpusFindings(), exclusions)

	assertRemovedExactly(t, kept, nil)
	if summaries[0].Suppressed != 0 {
		t.Fatalf("suppressed = %d, want 0", summaries[0].Suppressed)
	}
}

// TestSymbolNarrowsScope covers the symbol-narrows-scope case.
//
// No sensitive-data rule stamps a symbol, so an entry carrying one correctly claims nothing and the finding survives.
// Returns no value.
func TestSymbolNarrowsScope(t *testing.T) {
	exclusions := []SensitiveExclusion{{
		Rule:   "sensitive-data.aws-access-key",
		Path:   "secrets/aws.env",
		Symbol: "SyntheticFixtureSymbol",
		Reason: "Narrowed to one symbol while the fixture is refactored.",
	}}

	kept, summaries := ApplySensitiveExclusions(corpusFindings(), exclusions)

	assertRemovedExactly(t, kept, nil)
	if summaries[0].Suppressed != 0 {
		t.Fatalf("suppressed = %d, want 0", summaries[0].Suppressed)
	}
}

// TestSymbolMatchesWhenTheFindingStampsOne verifies the symbol narrowing is real rather than inert by construction.
//
// A finding carrying the configured symbol is suppressed and its symbol-free sibling is not.
// Returns no value.
func TestSymbolMatchesWhenTheFindingStampsOne(t *testing.T) {
	findings := []finding.Finding{
		{RuleID: "sensitive-data.aws-access-key", File: "secrets/aws.env", Symbol: "SyntheticFixtureSymbol"},
		{RuleID: "sensitive-data.aws-access-key", File: "secrets/aws.env"},
	}
	exclusions := []SensitiveExclusion{{
		Rule:   "sensitive-data.aws-access-key",
		Path:   "secrets/aws.env",
		Symbol: "SyntheticFixtureSymbol",
		Reason: "Narrowed to one symbol while the fixture is refactored.",
	}}

	kept, summaries := ApplySensitiveExclusions(findings, exclusions)

	if len(kept) != 1 || kept[0].Symbol != "" {
		t.Fatalf("kept = %+v, want only the symbol-free finding", kept)
	}
	if summaries[0].Suppressed != 1 {
		t.Fatalf("suppressed = %d, want 1", summaries[0].Suppressed)
	}
}

// TestTwoDistinctEntriesCountIndependently covers the two-distinct-entries case:
// each entry reports its own count and neither absorbs the other's findings.
// Returns no value.
func TestTwoDistinctEntriesCountIndependently(t *testing.T) {
	exclusions := []SensitiveExclusion{
		{Rule: "sensitive-data.aws-access-key", Path: "secrets/aws.env", Reason: "Synthetic AWS key in the redaction corpus."},
		{Rule: "sensitive-data.jwt-token", Path: "secrets/jwt.env", Reason: "Synthetic JWT in the redaction corpus."},
	}

	kept, summaries := ApplySensitiveExclusions(corpusFindings(), exclusions)

	assertRemovedExactly(t, kept, []string{
		"sensitive-data.aws-access-key secrets/aws.env",
		"sensitive-data.aws-access-key secrets/aws.env",
		"sensitive-data.jwt-token secrets/jwt.env",
	})
	if summaries[0].Suppressed != 2 || summaries[1].Suppressed != 1 {
		t.Fatalf("counts = %d and %d, want 2 and 1", summaries[0].Suppressed, summaries[1].Suppressed)
	}
}

// TestSameRuleInAnotherFileSurvives covers the same-rule-other-file-survives case: excluding the sibling file leaves the primary file reporting.
// Returns no value.
func TestSameRuleInAnotherFileSurvives(t *testing.T) {
	exclusions := []SensitiveExclusion{{
		Rule:   "sensitive-data.aws-access-key",
		Path:   "secrets/aws-sibling.env",
		Reason: "Only the sibling fixture is accepted.",
	}}

	kept, summaries := ApplySensitiveExclusions(corpusFindings(), exclusions)

	assertRemovedExactly(t, kept, []string{"sensitive-data.aws-access-key secrets/aws-sibling.env"})
	if summaries[0].Suppressed != 1 {
		t.Fatalf("suppressed = %d, want 1", summaries[0].Suppressed)
	}
}

// TestSuppressedFindingsLeaveScoringAndExitCodes verifies sensitive exclusions remove a finding the way the existing suppression channel does.
//
// The error-severity AWS key leaves the finding list, the counts and the resolved exit code, so a report that fails on errors exits 0.
// The suppressions audit row still records the one finding it removed.
// Returns no value.
func TestSuppressedFindingsLeaveScoringAndExitCodes(t *testing.T) {
	findings := []finding.Finding{{
		RuleID:   "sensitive-data.aws-access-key",
		File:     "secrets/aws.env",
		Severity: finding.SeverityError,
		Pillar:   finding.PillarSensitiveData,
	}}
	exclusions := []SensitiveExclusion{{
		Rule:   "sensitive-data.aws-access-key",
		Path:   "secrets/aws.env",
		Reason: "Synthetic AWS key used by the redaction corpus; not a live credential.",
	}}

	kept, summaries := ApplySensitiveExclusions(findings, exclusions)
	report := NewReport(ReportInput{
		Root:         "/repo",
		Inputs:       []string{"."},
		Format:       "json",
		FailOn:       finding.FailThresholdError,
		Scanned:      []string{"secrets/aws.env"},
		Findings:     kept,
		Suppressions: summaries,
	})

	if report.Summary.FindingsCount != 0 {
		t.Fatalf("findingsCount = %d, want 0", report.Summary.FindingsCount)
	}
	if report.Summary.ExitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", report.Summary.ExitCode)
	}
	if report.Suppressions[0].Suppressed != 1 {
		t.Fatalf("audit suppressed = %d, want 1", report.Suppressions[0].Suppressed)
	}
}

// TestSuppressionAuditSerialisesTheFamilyShape pins the direct JSON encoding of one suppression summary from ApplySensitiveExclusions.
//
// It also proves the row carries configuration text only, never a message excerpt, preview, or matched value.
// Returns no value.
func TestSuppressionAuditSerialisesTheFamilyShape(t *testing.T) {
	exclusions := []SensitiveExclusion{{
		Rule:   "sensitive-data.aws-access-key",
		Path:   "secrets/aws.env",
		Reason: "Synthetic AWS key used by the redaction corpus; not a live credential.",
	}}
	_, summaries := ApplySensitiveExclusions(corpusFindings(), exclusions)

	encoded, err := json.Marshal(summaries[0])
	if err != nil {
		t.Fatalf("marshal audit row: %v", err)
	}
	want := `{"index":0,"rule":"sensitive-data.aws-access-key","paths":["secrets/aws.env"],"symbol":null,"reason":"Synthetic AWS key used by the redaction corpus; not a live credential.","suppressed":2}`
	if string(encoded) != want {
		t.Fatalf("audit row =\n%s\nwant\n%s", encoded, want)
	}
	// The corpus AWS messages contain the word redacted, so finding it here means finding message text leaked into the audit row.
	if strings.Contains(string(encoded), "redacted") {
		t.Fatal("audit row carries finding message material")
	}
}

// TestReportAlwaysCarriesASuppressionsArray verifies the machine report publishes an empty suppressions array rather than null.
// A project that configured no exclusions still gets the key, so consumers can read it unconditionally.
// Returns no value.
func TestReportAlwaysCarriesASuppressionsArray(t *testing.T) {
	report := NewReport(ReportInput{
		Root:    "/repo",
		Inputs:  []string{"."},
		Format:  "json",
		FailOn:  finding.FailThresholdWarning,
		Scanned: []string{"main.go"},
	})
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !strings.Contains(string(encoded), `"suppressions":[]`) {
		t.Fatal("report without exclusions did not publish an empty suppressions array")
	}
}

// TestBuiltInTestPathMatchesAsEveryPortDoes pins the two comparisons gruff-go once made differently from the other ports.
//
// Case folds over ASCII letters only, so a dotted capital I never becomes a plain i.
// A backslash separates directories even on Unix, as the other four ports split on it.
// Returns no value.
func TestBuiltInTestPathMatchesAsEveryPortDoes(t *testing.T) {
	cases := map[string]bool{
		"Tests/Fixtures/keys.json": true,
		"src/keys_test.go":         true,
		"web/login.spec.mts":       true,
		"web/keys.test.cts":        true,
		"a\\tests\\keys.json":      true,
		"F\u0130XTURES/keys.json":  false,
		"src/latest.json":          false,
		"src/contest/keys.json":    false,
	}
	for displayPath, want := range cases {
		if got := IsBuiltInTestPath(displayPath); got != want {
			t.Errorf("IsBuiltInTestPath(%q) = %v, want %v", displayPath, got, want)
		}
	}
}
