// Exercise inline suppression as a developer sees it in a scan.
//
// A matching comment should remove the finding and record a reason. A directive inside a string or literal block should leave the finding visible.
// The fixtures cover Go, YAML, and dotenv, including cases where only one supported check should be suppressed.
package analysis

import (
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/rule"
)

// inlineFinding builds a finding at one line of main.go, so each case names only the rule, pillar and line.
//
// It returns a main.go fixture where ruleID and pillar determine which suppression directives apply and line is the 1-based finding location.
// Other fields remain zero.
func inlineFinding(ruleID string, pillar finding.Pillar, line int) finding.Finding {
	return finding.Finding{RuleID: ruleID, File: "main.go", Pillar: pillar, Location: &finding.Location{Line: line}}
}

// TestDotenvVariantSuppressions checks that discovered dotenv variants recognize real comments.
// Returns no value.
func TestDotenvVariantSuppressions(t *testing.T) {
	comments := suppressionCommentsByLine(".env.local", "NOTE=\" #nosec\"\nKEY=sample #nosec G101\n")
	// A dotenv value and an actual directive share the same text, but only the directive can hide a finding.
	if len(comments[1]) != 0 || len(comments[2]) != 1 {
		t.Fatalf("comments = %#v, want only the directive on line 2", comments)
	}
}

// TestGruffDirectivePrefilterKeepsAllSpellings checks each letter case and each offset in the five-byte search window.
// The reference expression must accept each directive and the quick check must keep it visible.
// Returns no value.
func TestGruffDirectivePrefilterKeepsAllSpellings(t *testing.T) {
	// A top-level literal is mandatory in every match, including any future suffix alternatives.
	expr, err := syntax.Parse(gruffDirective.String(), syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	required := false
	for _, part := range expr.Sub {
		if part.Op == syntax.OpLiteral && strings.EqualFold(string(part.Rune), "gruff") {
			required = true
		}
	}
	if expr.Op != syntax.OpConcat || !required {
		t.Fatal("the directive expression must require gruff for the quick check to be safe")
	}

	for mask := range 1 << len("gruff") {
		word := []byte("gruff")
		for index := range word {
			if mask&(1<<index) != 0 {
				word[index] -= 'a' - 'A'
			}
		}
		for _, action := range []string{"disable", "disable-next", "disable-file"} {
			for offset := range len(word) {
				text := "// frugf " + strings.Repeat(" ", offset) + string(word) + " :\t" + action + " = size.function-length"
				if !gruffDirective.MatchString(text) || !hasGruffDirective(text) {
					t.Fatalf("missed valid directive %q", text)
				}
			}
		}
	}
}

// TestYAMLBlockTextDoesNotSuppressFindings preserves the declared block indentation after a deeper first line.
// Returns no value.
func TestYAMLBlockTextDoesNotSuppressFindings(t *testing.T) {
	source := "steps:\r\n  - run: |2\r\n\r\n        echo sample\r\n      # zizmor: ignore[unpinned-uses]\r\n  - uses: actions/checkout@v4 # zizmor: ignore[unpinned-uses]\r\n"
	comments := suppressionCommentsByLine(".github/workflows/ci.yml", source)
	// The YAML script is data even with explicit indentation. The comment beside the action can suppress it.
	if len(comments[5]) != 0 || len(comments[6]) != 1 {
		t.Fatalf("comments = %#v, want only the directive on line 6", comments)
	}
}

// TestInlineCommentsSuppressOnlyTheChecksSection13cNames walks each comment form section 13c decides for gruff-go.
//
// Controls keep reporting: gosec G304, G101 and nolint:funlen leave security findings, bare nosec leaves function length.
// Sibling lines and lines below a comment that shares its line with code stay kept, as does the rationale rule on its own comment.
// Returns no value.
func TestInlineCommentsSuppressOnlyTheChecksSection13cNames(t *testing.T) {
	cases := []struct {
		name     string
		source   string
		finding  finding.Finding
		suppress bool
	}{
		{"gosec check above the call", "// #nosec G204 -- fixed git arguments\nrun()", inlineFinding("security.shell-command", finding.PillarSecurity, 2), true},
		{"gosec check on the line", "run() // #nosec G204", inlineFinding("security.shell-command", finding.PillarSecurity, 1), true},
		{"unrelated gosec check", "// #nosec G304 -- explicit path\nrun()", inlineFinding("security.shell-command", finding.PillarSecurity, 2), false},
		{"gosec G101 covers sensitive data", `url := "postgres://app:secret@db/orders" // #nosec G101 -- fixture`, inlineFinding("sensitive-data.connection-string", finding.PillarSensitiveData, 1), true},
		{"gosec G101 leaves security rules", "// #nosec G101\nrun()", inlineFinding("security.shell-command", finding.PillarSecurity, 2), false},
		{"bare nosec covers sensitive data", `url := "postgres://app:secret@db/orders" // #nosec -- fixture`, inlineFinding("sensitive-data.connection-string", finding.PillarSensitiveData, 1), true},
		{"directive in a Go string", `run("#nosec G204")`, inlineFinding("security.shell-command", finding.PillarSecurity, 1), false},
		{"bare nosec leaves function length", "// #nosec\nfunc long() {", inlineFinding("size.function-length", finding.PillarSize, 2), false},
		{"nolint gosec in a list", `url := "postgres://app:secret@db/orders" //nolint:gosec,goconst`, inlineFinding("sensitive-data.connection-string", finding.PillarSensitiveData, 1), true},
		{"nolint funlen above the function", "//nolint:funlen // setup stays linear\nfunc long() {", inlineFinding("size.function-length", finding.PillarSize, 2), true},
		{"nolint all above the function", "//nolint:all\nfunc long() {", inlineFinding("size.function-length", finding.PillarSize, 2), true},
		{"bare nolint above the function", "//nolint\nfunc long() {", inlineFinding("size.function-length", finding.PillarSize, 2), true},
		{"nolint funlen leaves security", "//nolint:funlen\nrun()", inlineFinding("security.shell-command", finding.PillarSecurity, 2), false},
		{"comment above shares its line with code", "x := 1 // #nosec G204\nrun()", inlineFinding("security.shell-command", finding.PillarSecurity, 2), false},
		{"sibling line keeps reporting", "// #nosec G204\nrun()\nrun()", inlineFinding("security.shell-command", finding.PillarSecurity, 3), false},
		{"zizmor audit on the uses line", "    - uses: actions/checkout@v4 # zizmor: ignore[unpinned-uses]", inlineFinding("security.github-actions-unpinned-action", finding.PillarSecurity, 1), true},
		{"rationale rule on the bare comment", "// #nosec\nrun()", inlineFinding("docs.suppression-without-rationale", finding.PillarDocumentation, 1), false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			item := testCase.finding
			// The workflow fixture needs YAML comment syntax, while the other examples exercise Go comments.
			if item.RuleID == "security.github-actions-unpinned-action" {
				item.File = ".github/workflows/ci.yml"
			}
			kept, summaries, suppressed := ApplyInlineSuppressions([]finding.Finding{item}, nil, map[string]string{item.File: testCase.source})
			if got := len(suppressed) == 1; got != testCase.suppress {
				t.Fatalf("suppressed = %v, want %v (kept %#v, rows %#v)", got, testCase.suppress, kept, summaries)
			}
			if len(kept)+len(suppressed) != 1 {
				t.Fatalf("kept %d and suppressed %d, want one finding accounted for", len(kept), len(suppressed))
			}
		})
	}
}

// TestInlineRowsFollowTheBuiltInRows proves the audit rows: one inline row per file and rule, numbered after the built-in rows.
//
// Two commented lines must merge into one row with the contract's inline source and section 13c reason; uncommented line 4 stays kept.
// It also checks the suppressed count and that the first suppressed finding's justification carries the row's reason.
// Returns no value.
func TestInlineRowsFollowTheBuiltInRows(t *testing.T) {
	builtIn := []SuppressionSummary{
		{Index: 0, Rule: "sensitive-data.high-entropy-string", Paths: []string{"go.sum"}, Reason: "lockfile", Suppressed: 3, Source: SuppressionSourceBuiltIn},
		{Index: 1, Rule: "security.shell-command", Paths: []string{"main_test.go"}, Reason: BuiltInSecurityTestPathReason, Suppressed: 1, Source: SuppressionSourceBuiltIn},
	}
	findings := []finding.Finding{
		inlineFinding("security.shell-command", finding.PillarSecurity, 2),
		inlineFinding("security.shell-command", finding.PillarSecurity, 3),
		inlineFinding("security.shell-command", finding.PillarSecurity, 4),
	}
	source := "// #nosec G204\nrun() // #nosec G204\nrun() // #nosec G204\nrun()"
	kept, summaries, suppressed := ApplyInlineSuppressions(findings, builtIn, map[string]string{"main.go": source})
	if len(kept) != 1 || kept[0].Location.Line != 4 {
		t.Fatalf("kept = %#v, want only the uncommented line 4", kept)
	}
	if len(summaries) != 3 {
		t.Fatalf("rows = %#v, want the two built-in rows and one inline row", summaries)
	}
	row := summaries[2]
	if row.Index != 2 || row.Source != SuppressionSourceInline || row.Rule != "security.shell-command" || row.Paths[0] != "main.go" || row.Suppressed != 2 {
		t.Fatalf("inline row = %#v, want index 2, source inline, main.go, 2 suppressed", row)
	}
	if row.Reason != "Another tool's suppression comment names this check, so the finding is suppressed where it was written." {
		t.Fatalf("reason = %q, want the section 13c wording", row.Reason)
	}
	if len(suppressed) != 2 || suppressed[0].Justification != row.Reason {
		t.Fatalf("suppressed = %#v, want two findings justified by the row's reason", suppressed)
	}
}

// TestAnalyzeCountsAnInlineSuppressionAndKeepsTheRationaleFinding runs the whole Analyze pipeline on a temporary main.go.
//
// A nolint:funlen comment above one long function suppresses it and counts in one inline row; its unsuppressed sibling still reports.
// The rationale-free comment on line 4 still draws gruff-go's own docs.suppression-without-rationale finding where it was written.
// Returns no value.
func TestAnalyzeCountsAnInlineSuppressionAndKeepsTheRationaleFinding(t *testing.T) {
	root := t.TempDir()
	body := strings.Repeat("\t_ = 1\n", 90)
	writeFile(t, root, "main.go", "// Package main is a fixture.\npackage main\n\n//nolint:funlen\nfunc suppressed() {\n"+body+
		"}\n\n// reported is the unsuppressed sibling.\nfunc reported() {\n"+body+"}\n")
	t.Chdir(root)

	report, err := Analyze(Options{Paths: []string{"."}, Registry: rule.Defaults(), FailOn: finding.FailThresholdNone})
	if err != nil {
		t.Fatal(err)
	}
	lengthSymbols := []string{}
	rationaleLines := []int{}
	for _, item := range report.Findings {
		switch item.RuleID {
		case "size.function-length":
			lengthSymbols = append(lengthSymbols, item.Symbol)
		case "docs.suppression-without-rationale":
			rationaleLines = append(rationaleLines, item.Location.Line)
		}
	}
	if len(lengthSymbols) != 1 || lengthSymbols[0] != "reported" {
		t.Fatalf("function-length findings on %v, want only the unsuppressed sibling", lengthSymbols)
	}
	if len(rationaleLines) != 1 || rationaleLines[0] != 4 {
		t.Fatalf("rationale findings on lines %v, want the bare comment on line 4", rationaleLines)
	}
	var inline []SuppressionSummary
	for _, row := range report.Suppressions {
		if row.Source == SuppressionSourceInline {
			inline = append(inline, row)
		}
	}
	if len(inline) != 1 || inline[0].Rule != "size.function-length" || inline[0].Suppressed != 1 {
		t.Fatalf("inline rows = %#v, want one size.function-length row counting 1", inline)
	}
	if len(report.Suppressed) != 1 || report.Suppressed[0].Finding.Symbol != "suppressed" {
		t.Fatalf("suppressed findings = %#v, want the commented function kept for SARIF", report.Suppressed)
	}
}
