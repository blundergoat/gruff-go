// Package cli tests what happens to a user's saved reviews across successive CLI runs.
package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBaselineWriteCoverage starts every attempted replacement with the same full review.
// Returns no value.
func TestBaselineWriteCoverage(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	const config = "schemaVersion: gruff-go.config.v0.1\nrules:\n  size.function-length:\n    threshold: 5\n    severity: warning\n"
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, "loose.yaml", strings.Replace(config, "threshold: 5", "threshold: 100", 1))
	writeFile(t, root, "legacy.json", `{"schemaVersion":"gruff-go.baseline.v0.1","findings":[]}`)
	writeFile(t, root, "one/a.go", complexFixture())
	writeFile(t, root, "two/b.go", complexFixture())
	const dest = "reviews.json"
	save := []string{"analyse", "--generate-baseline", dest}
	if out, err, code := runGoldenCLI(save...); code != 0 {
		t.Fatal(code, out, err)
	}
	original, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"analyse", "one", "--generate-baseline", dest},
		{"baseline", "--out", dest, "two"},
		{"baseline", "--migrate-baseline", "legacy.json", "--out", dest, "two"},
		{"analyse", "--profile", "security", "--generate-baseline", dest},
		{"analyse", "--include-rule", "complexity.cognitive", "--generate-baseline", dest},
		{"analyse", "--no-config", "--generate-baseline", dest},
		{"analyse", "--config", "loose.yaml", "--generate-baseline", dest},
		{"analyse", "--deep-scan-budget", "2:2000000", "--generate-baseline", dest},
	} {
		out, diagnostic, status := runGoldenCLI(args...)
		after, readErr := os.ReadFile(dest)
		if status != 2 || !strings.Contains(diagnostic, "--force") || !bytes.Equal(original, after) || readErr != nil {
			t.Fatalf("%v: exit %d, output %q %q, read %v", args, status, out, diagnostic, readErr)
		}
	}
	writeFile(t, root, ".gruff-go.yaml", config+"paths:\n  ignore:\n    - two\n")
	if out, err, code := runGoldenCLI(save...); code != 0 {
		t.Fatal(code, out, err)
	}
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, dest, string(original))
	for _, args := range [][]string{append(save, "one", "--force"), append(save, "one")} {
		if out, err, code := runGoldenCLI(args...); code != 0 {
			t.Fatal(args, code, out, err)
		}
	}
	if _, status := runBaselineGateAnalyse(t, "analyse", "--baseline", dest, "--format", "json"); status != 1 {
		t.Fatal("the omitted file must surface after a forced replacement")
	}
}

// TestBoundedProjectComparison protects a saved review when a looser override hides it
// and the project's ordinary scan skips deep analysis. Returns nothing.
func TestBoundedProjectComparison(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	const config = "schemaVersion: gruff-go.config.v0.1\nrules:\n  complexity.cognitive:\n    threshold: 5\n"
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, "loose.yaml", strings.Replace(config, "threshold: 5", "threshold: 200", 1))
	writeFile(t, root, "sample.go", complexFixture())
	save := []string{"analyse", "--include-rule", "complexity.cognitive", "--generate-baseline", "reviews.json"}
	if out, diagnostic, status := runGoldenCLI(save...); status != 0 || !strings.Contains(out, "1 accepted") {
		t.Fatal(status, out, diagnostic)
	}
	before, err := os.ReadFile("reviews.json")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, ".gruff-go.yaml", config+"deepScanBudget:\n  enabled: true\n  maxLines: 1\n  maxBytes: 99\n")
	_, diagnostic, status := runGoldenCLI(append(save, "--config", "loose.yaml")...)
	after, err := os.ReadFile("reviews.json")
	if status != 2 || !strings.Contains(diagnostic, "--force") || err != nil || !bytes.Equal(before, after) {
		t.Fatal(status, diagnostic, err)
	}
}

// TestBaselineInputOperands checks both flag orders with force. The CLI must preserve the
// source bytes and write the default baseline. It returns nothing.
func TestBaselineInputOperands(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	for name, contents := range map[string]string{"go.mod": "module example.org/sample\n\ngo 1.24\n", "settings.yaml": "workers: 2\n"} {
		writeFile(t, root, name, contents)
		for _, args := range [][]string{{"--generate-baseline", name}, {name, "--generate-baseline"}} {
			out, diagnostic, status := runGoldenCLI(append([]string{"analyse", "--no-config", "--force"}, args...)...)
			after, err := os.ReadFile(name)
			if status != 0 || !strings.Contains(out, "gruff-baseline.json") || err != nil || string(after) != contents {
				t.Fatal(args, status, out, diagnostic, err)
			}
		}
	}
}

// TestChildCannotRetireParentReview verifies that a different file with the same relative name
// cannot discharge a parent review. It returns nothing and checks the refusal and retained bytes through t.
func TestChildCannotRetireParentReview(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	const config = "schemaVersion: gruff-go.config.v0.1\n"
	writeFile(t, root, ".gruff-go.yaml", config)
	writeFile(t, root, "src/sample.go", complexFixture())
	generateUserBaseline(t, "reviews.json")
	before, err := os.ReadFile("reviews.json")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "child/.gruff-go.yaml", config)
	writeFile(t, root, "child/src/sample.go", "package example\n")
	t.Chdir(filepath.Join(root, "child"))
	_, diagnostic, code := runGoldenCLI("analyse", "--generate-baseline", "../reviews.json")
	after, err := os.ReadFile("../reviews.json")
	if code != 2 || !strings.Contains(diagnostic, "--force") || err != nil || !bytes.Equal(before, after) {
		t.Fatalf("child save returned %d, diagnostic %q, read error %v", code, diagnostic, err)
	}
}

// TestBaselineWriteFailures checks both writer entry points and the unconditional changed-line refusal.
// Returns no value.
func TestBaselineWriteFailures(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "a.go", complexFixture())
	const dest = "gruff-baseline.json"
	generateUserBaseline(t, dest)
	before, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"baseline", "--out"},
		{"analyse", "--generate-baseline", "--diff", "-", "--force"},
		{"analyse", "--generate-baseline", dest, "--force", "missing.go"},
		{"baseline", "--out", dest, "--force", "missing.go"},
	} {
		out, diagnostic, code := runGoldenCLI(args...)
		after, err := os.ReadFile(dest)
		if code != 2 || err != nil || !bytes.Equal(before, after) || strings.Contains(out, "wrote") {
			t.Fatalf("%v: exit %d, %s %s", args, code, out, diagnostic)
		}
	}
	if _, err := os.Stat("--"); !os.IsNotExist(err) {
		t.Fatal("missing value became a filename")
	}
}

// TestBaselineDestinations verifies discovery from below the root and typed paths inside and outside it.
// Returns no value.
func TestBaselineDestinations(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\n")
	writeFile(t, root, "one/a.go", complexFixture())
	t.Chdir(filepath.Join(root, "one"))
	out, err, code := runGoldenCLI("analyse", ".", "--fail-on", "advisory", "--generate-baseline")
	if code != 0 || !strings.Contains(out, "gruff-baseline.json") || !strings.Contains(out, "1 accepted") {
		t.Fatal(code, out, err)
	}
	if _, err := os.Stat(filepath.Join(root, "gruff-baseline.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("--"); !os.IsNotExist(err) {
		t.Fatal("synthetic terminator written")
	}
	report, status := runBaselineGateAnalyse(t, "analyse", "--format", "json")
	if status != 0 || report.Baseline.SuppressedFindings != 1 {
		t.Fatalf("plain rescan: %+v", report.Baseline)
	}
	for _, dest := range []string{"typed.json", filepath.Join(t.TempDir(), "outside.json")} {
		out, err, code = runGoldenCLI("analyse", "--generate-baseline", dest)
		if code != 0 || !strings.Contains(out, "--baseline "+dest) {
			t.Fatal(code, out, err)
		}
		loaded := analyseJSONReport(t, "--baseline", dest)["baseline"].(map[string]any)
		_, hasPath := loaded["path"]
		if loaded["suppressedFindings"] != float64(1) || hasPath == filepath.IsAbs(dest) {
			t.Fatal(loaded)
		}
	}
}

// TestBaselineWriteGate keeps an ineligible finding visible without printing its value.
// Returns no value.
func TestBaselineWriteGate(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\nrules:\n  sensitive-data.aws-access-key:\n    enabled: true\n")
	writeFile(t, root, "fixture.go", sensitiveExclusionFixture())
	writeFile(t, root, "other/a.go", complexFixture())
	for _, gate := range []struct {
		flags []string
		exit  int
	}{{nil, 1}, {[]string{"--fail-on", "none"}, 0}, {[]string{"--fail-on", "advisory"}, 1}, {[]string{"--fail-on", "none", "--fail-on-new"}, 1}} {
		out, err, code := runGoldenCLI(append([]string{"analyse", "--generate-baseline"}, gate.flags...)...)
		if code != gate.exit || !strings.Contains(out, "1 sensitive") || !strings.Contains(out, "0 with #") || strings.Contains(out+err, strings.Repeat("Q", 16)) {
			t.Fatalf("%v: exit %d, %s %s", gate, code, out, err)
		}
	}
	writeFile(t, root, ".gruff-go.yaml", "schemaVersion: gruff-go.config.v0.1\nfailOn:\n  analyse: none\nrules:\n  sensitive-data.aws-access-key:\n    enabled: true\n")
	if out, err, code := runGoldenCLI("baseline", "--out", "reviewed.json"); code != 0 || !strings.Contains(out, "1 sensitive") {
		t.Fatal(code, out, err)
	}
}

// sharedNameSource returns a.go with two local variables of the given name, functions named tmp and Other, and a method named tmp.
// Both functions take one parameter too many, and tmp is a placeholder name for a variable. No other rule warns.
func sharedNameSource(variable string) string {
	return `// Package sample holds two variables and two wide functions.
package sample

// Total returns three.
func Total() int {
	` + variable + ` := 3
	return ` + variable + `
}

// Count returns four.
func Count() int {
	` + variable + ` := 4
	return ` + variable + `
}

// tmp returns the sum of a, b, c, d, e, f, g, h and i.
func tmp(a, b, c, d, e, f, g, h, i int) int { return a + b + c + d + e + f + g + h + i }

// Other returns the sum of a, b, c, d, e, f, g, h and i.
func Other(a, b, c, d, e, f, g, h, i int) int { return tmp(a, b, c, d, e, f, g, h, i) }

// Box holds nothing.
type Box struct{}

// tmp returns five.
func (Box) tmp() int { return 5 }
`
}

// writeV3Baseline saves rows of rule and subject for a.go in the format gruff-go 0.8 wrote.
// rel is the new file's path under root. It returns the bytes written.
func writeV3Baseline(t *testing.T, root, rel string, rows ...[2]string) []byte {
	t.Helper()
	occurrences := []map[string]any{}
	for _, row := range rows {
		digest := sha256.Sum256([]byte("go\x00" + row[0] + "\x00a.go\x00" + row[1]))
		occurrences = append(occurrences, map[string]any{"identity": hex.EncodeToString(digest[:])[:16], "count": 1, "ruleId": row[0], "path": "a.go", "subject": row[1]})
	}
	slices.SortFunc(occurrences, func(left, right map[string]any) int {
		return strings.Compare(left["identity"].(string), right["identity"].(string))
	})
	saved, err := json.Marshal(map[string]any{
		"schemaVersion": "gruff.baseline.v3", "toolLanguage": "go", "generatedAt": "2026-12-28T08:10:45Z", "occurrences": occurrences,
		"sensitive": map[string]any{"eligible": false, "reason": "x", "counts": map[string]any{"total": 0, "byRule": map[string]any{}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, rel, string(saved))
	return saved
}

// TestFixingAVariableKeepsTheReviewOfItsNamesake reviews warnings on two variables and a function named tmp, then renames the variables.
// The function used to take a variable's number, so its reviewed warning came back as new.
// Returns no value.
func TestFixingAVariableKeepsTheReviewOfItsNamesake(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "a.go", sharedNameSource("tmp"))
	generateUserBaseline(t, "saved.json")
	reviewed, _ := runBaselineGateAnalyse(t, "analyse", "--no-config", "--format", "json", "--baseline", "saved.json")
	writeFile(t, root, "a.go", sharedNameSource("sum"))
	report, _ := runBaselineGateAnalyse(t, "analyse", "--no-config", "--format", "json", "--baseline", "saved.json")
	if len(reviewed.Findings) != 0 || len(report.Findings) != 0 || report.Baseline.ResolvedFindings != 2 {
		t.Fatalf("before = %#v, after = %#v, resolved = %d; want only the two variables resolved", reviewed.Findings, report.Findings, report.Baseline.ResolvedFindings)
	}
}

// TestAV3ReviewOfASharedNameNeedsCheckingAgain reads a v3 file in which two variables came before the function with their name.
//
// Those reviews show as new and are never counted as resolved, one notice counts them, and every other review still applies.
// Returns no value.
func TestAV3ReviewOfASharedNameNeedsCheckingAgain(t *testing.T) {
	const parameters, naming = "size.parameter-count", "naming.identifier-quality"
	after := [][2]string{{parameters, "tmp#1"}, {naming, "tmp#2"}, {parameters, "Other#1"}}
	mixed := [][2]string{{naming, "tmp#1"}, {naming, "tmp#2"}, {parameters, "tmp#3"}, {parameters, "Other#1"}}
	// The v3 method had number three and no warning, so no row shows that the function above it had number two.
	beforeMethod := [][2]string{{naming, "tmp#1"}, {parameters, "tmp#2"}, {parameters, "Other#1"}}
	optional := [][2]string{{"naming.acronym-case", "tmp#1"}, {parameters, "tmp#2"}, {parameters, "Other#1"}}
	for name, journey := range map[string]struct {
		variable         string
		rows             [][2]string
		shown, uncertain int
		// hookNotice says whether a finding in the edit could be the one an uncertain review was about.
		hookNotice bool
	}{
		"the variables still warn":    {"tmp", mixed, 3, 3, true},
		"the variables were fixed":    {"sum", mixed, 1, 3, true},
		"a clean method came last":    {"sum", beforeMethod, 1, 2, true},
		"an optional rule warned":     {"sum", optional, 1, 2, true},
		"the variable came after":     {"sum", after, 0, 0, false},
		"no variable was ever warned": {"sum", [][2]string{{parameters, "tmp#1"}, {parameters, "Other#1"}}, 0, 0, false},
	} {
		root := t.TempDir()
		t.Chdir(root)
		writeFile(t, root, "a.go", sharedNameSource(journey.variable))
		writeV3Baseline(t, root, "saved.json", journey.rows...)
		report, _ := runBaselineGateAnalyse(t, "analyse", "--no-config", "--format", "json", "--baseline", "saved.json")
		if len(report.Findings) != journey.shown || (journey.uncertain > 0 && report.Baseline.ResolvedFindings != 0) {
			t.Errorf("%s: findings = %#v, resolved = %d; want %d shown and no uncertain review resolved", name, report.Findings, report.Baseline.ResolvedFindings, journey.shown)
		}
		notice := fmt.Sprintf("Cannot confirm declaration ownership for %d Go v3 review(s)", journey.uncertain)
		if shown := strings.Contains(fmt.Sprintf("%+v", report.Diagnostics), notice); shown != (journey.uncertain > 0) {
			t.Errorf("%s: diagnostics = %+v, want %q only when a review is uncertain", name, report.Diagnostics, notice)
		}

		// A hook reports the format it read, and mentions only the reviews of the lines it was asked about.
		for ranges, noticed := range map[string]bool{"1-99": journey.hookNotice, "2-2": false} {
			out, _, code := runGoldenCLI("hook", "--no-config", "--baseline", "saved.json", "--changed-ranges", ranges, "a.go")
			if code != 0 || !strings.Contains(out, "\"gruff.baseline.v3\"") || strings.Contains(out, "baseline-review-required") != noticed {
				t.Errorf("%s: hook over %s exited %d: %s", name, ranges, code, out)
			}
		}
	}
}

// TestTheV3BaselineIsNeverReplaced saves over gruff-go's own v3 file by its default name, another name and a link.
// Version 0.8 cannot read v4, so not even --force may take away the file a developer would go back to.
// Returns no value.
func TestTheV3BaselineIsNeverReplaced(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeFile(t, root, "a.go", sharedNameSource("sum"))
	for _, rel := range []string{"gruff-baseline.json", "reviewed.json"} {
		saved := writeV3Baseline(t, root, rel, [2]string{"size.parameter-count", "tmp#1"})
		link := "link-to-" + rel
		if err := os.Symlink(rel, link); err != nil {
			t.Skip("this system does not allow links")
		}
		for _, command := range [][]string{
			{"baseline", "--no-config", "--force", "--out", rel, "a.go"},
			{"baseline", "--no-config", "--force", "--out", link, "a.go"},
			{"analyse", "--no-config", "--force", "--generate-baseline", rel, "a.go"},
		} {
			_, stderr, code := runGoldenCLI(command...)
			if code != 2 || !strings.Contains(stderr, "Keep the Go v3 baseline for rollback") {
				t.Errorf("%v exited %d: %s", command, code, stderr)
			}
		}
		if kept, err := os.ReadFile(rel); err != nil || !bytes.Equal(kept, saved) {
			t.Errorf("%s changed: %v", rel, err)
		}
	}
	generateUserBaseline(t, "separate.json", "a.go")
	generateUserBaseline(t, "separate.json", "a.go")
	if written, err := os.ReadFile("separate.json"); err != nil || !bytes.Contains(written, []byte("\"gruff.baseline.v4\"")) {
		t.Errorf("a new file must be v4: %v", err)
	}
}
