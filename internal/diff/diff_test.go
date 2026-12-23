// Package diff tests cover patch parsing, changed-line filtering, and git invocation.
//
// They exercise both the in-process Parse path and the FromGit and FromMode paths, which call git in a temporary directory.
// A failure here means a run scoped to changed lines may keep findings outside the user's edit or drop findings inside it.
package diff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// TestParseStdinDistinguishesEmptyChangesFromInvalidInput protects the result developers see after piping a patch into Gruff.
// An empty Git diff can pass. Unrelated text and unusable hunk headers must stop the changed-code scan.
// Returns no value.
func TestParseStdinDistinguishesEmptyChangesFromInvalidInput(t *testing.T) {
	const headers = "--- a/main.go\n+++ b/main.go\n"
	cases := []struct {
		name      string
		patch     string
		wantPaths []string
		wantError bool
	}{
		{name: "empty pipe"},
		{name: "file change", patch: headers + "@@ -1 +1 @@\n-old\n+new\n", wantPaths: []string{"main.go"}},
		{name: "rename", patch: "diff --git a/a.go b/b.go\nsimilarity index 100%\nrename from a.go\nrename to b.go\n", wantPaths: []string{"b.go"}},
		{name: "deleted file", patch: "--- a/gone.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"},
		{name: "unrelated text", patch: "git: could not read input\n", wantError: true},
		{name: "truncated headers", patch: headers, wantError: true},
		{name: "bad hunk header", patch: headers + "@@ missing range @@\n", wantError: true},
		{name: "range longer than patch", patch: headers + "@@ -1 +1,100 @@\n-old\n+new\n", wantError: true},
	}
	// Run valid and failing comparisons through the same entry point to protect the empty-input contract.
	for _, comparison := range cases {
		t.Run(comparison.name, func(t *testing.T) {
			changed, err := ParseStdin([]byte(comparison.patch))
			// A false success would let CI interpret an invalid comparison as an empty patch.
			if (err != nil) != comparison.wantError {
				t.Fatalf("ParseStdin error = %v, want error %t", err, comparison.wantError)
			}
			// A valid comparison must retain the source paths the user asked to check.
			if !slices.Equal(changed.ChangedFiles, comparison.wantPaths) {
				t.Fatalf("changed paths = %v, want %v", changed.ChangedFiles, comparison.wantPaths)
			}
		})
	}
}

// TestParseAndFilterChangedLines verifies hunk parsing and filtering against changed lines.
// It expects sorted a.go and b.go paths, one kept finding and two filtered findings.
// Returns no value.
func TestParseAndFilterChangedLines(t *testing.T) {
	changed := Parse("main", []byte(`diff --git a/a.go b/a.go
--- a/a.go
+++ b/a.go
@@ -1,0 +2,2 @@
+if a {}
+if b {}
diff --git a/b.go b/b.go
--- a/b.go
+++ b/b.go
@@ -9 +10 @@
+changed
`))
	if len(changed.ChangedFiles) != 2 || changed.ChangedFiles[0] != "a.go" || changed.ChangedFiles[1] != "b.go" {
		t.Fatalf("changed files = %#v, want sorted a.go/b.go", changed.ChangedFiles)
	}
	// The +2,2 hunk covers a.go lines 2 and 3, so only the line 2 finding stays; line 4 and c.go, a file outside the diff, are filtered.
	items := []finding.Finding{
		{RuleID: "r", File: "a.go", Location: &finding.Location{Line: 2}},
		{RuleID: "r", File: "a.go", Location: &finding.Location{Line: 4}},
		{RuleID: "r", File: "c.go", Location: &finding.Location{Line: 1}},
	}
	result := Filter(items, changed)
	if len(result.Findings) != 1 || result.FilteredFindings != 2 {
		t.Fatalf("result = %#v, want one kept and two filtered", result)
	}
}

// TestParseIgnoresDeletedOnlyFiles verifies fully deleted files yield no changed entries.
// A failure means a file the diff removes, shown as +++ /dev/null, would still be listed as changed with nothing left to scan.
// Returns no value.
func TestParseIgnoresDeletedOnlyFiles(t *testing.T) {
	changed := Parse("main", []byte(`diff --git a/deleted.go b/deleted.go
--- a/deleted.go
+++ /dev/null
@@ -1 +0,0 @@
-package deleted
`))
	if len(changed.ChangedFiles) != 0 {
		t.Fatalf("changed files = %#v, want none for deleted-only diff", changed.ChangedFiles)
	}
}

// TestBinaryPatchSelectsOnlySurvivingFiles checks a Git binary patch for source files marked -diff.
// With no text hunks a surviving file needs whole-file review. A deletion has no destination. Returns no value.
func TestBinaryPatchSelectsOnlySurvivingFiles(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q")
	writeFile(t, root, ".gitattributes", "*.go -diff\n")
	writeFile(t, root, "old.go", "package sample\n")
	writeFile(t, root, "file name.go", "package sample\n")
	runGit(t, root, "add", ".")
	writeFile(t, root, "file name.go", "package sample\nconst Added = 1\n")
	if err := os.Remove(filepath.Join(root, "old.go")); err != nil {
		t.Fatal(err)
	}

	for _, option := range []string{"--binary", "--no-prefix"} {
		changed, err := ParseStdin(runGitOutput(t, root, "diff", option))
		if err != nil || !slices.Equal(changed.ChangedFiles, []string{"file name.go"}) {
			t.Fatalf("git diff %s: files = %v, err = %v", option, changed.ChangedFiles, err)
		}
		if _, ok := changed.WholeFiles["file name.go"]; !ok {
			t.Fatalf("git diff %s lost whole-file review", option)
		}
	}
}

// TestParseMarksNewFilesWholeFileChanged checks that a new-file diff retains a finding on line 99, beyond its added hunk.
// Returns no value.
func TestParseMarksNewFilesWholeFileChanged(t *testing.T) {
	changed := Parse("main", []byte(`diff --git a/new.go b/new.go
new file mode 100644
--- /dev/null
+++ b/new.go
@@ -0,0 +1,3 @@
+package main
+func main() {}
`))
	// Line 99 lies far past the hunk's added lines, so only whole-file marking can keep this finding.
	item := finding.Finding{RuleID: "r", File: "new.go", Location: &finding.Location{Line: 99}}
	result := Filter([]finding.Finding{item}, changed)
	if len(result.Findings) != 1 || result.FilteredFindings != 0 {
		t.Fatalf("result = %#v, want whole new file retained", result)
	}
}

// TestParseAnchorsDeletionOnlyHunk verifies a pure-deletion hunk in a still-present file records its anchor line.
//
// The hunk adds zero lines, so without the anchor the file's line map would hold no changed lines.
// Without that anchor, a finding on line 3 would be suppressed; the test checks that it is retained.
// Returns no value.
func TestParseAnchorsDeletionOnlyHunk(t *testing.T) {
	changed := Parse("main", []byte(`diff --git a/a.go b/a.go
--- a/a.go
+++ b/a.go
@@ -4,2 +3,0 @@
-removed one
-removed two
`))
	// The +3,0 header names new line 3, the line just before the two removed lines, as the anchor.
	if _, ok := changed.LinesByFile["a.go"][3]; !ok {
		t.Fatalf("changed lines = %#v, want deletion anchored at line 3", changed.LinesByFile["a.go"])
	}
	item := finding.Finding{RuleID: "r", File: "a.go", Location: &finding.Location{Line: 3}}
	result := Filter([]finding.Finding{item}, changed)
	if len(result.Findings) != 1 || result.FilteredFindings != 0 {
		t.Fatalf("result = %#v, want finding on the deletion anchor retained", result)
	}
}

// TestExplicitRangesApplyToFiles checks that explicit ranges are applied per file: a line inside a range counts as changed and one outside does not.
// Returns no value.
func TestExplicitRangesApplyToFiles(t *testing.T) {
	changed, err := ExplicitRanges("explicit", "3-3,8-10", []string{"a.go"})
	if err != nil {
		t.Fatal(err)
	}
	if !RangeChanged(changed, "a.go", 9, 9) || RangeChanged(changed, "a.go", 4, 4) {
		t.Fatalf("changed ranges = %#v", changed.LinesByFile["a.go"])
	}
}

// TestFromGitReportsWorkingTreeBaseRef shells out to git and confirms changed line detection.
// It commits main.go, edits it without committing, and expects FromGit against HEAD to report the uncommitted line 4.
// Returns no value.
func TestFromGitReportsWorkingTreeBaseRef(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q")
	runGit(t, root, "config", "user.email", "test@example.test")
	runGit(t, root, "config", "user.name", "test")
	writeFile(t, root, "main.go", "package main\n\nfunc main() {}\n")
	runGit(t, root, "add", "main.go")
	runGit(t, root, "commit", "-q", "-m", "initial")
	writeFile(t, root, "main.go", "package main\n\nfunc main() {\n\tprintln(\"changed\")\n}\n")

	changed, err := FromGit(context.Background(), root, "HEAD", []string{"."})
	if err != nil {
		t.Fatal(err)
	}
	if len(changed.ChangedFiles) != 1 || changed.ChangedFiles[0] != "main.go" {
		t.Fatalf("changed files = %#v, want main.go", changed.ChangedFiles)
	}
	if _, ok := changed.LinesByFile["main.go"][4]; !ok {
		t.Fatalf("changed lines = %#v, want line 4", changed.LinesByFile["main.go"])
	}
}

// TestFromModeWorkingTreeIncludesUntrackedWholeFiles checks that working-tree mode counts an untracked file as wholly changed.
// Edits to tracked files are not enough; a failure means a file the user has not yet added to git would escape a working-tree run.
// Returns no value.
func TestFromModeWorkingTreeIncludesUntrackedWholeFiles(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q")
	runGit(t, root, "config", "user.email", "test@example.test")
	runGit(t, root, "config", "user.name", "test")
	writeFile(t, root, "main.go", "package main\n\nfunc main() {}\n")
	runGit(t, root, "add", "main.go")
	runGit(t, root, "commit", "-q", "-m", "initial")
	writeFile(t, root, "new.go", "package main\n\nfunc added() {}\n")

	changed, err := FromMode(context.Background(), root, "working-tree", []string{"."})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := changed.WholeFiles["new.go"]; !ok {
		t.Fatalf("whole files = %#v, want new.go", changed.WholeFiles)
	}
}

// TestFromGitReportsNonGitDiagnostics ensures non-repo invocations return an error.
// A failure means FromGit on a directory that is not a git repository returns no error, leaving the user with no diagnostic.
// Returns no value.
func TestFromGitReportsNonGitDiagnostics(t *testing.T) {
	_, err := FromGit(context.Background(), t.TempDir(), "HEAD", []string{"."})
	if err == nil {
		t.Fatal("expected non-git error")
	}
}

// TestFromGitRejectsLeadingDashBase blocks git option injection such as --output=<file> or --ext-diff.
// Returns no value.
func TestFromGitRejectsLeadingDashBase(t *testing.T) {
	root := t.TempDir()
	clobber := filepath.Join(root, "clobbered.txt")
	_, err := FromGit(context.Background(), root, "--output="+clobber, []string{"."})
	if err == nil {
		t.Fatal("expected error for leading-dash diff base")
	}
	if _, statErr := os.Stat(clobber); !os.IsNotExist(statErr) {
		t.Fatalf("git option injection created %s", clobber)
	}
}

// TestParseTracksHunkContextBlocksHeaderHijackAndStripsTimestamps pins -U3 context precision, "++ " body protection, diff -u timestamps, and CRLF.
// Returns no value.
func TestParseTracksHunkContextBlocksHeaderHijackAndStripsTimestamps(t *testing.T) {
	patch := "diff --git a/a.go b/a.go\r\n" +
		"--- a/a.go\t2026-11-25 00:00:00 +0000\r\n" +
		"+++ b/a.go\t2026-11-25 00:00:00 +0000\r\n" +
		"@@ -1,4 +1,5 @@\r\n" +
		" package p\r\n" +
		" func untouched() {}\r\n" +
		"+// ++ ../evil.go\r\n" +
		"+++ ../hijack.go\r\n" +
		" func end() {}\r\n" +
		"diff --git a/new.go b/new.go\r\n" +
		"--- /dev/null\r\n" +
		"+++ b/new.go\r\n" +
		"@@ -0,0 +1,1 @@\r\n" +
		"+package p\r\n"
	changed := Parse("stdin", []byte(patch))
	if _, hijacked := changed.LinesByFile["../hijack.go"]; hijacked {
		t.Fatalf("added +++ content hijacked currentFile: %#v", changed.ChangedFiles)
	}
	lines := changed.LinesByFile["a.go"]
	if _, ok := lines[3]; !ok {
		t.Fatalf("expected added line 3 in a.go, got %#v", lines)
	}
	if _, ok := lines[4]; !ok {
		t.Fatalf("expected added +++ line 4 in a.go, got %#v", lines)
	}
	if _, ctxMarked := lines[2]; ctxMarked {
		t.Fatalf("unchanged context line 2 must not be marked changed: %#v", lines)
	}
	if _, whole := changed.WholeFiles["new.go"]; !whole {
		t.Fatalf("CRLF new file new.go was not marked whole: %#v", changed.WholeFiles)
	}

	// Synthetic header-only hunks with trailing newlines must preserve every line in the declared new range.
	headerOnly := Parse("stdin", []byte("+++ b/only.go\n@@ -1,2 +1,2 @@\n"))
	if len(headerOnly.LinesByFile["only.go"]) != 2 {
		t.Fatalf("header-only hunk lines = %#v, want lines 1 and 2", headerOnly.LinesByFile["only.go"])
	}

	// Plain diff -u patches without "diff --git " must mark /dev/null files whole without leaking newFile into later files.
	plainDiff := "--- /dev/null\t2026-11-25 00:00:00 +0000\n" +
		"+++ b/added.go\t2026-11-25 00:00:00 +0000\n" +
		"@@ -0,0 +1,1 @@\n+package p\n" +
		"--- a/existing.go\t2026-11-25 00:00:00 +0000\n" +
		"+++ b/existing.go\t2026-11-25 00:00:00 +0000\n" +
		"@@ -1,1 +1,1 @@\n-old\n+new\n"
	plainChanged := Parse("stdin", []byte(plainDiff))
	if _, whole := plainChanged.WholeFiles["added.go"]; !whole {
		t.Fatalf("plain diff -u new file added.go was not marked whole: %#v", plainChanged.WholeFiles)
	}
	if _, whole := plainChanged.WholeFiles["existing.go"]; whole {
		t.Fatalf("plain diff -u leaked newFile flag into existing.go: %#v", plainChanged.WholeFiles)
	}
	if _, ok := plainChanged.LinesByFile["existing.go"][1]; !ok {
		t.Fatalf("plain diff -u existing.go lines = %#v, want line 1", plainChanged.LinesByFile["existing.go"])
	}
}

// TestFromModeWorkingTreeKeepsStagedLinesAlignedAfterUnstagedShift verifies working-tree diffs align shifted staged edits with disk lines.
// Returns no value.
func TestFromModeWorkingTreeKeepsStagedLinesAlignedAfterUnstagedShift(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q")
	runGit(t, root, "config", "user.email", "test@example.test")
	runGit(t, root, "config", "user.name", "test")
	writeFile(t, root, "main.go", "package main\n\nfunc main() {}\n")
	runGit(t, root, "add", "main.go")
	runGit(t, root, "commit", "-q", "-m", "initial")

	// Stage a change on line 4, then prepend 3 unstaged lines above it so disk line is now 7.
	writeFile(t, root, "main.go", "package main\n\nfunc main() {\n\tprintln(\"staged\")\n}\n")
	runGit(t, root, "add", "main.go")
	writeFile(t, root, "main.go", "// header 1\n// header 2\n// header 3\npackage main\n\nfunc main() {\n\tprintln(\"staged\")\n}\n")

	changed, err := FromMode(context.Background(), root, "working-tree", []string{"."})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := changed.LinesByFile["main.go"][7]; !ok {
		t.Fatalf("changed lines = %#v, want shifted staged edit at disk line 7", changed.LinesByFile["main.go"])
	}
}

// TestParseAnchorsShiftedDeletionLinesAndMixedHunks verifies -U0 shifted deletion anchors, -U3 multi-edit deletions, and ./ path cleanup.
// Returns no value.
func TestParseAnchorsShiftedDeletionLinesAndMixedHunks(t *testing.T) {
	u0Delete := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -4,1 +3,0 @@\n-// deleted doc\n"
	changed := Parse("HEAD", []byte(u0Delete))
	if _, ok := changed.LinesByFile["a.go"][4]; !ok {
		t.Fatalf("-U0 deletion lines = %#v, want shifted post-deletion line 4", changed.LinesByFile["a.go"])
	}

	u3Mixed := "--- ./main.go\n+++ ./main.go\n@@ -1,5 +1,4 @@\n package p\n-// deleted doc\n func Foo() {}\n func Mid() {}\n-// old\n+func Bar() {}\n"
	mixed := Parse("stdin", []byte(u3Mixed))
	lines := mixed.LinesByFile["main.go"]
	if _, ok := lines[2]; !ok {
		t.Fatalf("-U3 mixed hunk dropped deletion anchor at line 2: %#v", lines)
	}
	if _, ok := lines[4]; !ok {
		t.Fatalf("-U3 mixed hunk missed added line 4: %#v", lines)
	}
}

// TestFromGitHandlesMnemonicPrefixColorAndNonASCIIPaths ensures user git config cannot drop changed-region findings.
// Returns no value.
func TestFromGitHandlesMnemonicPrefixColorAndNonASCIIPaths(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q")
	runGit(t, root, "config", "user.email", "test@example.test")
	runGit(t, root, "config", "user.name", "test")
	runGit(t, root, "config", "diff.mnemonicPrefix", "true")
	runGit(t, root, "config", "color.diff", "always")
	writeFile(t, root, "café.go", "package main\n\nfunc main() {}\n")
	runGit(t, root, "add", "café.go")
	runGit(t, root, "commit", "-q", "-m", "initial")
	writeFile(t, root, "café.go", "package main\n\nfunc main() {\n\tprintln(\"hi\")\n}\n")

	changed, err := FromGit(context.Background(), root, "HEAD", []string{"."})
	if err != nil {
		t.Fatalf("FromGit error = %v", err)
	}
	if _, ok := changed.LinesByFile["café.go"][4]; !ok {
		t.Fatalf("changed lines = %#v, want café.go line 4", changed.LinesByFile)
	}
}

// TestParseStdinHandlesMnemonicQuotedPathsAndRejectsTruncatedHunks covers piped git patches with mnemonic/quoted headers and truncated hunks.
// Returns no value.
func TestParseStdinHandlesMnemonicQuotedPathsAndRejectsTruncatedHunks(t *testing.T) {
	mnemonic := "diff --git i/pkg/a.go w/pkg/a.go\n--- i/pkg/a.go\n+++ w/pkg/a.go\n@@ -1 +1 @@\n-old\n+new\n"
	changed, err := ParseStdin([]byte(mnemonic))
	if err != nil {
		t.Fatalf("ParseStdin(mnemonic) error = %v", err)
	}
	if _, ok := changed.LinesByFile["pkg/a.go"][1]; !ok {
		t.Fatalf("mnemonic changed lines = %#v, want pkg/a.go line 1", changed.LinesByFile)
	}

	// A --no-prefix patch for a real top-level w/ folder keeps its path, because both sides carry the same letter.
	noPrefix := "diff --git w/handler.go w/handler.go\n--- w/handler.go\n+++ w/handler.go\n@@ -1 +1 @@\n-old\n+new\n"
	npChanged, err := ParseStdin([]byte(noPrefix))
	if err != nil {
		t.Fatalf("ParseStdin(noPrefix) error = %v", err)
	}
	if _, ok := npChanged.LinesByFile["w/handler.go"][1]; !ok {
		t.Fatalf("no-prefix changed lines = %#v, want w/handler.go line 1", npChanged.LinesByFile)
	}
	// A new file under diff.mnemonicPrefix has a /dev/null source, so its c/ to w/ header decides the prefix.
	newFile := "diff --git c/pkg/n.go w/pkg/n.go\nnew file mode 100644\n--- /dev/null\n+++ w/pkg/n.go\n@@ -0,0 +1 @@\n+new\n"
	nfChanged, err := ParseStdin([]byte(newFile))
	if err != nil {
		t.Fatalf("ParseStdin(newFile) error = %v", err)
	}
	if _, ok := nfChanged.WholeFiles["pkg/n.go"]; !ok {
		t.Fatalf("mnemonic new-file changed lines = %#v, want pkg/n.go", nfChanged.LinesByFile)
	}

	quoted := "diff --git \"a/caf\\303\\251.go\" \"b/caf\\303\\251.go\"\n--- \"a/caf\\303\\251.go\"\n+++ \"b/caf\\303\\251.go\"\n@@ -1 +1 @@\n-old\n+new\n"
	qChanged, err := ParseStdin([]byte(quoted))
	if err != nil {
		t.Fatalf("ParseStdin(quoted) error = %v", err)
	}
	if _, ok := qChanged.LinesByFile["café.go"][1]; !ok {
		t.Fatalf("quoted changed lines = %#v, want café.go line 1", qChanged.LinesByFile)
	}

	truncated := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1,2 @@\n-old\n+only-one\n"
	if _, err := ParseStdin([]byte(truncated)); err == nil {
		t.Fatal("expected ParseStdin to reject truncated hunk body")
	}
}

// TestFromModeStagedFailsClosedWhenStagedFileHasUnstagedEdits checks for unstaged edits at scope selection and at the post-scan recheck.
// Returns no value.
func TestFromModeStagedFailsClosedWhenStagedFileHasUnstagedEdits(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q")
	runGit(t, root, "config", "user.email", "test@example.test")
	runGit(t, root, "config", "user.name", "test")
	writeFile(t, root, "main.go", "package main\n\nfunc main() {}\n")
	runGit(t, root, "add", "main.go")
	runGit(t, root, "commit", "-q", "-m", "initial")

	writeFile(t, root, "main.go", "package main\n\nfunc main() {\n\tprintln(\"staged\")\n}\n")
	runGit(t, root, "add", "main.go")
	staged, err := FromMode(context.Background(), root, "staged", []string{"."})
	if err != nil {
		t.Fatalf("clean staged FromMode error = %v", err)
	}

	writeFile(t, root, "main.go", "package main\n\nfunc main() {\n\tprintln(\"unstaged-fix\")\n}\n")
	if err := CheckStagedFiles(context.Background(), root, staged.ChangedFiles); err == nil {
		t.Fatal("post-scan check missed an edit after staged scope resolution")
	}
	if _, err := FromMode(context.Background(), root, "staged", []string{"."}); err == nil {
		t.Fatal("expected FromMode(staged) to fail closed when staged file also has unstaged edits")
	}
}

// TestNestedPatchWithCRLF checks that only the nested copy can produce the LF blob in an unstaged patch.
// Returns no value.
func TestNestedPatchWithCRLF(t *testing.T) {
	repo := t.TempDir()
	pkg := filepath.Join(repo, "pkg")
	runGit(t, repo, "init", "-q")
	writeFile(t, repo, ".gitattributes", "*.go -text\n")
	writeFile(t, repo, "pkg/.gitattributes", "*.go text eol=crlf\n")
	writeFile(t, repo, "sample.go", "package sample\r\n")
	writeFile(t, repo, "pkg/sample.go", "package sample\r\n")
	runGit(t, repo, "add", ".")
	t.Chdir(pkg)
	const edited = "package sample\r\n\r\nfunc Added() {}\r\n"
	writeFile(t, repo, "pkg/sample.go", edited)
	patch := runGitOutput(t, pkg, "diff", "--relative", "--src-prefix=a/", "--dst-prefix=b/", "--", "sample.go")
	for _, other := range []string{"package sample\r\n", edited} {
		// Even identical checkout bytes at the repository root stay CRLF because that path has -text.
		writeFile(t, repo, "sample.go", other)
		changed, err := ParseStdinInRoot(context.Background(), pkg, patch)
		if err != nil || !slices.Equal(changed.ChangedFiles, []string{"sample.go"}) {
			t.Fatalf("CRLF patch: files=%v err=%v, want [sample.go]", changed.ChangedFiles, err)
		}
	}
	// A saved patch still identifies the nested destination after it leaves the index.
	runGit(t, repo, "rm", "--cached", "-f", "pkg/sample.go")
	if changed, err := ParseStdinInRoot(context.Background(), pkg, patch); err != nil || !slices.Equal(changed.ChangedFiles, []string{"sample.go"}) {
		t.Fatalf("untracked CRLF destination: files=%v err=%v", changed.ChangedFiles, err)
	}
	// The LF copy now matches exactly, so a possible conversion in pkg cannot take the edit away from it.
	writeFile(t, repo, "sample.go", "package sample\n\nfunc Added() {}\n")
	if changed, err := ParseStdinInRoot(context.Background(), pkg, patch); err != nil || len(changed.ChangedFiles) != 0 {
		t.Fatalf("exact match at root: files=%v err=%v, want []", changed.ChangedFiles, err)
	}

	// The root file entered the index with CRLF. Automatic conversion respects that history, while forced text overrides it.
	writeFile(t, repo, "sample.go", edited)
	runGit(t, repo, "config", "core.autocrlf", "true")
	for _, attr := range []string{"text=auto", "!text", "text"} {
		writeFile(t, repo, ".gitattributes", "*.go "+attr+"\n")
		want := []string{"sample.go"}
		if attr == "text" {
			want = nil
		}
		if changed, err := ParseStdinInRoot(context.Background(), pkg, patch); err != nil || !slices.Equal(changed.ChangedFiles, want) {
			t.Errorf("root %s with CRLF in index: files=%v err=%v, want %v", attr, changed.ChangedFiles, err, want)
		}
	}
}

// TestIntermediateLaunch checks that a launch-relative patch reaches a module below the current directory.
// Returns no value.
func TestIntermediateLaunch(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	writeFile(t, repo, "pkg/sub/sample.go", "package sample\n")
	t.Chdir(filepath.Join(repo, "pkg"))
	patch := []byte("diff --git a/sub/sample.go b/sub/sample.go\n--- a/sub/sample.go\n+++ b/sub/sample.go\n@@ -1 +1 @@\n-old\n+new\n")
	changed, err := ParseStdinInRoot(context.Background(), filepath.Join(repo, "pkg/sub"), patch)
	if err != nil || !slices.Equal(changed.ChangedFiles, []string{"sample.go"}) {
		t.Fatalf("intermediate launch: files=%v err=%v", changed.ChangedFiles, err)
	}
}

// TestMnemonicSiblingPatch distinguishes a real sibling edit from an unresolved mnemonic prefix.
// Returns no value.
func TestMnemonicSiblingPatch(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "pkg/go.mod", "module example.com/pkg\n")
	writeFile(t, repo, "other/a.go", "package other\n")
	runGit(t, repo, "init", "-q")
	t.Chdir(repo)
	patch := "diff --git i/other/a.go w/other/a.go\n--- i/other/a.go\n+++ w/other/a.go\n@@ -1 +1 @@\n-old\n+package other\n"
	changed, err := ParseStdinInRoot(context.Background(), filepath.Join(repo, "pkg"), []byte(patch))
	if err != nil || len(changed.ChangedFiles) != 0 {
		t.Fatalf("sibling patch: files=%v err=%v, want an empty selection", changed.ChangedFiles, err)
	}
}

// TestParseStdinInRootRefusesReversedPatches checks that git diff -R cannot pass as clean, while a real move between folders named b/ and a/ still can.
// Returns no value.
func TestParseStdinInRootRefusesReversedPatches(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main\n")
	hunk := "@@ -1 +1 @@\n-old\n+new\n"
	reversed := map[string]string{
		"new file":           "diff --git i/main.go c/main.go\ndeleted file mode 100644\n--- i/main.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-package main\n",
		"rename":             "diff --git b/main.go a/old.go\nsimilarity index 100%\nrename from main.go\nrename to old.go\n",
		"rename with spaces": "diff --git i/my main.go c/my old.go\nsimilarity index 100%\nrename from my main.go\nrename to my old.go\n",
		"after a valid file": "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n" + hunk + "diff --git b/b.go a/b.go\n--- b/b.go\n+++ a/b.go\n" + hunk,
	}
	for _, pair := range []string{"ba", "wi", "wc", "wo", "ic", "21"} {
		source, destination := pair[:1]+"/main.go", pair[1:]+"/main.go"
		reversed[pair] = "diff --git " + source + " " + destination + "\n--- " + source + "\n+++ " + destination + "\n" + hunk
	}
	for name, patch := range reversed {
		if changed, err := ParseStdinInRoot(context.Background(), root, []byte(patch)); err == nil || !strings.Contains(err.Error(), "without -R") {
			t.Errorf("%s: files=%v err=%v, want a reversed-patch error", name, changed.ChangedFiles, err)
		}
	}
	literal := map[string]string{
		"i/new.go":    "diff --git w/old.go i/new.go\nsimilarity index 100%\nrename from w/old.go\nrename to i/new.go\n",
		"a/my new.go": "diff --git b/my old.go a/my new.go\nsimilarity index 100%\nrename from b/my old.go\nrename to a/my new.go\n",
		"b/my a/a.go": "diff --git b/my a/a.go b/my a/a.go\n--- b/my a/a.go\n+++ b/my a/a.go\n" + hunk,
		"i/my new.go": "diff --git w/my old.go i/my new.go\nsimilarity index 100%\ncopy from w/my old.go\ncopy to i/my new.go\n",
		"w/my i/a.go": "diff --git w/my i/a.go w/my i/a.go\n--- w/my i/a.go\n+++ w/my i/a.go\n" + hunk,
	}
	for want, patch := range literal {
		if changed, err := ParseStdinInRoot(context.Background(), root, []byte(patch)); err != nil || !slices.Equal(changed.ChangedFiles, []string{want}) {
			t.Errorf("literal folders: files=%v err=%v, want [%s]", changed.ChangedFiles, err, want)
		}
	}
}

// TestParseStdinInRootResolvesNestedPatchesAndTies checks which files a nested scan sees when Git paths have two possible roots.
// Returns no value.
func TestParseStdinInRootResolvesNestedPatchesAndTies(t *testing.T) {
	repo := t.TempDir()
	pkg := filepath.Join(repo, "pkg")
	writeFile(t, repo, "pkg/go.mod", "module example.com/pkg\n\ngo 1.24\n")
	writeFile(t, repo, "pkg/edited.go", "package pkg\n\nfunc Base() int { return 1 }\n")
	writeFile(t, repo, "pkg/rename_old.go", "package pkg\n\nfunc Moved() int { return 2 }\n")
	writeFile(t, repo, "src/twin.go", "package twin\n\nfunc Base() int { return 1 }\n")
	writeFile(t, repo, "pkg/src/twin.go", "package twin\n\nfunc Base() int { return 1 }\n")
	writeFile(t, repo, "src/distinct.go", "package distinct\n\nfunc Clean() int { return 0 }\n")
	writeFile(t, repo, "pkg/src/distinct.go", "package distinct\n\nfunc Base() int { return 1 }\n")
	runGit(t, repo, "init", "-q")
	runGit(t, repo, "config", "diff.mnemonicPrefix", "true")
	runGit(t, repo, "config", "user.email", "test@example.test")
	runGit(t, repo, "config", "user.name", "test")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-q", "-m", "initial")

	t.Chdir(pkg)
	ctx := context.Background()

	// Both path formats select edited.go. A patch relative to pkg also works when the caller selects pkg from its parent.
	writeFile(t, repo, "pkg/edited.go", "package pkg\n\nfunc Base() int { return 1 }\nfunc Added() int { return 3 }\n")
	relPatch := runGitOutput(t, pkg, "diff", "--relative", "--unified=0", "--", "edited.go")
	noRelPatch := runGitOutput(t, pkg, "diff", "--no-relative", "--unified=0", "--", "edited.go")
	t.Run("target from parent", func(t *testing.T) {
		t.Chdir(repo)
		changed, err := ParseStdinInRoot(ctx, pkg, relPatch)
		if err != nil || !slices.Equal(changed.ChangedFiles, []string{"edited.go"}) {
			t.Fatalf("parent launch: files=%v err=%v, want [edited.go]", changed.ChangedFiles, err)
		}
	})
	for name, patch := range map[string][]byte{"relative": relPatch, "no-relative": noRelPatch} {
		changed, err := ParseStdinInRoot(ctx, pkg, patch)
		if err != nil || !slices.Equal(changed.ChangedFiles, []string{"edited.go"}) {
			t.Fatalf("%s edit: files=%v err=%v, want [edited.go]", name, changed.ChangedFiles, err)
		}
	}
	runGit(t, repo, "reset", "--hard", "-q", "HEAD")

	// A pure rename has no hunks, so the entire destination file is in scope with either path format.
	runGit(t, repo, "mv", "pkg/rename_old.go", "pkg/rename_new.go")
	renameRel := runGitOutput(t, pkg, "diff", "--cached", "-M100%", "--relative")
	renameNoRel := runGitOutput(t, pkg, "diff", "--cached", "-M100%", "--no-relative")
	for name, patch := range map[string][]byte{"rename-rel": renameRel, "rename-no-rel": renameNoRel} {
		changed, err := ParseStdinInRoot(ctx, pkg, patch)
		if err != nil || !slices.Equal(changed.ChangedFiles, []string{"rename_new.go"}) {
			t.Fatalf("%s: files=%v err=%v, want [rename_new.go]", name, changed.ChangedFiles, err)
		}
		if _, whole := changed.WholeFiles["rename_new.go"]; !whole {
			t.Fatalf("%s: expected rename_new.go to be marked whole-file", name)
		}
	}
	runGit(t, repo, "reset", "--hard", "-q", "HEAD")

	// Identical content at both paths favors the repository root. That puts src/twin.go outside the selected project.
	writeFile(t, repo, "src/twin.go", "package twin\n\nfunc Base() int { return 1 }\nfunc Added() int { return 3 }\n")
	writeFile(t, repo, "pkg/src/twin.go", "package twin\n\nfunc Base() int { return 1 }\nfunc Added() int { return 3 }\n")
	tiePatch := runGitOutput(t, pkg, "diff", "--relative", "--unified=0", "--", "src/twin.go")
	if changed, err := ParseStdinInRoot(ctx, pkg, tiePatch); err != nil || len(changed.ChangedFiles) != 0 {
		t.Fatalf("collision tie: files=%v err=%v, want []", changed.ChangedFiles, err)
	}
	runGit(t, repo, "reset", "--hard", "-q", "HEAD")

	// Only the copy under pkg has the new content.
	writeFile(t, repo, "pkg/src/distinct.go", "package distinct\n\nfunc Base() int { return 1 }\nfunc Added() int { return 3 }\n")
	distinctPatch := runGitOutput(t, pkg, "diff", "--relative", "--unified=0", "--", "src/distinct.go")
	if changed, err := ParseStdinInRoot(ctx, pkg, distinctPatch); err != nil || !slices.Equal(changed.ChangedFiles, []string{"src/distinct.go"}) {
		t.Fatalf("distinct blob: files=%v err=%v, want [src/distinct.go]", changed.ChangedFiles, err)
	}
	// The selected version may still be staged after another save changed the working copy.
	runGit(t, pkg, "add", "src/distinct.go")
	writeFile(t, repo, "pkg/src/distinct.go", "package distinct\n")
	if changed, err := ParseStdinInRoot(ctx, pkg, distinctPatch); err != nil || !slices.Equal(changed.ChangedFiles, []string{"src/distinct.go"}) {
		t.Fatalf("staged blob: files=%v err=%v, want [src/distinct.go]", changed.ChangedFiles, err)
	}
	runGit(t, repo, "reset", "--hard", "-q", "HEAD")

	// Each root matches one blob. The extra filename under pkg cannot break a tie on content.
	writeFile(t, repo, "src/twin.go", "package twin\n\nfunc Base() int { return 1 }\nfunc Added() int { return 3 }\n")
	writeFile(t, repo, "pkg/edited.go", "package pkg\n\nfunc Base() int { return 1 }\nfunc Added() int { return 3 }\n")
	mixedPatch := append(
		runGitOutput(t, repo, "diff", "--no-relative", "--unified=0", "--", "src/twin.go"),
		runGitOutput(t, pkg, "diff", "--relative", "--unified=0", "--", "edited.go")...,
	)
	if changed, err := ParseStdinInRoot(ctx, pkg, mixedPatch); err != nil || len(changed.ChangedFiles) != 0 {
		t.Fatalf("mixed-root tie: files=%v err=%v, want []", changed.ChangedFiles, err)
	}
}

// TestParseStdinRejectsTraversalAndTruncatedRenameWithEdits confirms stdin rejects outside-root paths and truncated +++ headers.
// Returns no value.
func TestParseStdinRejectsTraversalAndTruncatedRenameWithEdits(t *testing.T) {
	traversal := []byte("--- a/old.go\n+++ ../outside.go\n@@ -1 +1 @@\n-old\n+new\n")
	if _, err := ParseStdin(traversal); err == nil {
		t.Fatal("expected path traversal stdin patch to fail")
	}
	absPath := []byte("--- /dev/null\n+++ /etc/passwd\n@@ -0,0 +1 @@\n+x\n")
	if _, err := ParseStdin(absPath); err == nil {
		t.Fatal("expected absolute stdin patch path to fail")
	}
	truncatedRename := []byte("diff --git a/old.go b/new.go\nsimilarity index 80%\nrename from old.go\nrename to new.go\n--- a/old.go\n+++ b/new.go\n")
	if _, err := ParseStdin(truncatedRename); err == nil {
		t.Fatal("expected rename-with-edits patch truncated before @@ to fail")
	}
}

// runGitOutput executes git with args in dir and returns stdout, failing the test on error.
func runGitOutput(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	if len(args) > 0 && args[0] == "diff" {
		args = append([]string{"diff", "--src-prefix=a/", "--dst-prefix=b/"}, args[1:]...)
	}
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v failed: %v", args, err)
	}
	return out
}

// runGit executes a git command inside root and fails the test on errors.
// The args are passed to git unchanged as its arguments, and the failure message shows them with the error and the combined output.
// Returns no value.
func runGit(t *testing.T, root string, args ...string) {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = root
	// A machine without git on PATH lands here, so the repository-building tests fail instead of skipping.
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, output)
	}
}

// writeFile writes contents to root/rel, creating parent directories as needed.
// It fails the test if directory creation or writing fails.
// Returns no value.
func writeFile(t *testing.T, root, rel, contents string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestParseStdinHardeningRegressions covers truncated edited renames, unmatched mnemonic prefixes, hunk-body +++ lines, and mode/empty-file sections.
// Returns no value.
func TestParseStdinHardeningRegressions(t *testing.T) {
	// A truncated edited rename carrying distinct index blobs without ---/+++ must fail closed.
	truncatedRename := []byte("diff --git a/old.go b/new.go\nsimilarity index 81%\nrename from old.go\nrename to new.go\nindex 1111111..2222222 100644\n")
	if _, err := ParseStdin(truncatedRename); err == nil {
		t.Fatal("expected truncated edited rename to fail")
	}

	// An added source line reading "++ /detail" ("+++ /detail" inside a hunk) must not trigger path-traversal refusal.
	hunkPlusLine := []byte("diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1,1 +1,2 @@\n package main\n+++ /detail\n")
	if got, err := ParseStdin(hunkPlusLine); err != nil || len(got.ChangedFiles) != 1 || got.ChangedFiles[0] != "main.go" {
		t.Fatalf("ParseStdin(hunkPlusLine) = (%#v, %v), want main.go", got.ChangedFiles, err)
	}

	// Git omits hunks for permission changes and empty files. The surviving paths must still be selected.
	modeAndEmpty := []byte(
		"diff --git a/script.go b/script.go\nold mode 100644\nnew mode 100755\n" +
			"diff --git b/my tool.go b/my tool.go\nold mode 100644\nnew mode 100755\n" +
			"diff --git a/empty.go b/empty.go\nnew file mode 100644\nindex 0000000..e69de29\n" +
			"diff --git a/gone.go b/gone.go\ndeleted file mode 100644\nindex 473a0f4..0000000\n",
	)
	parsedMode, err := ParseStdin(modeAndEmpty)
	if err != nil {
		t.Fatalf("ParseStdin(modeAndEmpty) error = %v", err)
	}
	if !FileChanged(parsedMode, "script.go") || !FileChanged(parsedMode, "empty.go") {
		t.Fatalf("modeAndEmpty ChangedFiles = %#v, want script.go and empty.go", parsedMode.ChangedFiles)
	}
	if _, whole := parsedMode.WholeFiles["empty.go"]; !whole {
		t.Fatalf("empty.go not marked WholeFiles: %#v", parsedMode.WholeFiles)
	}
	if !FileChanged(parsedMode, "b/my tool.go") || FileChanged(parsedMode, "my tool.go") {
		t.Errorf("lost literal b/ directory in unprefixed diff: %v", parsedMode.ChangedFiles)
	}

	// Mnemonic-prefix headers matching no project file must fail closed in ParseStdinInRoot, including paths with spaces.
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main\n")
	unmatchedMnemonic := []byte("diff --git i/missing.go w/missing.go\n--- i/missing.go\n+++ w/missing.go\n@@ -1 +1 @@\n-old\n+new\n")
	if _, err := ParseStdinInRoot(context.Background(), root, unmatchedMnemonic); err == nil {
		t.Fatal("expected unmatched mnemonic-prefix stdin patch to fail in ParseStdinInRoot")
	}
	spacedMnemonic := []byte("diff --git i/my dir/missing.go w/my dir/missing.go\n--- i/my dir/missing.go\n+++ w/my dir/missing.go\n@@ -1 +1 @@\n-old\n+new\n")
	if _, err := ParseStdinInRoot(context.Background(), root, spacedMnemonic); err == nil {
		t.Fatal("expected space-bearing unmatched mnemonic-prefix stdin patch to fail in ParseStdinInRoot")
	}

	// A git format-patch commit message starting with "new mode " before the first diff --git header must not be rejected.
	formatPatch := []byte("From 1234 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] modes\n\nnew mode keeps permissions intact.\n\n" +
		"diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1 +1 @@\n-old\n+new\n")
	if got, err := ParseStdin(formatPatch); err != nil || !FileChanged(got, "main.go") {
		t.Fatalf("ParseStdin(formatPatch) = (%#v, %v), want main.go", got.ChangedFiles, err)
	}

	// Reject the whole patch if a section is incomplete or a path would escape the scan root.
	invalidPatches := map[string]string{
		"unpaired-mode":                     "diff --git a/f b/f\nnew mode 100755\n",
		"unpaired-rename":                   "diff --git a/f b/g\nrename to g\n",
		"mismatched-copy":                   "diff --git a/f b/g\ncopy from f\nrename to g\n",
		"zero-old-start":                    "--- a/f\n+++ b/f\n@@ -0 +1 @@\n-a\n+b\n",
		"zero-new-start":                    "--- a/f\n+++ b/f\n@@ -1 +0 @@\n-a\n+b\n",
		"missing-binary":                    "diff --git a/f b/f\nGIT binary patch\n",
		"truncated-binary":                  "diff --git a/f b/f\nGIT binary patch\nliteral 12\nKcmZQzU|?Wi00961\n",
		"short-base85-row":                  "diff --git a/f b/f\nGIT binary patch\nliteral 3\nKcmZQzVg>*J\n\n",
		"third-binary-block":                "diff --git a/f b/f\nGIT binary patch\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\n",
		"out-of-section-binary":             "GIT binary patch\nliteral 0\nHcmV?d00001\n\n",
		"truncated-binary-files":            "diff --git a/f b/f\nBinary files a/f\n",
		"invalid-octal-new-mode":            "diff --git a/f b/f\nold mode 100644\nnew mode invalid\n",
		"invalid-octal-new-file-mode":       "diff --git a/f b/f\nnew file mode 100649\nindex 0000000..e69de29\n",
		"lone-new-file-mode":                "diff --git a/f b/f\nnew file mode 100644\n",
		"truncated-addition":                "diff --git a/main.go b/main.go\nnew file mode 100644\nindex 0000000..abc1234\n",
		"reversed-empty-addition":           "diff --git a/f b/f\nnew file mode 100644\nindex e69de29..0000000\n",
		"reversed-empty-deletion":           "diff --git a/f b/f\ndeleted file mode 100644\nindex 0000000..e69de29\n",
		"equal-ids-deletion":                "diff --git a/f b/f\ndeleted file mode 100644\nindex 1234567..1234567\n",
		"second-index-hides-addition":       "diff --git a/f b/f\nnew file mode 100644\nindex 0000000..1234567\nindex 0000000..e69de29\n",
		"second-index-after-equal-ids":      "diff --git a/f b/f\nnew file mode 100644\nindex 1234567..1234567\nindex 0000000..e69de29\n",
		"conflicting-file-modes":            "diff --git a/f b/f\nnew file mode 100644\ndeleted file mode 100644\nindex 0000000..e69de29\n",
		"surplus-after-marker":              "--- a/main.go\n+++ b/main.go\n@@ -1 +1 @@\n-old\n+new\n\\ No newline at end of file\n+extra\n",
		"similarity-truncated-before-index": "diff --git a/old.go b/new.go\nsimilarity index 74%\nrename from old.go\nrename to new.go\n",
		"surplus-hunk-line":                 "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1 +1 @@\n-old\n+new\n+extra\n",
		"trailing-minus-header":             "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-old\n+new\n--- a/b.go\n",
		"unpaired-plus-header":              "+++ b/main.go\n@@ -1 +1 @@\n-old\n+new\n",
		"empty-b-destination":               "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/\n@@ -1 +1 @@\n-old\n+new\n",
		"traversal-in-spaced-git-header":    "diff --git a/my file.go b/../escape.go\n--- a/my file.go\n+++ b/../escape.go\n@@ -1 +1 @@\n-old\n+new\n",
		"traversal-in-rename-from":          "diff --git a/old.go b/new.go\nsimilarity index 100%\nrename from ../old.go\nrename to new.go\n",
	}
	for name, patch := range invalidPatches {
		if _, err := ParseStdin([]byte(patch)); err == nil {
			t.Fatalf("expected invalid stdin patch %s to fail", name)
		}
	}
}
