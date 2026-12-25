// Package source tests in this file pin Matcher to git's .gitignore pattern semantics.
//
// Tests build temporary trees, usually with writeIgnoreTree, and check the ignore decisions Match returns for sample paths.
// Separate tests cover the .gitignore each decision came from, ParseErrors diagnostics, and a tree with no .gitignore.
package source

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestMatcherSimplePattern verifies basic glob matching against gitignore patterns.
// Returns no value.
func TestMatcherSimplePattern(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "*.log\n",
	})
	m := NewMatcher(root)

	cases := []struct {
		path  string
		isDir bool
		want  bool
	}{
		{"foo.log", false, true},
		{"deep/bar.log", false, true},
		{"foo.go", false, false},
		{"deep/foo.go", false, false},
	}
	for _, tc := range cases {
		got, _ := m.Match(tc.path, tc.isDir)
		if got != tc.want {
			t.Fatalf("Match(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.want)
		}
	}
}

// TestMatcherAnchoredPattern verifies that leading-slash patterns anchor to the root.
// Returns no value.
func TestMatcherAnchoredPattern(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "/build\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("build", true); !got {
		t.Fatalf("root-level build should be matched")
	}
	if got, _ := m.Match("pkg/build", true); got {
		t.Fatalf("nested build should not be matched by anchored /build")
	}
}

// TestMatcherDirectoryOnly verifies that trailing-slash patterns match directories only.
// Returns no value.
func TestMatcherDirectoryOnly(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "logs/\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("logs", true); !got {
		t.Fatalf("logs/ should match directory logs")
	}
	if got, _ := m.Match("logs", false); got {
		t.Fatalf("logs/ should not match a file named logs")
	}
	if got, _ := m.Match("logs/today.txt", false); !got {
		t.Fatalf("file inside matched dir should be reported as ignored")
	}
}

// TestMatcherNegation verifies bang-prefixed negation rules re-include matched paths.
// Returns no value.
func TestMatcherNegation(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "bin/*\n!bin/keep\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("bin/scratch", false); !got {
		t.Fatalf("bin/scratch should be ignored")
	}
	if got, _ := m.Match("bin/keep", false); got {
		t.Fatalf("bin/keep should be re-included by negation")
	}
}

// TestMatcherBracketNegation verifies bracket expressions match what git check-ignore 2.43.0 reported for the same files.
// The verdicts are fixed in the cases, so this test needs no git; a failure means discovery and git disagree on whether that file is ignored.
// Returns no value.
func TestMatcherBracketNegation(t *testing.T) {
	cases := []struct {
		name    string
		ignore  string
		ignored map[string]bool
	}{
		{"negated with !", "[!a].go\n", map[string]bool{"a.go": false, "b.go": true, "!.go": true, "!b.go": false}},
		{"negated with ^", "[^a].go\n", map[string]bool{"a.go": false, "b.go": true, "!.go": true, "!b.go": false}},
		{"escaped ! in a class", "[\\!a].go\n", map[string]bool{"a.go": true, "b.go": false, "!.go": true, "!b.go": false}},
		{"! after the first class character", "[a!].go\n", map[string]bool{"a.go": true, "b.go": false, "!.go": true, "!b.go": false}},
		{"escaped leading !", "\\!b.go\n", map[string]bool{"a.go": false, "b.go": false, "!.go": false, "!b.go": true}},
		{"whole-pattern negation of a negated class", "*.go\n![!a].go\n", map[string]bool{"a.go": true, "b.go": false, "!.go": false, "!b.go": true}},
		{"- first in a negated class", "[!-a].go\n", map[string]bool{"A.go": true, "a.go": false, "b.go": true, "-.go": false}},
		{"] first in a negated class", "[!]a].go\n", map[string]bool{"!.go": true, "a.go": false, "b.go": true, "].go": false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := NewMatcher(writeIgnoreTree(t, map[string]string{".gitignore": tc.ignore}))
			for file, want := range tc.ignored {
				if got, _ := m.Match(file, false); got != want {
					t.Errorf("%q ignored = %v, want %v", file, got, want)
				}
			}
		})
	}
}

// TestMatcherBracketClassesAgreeWithGit compares each class and wildcard against live git check-ignore verdicts.
// It is skipped when git is not on PATH, and fails if any pattern adds a ParseErrors entry.
// Returns no value.
func TestMatcherBracketClassesAgreeWithGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is required for the .gitignore comparison")
	}
	cases := []struct {
		pattern string
		files   []string
	}{
		{"[]a].go", []string{"].go", "a.go", "b.go"}},
		{"[-a].go", []string{"-.go", "a.go", "b.go"}},
		{"[!]a].go", []string{"].go", "a.go", "b.go"}},
		{"[!-a].go", []string{"-.go", "a.go", "b.go"}},
		{"[^]a].go", []string{"].go", "a.go", "b.go"}},
		{"[^-a].go", []string{"-.go", "a.go", "b.go"}},
		{"[a-].go", []string{"-.go", "a.go", "b.go"}},
		{`[\]a].go`, []string{"].go", "a.go", "b.go"}},
		{"[a-c].go", []string{"a.go", "b.go", "d.go", "é.go"}},
		{"[!é].go", []string{"é.go", "ü.go", "a.go"}},
		{"[é]?.go", []string{"é.go", "ü.go", "a.go"}},
		{"?.go", []string{"é.go", "ü.go", "a.go"}},
		{"??.go", []string{"é.go", "ü.go", "ab.go", "a.go"}},
		{"*???.go", []string{"é.go", "aé.go", "abc.go", "ab.go"}},
		{"*?[!a]?.go", []string{"é.go", "aéb.go", "abc.go", "bac.go"}},
	}
	for _, tc := range cases {
		t.Run(tc.pattern, func(t *testing.T) {
			root := writeIgnoreTree(t, map[string]string{".gitignore": tc.pattern + "\n"})
			if out, err := exec.Command(git, "-C", root, "init", "-q").CombinedOutput(); err != nil {
				t.Fatalf("git init: %v\n%s", err, out)
			}
			m := NewMatcher(root)
			for _, file := range tc.files {
				// Pointing core.excludesFile at the null device stops a developer's global excludes from changing git's verdict.
				cmd := exec.Command(git, "-C", root, "-c", "core.excludesFile="+os.DevNull, "check-ignore", "-q", "--no-index", "--", file)
				if out, err := cmd.CombinedOutput(); err != nil {
					// check-ignore exits 1 for a file it keeps; any other failure, such as a fatal git error, stops this case.
					if status, ok := err.(*exec.ExitError); !ok || status.ExitCode() != 1 {
						t.Fatalf("git check-ignore %q: %v\n%s", file, err, out)
					}
				}
				if got, _ := m.Match(file, false); got != (cmd.ProcessState.ExitCode() == 0) {
					t.Errorf("Match(%q) = %v, git check-ignore exited %d", file, got, cmd.ProcessState.ExitCode())
				}
			}
			if failed := m.ParseErrors(); len(failed) != 0 {
				t.Errorf("parse errors = %v, want none", failed)
			}
		})
	}
}

// TestMatcherNegationReincludesDirectoryDescendants verifies directory negation cascades to children.
// Returns no value.
func TestMatcherNegationReincludesDirectoryDescendants(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "bin/*\n!bin/keep/\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("bin/scratch/file.go", false); !got {
		t.Fatalf("bin/scratch/file.go should be ignored through matched ancestor")
	}
	if got, _ := m.Match("bin/keep/file.go", false); got {
		t.Fatalf("bin/keep/file.go should inherit the re-included directory")
	}
}

// TestMatcherNegationCannotReIncludeUnderExcludedDir verifies !secrets/public.txt cannot re-include a file once secrets/ is excluded, as in git.
// Returns no value.
func TestMatcherNegationCannotReIncludeUnderExcludedDir(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "secrets/\n!secrets/public.txt\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("secrets/public.txt", false); !got {
		t.Fatalf("negation cannot re-include a file under an excluded directory")
	}
}

// TestMatcherDoubleStar verifies inner double-star patterns match across directory levels.
// Returns no value.
func TestMatcherDoubleStar(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "a/**/b\n",
	})
	m := NewMatcher(root)

	cases := []struct {
		path string
		want bool
	}{
		{"a/b", true},
		{"a/x/b", true},
		{"a/x/y/b", true},
		{"a/c", false},
		{"b/a/b", false},
	}
	for _, tc := range cases {
		got, _ := m.Match(tc.path, false)
		if got != tc.want {
			t.Fatalf("Match(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestMatcherTrailingDoubleStar verifies trailing double-star matches all descendants.
// Returns no value.
func TestMatcherTrailingDoubleStar(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "vendor/**\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("vendor/foo.go", false); !got {
		t.Fatalf("vendor/foo.go should be matched by vendor/**")
	}
	if got, _ := m.Match("vendor/sub/dir/x", false); !got {
		t.Fatalf("vendor/sub/dir/x should be matched by vendor/**")
	}
}

// TestMatcherTrailingDoubleStarDoesNotMatchParentDir verifies "foo/**" targets descendants of foo and not foo itself, matching git.
// Regression guard: if a terminal ** also matched foo, the ancestor walk would re-ignore foo and break "!foo/a" negations.
// Returns no value.
func TestMatcherTrailingDoubleStarDoesNotMatchParentDir(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "foo/**\n!foo/a\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("foo", true); got {
		t.Fatalf("foo itself should not be matched by foo/**")
	}
	if got, _ := m.Match("foo/b", false); !got {
		t.Fatalf("foo/b should be matched by foo/**")
	}
	if got, _ := m.Match("foo/a", false); got {
		t.Fatalf("foo/a should be re-included by !foo/a (was being re-ignored via the foo ancestor)")
	}
	if got, _ := m.Match("foo/sub/c", false); !got {
		t.Fatalf("foo/sub/c should be matched by foo/** at depth")
	}
}

// TestMatcherCommentsAndBlankLines verifies *.tmp still matches scratch.tmp when surrounded by comments and blank lines.
// It also checks that scratch.go remains unignored.
// Returns no value.
func TestMatcherCommentsAndBlankLines(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "# leading comment\n\n*.tmp\n   \n#trailing comment\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("scratch.tmp", false); !got {
		t.Fatalf("scratch.tmp should match *.tmp despite surrounding comments and blanks")
	}
	if got, _ := m.Match("scratch.go", false); got {
		t.Fatalf("comment lines must not be treated as patterns")
	}
}

// TestMatcherEscapedTrailingWhitespace confirms backslash-escaped trailing spaces are preserved.
// Returns no value.
func TestMatcherEscapedTrailingWhitespace(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		// The escaped trailing space is part of the ignored filename, so name without that space must remain unignored.
		".gitignore": "name\\ \n*.log\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("name ", false); !got {
		t.Fatalf("escaped trailing space should be part of the pattern")
	}
	if got, _ := m.Match("name", false); got {
		t.Fatalf("escaped trailing space should not match name without the space")
	}
	if got, _ := m.Match("debug.log", false); !got {
		t.Fatalf("later rules should still apply after escaped trailing whitespace")
	}
}

// TestMatcherNestedOverride verifies a nested .gitignore layers on the root one rather than replacing it.
// Its negation re-includes only the names it lists, and its own rules ignore more paths inside its directory.
// Returns no value.
func TestMatcherNestedOverride(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore":           "*.log\n",
		"pkg/.gitignore":       "!keep.log\n",
		"pkg/other/.gitignore": "*.tmp\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("a/foo.log", false); !got {
		t.Fatalf("root *.log should ignore a/foo.log")
	}
	if got, _ := m.Match("pkg/foo.log", false); !got {
		t.Fatalf("pkg/foo.log should remain excluded by root *.log; nested !keep.log does not re-include foo.log")
	}
	if got, _ := m.Match("pkg/keep.log", false); got {
		t.Fatalf("nested negation should re-include pkg/keep.log")
	}
	if got, _ := m.Match("pkg/other/scratch.tmp", false); !got {
		t.Fatalf("nested *.tmp should ignore pkg/other/scratch.tmp")
	}
}

// TestMatcherNestedIgnoreWithoutRoot verifies nested .gitignore files still apply when the discovery root has no .gitignore of its own.
// Returns no value.
func TestMatcherNestedIgnoreWithoutRoot(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		"pkg/.gitignore": "*.tmp\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("pkg/scratch.tmp", false); !got {
		t.Fatalf("nested .gitignore should ignore pkg/scratch.tmp")
	}
	if got, _ := m.Match("pkg/scratch.go", false); got {
		t.Fatalf("nested .gitignore should not ignore pkg/scratch.go")
	}
}

// TestMatcherNestedParseErrorWithoutRoot verifies the fast path still loads nested .gitignore files so parse diagnostics are not lost.
// Returns no value.
func TestMatcherNestedParseErrorWithoutRoot(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		"pkg/.gitignore": "[bad\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("pkg/main.go", false); got {
		t.Fatalf("malformed nested .gitignore should not ignore pkg/main.go")
	}
	errs := m.ParseErrors()
	if len(errs) != 1 || errs[0] != "pkg/.gitignore" {
		t.Fatalf("ParseErrors = %#v, want [pkg/.gitignore]", errs)
	}
}

// TestMatcherEmptyFile verifies an empty .gitignore matches nothing.
// Returns no value.
func TestMatcherEmptyFile(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("anything.go", false); got {
		t.Fatalf("empty .gitignore must not match anything")
	}
}

// TestMatcherMalformedPatternSkipsOnlyBadRule verifies valid rules survive a malformed line, matching Git's line-local handling.
// ParseErrors still lists the .gitignore, so the bad pattern is surfaced as a diagnostic.
// Returns no value.
func TestMatcherMalformedPatternSkipsOnlyBadRule(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "*.log\n[bad\n*.tmp\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("foo.log", false); !got {
		t.Fatalf("valid rule before malformed pattern should still apply")
	}
	if got, _ := m.Match("scratch.tmp", false); !got {
		t.Fatalf("valid rule after malformed pattern should still apply")
	}
	if got, _ := m.Match("main.go", false); got {
		t.Fatalf("malformed pattern itself should not ignore unrelated files")
	}
	errs := m.ParseErrors()
	if len(errs) != 1 || errs[0] != ".gitignore" {
		t.Fatalf("ParseErrors = %#v, want [.gitignore]", errs)
	}
}

// TestMatcherNoGitignore verifies a missing .gitignore matches nothing without errors.
// Returns no value.
func TestMatcherNoGitignore(t *testing.T) {
	root := t.TempDir()
	m := NewMatcher(root)

	if got, _ := m.Match("anything.go", false); got {
		t.Fatalf("matcher with no .gitignore must not match")
	}
	if errs := m.ParseErrors(); len(errs) != 0 {
		t.Fatalf("ParseErrors = %#v, want empty", errs)
	}
}

// TestMatcherSkipsDevices checks that a .gitignore that links to a device counts as missing, because reading one may never end.
// The null device stands in for an endless one, so a failing test still ends.
// Returns no value.
func TestMatcherSkipsDevices(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(root, ".gitignore")); err != nil {
		t.Skip("this system does not allow links")
	}
	if file := NewMatcher(root).load(""); file != nil {
		t.Fatalf("load = %#v, want nothing read", file)
	}
}

// TestMatcherCRLFLineEndings verifies CRLF-terminated rules are parsed correctly.
// Returns no value.
func TestMatcherCRLFLineEndings(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore": "*.log\r\nbuild/\r\n",
	})
	m := NewMatcher(root)

	if got, _ := m.Match("foo.log", false); !got {
		t.Fatalf("CRLF-terminated rule should still apply")
	}
	if got, _ := m.Match("build", true); !got {
		t.Fatalf("CRLF-terminated directory rule should still apply")
	}
}

// TestMatcherSource verifies Match reports the originating .gitignore file path.
// Returns no value.
func TestMatcherSource(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore":     "*.log\n",
		"pkg/.gitignore": "!keep.log\n",
	})
	m := NewMatcher(root)

	_, source := m.Match("a/foo.log", false)
	if source != ".gitignore" {
		t.Fatalf("source for a/foo.log = %q, want .gitignore", source)
	}
	_, source = m.Match("pkg/keep.log", false)
	if source != "pkg/.gitignore" {
		t.Fatalf("source for pkg/keep.log = %q, want pkg/.gitignore", source)
	}
}

// writeIgnoreTree materialises a temporary directory tree with the supplied files.
//
// It returns the root path of that tree, a fresh t.TempDir directory that holds no files when files is empty.
// Keys of files are slash-separated paths relative to that root and values are file contents; a failed directory or file write calls t.Fatal.
func writeIgnoreTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, contents := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestMatcherNestedPathsAgreeWithGit compares verdicts for deep paths under nested .gitignore files with live git check-ignore.
//
// Each path is asked twice, in forward order on one Matcher and reverse order on another.
// So an answer remembered for a directory must equal the one worked out fresh, whichever file asked first.
//
// It is skipped when git is not on PATH.
// Returns no value.
func TestMatcherNestedPathsAgreeWithGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is required for the .gitignore comparison")
	}
	root := writeIgnoreTree(t, map[string]string{
		".gitignore":     "*.log\nbuild/\n/dist\ndocs/*.tmp\n**/cache/**\nvendor\n!vendor/keep.go\ntmp*/\n!tmpkeep/\n",
		"pkg/.gitignore": "!debug.log\nout/\ngen\n",
	})
	if out, err := exec.Command(git, "-C", root, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	paths := []string{
		"a.log", "deep/er/a.log", "deep/a.log.txt",
		"build/x.go", "src/build/x.go", "src/build/y.go", "src/build.go",
		"dist/a.go", "src/dist/a.go",
		"docs/a.tmp", "docs/sub/a.tmp", "other/docs/a.tmp",
		"x/cache/y/z.go", "cache/z.go", "x/cache",
		"vendor/keep.go", "vendor/lib/a.go", "a/vendor/b.go",
		"tmp1/a.go", "tmpkeep/a.go", "tmpkeep/b.go",
		"pkg/debug.log", "pkg/other.log", "pkg/sub/debug.log", "pkg/build/debug.log",
		"pkg/out/a.go", "pkg/out/sub/b.go", "pkg/gen", "pkg/gen/a.go", "pkg/a/gen/b.go", "gen/a.go",
	}
	gitIgnores := map[string]bool{}
	ignoredCount := 0
	for _, file := range paths {
		// Pointing core.excludesFile at the null device stops a developer's global excludes from changing git's verdict.
		cmd := exec.Command(git, "-C", root, "-c", "core.excludesFile="+os.DevNull, "check-ignore", "-q", "--no-index", "--", file)
		if out, err := cmd.CombinedOutput(); err != nil {
			// check-ignore exits 1 for a file it keeps; any other failure, such as a fatal git error, stops the test.
			if status, ok := err.(*exec.ExitError); !ok || status.ExitCode() != 1 {
				t.Fatalf("git check-ignore %q: %v\n%s", file, err, out)
			}
		}
		gitIgnores[file] = cmd.ProcessState.ExitCode() == 0
		if gitIgnores[file] {
			ignoredCount++
		}
	}
	// A list git ignores all of, or none of, would let a matcher that always gives one answer pass.
	if ignoredCount == 0 || ignoredCount == len(paths) {
		t.Fatalf("git ignores %d of %d paths, want some of each", ignoredCount, len(paths))
	}

	forward := NewMatcher(root)
	backward := NewMatcher(root)
	for i := range paths {
		probes := []struct {
			order   string
			matcher *Matcher
			path    string
		}{
			{"forward", forward, paths[i]},
			{"backward", backward, paths[len(paths)-1-i]},
		}
		for _, probe := range probes {
			for attempt := 1; attempt <= 2; attempt++ {
				if got, _ := probe.matcher.Match(probe.path, false); got != gitIgnores[probe.path] {
					t.Errorf("%s Match(%q) attempt %d = %v, git check-ignore says %v", probe.order, probe.path, attempt, got, gitIgnores[probe.path])
				}
			}
		}
	}
}

// TestMatcherReportsTheDeepestIgnoredAncestor verifies a file under two ignored directories names the deeper directory's .gitignore.
// The answer must not depend on which directory was asked about first.
// Returns no value.
func TestMatcherReportsTheDeepestIgnoredAncestor(t *testing.T) {
	root := writeIgnoreTree(t, map[string]string{
		".gitignore":       "outer/\n",
		"outer/.gitignore": "inner/\n",
	})
	wantSource := map[string]string{
		"outer/inner/a.go": "outer/.gitignore",
		"outer/inner/c.go": "outer/.gitignore",
		"outer/b.go":       ".gitignore",
	}
	orders := [][]string{
		{"outer/inner/a.go", "outer/b.go", "outer/inner/c.go"},
		{"outer/b.go", "outer/inner/c.go", "outer/inner/a.go"},
	}
	for _, order := range orders {
		m := NewMatcher(root)
		for _, file := range order {
			ignored, source := m.Match(file, false)
			if !ignored || source != wantSource[file] {
				t.Errorf("asked in order %v: Match(%q) = %v from %q, want ignored from %q", order, file, ignored, source, wantSource[file])
			}
		}
	}
}
