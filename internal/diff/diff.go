// Package diff computes changed-line filters from git diffs.
//
// It powers the changed-lines-only scan mode used by CI integrations, built from a git base, a diff mode or explicit --changed-ranges.
// Filter keeps findings on changed lines or wholly changed files, plus unlocated findings in any listed file, and counts the rest as filtered.
package diff

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// ChangedLines describes the set of lines per file altered relative to a git base, a diff mode or explicit ranges.
//
// Filter, FileChanged and RangeChanged consult it to decide what counts as changed in a changed-lines scan.
// A file in WholeFiles matches every finding in it; a file in LinesByFile matches findings on its listed lines or with no line.
type ChangedLines struct {
	// Base labels the comparison source, such as a Git revision, a diff mode like working-tree, a stdin patch or explicit ranges.
	Base string
	// LinesByFile maps file paths to the set of line numbers that changed; git input gives paths relative to the root git ran in.
	// A file with an empty set still counts for FileChanged and keeps findings that carry no line.
	LinesByFile map[string]map[int]struct{}
	// WholeFiles marks files where every current finding should be considered changed, such as new and untracked files.
	WholeFiles map[string]struct{}
	// ChangedFiles is the sorted union of file paths in LinesByFile and WholeFiles.
	ChangedFiles []string
}

// FilterResult is the outcome of filtering findings against a ChangedLines set.
//
// Every input finding lands either in Findings or in the FilteredFindings count, never both.
type FilterResult struct {
	// Findings holds the findings that overlap the changed-line set.
	Findings []finding.Finding
	// FilteredFindings is the count of findings dropped because they do not overlap the diff.
	FilteredFindings int
}

// hunkPattern matches the unified-diff hunk header used to recover old and new line ranges.
// It captures optional old count, new-side start, and optional new count, so @@ -4,2 +3,0 @@ yields oldCount=2, start=3, newCount=0.
var hunkPattern = regexp.MustCompile(`@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// patchParseState carries state while streaming a unified diff, including active hunk line counters.
// Tracking hunk line counts keeps unchanged context lines out of ChangedLines and prevents added "++ " content from hijacking file headers.
type patchParseState struct {
	currentFile, renameTarget, headerDest                        string
	newFile, modeChange, deleted, inHunk, hunkSawBody            bool
	sourcePrefix                                                 byte // Git source prefix letter (a, c, i, o or w) for the current file, or 0 when the patch has none
	oldRemaining, newRemaining, newLine, hunkStart, hunkNewCount int
}

// gitDiffArgs builds the hardened git diff argument prefix that keeps paths unquoted, prefix-normalized, textconv-free, and ANSI-free.
//
// extra supplies mode-specific arguments such as "--cached" or a base revision placed before the "--" path separator.
// It returns a fresh slice starting with "-c core.quotepath=false diff" and fixed a/ and b/ prefixes so user git config cannot break parsing.
func gitDiffArgs(extra ...string) []string {
	base := []string{"-c", "core.quotepath=false", "diff", "--src-prefix=a/", "--dst-prefix=b/", "--no-color", "--no-textconv", "--unified=0", "--no-ext-diff", "--relative"}
	return append(append(base, extra...), "--")
}

// FromGit runs git diff against base and returns the changed lines under paths, with file paths relative to root.
//
// ctx cancels the git subprocess so a hung git does not outlive an aborted scan.
// base must be a non-empty revision that does not start with '-', preventing git option injection via flags such as --output=.
//
// root is the directory git runs in, and with no paths the whole of root is diffed; a clean diff gives empty LinesByFile and WholeFiles maps.
// Untracked files are not included; FromMode adds them only for working-tree and base-revision modes.
//
// It fails when base is empty or starts with '-', when git exits non-zero, with git's trimmed stderr in the error, or when git cannot be started.
func FromGit(ctx context.Context, root string, base string, paths []string) (ChangedLines, error) {
	if base == "" {
		return ChangedLines{}, fmt.Errorf("diff base must not be empty")
	}
	if strings.HasPrefix(base, "-") {
		return ChangedLines{}, fmt.Errorf("diff base %q must not start with '-'", base)
	}
	return gitDiff(ctx, root, base, gitDiffArgs(base), paths)
}

// FromMode resolves gruff's CLI diff modes into changed-line data, and ctx cancels the git subprocesses it spawns.
//
// An empty mode or working-tree diffs HEAD against the working tree when HEAD exists (so staged and unstaged edits share live disk line numbers),
// falling back to staged plus unstaged diffs in an unborn repository. Staged or unstaged gives only that diff, and other modes name a base revision.
// Untracked files under paths, or all of root when paths is empty, join the working-tree and base-revision results as wholly changed.
//
// It returns ChangedLines whose Base is mode, or working-tree when mode is empty. It fails with the first error from a git command run in root.
func FromMode(ctx context.Context, root string, mode string, paths []string) (ChangedLines, error) {
	switch mode {
	case "", "working-tree":
		untracked, err := untrackedFiles(ctx, root, paths)
		if err != nil {
			return ChangedLines{}, err
		}
		// When HEAD exists, diffing HEAD directly against the working tree keeps staged and unstaged line numbers aligned with files on disk.
		if gitHasHead(ctx, root) {
			working, err := gitDiff(ctx, root, "working-tree", gitDiffArgs("HEAD"), paths)
			if err != nil {
				return ChangedLines{}, err
			}
			return Merge("working-tree", working, WholeFiles("working-tree", untracked)), nil
		}
		staged, err := gitDiff(ctx, root, "working-tree", gitDiffArgs("--cached"), paths)
		if err != nil {
			return ChangedLines{}, err
		}
		unstaged, err := gitDiff(ctx, root, "working-tree", gitDiffArgs(), paths)
		if err != nil {
			return ChangedLines{}, err
		}
		return Merge("working-tree", staged, unstaged, WholeFiles("working-tree", untracked)), nil
	case "staged":
		staged, err := gitDiff(ctx, root, mode, gitDiffArgs("--cached"), paths)
		if err != nil {
			return ChangedLines{}, err
		}
		// Because analysis reads working-tree files from disk, fail closed if any staged file also has unstaged edits that diverge from the index.
		diverged, err := unstagedOverlap(ctx, root, staged.ChangedFiles)
		if err != nil {
			return ChangedLines{}, err
		}
		// A staged file the user kept editing on disk would be scanned with lines that do not match the staged diff, so the run stops with advice.
		if len(diverged) > 0 {
			return ChangedLines{}, fmt.Errorf(
				"staged diff cannot be checked against working-tree files because %s also has unstaged edits; stage or stash unstaged changes, or use --diff working-tree",
				strings.Join(diverged, ", "),
			)
		}
		return staged, nil
	case "unstaged":
		return gitDiff(ctx, root, mode, gitDiffArgs(), paths)
	default:
		// Any other mode is taken as a revision, so a mistyped mode such as stagd reaches git as a revision name and fails there.
		revisionLines, err := FromGit(ctx, root, mode, paths)
		if err != nil {
			return ChangedLines{}, err
		}
		untracked, err := untrackedFiles(ctx, root, paths)
		if err != nil {
			return ChangedLines{}, err
		}
		return Merge(mode, revisionLines, WholeFiles(mode, untracked)), nil
	}
}

// ExplicitRanges applies one --changed-ranges string, such as 3-3,8-10, to every already-discovered path.
//
// It returns ChangedLines with base as Base and each of files mapped to its own copy of the parsed line set; WholeFiles stays empty.
// It fails with the parseRangeSet error when ranges is malformed or covers no line. With no files, LinesByFile stays empty.
func ExplicitRanges(base string, ranges string, files []string) (ChangedLines, error) {
	lineSet, err := parseRangeSet(ranges)
	if err != nil {
		return ChangedLines{}, err
	}
	changed := ChangedLines{Base: base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}}
	for _, file := range files {
		changed.LinesByFile[file] = copyLineSet(lineSet)
	}
	changed.refreshChangedFiles()
	return changed, nil
}

// WholeFiles creates a changed set where every finding in each file is in scope.
//
// It returns ChangedLines with base as Base and every path in files, slash-normalised, marked in WholeFiles; LinesByFile stays empty.
// With no files, both maps and ChangedFiles are empty.
func WholeFiles(base string, files []string) ChangedLines {
	changed := ChangedLines{Base: base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}}
	for _, file := range files {
		changed.WholeFiles[filepath.ToSlash(file)] = struct{}{}
	}
	changed.refreshChangedFiles()
	return changed
}

// Merge combines multiple changed-line sets while preserving whole-file scope.
//
// It returns a new ChangedLines with base as Base holding the union of sets; a file whole in any set stays whole and drops its line hunks.
// With no sets, both maps and ChangedFiles are empty.
func Merge(base string, sets ...ChangedLines) ChangedLines {
	merged := ChangedLines{Base: base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}}
	for _, set := range sets {
		for file := range set.WholeFiles {
			merged.WholeFiles[file] = struct{}{}
			delete(merged.LinesByFile, file)
		}
		for file, lines := range set.LinesByFile {
			if _, whole := merged.WholeFiles[file]; whole {
				continue
			}
			if _, ok := merged.LinesByFile[file]; !ok {
				merged.LinesByFile[file] = map[int]struct{}{}
			}
			maps.Copy(merged.LinesByFile[file], lines)
		}
	}
	merged.refreshChangedFiles()
	return merged
}

// Parse converts a unified-diff patch into a ChangedLines map keyed by file path.
//
// It returns ChangedLines with base as Base: new files are marked whole, and other files collect their added-side hunk lines.
// A pure-deletion hunk records its anchor line instead. Deleted files are skipped, and an empty patch gives empty maps.
func Parse(base string, patch []byte) ChangedLines {
	result := ChangedLines{Base: base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}}
	state := patchParseState{}
	for _, raw := range bytes.Split(bytes.TrimSuffix(patch, []byte("\n")), []byte("\n")) {
		parsePatchLine(&result, &state, strings.TrimSuffix(string(raw), "\r"))
	}
	finishSection(&result, &state)
	result.refreshChangedFiles()
	return result
}

// ParseStdinInRoot reads a piped patch from --diff=- and resolves nested Git paths against root and the current launch directory.
//
// Plain unified patches without "diff --git " headers stay relative to root. Git diffs inside a nested directory resolve by matching
// new-content blob IDs on disk or in Git's index, falling back to surviving destination counts only on 0-vs-0, with any tie choosing repo root.
// ctx cancels Git lookups; returns the resolved ChangedLines and nil, or a zero ChangedLines and a parse error when patch is malformed.
func ParseStdinInRoot(ctx context.Context, root string, patch []byte) (ChangedLines, error) {
	changed, err := ParseStdin(patch)
	if err != nil {
		return changed, err
	}
	resolved := changed
	if len(changed.ChangedFiles) > 0 && len(splitGitDiffSections(patch)) > 0 {
		resolved = resolveGitStdinRoot(ctx, root, patch, changed)
	}
	// Mnemonic-prefix headers (i/, w/, etc.) that resolve to no existing project file must fail closed per FAMILY-CONTRACT.md section 7.
	if hasMnemonicGitHeader(patch) && countExistingFiles(root, "", resolved.ChangedFiles) == 0 {
		return ChangedLines{}, fmt.Errorf("stdin patch uses Git's mnemonic path prefixes (diff.mnemonicPrefix) that match no project path; pipe git diff --src-prefix=a/ --dst-prefix=b/ instead")
	}
	return resolved, nil
}

// ParseStdin reads the patch a developer pipes to --diff=- and returns its changed lines without running Git.
//
// An empty patch means there is no change to check. Unrecognized input, a bad hunk header, or a truncated hunk body returns an error
// instead of silently passing a partial changed-region scan.
func ParseStdin(patch []byte) (ChangedLines, error) {
	// A clean git diff produces no bytes, so an empty pipe is a valid comparison.
	if len(bytes.TrimSpace(patch)) == 0 {
		return Parse("stdin", patch), nil
	}
	// A malformed pipe, such as a cut-off `git diff | head`, must fail instead of quietly checking only part of the change.
	if err := validateStdinPatch(patch); err != nil {
		return ChangedLines{}, err
	}
	parsed := Parse("stdin", patch)
	// Reject traversal or absolute paths before returning or probing disk during nested-root resolution.
	for _, path := range patchCandidatePaths(patch, parsed) {
		if !isSafeRelativePatchPath(path) {
			return ChangedLines{}, fmt.Errorf("stdin patch contains a path outside the project: %s", path)
		}
	}
	return parsed, nil
}

// isSafeRelativePatchPath reports whether path stays inside a candidate project root without parent traversal, NUL bytes, or absolute prefixes.
func isSafeRelativePatchPath(path string) bool {
	hasDrive := len(path) >= 2 && path[1] == ':' && ((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z'))
	cleaned := filepath.Clean(filepath.FromSlash(path))
	return path != "" && path != "." && cleaned != "." && !strings.ContainsAny(path, "\x00\r\n") &&
		!strings.HasPrefix(path, "/") && !hasDrive && !slices.Contains(strings.Split(path, "/"), "..") &&
		filepath.IsLocal(filepath.FromSlash(path))
}

// stdinValidateState carries header and hunk validation state across lines of validateStdinPatch.
type stdinValidateState struct {
	hasChange, hasGitHeader, hasDest, awaitingNewPath, awaitingHunk, sectionPending, needsContentDiff, afterHunk bool
	sourcePrefix                                                                                                 byte
	oldRem, newRem, hunkLine                                                                                     int
}

// validateStdinPatch checks that non-empty stdin unified-diff bytes in patch carry valid file headers and complete hunk bodies.
// It returns nil when patch is a complete unified diff, or an error naming the invalid or truncated line when validation fails.
func validateStdinPatch(patch []byte) error {
	lines := bytes.Split(bytes.TrimSuffix(patch, []byte("\n")), []byte("\n"))
	var state stdinValidateState
	for lineIndex, raw := range lines {
		line := strings.TrimSuffix(string(raw), "\r")
		// Inside a hunk, every line must consume the declared old/new counts before another header can appear.
		if state.oldRem > 0 || state.newRem > 0 {
			if !consumeStdinHunkLine(line, &state.oldRem, &state.newRem) {
				return fmt.Errorf("stdin patch has a truncated hunk starting at line %d", state.hunkLine)
			}
			state.afterHunk = state.oldRem == 0 && state.newRem == 0
		} else if err := validateStdinHeaderLine(&state, line, lineIndex+1, len(lines)); err != nil {
			return err
		}
	}
	// Ending mid-hunk or with an unfinished section would silently hide changes the user expected to scan.
	if state.oldRem > 0 || state.newRem > 0 {
		return fmt.Errorf("stdin patch has a truncated hunk starting at line %d", state.hunkLine)
	}
	if state.awaitingNewPath || state.awaitingHunk || state.sectionPending {
		return fmt.Errorf("stdin patch ended after an incomplete file section")
	}
	if !state.hasChange {
		return fmt.Errorf("stdin did not contain a unified diff")
	}
	return nil
}

// validateStdinPathHeader handles --- and +++ file-header lines in state at 1-based lineNum.
// It returns handled=true when line was a path header (or failed waiting for +++), along with any validation error.
func validateStdinPathHeader(state *stdinValidateState, line string, lineNum int) (bool, error) {
	if state.awaitingNewPath {
		if !strings.HasPrefix(line, "+++ ") {
			return true, fmt.Errorf("stdin patch is missing a new-file header at line %d", lineNum)
		}
		destRaw, _, _ := strings.Cut(strings.TrimPrefix(line, "+++ "), "\t")
		trimmed := unquoteGitPath(strings.TrimSpace(destRaw))
		if trimmed == "" || (trimmed != "/dev/null" && parseNewFile(line, state.sourcePrefix) == "") {
			return true, fmt.Errorf("stdin patch has an invalid new-file header at line %d", lineNum)
		}
		state.awaitingNewPath, state.hasDest, state.awaitingHunk, state.sectionPending, state.afterHunk = false, true, true, true, false
		state.sourcePrefix = 0
		return true, nil
	}
	if strings.HasPrefix(line, "+++ ") {
		// An unpaired destination header cannot borrow an earlier file's section.
		return true, fmt.Errorf("stdin patch has an unpaired new-file header at line %d", lineNum)
	}
	if !strings.HasPrefix(line, "--- ") {
		return false, nil
	}
	srcRaw, _, _ := strings.Cut(strings.TrimPrefix(line, "--- "), "\t")
	trimmed := unquoteGitPath(strings.TrimSpace(srcRaw))
	if state.awaitingHunk || trimmed == "" {
		return true, fmt.Errorf("stdin patch has an invalid old-file header at line %d", lineNum)
	}
	if trimmed != "/dev/null" {
		state.sourcePrefix = gitSourcePrefix(trimmed)
	}
	state.hasDest, state.awaitingNewPath, state.sectionPending, state.afterHunk = false, true, true, false
	return true, nil
}

// validateStdinHeaderLine validates one non-hunk line in state at 1-based lineNum inside a patch of lineCount lines.
// It returns an error when a section, hunk header, surplus body line, or mnemonic prefix violates the stdin contract, or nil otherwise.
func validateStdinHeaderLine(state *stdinValidateState, line string, lineNum int, lineCount int) error {
	if handled, err := validateStdinPathHeader(state, line, lineNum); handled {
		return err
	}
	switch {
	case strings.HasPrefix(line, "diff --git "):
		// Starting a new file cannot complete an unfinished section from the previous file.
		if state.awaitingHunk || state.sectionPending {
			return fmt.Errorf("stdin patch is missing a hunk before line %d", lineNum)
		}
		if oldPrefix, newPrefix, ok := mnemonicGitHeaderPair(line); ok && oldPrefix == '1' && newPrefix == '2' {
			return fmt.Errorf("stdin patch uses unsupported Git mnemonic path prefixes at line %d", lineNum)
		}
		state.sourcePrefix = gitSourcePrefix(gitHeaderSourcePath(strings.TrimPrefix(line, "diff --git ")))
		state.hasGitHeader, state.hasDest, state.sectionPending, state.needsContentDiff, state.afterHunk = true, false, true, false, false
	case strings.HasPrefix(line, "@@"):
		oldCount, newCount, ok := parseStdinHunkCounts(line, lineCount)
		// A hunk without a preceding ---/+++ pair or with out-of-range counts cannot locate findings reliably.
		if !state.hasDest || !ok {
			return fmt.Errorf("stdin patch has an invalid hunk at line %d", lineNum)
		}
		state.oldRem, state.newRem, state.hunkLine = oldCount, newCount, lineNum
		state.hasChange, state.awaitingHunk, state.sectionPending, state.needsContentDiff = true, false, false, false
		state.afterHunk = oldCount == 0 && newCount == 0
	case state.hasGitHeader && !state.hasDest && (indexNamesChangedContent(line) || similarityNeedsContentDiff(line)):
		// Distinct non-zero index blobs or similarity below 100% promise a text diff or binary marker before the section ends.
		state.needsContentDiff, state.sectionPending, state.afterHunk = true, true, false
	case state.hasGitHeader && isGitMetadataChange(line):
		if strings.HasPrefix(line, "Binary files ") || line == "GIT binary patch" {
			state.needsContentDiff = false
		}
		state.hasChange, state.sectionPending, state.afterHunk = true, state.needsContentDiff, false
	case state.afterHunk && isSurplusHunkBodyLine(line):
		// Trailing body lines after a hunk's counts reach zero indicate a malformed or over-counted diff.
		return fmt.Errorf("stdin patch hunk exceeds its declared line count at line %d", lineNum)
	default:
		state.afterHunk = false
	}
	return nil
}

// isSurplusHunkBodyLine reports whether line looks like an extra hunk body line (+, -, or context) rather than a Git email signature separator.
func isSurplusHunkBodyLine(line string) bool {
	return line != "-- " && (strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") || strings.HasPrefix(line, " "))
}

// similarityNeedsContentDiff reports whether line is a Git similarity (<100%) or dissimilarity header that promises a content diff.
func similarityNeedsContentDiff(line string) bool {
	if strings.HasPrefix(line, "dissimilarity index ") {
		return true
	}
	if !strings.HasPrefix(line, "similarity index ") {
		return false
	}
	pct, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "similarity index ")), "%"))
	return err != nil || pct < 100
}

// indexNamesChangedContent reports whether a Git index header line promises a content diff or binary marker after metadata lines.
func indexNamesChangedContent(line string) bool {
	if match := gitIndexChangedPattern.FindStringSubmatch(line); match != nil {
		return match[1] != match[2] && strings.Trim(match[1], "0") != "" && strings.Trim(match[2], "0") != ""
	}
	return gitPartialIndexPattern.MatchString(line)
}

// isMnemonicPair reports whether oldPrefix and newPrefix form a Git diff.mnemonicPrefix pair.
func isMnemonicPair(oldPrefix, newPrefix byte) bool {
	return (oldPrefix == 'c' && (newPrefix == 'i' || newPrefix == 'w')) ||
		((oldPrefix == 'i' || oldPrefix == 'o') && newPrefix == 'w') || (oldPrefix == '1' && newPrefix == '2')
}

// samePathGitHeaderPrefixes extracts matching single-letter prefixes and the shared path from equal-path diff --git rest tails, even with spaces.
// Returns source prefix, destination prefix, shared relative path, and true when matched, or zero values and false otherwise.
func samePathGitHeaderPrefixes(rest string) (byte, byte, string, bool) {
	trimmed := strings.TrimSpace(rest)
	for index := 1; index < len(trimmed)-1; index++ {
		if trimmed[index] != ' ' {
			continue
		}
		left, right := unquoteGitPath(trimmed[:index]), unquoteGitPath(trimmed[index+1:])
		if len(left) >= 3 && len(right) >= 3 && left[1] == '/' && right[1] == '/' && left[2:] == right[2:] {
			return left[0], right[0], left[2:], true
		}
	}
	return 0, 0, "", false
}

// mnemonicGitHeaderPair extracts a diff.mnemonicPrefix source/destination pair from a diff --git header line.
// It returns the source letter, destination letter, and true when they form a mnemonic pair, or zero values and false otherwise.
func mnemonicGitHeaderPair(line string) (byte, byte, bool) {
	rest := strings.TrimPrefix(line, "diff --git ")
	if oldPrefix, newPrefix, _, ok := samePathGitHeaderPrefixes(rest); ok {
		return oldPrefix, newPrefix, isMnemonicPair(oldPrefix, newPrefix)
	}
	first, tail := splitGitHeaderToken(rest)
	second, _ := splitGitHeaderToken(strings.TrimLeft(tail, " "))
	oldPath, newPath := unquoteGitPath(first), unquoteGitPath(second)
	if len(oldPath) < 3 || len(newPath) < 3 || oldPath[1] != '/' || newPath[1] != '/' {
		return 0, 0, false
	}
	return oldPath[0], newPath[0], isMnemonicPair(oldPath[0], newPath[0])
}

// hasMnemonicGitHeader reports whether any non-hunk diff --git line in patch uses Git mnemonic prefix pairs.
func hasMnemonicGitHeader(patch []byte) bool {
	return slices.ContainsFunc(splitGitDiffSections(patch), func(section []string) bool {
		_, _, ok := mnemonicGitHeaderPair(section[0])
		return ok
	})
}

// splitGitHeaderToken splits the leading quoted or space-delimited token from header and returns that token and the remaining tail.
func splitGitHeaderToken(header string) (string, string) {
	if strings.HasPrefix(header, "\"") {
		for index := 1; index < len(header); index++ {
			if header[index] == '\\' {
				index++
			} else if header[index] == '"' {
				return header[:index+1], header[index+1:]
			}
		}
		return header, ""
	}
	token, rest, _ := strings.Cut(header, " ")
	return token, rest
}

// gitHeaderDestPath extracts the normalized destination path from a diff --git header body using sourcePrefix to strip mnemonic prefixes.
// It returns the cleaned relative destination path, or empty when none is present.
func gitHeaderDestPath(header string, sourcePrefix byte) string {
	// Equal-path headers (a/<p> b/<p> or mnemonic i/<p> w/<p>) preserve filenames that contain spaces or " b/".
	if oldPrefix, newPrefix, shared, ok := samePathGitHeaderPrefixes(header); ok &&
		((oldPrefix == 'a' && newPrefix == 'b') || isMnemonicPair(oldPrefix, newPrefix)) {
		return cleanHeaderPath(shared)
	}
	_, rest := splitGitHeaderToken(header)
	second, _ := splitGitHeaderToken(strings.TrimLeft(rest, " "))
	return cleanHeaderPath(stripGitDestinationPrefix(unquoteGitPath(strings.TrimSpace(second)), sourcePrefix))
}

// consumeStdinHunkLine decrements oldRem and newRem for one valid hunk body line, returning false when line does not belong to the active hunk.
func consumeStdinHunkLine(line string, oldRem, newRem *int) bool {
	switch {
	case strings.HasPrefix(line, "+") && *newRem > 0:
		*newRem--
		return true
	case strings.HasPrefix(line, "-") && *oldRem > 0:
		*oldRem--
		return true
	// A context line, or a blank line some tools write for one, counts against both sides of the hunk.
	case (strings.HasPrefix(line, " ") || line == "") && *oldRem > 0 && *newRem > 0:
		*oldRem--
		*newRem--
		return true
	// "\ No newline at end of file" belongs to the hunk but counts as neither side.
	case strings.HasPrefix(line, "\\"):
		return true
	default:
		return false
	}
}

// parseStdinHunkCounts extracts and bounds-checks the old and new line counts from one unified-diff hunk header line against patchLineCount.
// It returns oldCount, newCount, and true when line is a valid bounded header, or zeros and false otherwise.
func parseStdinHunkCounts(line string, patchLineCount int) (int, int, bool) {
	bounds := hunkPattern.FindStringSubmatch(line)
	if bounds == nil || !strings.HasPrefix(line, bounds[0]) {
		return 0, 0, false
	}
	oldCount, okOld := parseBoundedCount(bounds[1], patchLineCount)
	newCount, okNew := parseBoundedCount(bounds[3], patchLineCount)
	start, startErr := strconv.Atoi(bounds[2])
	if !okOld || !okNew || startErr != nil || start > math.MaxInt-newCount {
		return 0, 0, false
	}
	return oldCount, newCount, true
}

// parseBoundedCount parses optional unified-diff count raw (defaulting to 1 when empty) bounded by maxCount.
// It returns the parsed count and true when valid and within [0, maxCount], or 0 and false otherwise.
func parseBoundedCount(raw string, maxCount int) (int, bool) {
	if raw == "" {
		return 1, true
	}
	parsed, err := strconv.Atoi(raw)
	return parsed, err == nil && parsed >= 0 && parsed <= maxCount
}

// isGitMetadataChange reports whether line identifies a valid kind of Git change that can appear without text hunks.
// It lets an ordinary empty-file, rename, permission, or binary change produce an empty changed-line scope.
func isGitMetadataChange(line string) bool {
	return strings.HasPrefix(line, "new file mode ") || strings.HasPrefix(line, "deleted file mode ") ||
		strings.HasPrefix(line, "new mode ") || strings.HasPrefix(line, "rename to ") || strings.HasPrefix(line, "copy to ") ||
		strings.HasPrefix(line, "Binary files ") || line == "GIT binary patch"
}

// parsePatchLine updates result and state from one unified-diff line.
// While inside an active hunk body it consumes +, -, context, and no-newline lines so unchanged context and "++ " content cannot hijack headers.
// Returns no value.
func parsePatchLine(result *ChangedLines, state *patchParseState, line string) {
	if state.inHunk && (state.oldRemaining > 0 || state.newRemaining > 0) {
		if consumeHunkLine(result, state, line) {
			return
		}
		finishHunk(result, state)
	}
	switch {
	case strings.HasPrefix(line, "diff --git "):
		finishSection(result, state)
		header := strings.TrimPrefix(line, "diff --git ")
		state.currentFile, state.renameTarget = "", ""
		state.newFile, state.modeChange, state.deleted = false, false, false
		state.sourcePrefix = gitSourcePrefix(gitHeaderSourcePath(header))
		state.headerDest = gitHeaderDestPath(header, state.sourcePrefix)
	// A file added by this diff is marked whole, so every finding in it survives the changed-lines filter.
	case strings.HasPrefix(line, "new file mode "):
		state.newFile = true
	case strings.HasPrefix(line, "new mode "):
		state.modeChange = true
	case strings.HasPrefix(line, "deleted file mode "):
		state.deleted = true
	// Pure rename-only and copy-only sections carry no +++/@@ hunks; record their destination for whole-file selection at section end.
	case strings.HasPrefix(line, "rename to "), strings.HasPrefix(line, "copy to "):
		_, dest, _ := strings.Cut(line, " to ")
		state.renameTarget = cleanHeaderPath(dest)
	case strings.HasPrefix(line, "--- "):
		finishHunk(result, state)
		// Plain diff -u patches omit "diff --git " headers, so refresh newFile and source-prefix tracking from each source header.
		sourcePath, _, _ := strings.Cut(strings.TrimPrefix(line, "--- "), "\t")
		trimmedSource := unquoteGitPath(strings.TrimSpace(sourcePath))
		state.newFile = trimmedSource == "/dev/null"
		// A new file's source is /dev/null, so it keeps the prefix letter its diff --git header showed.
		if !state.newFile {
			state.sourcePrefix = gitSourcePrefix(trimmedSource)
		}
	case strings.HasPrefix(line, "+++ "):
		finishHunk(result, state)
		state.currentFile = parseNewFile(line, state.sourcePrefix)
		state.renameTarget = ""
		state.sourcePrefix = 0
		markParsedFile(result, state.currentFile, state.newFile)
	case state.currentFile != "" && strings.HasPrefix(line, "@@ "):
		finishHunk(result, state)
		beginHunk(state, line)
	}
}

// finishSection closes any active hunk in state and marks hunkless rename, empty new-file, or mode-only destinations in result.
// Returns no value.
func finishSection(result *ChangedLines, state *patchParseState) {
	finishHunk(result, state)
	if state.currentFile == "" && !state.deleted {
		switch {
		case state.renameTarget != "":
			markParsedFile(result, state.renameTarget, true)
		case state.newFile && state.headerDest != "":
			markParsedFile(result, state.headerDest, true)
		case state.modeChange && state.headerDest != "":
			markParsedFile(result, state.headerDest, false)
		}
	}
	state.renameTarget, state.headerDest = "", ""
}

// cleanHeaderPath unquotes a Git metadata path in raw (such as rename to / copy to) and strips leading ./ prefixes.
// Returns the cleaned relative path string, or empty when raw is blank.
func cleanHeaderPath(raw string) string {
	cleaned := unquoteGitPath(strings.TrimSpace(raw))
	for strings.HasPrefix(cleaned, "./") {
		cleaned = strings.TrimPrefix(cleaned, "./")
	}
	return cleaned
}

// consumeHunkLine updates result and state for one line inside an active unified-diff hunk and reports whether line belonged to that hunk.
//
// Added ('+') lines enter result.LinesByFile, context (' ') lines advance state.newLine without marking changes, and '-' sets a delete anchor.
// Returns false when line is not a hunk body marker so parsePatchLine closes the hunk and parses line as the next diff header.
func consumeHunkLine(result *ChangedLines, state *patchParseState, line string) bool {
	switch {
	case strings.HasPrefix(line, "+") && state.newRemaining > 0:
		state.hunkSawBody = true
		// Wholly new files already retain every finding, so line-level entries are recorded only for modified files.
		if _, whole := result.WholeFiles[state.currentFile]; !whole && state.currentFile != "" {
			result.LinesByFile[state.currentFile][state.newLine] = struct{}{}
		}
		state.newLine++
		state.newRemaining--
	case strings.HasPrefix(line, "-") && state.oldRemaining > 0:
		state.hunkSawBody = true
		recordDeletionAnchor(result, state)
		state.oldRemaining--
	// Treat bare empty lines as context only once body lines have started, so header-only patches never lose their fallback line range.
	case (strings.HasPrefix(line, " ") || (line == "" && state.hunkSawBody)) && state.oldRemaining > 0 && state.newRemaining > 0:
		state.hunkSawBody = true
		state.newLine++
		state.oldRemaining--
		state.newRemaining--
	case strings.HasPrefix(line, "\\"):
		// "\ No newline at end of file" is hunk metadata and consumes neither old nor new line counts.
		return true
	default:
		return false
	}
	// Close the hunk immediately once all expected old and new lines have been read so the next diff header parses cleanly.
	if state.oldRemaining == 0 && state.newRemaining == 0 {
		finishHunk(result, state)
	}
	return true
}

// markDeletionGap marks the boundary line(s) around a pure-deletion hunk starting at hunkStart for file in result.
// Returns no value.
func markDeletionGap(result *ChangedLines, file string, hunkStart int) {
	result.LinesByFile[file][max(1, hunkStart)] = struct{}{}
	if hunkStart > 0 {
		result.LinesByFile[file][hunkStart+1] = struct{}{}
	}
}

// recordDeletionAnchor marks the post-deletion line(s) in result for a removed line inside the active hunk tracked by state.
//
// Pure-deletion -U0 hunks (hunkNewCount == 0) anchor max(1, hunkStart) and hunkStart+1 (when hunkStart > 0) to cover adjacent and shifted lines.
// Hunks with context or additions anchor state.newLine directly, plus newLine-1 when deleting at the end of the hunk.
// Returns no value.
func recordDeletionAnchor(result *ChangedLines, state *patchParseState) {
	file := state.currentFile
	if _, whole := result.WholeFiles[file]; file == "" || whole {
		return
	}
	if state.hunkNewCount == 0 {
		markDeletionGap(result, file, state.hunkStart)
		return
	}
	result.LinesByFile[file][max(1, state.newLine)] = struct{}{}
	// A deletion at the end of a hunk also anchors the line above, which is where code after the removed lines now ends.
	if state.newRemaining == 0 && state.newLine > 1 {
		result.LinesByFile[file][state.newLine-1] = struct{}{}
	}
}

// beginHunk initializes active hunk tracking in state from a unified-diff @@ header line.
// A header that does not match hunkPattern leaves state outside any hunk.
// Returns no value.
func beginHunk(state *patchParseState, line string) {
	matches := hunkPattern.FindStringSubmatch(line)
	if len(matches) == 0 {
		return
	}
	oldCount, _ := parseBoundedCount(matches[1], math.MaxInt)
	start, _ := strconv.Atoi(matches[2])
	newCount, _ := parseBoundedCount(matches[3], math.MaxInt)
	state.inHunk, state.oldRemaining, state.newRemaining = true, oldCount, newCount
	state.newLine, state.hunkStart, state.hunkNewCount, state.hunkSawBody = start, start, newCount, false
}

// finishHunk closes the active hunk in state and records fallback lines into result for header-only hunks without body lines.
//
// When no hunk body lines appeared (such as synthetic -U0 header-only patches), it marks the header's new-line range in result,
// or both max(1, hunkStart) and hunkStart+1 (when hunkStart > 0) for a zero-new-line pure deletion; inactive hunks no-op.
// Returns no value.
func finishHunk(result *ChangedLines, state *patchParseState) {
	if !state.inHunk {
		return
	}
	state.inHunk = false
	file := state.currentFile
	if _, whole := result.WholeFiles[file]; file == "" || whole || state.hunkSawBody {
		return
	}
	if state.hunkNewCount == 0 {
		markDeletionGap(result, file, state.hunkStart)
		return
	}
	for offset := 0; offset < state.hunkNewCount; offset++ {
		result.LinesByFile[file][state.hunkStart+offset] = struct{}{}
	}
}

// markParsedFile records whether a parsed destination file should be tracked by line hunks or treated as wholly changed.
// When newFile is true, file joins the WholeFiles of result, else result gets an empty LinesByFile entry if absent; an empty file name is ignored.
// Returns no value.
func markParsedFile(result *ChangedLines, file string, newFile bool) {
	if file == "" {
		return
	}
	if newFile {
		result.WholeFiles[file] = struct{}{}
		return
	}
	if _, ok := result.LinesByFile[file]; !ok {
		result.LinesByFile[file] = map[int]struct{}{}
	}
}

// Filter keeps findings overlapping changed, including all findings in wholly changed files and unlocated findings in any listed file.
// A nil Location or line 0 counts as unlocated, and an empty changed-line set for the file still retains such findings.
//
// It returns a FilterResult with the kept findings in input order and the dropped count in FilteredFindings, zero when every finding overlaps.
// When nothing overlaps, Findings is an empty, non-nil slice.
func Filter(findings []finding.Finding, changed ChangedLines) FilterResult {
	kept := make([]finding.Finding, 0, len(findings))
	filtered := 0
	for _, item := range findings {
		// Only findings overlapping the requested change belong in this patch report.
		if MatchesFinding(item, changed) {
			kept = append(kept, item)
		} else {
			filtered++
		}
	}
	return FilterResult{Findings: kept, FilteredFindings: filtered}
}

// MatchesFinding reports whether a finding overlaps the changed-line set.
//
// item matches when changed marks its file whole, or lists the file and either item has no line or a line from Line to EndLine is changed.
// An EndLine of zero or below Line counts as Line, and a file absent from both maps reports false.
func MatchesFinding(item finding.Finding, changed ChangedLines) bool {
	if _, ok := changed.WholeFiles[item.File]; ok {
		return true
	}
	lines, ok := changed.LinesByFile[item.File]
	if !ok {
		return false
	}
	if item.Location == nil || item.Location.Line == 0 {
		return true
	}
	// A developer can touch a later member of a test group while the finding still points at its first member.
	for _, line := range item.GroupMemberLines() {
		if _, touched := lines[line]; touched {
			return true
		}
	}
	return RangeChanged(changed, item.File, item.Location.Line, item.Location.EndLine)
}

// FileChanged reports whether any hunk or whole-file marker exists for file.
// changed is the set to consult; a file listed in LinesByFile counts even when its line set is empty.
func FileChanged(changed ChangedLines, file string) bool {
	_, whole := changed.WholeFiles[file]
	_, lined := changed.LinesByFile[file]
	return whole || lined
}

// RangeChanged reports whether lines start through end of file overlap the changed set.
// A file in WholeFiles always reports true; an end of zero or below start checks start alone, and a file absent from changed reports false.
func RangeChanged(changed ChangedLines, file string, start int, end int) bool {
	if _, ok := changed.WholeFiles[file]; ok {
		return true
	}
	lines, ok := changed.LinesByFile[file]
	if !ok {
		return false
	}
	if end == 0 || end < start {
		end = start
	}
	for line := start; line <= end; line++ {
		if _, ok := lines[line]; ok {
			return true
		}
	}
	return false
}

// parseNewFile extracts the destination file path from a unified-diff "+++ " header line.
//
// It decodes Git C-quoted paths, strips diff -u timestamps, b/ or mnemonic prefixes using sourcePrefix, and leading ./ markers.
// Returns an empty string for deleted files ("/dev/null") or an empty header so callers skip tracking them.
func parseNewFile(line string, sourcePrefix byte) string {
	headerPath, _, _ := strings.Cut(strings.TrimPrefix(line, "+++ "), "\t")
	cleanPath := unquoteGitPath(strings.TrimSpace(headerPath))
	// Deleted files use /dev/null as their destination and carry no post-change lines to filter.
	if cleanPath == "/dev/null" {
		return ""
	}
	cleanPath = stripGitDestinationPrefix(cleanPath, sourcePrefix)
	// Strip every leading ./ so "./pkg/a.go" and "pkg/a.go" name the same changed file.
	for strings.HasPrefix(cleanPath, "./") {
		cleanPath = strings.TrimPrefix(cleanPath, "./")
	}
	return cleanPath
}

// gitSourcePrefix returns the single-letter Git source prefix (a, i, c, o or w) that path starts with, or 0 when it has none.
func gitSourcePrefix(path string) byte {
	if len(path) >= 2 && path[1] == '/' && strings.IndexByte("aicow", path[0]) >= 0 {
		return path[0]
	}
	return 0
}

// gitHeaderSourcePath returns the first (source) path of a "diff --git" header body, decoding a Git-quoted path such as "a/caf\303\251.go".
func gitHeaderSourcePath(header string) string {
	token, _ := splitGitHeaderToken(header)
	return unquoteGitPath(token)
}

// stripGitDestinationPrefix returns path without Git's destination prefix, or path unchanged when none applies.
//
// A b/ prefix is always removed; a mnemonic prefix (w/, i/, c/, o/) only when sourcePrefix is a different letter, as in c/ to w/.
// A --no-prefix patch for a real top-level folder named w/ has the same letter on both sides, so its path is kept intact.
func stripGitDestinationPrefix(path string, sourcePrefix byte) string {
	if strings.HasPrefix(path, "b/") {
		return path[2:]
	}
	// Strip only a mnemonic pair such as i/ to w/; an a/ source pairs with b/, which is handled above.
	if sourcePrefix != 0 && sourcePrefix != 'a' && len(path) >= 2 && path[1] == '/' && path[0] != sourcePrefix && strings.IndexByte("wico", path[0]) >= 0 {
		return path[2:]
	}
	return path
}

// unquoteGitPath decodes a Git C-style double-quoted path literal (including octal byte escapes and escaped quotes) into raw UTF-8 text.
// An unquoted or malformed string is returned unchanged.
func unquoteGitPath(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		if decoded, err := strconv.Unquote(raw); err == nil {
			return decoded
		}
	}
	return raw
}

// runGitCommand executes git with args in root (canceled by ctx) and returns stdout or an error labeled with errLabel.
func runGitCommand(ctx context.Context, root string, errLabel string, args []string) ([]byte, error) {
	// #nosec G204 -- arguments are passed directly to git without shell expansion.
	command := exec.CommandContext(ctx, "git", args...)
	command.Dir = root
	output, err := command.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("%s failed: %s", errLabel, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, err
	}
	return output, nil
}

// splitNullPaths splits NUL-separated git stdout bytes in output into slash-normalized paths.
// Returns a non-nil slice of non-empty slash-separated path strings.
func splitNullPaths(output []byte) []string {
	paths := []string{}
	// Git separates names with NUL bytes, so names containing spaces or newlines come through intact.
	for _, entry := range bytes.Split(output, []byte{0}) {
		if len(entry) > 0 {
			paths = append(paths, filepath.ToSlash(string(entry)))
		}
	}
	return paths
}

// appendGitPathArgs appends paths to args, or "." when paths is empty, returning the updated slice.
func appendGitPathArgs(args []string, paths []string) []string {
	if len(paths) == 0 {
		return append(args, ".")
	}
	return append(args, paths...)
}

// unstagedOverlap returns the sorted subset of changedFiles inside root that also have unstaged diffs between the Git index and working tree.
// It returns nil and nil when changedFiles is empty or clean, or an error when running git diff in root fails.
func unstagedOverlap(ctx context.Context, root string, changedFiles []string) ([]string, error) {
	if len(changedFiles) == 0 {
		return nil, nil
	}
	output, err := runGitCommand(ctx, root, "git diff", append([]string{"diff", "--name-only", "-z", "--relative", "--"}, changedFiles...))
	if err != nil {
		return nil, err
	}
	overlap := splitNullPaths(output)
	slices.Sort(overlap)
	return overlap, nil
}

// gitHasHead reports whether the git repository at root has a resolvable HEAD commit.
// ctx cancels the probe; unborn repositories without an initial commit report false so FromMode falls back to staged plus unstaged diffs.
func gitHasHead(ctx context.Context, root string) bool {
	_, err := runGitCommand(ctx, root, "git rev-parse", []string{"rev-parse", "--verify", "--quiet", "HEAD"})
	return err == nil
}

// gitDiff runs git with the prepared diff args in root, scoped to paths or the whole tree, and parses stdout into ChangedLines.
//
// ctx cancels the git subprocess so a hung git does not outlive an aborted scan.
// It returns the ChangedLines parsed from git's stdout, with base only as its Base label and never passed to git; empty output gives empty maps.
//
// It fails with an error holding git's trimmed stderr when git exits non-zero, or with the exec error when git cannot be started.
func gitDiff(ctx context.Context, root string, base string, args []string, paths []string) (ChangedLines, error) {
	output, err := runGitCommand(ctx, root, "git diff", appendGitPathArgs(args, paths))
	if err != nil {
		return ChangedLines{}, err
	}
	return Parse(base, output), nil
}

// untrackedFiles lists untracked, non-ignored files so FromMode can treat brand-new files as wholly changed rather than miss them.
//
// ctx cancels the lookup, which runs git ls-files --others --exclude-standard, so ignored untracked files are left out of its result.
// It returns the slash-separated paths git ls-files prints when run in root, limited to paths or the whole of root when paths is empty.
//
// With no untracked files the slice is empty, not nil.
// It fails with an error holding git's trimmed stderr when git exits non-zero, or with the exec error when git cannot be started.
func untrackedFiles(ctx context.Context, root string, paths []string) ([]string, error) {
	output, err := runGitCommand(ctx, root, "git ls-files", appendGitPathArgs([]string{"ls-files", "-z", "--others", "--exclude-standard", "--"}, paths))
	if err != nil {
		return nil, err
	}
	return splitNullPaths(output), nil
}

// parseRangeSet parses a --changed-ranges string such as 3-3,8-10 into the set of 1-based line numbers it covers.
//
// Malformed or empty input fails loudly instead of silently scanning nothing.
// raw lists single lines or start-end pairs separated by commas, with blank entries skipped; it returns the non-empty set of covered lines.
//
// It fails with a nil set when an entry has more than one dash, a non-integer or sub-1 start, or a non-integer end or one below its start.
// It also fails when raw holds no entry at all.
func parseRangeSet(raw string) (map[int]struct{}, error) {
	out := map[int]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		bounds := strings.Split(trimmed, "-")
		// A stray dash, as in 3--5, lands here, and the error names the entry.
		if len(bounds) > 2 {
			return nil, fmt.Errorf("invalid --changed-ranges entry: %s", trimmed)
		}
		start, err := strconv.Atoi(bounds[0])
		// Line numbers start at 1, so an entry such as 0-5 or a typo like a-5 fails here.
		if err != nil || start < 1 {
			return nil, fmt.Errorf("invalid --changed-ranges entry: %s", trimmed)
		}
		end := start
		if len(bounds) == 2 {
			end, err = strconv.Atoi(bounds[1])
			// A reversed range such as 10-8 fails here instead of silently covering no lines.
			if err != nil || end < start {
				return nil, fmt.Errorf("invalid --changed-ranges entry: %s", trimmed)
			}
		}
		for line := start; line <= end; line++ {
			out[line] = struct{}{}
		}
	}
	// A value made only of commas or spaces selects no lines, so it is rejected with an error.
	if len(out) == 0 {
		return nil, fmt.Errorf("--changed-ranges must include at least one range")
	}
	return out, nil
}

// copyLineSet returns an independent copy of a line set so a caller can store or mutate it without aliasing the source map.
// lines is that source; a nil or empty lines gives an empty, non-nil map.
func copyLineSet(lines map[int]struct{}) map[int]struct{} {
	out := make(map[int]struct{}, len(lines))
	maps.Copy(out, lines)
	return out
}

// refreshChangedFiles rebuilds ChangedFiles as the sorted, deduplicated union of the LinesByFile and WholeFiles keys.
// Every constructor in this file calls it last, so ChangedFiles stays consistent after the line maps are filled.
// Returns no value.
func (changed *ChangedLines) refreshChangedFiles() {
	seen := make(map[string]struct{}, len(changed.LinesByFile)+len(changed.WholeFiles))
	for file := range changed.LinesByFile {
		seen[file] = struct{}{}
	}
	for file := range changed.WholeFiles {
		seen[file] = struct{}{}
	}
	changed.ChangedFiles = slices.Sorted(maps.Keys(seen))
}

// gitIndexBlobPattern extracts the post-change blob hash prefix from a Git diff index header line.
var (
	gitIndexBlobPattern    = regexp.MustCompile(`^index [0-9a-f]+\.\.([0-9a-f]+)`)
	gitIndexChangedPattern = regexp.MustCompile(`^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: [0-7]+)?$`)
	gitPartialIndexPattern = regexp.MustCompile(`^index [0-9a-f]*\.{0,2}[0-9a-f]* ?$`)
)

// resolveGitStdinRoot aligns Git diff paths from patch and parsed against root when invoked at or beneath a Git repository root.
// ctx cancels Git lookups; returns remapped ChangedLines relative to root, or parsed unchanged outside a checkout or at the repository root.
func resolveGitStdinRoot(ctx context.Context, root string, patch []byte, parsed ChangedLines) ChangedLines {
	repoRoot, repoPrefix, ok := gitRepoPrefixFor(ctx, root)
	if !ok {
		return parsed
	}
	launchPrefix, launchInsideRoot := launchDirectoryPrefix(root)
	launchFromRepo := repoPrefix + launchPrefix
	// Nested launch directories may receive either `git diff --relative` or repo-relative patches; let disk/index evidence choose.
	if launchInsideRoot && launchFromRepo != "" && patchNamesFilesBelow(ctx, repoRoot, launchFromRepo, patch, parsed) {
		if launchPrefix == "" {
			return parsed
		}
		return remapChangedLines(parsed, func(path string) (string, bool) { return launchPrefix + path, true })
	}
	// Repository-root interpretation: at the top level keep paths verbatim; inside a nested root keep only paths under repoPrefix.
	if repoPrefix == "" {
		return parsed
	}
	return remapChangedLines(parsed, func(path string) (string, bool) { return strings.CutPrefix(path, repoPrefix) })
}

// gitRepoPrefixFor queries Git for the repository top-level directory and root's slash-terminated prefix inside it.
// Returns false when root is not inside a Git work tree or git cannot be executed.
func gitRepoPrefixFor(ctx context.Context, root string) (string, string, bool) {
	if root == "" {
		return "", "", false
	}
	prefixOut, err := runGitCommand(ctx, root, "git rev-parse", []string{"rev-parse", "--show-prefix"})
	if err != nil {
		return "", "", false
	}
	topOut, err := runGitCommand(ctx, root, "git rev-parse", []string{"rev-parse", "--show-toplevel"})
	if err != nil {
		return "", "", false
	}
	return resolvePathLinks(strings.TrimRight(string(topOut), "\r\n")), strings.TrimRight(string(prefixOut), "\r\n"), true
}

// launchDirectoryPrefix returns the current working directory relative to root (ending in "/" when nested), or false if outside root.
func launchDirectoryPrefix(root string) (string, bool) {
	workingDir, err := os.Getwd()
	if err != nil {
		return "", false
	}
	resolvedRoot, resolvedWorking := resolvePathLinks(root), resolvePathLinks(workingDir)
	if resolvedWorking == resolvedRoot {
		return "", true
	}
	prefix := resolvedRoot + string(filepath.Separator)
	if !strings.HasPrefix(resolvedWorking, prefix) {
		return "", false
	}
	return filepath.ToSlash(strings.TrimPrefix(resolvedWorking, prefix)) + "/", true
}

// resolvePathLinks returns path cleaned and symlink-resolved when possible, falling back to an absolute cleaned path.
func resolvePathLinks(path string) string {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	if resolved, evalErr := filepath.EvalSymlinks(absolute); evalErr == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(absolute)
}

// patchNamesFilesBelow reports whether patch and parsed name files relative to launchFromRepo instead of repoRoot.
// ctx cancels Git batch lookups; compares new-content blob matches first, destination counts only on 0 vs 0, and returns false on ties.
func patchNamesFilesBelow(ctx context.Context, repoRoot string, launchFromRepo string, patch []byte, parsed ChangedLines) bool {
	if countExistingFiles(repoRoot, launchFromRepo, patchCandidatePaths(patch, parsed)) == 0 {
		return false
	}
	contentIDs := newContentBlobIDs(patch)
	belowMatches := matchingPatchFilesIn(ctx, repoRoot, launchFromRepo, contentIDs)
	rootMatches := matchingPatchFilesIn(ctx, repoRoot, "", contentIDs)
	// New-content blob evidence is authoritative; equal non-zero counts are a tie and resolve directly to repository root.
	if belowMatches > 0 || rootMatches > 0 {
		return belowMatches > rootMatches
	}
	return countExistingFiles(repoRoot, launchFromRepo, parsed.ChangedFiles) > countExistingFiles(repoRoot, "", parsed.ChangedFiles)
}

// addUniquePath appends path to out when it is non-empty and not yet present in seen, returning the updated slice.
func addUniquePath(seen map[string]struct{}, out []string, path string) []string {
	if _, exists := seen[path]; path == "" || exists {
		return out
	}
	seen[path] = struct{}{}
	return append(out, path)
}

// patchCandidatePaths collects deduplicated file paths named across patch sections and parsed ChangedFiles, including deleted paths.
// Returns a slice of unique non-empty relative path strings in discovery order.
func patchCandidatePaths(patch []byte, parsed ChangedLines) []string {
	seen, out := map[string]struct{}{}, make([]string, 0, len(parsed.ChangedFiles))
	for _, file := range parsed.ChangedFiles {
		out = addUniquePath(seen, out, file)
	}
	sections := splitGitDiffSections(patch)
	if len(sections) == 0 {
		sections = [][]string{strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(patch), "\r\n", "\n"), "\n"), "\n")}
	}
	for _, section := range sections {
		for _, path := range sectionHeaderPaths(section) {
			out = addUniquePath(seen, out, path)
		}
	}
	return out
}

// splitGitDiffSections splits patch into individual "diff --git " file sections.
// Returns a slice of line slices, one per section, or an empty slice when no Git diff headers appear.
func splitGitDiffSections(patch []byte) [][]string {
	sections := [][]string{}
	for _, raw := range bytes.Split(bytes.TrimSuffix(patch, []byte("\n")), []byte("\n")) {
		line := strings.TrimSuffix(string(raw), "\r")
		if strings.HasPrefix(line, "diff --git ") {
			sections = append(sections, []string{line})
		} else if len(sections) > 0 {
			sections[len(sections)-1] = append(sections[len(sections)-1], line)
		}
	}
	return sections
}

// sectionHeaderPaths extracts source, destination, and rename/copy paths from headers outside hunk bodies for path safety and root matching.
// Returns the extracted relative paths from lines, or an empty slice when none appear.
func sectionHeaderPaths(lines []string) []string {
	out, sourcePrefix, oldRem, newRem := []string{}, byte(0), 0, 0
	for _, line := range lines {
		if oldRem > 0 || newRem > 0 {
			if consumeStdinHunkLine(line, &oldRem, &newRem) {
				continue
			}
			oldRem, newRem = 0, 0
		}
		switch {
		case strings.HasPrefix(line, "@@"):
			if oldCount, newCount, ok := parseStdinHunkCounts(line, len(lines)); ok {
				oldRem, newRem = oldCount, newCount
			}
		case strings.HasPrefix(line, "diff --git "):
			header := strings.TrimPrefix(line, "diff --git ")
			sourcePrefix = gitSourcePrefix(gitHeaderSourcePath(header))
			out = appendGitHeaderPaths(out, header, sourcePrefix)
		case strings.HasPrefix(line, "rename from "), strings.HasPrefix(line, "rename to "), strings.HasPrefix(line, "copy from "), strings.HasPrefix(line, "copy to "):
			_, raw, _ := strings.Cut(line, " ")
			_, raw, _ = strings.Cut(raw, " ")
			if cleaned := cleanHeaderPath(raw); cleaned != "" {
				out = append(out, cleaned)
			}
		case strings.HasPrefix(line, "--- "):
			rawPath, _, _ := strings.Cut(strings.TrimPrefix(line, "--- "), "\t")
			cleaned := unquoteGitPath(strings.TrimSpace(rawPath))
			if cleaned != "/dev/null" {
				if len(cleaned) >= 2 && cleaned[1] == '/' && gitSourcePrefix(cleaned) != 0 {
					cleaned = cleaned[2:]
				}
				out = append(out, cleaned)
			}
		case strings.HasPrefix(line, "+++ "):
			if dest := parseNewFile(line, sourcePrefix); dest != "" {
				out = append(out, dest)
			}
		}
	}
	return out
}

// appendGitHeaderPaths extracts source and destination paths from a diff --git header tail (using sourcePrefix) and appends them to out.
// Returns the updated slice of candidate paths for path-safety checks.
func appendGitHeaderPaths(out []string, header string, sourcePrefix byte) []string {
	if oldPrefix, newPrefix, shared, ok := samePathGitHeaderPrefixes(header); ok &&
		((oldPrefix == 'a' && newPrefix == 'b') || isMnemonicPair(oldPrefix, newPrefix)) {
		return append(out, shared)
	}
	trimmed := strings.TrimSpace(header)
	first, tail := splitGitHeaderToken(trimmed)
	second, extra := splitGitHeaderToken(strings.TrimLeft(tail, " "))
	// Unquoted space-bearing rename/copy headers split cleanly on the last " b/" separator so both endpoints are checked.
	if idx := strings.LastIndex(trimmed, " b/"); strings.TrimSpace(extra) != "" && idx > 0 {
		first, second = trimmed[:idx], trimmed[idx+1:]
	}
	if src := unquoteGitPath(strings.TrimSpace(first)); src != "" && src != "/dev/null" {
		out = append(out, strings.TrimPrefix(src, string([]byte{gitSourcePrefix(src), '/'})))
	}
	if dest := stripGitDestinationPrefix(unquoteGitPath(strings.TrimSpace(second)), sourcePrefix); dest != "" && dest != "/dev/null" {
		out = append(out, dest)
	}
	return out
}

// newContentBlobIDs pairs each edited or added destination path in patch with the abbreviated new-content blob ID from its index header.
// Returns a map from relative destination path to hex blob prefix; deleted or headerless sections are omitted.
func newContentBlobIDs(patch []byte) map[string]string {
	contentIDs := map[string]string{}
	for _, section := range splitGitDiffSections(patch) {
		blobID := ""
		for _, line := range section {
			if match := gitIndexBlobPattern.FindStringSubmatch(line); match != nil {
				blobID = match[1]
				break
			}
		}
		// Sections without an index line or deleting a file (all-zero new blob ID) supply no content hash to compare.
		if blobID == "" || strings.Trim(blobID, "0") == "" {
			continue
		}
		for _, file := range Parse("stdin", []byte(strings.Join(section, "\n")+"\n")).ChangedFiles {
			contentIDs[file] = blobID
		}
	}
	return contentIDs
}

// matchingPatchFilesIn counts how many paths in contentIDs hold their recorded Git blob ID on disk or in Git's index beneath dirPrefix in repoRoot.
// ctx cancels Git batch lookups; returns the integer count of matching files (zero when none exist or match).
func matchingPatchFilesIn(ctx context.Context, repoRoot string, dirPrefix string, contentIDs map[string]string) int {
	diskQuestions, stagedQuestions, prefixes := []string{}, []string{}, []string{}
	for path, blobPrefix := range contentIDs {
		repoRelative := dirPrefix + path
		if !isSafeRelativePatchPath(path) || strings.Contains(repoRelative, "\n") || strings.HasPrefix(repoRelative, "\"") {
			continue
		}
		if isRegularFile(filepath.Join(repoRoot, filepath.FromSlash(repoRelative))) {
			diskQuestions, stagedQuestions, prefixes = append(diskQuestions, repoRelative), append(stagedQuestions, ":0:"+repoRelative), append(prefixes, blobPrefix)
		}
	}
	if len(prefixes) == 0 {
		return 0
	}
	onDisk := gitBatchAnswers(ctx, repoRoot, []string{"hash-object", "--no-filters", "--stdin-paths"}, diskQuestions)
	staged := gitBatchAnswers(ctx, repoRoot, []string{"cat-file", "--batch-check=%(objectname)"}, stagedQuestions)
	matches := 0
	for index, blobPrefix := range prefixes {
		if (index < len(onDisk) && strings.HasPrefix(onDisk[index], blobPrefix)) || (index < len(staged) && strings.HasPrefix(staged[index], blobPrefix)) {
			matches++
		}
	}
	return matches
}

// gitBatchAnswers runs a read-only git subcommand with args in repoRoot, feeding questions via stdin and returning stdout lines.
// ctx cancels the subprocess; returns nil when git fails or produces empty output.
func gitBatchAnswers(ctx context.Context, repoRoot string, args []string, questions []string) []string {
	// #nosec G204 -- fixed git subcommands with stdin-fed path operands.
	command := exec.CommandContext(ctx, "git", args...)
	command.Dir, command.Stdin = repoRoot, strings.NewReader(strings.Join(questions, "\n")+"\n")
	output, err := command.Output()
	if err != nil || strings.TrimSpace(string(output)) == "" {
		return nil
	}
	return strings.Split(strings.ReplaceAll(strings.TrimSpace(string(output)), "\r\n", "\n"), "\n")
}

// isRegularFile reports whether fullPath exists on disk as a regular (non-symlink) file.
func isRegularFile(fullPath string) bool {
	info, err := os.Lstat(fullPath)
	return err == nil && info.Mode().IsRegular()
}

// countExistingFiles counts how many relative entries in paths exist as regular files under filepath.Join(repoRoot, dirPrefix).
// Returns the integer count of existing regular files.
func countExistingFiles(repoRoot string, dirPrefix string, paths []string) int {
	count := 0
	for _, path := range paths {
		if isSafeRelativePatchPath(path) && isRegularFile(filepath.Join(repoRoot, filepath.FromSlash(dirPrefix+path))) {
			count++
		}
	}
	return count
}

// remapChangedLines projects every file key in changed through transform, dropping entries for which transform returns false.
func remapChangedLines(changed ChangedLines, transform func(string) (string, bool)) ChangedLines {
	remapped := ChangedLines{Base: changed.Base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}}
	for file := range changed.WholeFiles {
		if target, ok := transform(file); ok && target != "" {
			remapped.WholeFiles[target] = struct{}{}
		}
	}
	for file, lines := range changed.LinesByFile {
		if target, ok := transform(file); ok && target != "" {
			remapped.LinesByFile[target] = copyLineSet(lines)
		}
	}
	remapped.refreshChangedFiles()
	return remapped
}
