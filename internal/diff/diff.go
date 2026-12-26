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
	// IntroducedFiles marks the paths a patch adds a file at, or renames or copies one to, even when it also edits that file.
	IntroducedFiles map[string]struct{}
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
// Each side has a start and an optional count that defaults to one.
var hunkPattern = regexp.MustCompile(`@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// patchParseState carries state while streaming a unified diff, including active hunk line counters.
// Tracking hunk line counts keeps unchanged context lines out of ChangedLines and prevents added "++ " content from hijacking file headers.
type patchParseState struct {
	currentFile, renameTarget, headerDest                        string
	wholeFile, newFile, modeChange, deleted, inHunk, hunkSawBody bool
	sourcePrefix                                                 byte // Possible Git path prefix, or 0 when the patch has none.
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
// A file with an unresolved merge conflict is wholly changed in unstaged mode, and staged mode refuses it.
//
// It returns ChangedLines with Base set to mode or, by default, working-tree.
// It returns an error if a required Git command fails in root or if a file selected by staged mode has unstaged edits or a merge conflict.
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
		conflicted, err := conflictedFiles(ctx, root, paths)
		if err != nil {
			return ChangedLines{}, err
		}
		// The index holds two or three versions of a conflicted file, so there is no staged version to check.
		if len(conflicted) > 0 {
			return ChangedLines{}, fmt.Errorf("staged changes cannot be checked while merge conflicts remain in %s; resolve and stage them, or use --diff unstaged", strings.Join(conflicted, ", "))
		}
		staged, err := gitDiff(ctx, root, mode, gitDiffArgs("--cached"), paths)
		if err != nil {
			return ChangedLines{}, err
		}
		if err := CheckStagedFiles(ctx, root, staged.ChangedFiles); err != nil {
			return ChangedLines{}, err
		}
		return staged, nil
	case "unstaged":
		conflicted, err := conflictedFiles(ctx, root, paths)
		if err != nil {
			return ChangedLines{}, err
		}
		if len(conflicted) == 0 {
			return gitDiff(ctx, root, mode, gitDiffArgs(), paths)
		}
		// Git describes a conflicted file against both sides at once, which is not a line patch, so check that file whole.
		selection := appendGitPathArgs(nil, paths)
		for _, file := range conflicted {
			selection = append(selection, ":(exclude,literal)"+file)
		}
		edited, err := gitDiff(ctx, root, mode, gitDiffArgs(), selection)
		if err != nil {
			return ChangedLines{}, err
		}
		return Merge(mode, edited, WholeFiles(mode, conflicted)), nil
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
// With no sets, every map and ChangedFiles are empty.
func Merge(base string, sets ...ChangedLines) ChangedLines {
	merged := ChangedLines{Base: base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}, IntroducedFiles: map[string]struct{}{}}
	for _, set := range sets {
		maps.Copy(merged.IntroducedFiles, set.IntroducedFiles)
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
// It returns ChangedLines with base as Base. New and binary files are marked whole, and other files collect their added-side hunk lines.
// A pure-deletion hunk records its anchor line instead. Deleted files are skipped, and an empty patch gives empty maps.
func Parse(base string, patch []byte) ChangedLines {
	result := ChangedLines{Base: base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}, IntroducedFiles: map[string]struct{}{}}
	state := patchParseState{}
	for _, raw := range bytes.Split(bytes.TrimSuffix(patch, []byte("\n")), []byte("\n")) {
		parsePatchLine(&result, &state, strings.TrimSuffix(string(raw), "\r"))
	}
	finishSection(&result, &state)
	result.refreshChangedFiles()
	return result
}

// ParseStdinInRoot returns the changed lines in patch relative to root. Plain unified paths already use root. ctx can cancel Git lookups.
// Git patches can start at the repository root or in a nested directory. Matching blob IDs take priority over filenames. Ties favor the repository.
// Malformed patches return empty ChangedLines and an error. So do mnemonic Git patches with destinations but no matching project files, and patches that git diff -R reversed.
func ParseStdinInRoot(ctx context.Context, root string, patch []byte) (ChangedLines, error) {
	changed, err := ParseStdin(patch)
	if err != nil {
		return changed, err
	}
	if hasReversedGitHeader(patch) {
		return ChangedLines{}, fmt.Errorf("stdin patch is reversed; pipe git diff --src-prefix=a/ --dst-prefix=b/ without -R, or swap the two revisions")
	}
	resolved := changed
	siblingOnly := false
	if len(changed.ChangedFiles) > 0 && len(splitGitDiffSections(patch)) > 0 {
		resolved, siblingOnly = resolveGitStdinRoot(ctx, root, patch, changed)
	}
	// With Git prefixes such as i/ and w/, check that at least one destination exists before accepting an empty scan.
	// A deletion-only patch has no destination to verify.
	if !siblingOnly && len(changed.ChangedFiles) > 0 && hasMnemonicGitHeader(patch) && countExistingFiles(root, "", resolved.ChangedFiles) == 0 {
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

// pendingContent records why a Git file section still needs a hunk or binary marker.
// An addition or deletion can also end with an index line that proves the file was empty.
type pendingContent uint8

const (
	// noContentNeeded leaves any outstanding path or metadata checks in force.
	noContentNeeded pendingContent = iota
	// pendingAddition accepts an empty new blob with an absent old side.
	pendingAddition
	// pendingDeletion accepts an empty old blob with an absent new side.
	pendingDeletion
	// pendingEdit requires a hunk or binary marker, even after another index line.
	pendingEdit
)

// stdinValidateState tracks one patch as validateStdinPatch reads it line by line.
// sectionPending also covers incomplete headers, even when the file needs no content.
type stdinValidateState struct {
	expectedMetadata                                                                           string
	hasChange, hasGitHeader, hasDest, awaitingNewPath, awaitingHunk, sectionPending, afterHunk bool
	requiredContent                                                                            pendingContent
	sourcePrefix                                                                               byte
	oldRem, newRem, hunkLine                                                                   int
}

// validateStdinPatch checks that non-empty stdin unified-diff bytes in patch carry valid file headers and complete hunk bodies.
// It returns nil when patch is a complete unified diff, or an error naming the invalid or truncated line when validation fails.
func validateStdinPatch(patch []byte) error {
	lines := bytes.Split(bytes.TrimSuffix(patch, []byte("\n")), []byte("\n"))
	var state stdinValidateState
	for lineIndex := 0; lineIndex < len(lines); lineIndex++ {
		line := strings.TrimSuffix(string(lines[lineIndex]), "\r")
		// Inside a hunk, every line must consume the declared old/new counts before another header can appear.
		if state.oldRem > 0 || state.newRem > 0 {
			if !consumeStdinHunkLine(line, &state.oldRem, &state.newRem) {
				return fmt.Errorf("stdin patch has a truncated hunk starting at line %d", state.hunkLine)
			}
			state.afterHunk = state.oldRem == 0 && state.newRem == 0
			continue
		}
		if err := validateStdinHeaderLine(&state, line, lineIndex+1, len(lines)); err != nil {
			return err
		}
		if line == "GIT binary patch" {
			end, err := binaryPatchEnd(lines, lineIndex+1)
			if err != nil {
				return err
			}
			lineIndex = end
		}
	}
	// Ending mid-hunk or with an unfinished section would silently hide changes the user expected to scan.
	if state.oldRem > 0 || state.newRem > 0 {
		return fmt.Errorf("stdin patch has a truncated hunk starting at line %d", state.hunkLine)
	}
	if state.awaitingNewPath || state.awaitingHunk || state.sectionPending || state.expectedMetadata != "" {
		return fmt.Errorf("stdin patch ended after an incomplete file section")
	}
	if !state.hasChange {
		return fmt.Errorf("stdin did not contain a unified diff")
	}
	return nil
}

// binaryHeader matches the type and byte count at the start of a Git binary block.
var binaryHeader = regexp.MustCompile("^(literal|delta) [0-9]+$")

// binaryData matches one length marker followed by groups of five encoded characters.
var binaryData = regexp.MustCompile("^[A-Za-z]([!-~]{5})+$")

// gitModePattern matches a valid six-digit octal Git file mode such as 100644 or 100755.
var gitModePattern = regexp.MustCompile("^[0-7]{6}$")

// isValidBinaryRow reports whether row matches Git's base85 grammar and the exact encoded length for its leading length letter.
func isValidBinaryRow(row string) bool {
	if !binaryData.MatchString(row) {
		return false
	}
	marker := row[0]
	var decodedBytes int
	if marker <= 'Z' {
		decodedBytes = int(marker-'A') + 1
	} else {
		decodedBytes = int(marker-'a') + 27
	}
	return len(row) == 1+((decodedBytes+3)/4)*5
}

// binaryPatchEnd returns the index of the blank line ending the forward and optional reverse blocks in lines.
// start points just after the marker. An error means that a block was incomplete or malformed.
func binaryPatchEnd(lines [][]byte, start int) (int, error) {
	line := func(i int) string { return strings.TrimSuffix(string(lines[i]), "\r") }
	for block := 0; block < 2; block++ {
		if start >= len(lines) || !binaryHeader.MatchString(line(start)) {
			return 0, fmt.Errorf("stdin patch has an invalid binary block header")
		}
		end := start + 1
		for end < len(lines) && isValidBinaryRow(line(end)) {
			end++
		}
		if end == start+1 || end >= len(lines) || line(end) != "" {
			return 0, fmt.Errorf("stdin patch has an incomplete binary block")
		}
		start = end + 1
		if start >= len(lines) || !(strings.HasPrefix(line(start), "literal ") || strings.HasPrefix(line(start), "delta ")) {
			return end, nil
		}
	}
	return 0, fmt.Errorf("stdin patch has extra binary blocks")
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
	state.hasGitHeader, state.hasDest, state.awaitingNewPath, state.sectionPending, state.afterHunk = false, false, true, true, false
	return true, nil
}

// validMetadataPair checks line against the previous header in state and records the next expected header.
// It returns false when either half of a Git metadata pair is missing, mismatched, or carries a non-octal mode.
func validMetadataPair(state *stdinValidateState, line string) bool {
	// Git emits each old/new mode or from/to pair only inside an open diff --git extended header, never in email preambles.
	if !state.hasGitHeader || state.hasDest {
		return state.expectedMetadata == ""
	}
	if state.expectedMetadata != "" {
		value, ok := strings.CutPrefix(line, state.expectedMetadata)
		expected := state.expectedMetadata
		state.expectedMetadata = ""
		if !ok || value == "" {
			return false
		}
		return expected != "new mode " || gitModePattern.MatchString(value)
	}
	for _, pair := range [][2]string{{"old mode ", "new mode "}, {"rename from ", "rename to "}, {"copy from ", "copy to "}} {
		if value, ok := strings.CutPrefix(line, pair[0]); ok {
			state.expectedMetadata = pair[1]
			if value == "" {
				return false
			}
			return pair[0] != "old mode " || gitModePattern.MatchString(value)
		}
		if strings.HasPrefix(line, pair[1]) {
			return false
		}
	}
	return true
}

// validateStdinHeaderLine validates one non-hunk line in state at 1-based lineNum inside a patch of lineCount lines.
// It returns an error when a section, hunk header, surplus body line, or mnemonic prefix violates the stdin contract, or nil otherwise.
func validateStdinHeaderLine(state *stdinValidateState, line string, lineNum int, lineCount int) error {
	if !validMetadataPair(state, line) {
		return fmt.Errorf("stdin patch has unpaired Git metadata at line %d", lineNum)
	}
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
		state.hasGitHeader, state.hasDest, state.sectionPending, state.afterHunk = true, false, true, false
		state.requiredContent = noContentNeeded
	case strings.HasPrefix(line, "@@"):
		oldCount, newCount, ok := parseStdinHunkCounts(line, lineCount)
		// A hunk without a preceding ---/+++ pair or with out-of-range counts cannot locate findings reliably.
		if !state.hasDest || !ok {
			return fmt.Errorf("stdin patch has an invalid hunk at line %d", lineNum)
		}
		state.oldRem, state.newRem, state.hunkLine = oldCount, newCount, lineNum
		state.hasChange, state.awaitingHunk, state.sectionPending = true, false, false
		state.requiredContent = noContentNeeded
		state.afterHunk = oldCount == 0 && newCount == 0
	case state.afterHunk && strings.HasPrefix(line, "\\ "):
		// The no-newline marker consumes no lines. The hunk's declared counts are still exhausted.
		return nil
	case state.afterHunk && isSurplusHunkBodyLine(line):
		// Trailing body lines after a hunk's counts reach zero indicate a malformed or over-counted diff.
		return fmt.Errorf("stdin patch hunk exceeds its declared line count at line %d", lineNum)
	default:
		if handled, err := validateStdinGitMetadata(state, line, lineNum); handled {
			return err
		}
		state.afterHunk = false
	}
	return nil
}

// validateStdinGitMetadata handles index, similarity, binary-marker, and Git extended-header metadata lines for state at lineNum.
// Returns true and any validation error when line matched a Git metadata/binary form, or false and nil otherwise.
func validateStdinGitMetadata(state *stdinValidateState, line string, lineNum int) (bool, error) {
	switch {
	case state.hasGitHeader && !state.hasDest && strings.HasPrefix(line, "index "):
		if next := contentAfterIndex(line, state.requiredContent); next != state.requiredContent {
			state.requiredContent = next
			state.sectionPending = next != noContentNeeded
		}
		return true, nil
	case state.hasGitHeader && !state.hasDest && similarityNeedsContentDiff(line):
		state.requiredContent, state.sectionPending, state.afterHunk = pendingEdit, true, false
		return true, nil
	case !state.hasGitHeader && line == "GIT binary patch":
		return true, fmt.Errorf("stdin patch has a binary marker outside a Git section at line %d", lineNum)
	case state.hasGitHeader && strings.HasPrefix(line, "Binary files ") && !isBinaryMarker(line):
		return true, fmt.Errorf("stdin patch has a truncated binary marker at line %d", lineNum)
	case state.hasGitHeader && isGitMetadataChange(line):
		if err := validateGitFileMode(line, lineNum); err != nil {
			return true, err
		}
		switch {
		case isBinaryMarker(line):
			state.requiredContent = noContentNeeded
		case state.requiredContent != noContentNeeded:
			// More change metadata cannot prove the earlier change was empty.
			state.requiredContent = pendingEdit
		case strings.HasPrefix(line, "new file mode "):
			state.requiredContent = pendingAddition
		case strings.HasPrefix(line, "deleted file mode "):
			state.requiredContent = pendingDeletion
		}
		state.hasChange, state.sectionPending, state.afterHunk = true, state.requiredContent != noContentNeeded, false
		return true, nil
	default:
		return false, nil
	}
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

// contentAfterIndex returns the content still required by pending after reading the Git index line.
// For an empty addition, Git puts zeros on the old side and the empty blob ID on the new side. A deletion reverses them.
func contentAfterIndex(line string, pending pendingContent) pendingContent {
	match := gitIndexChangedPattern.FindStringSubmatch(line)
	if match == nil {
		if pending != noContentNeeded || gitPartialIndexPattern.MatchString(line) {
			return pendingEdit
		}
		return pending
	}
	oldID, newID := match[1], match[2]
	switch {
	case pending == pendingAddition && strings.Trim(oldID, "0") == "" && emptyGitBlob(newID):
		return noContentNeeded
	case pending == pendingDeletion && strings.Trim(newID, "0") == "" && emptyGitBlob(oldID):
		return noContentNeeded
	case pending == noContentNeeded && oldID == newID:
		// Equal IDs can confirm a metadata-only change, but cannot undo an earlier request for content.
		return noContentNeeded
	default:
		return pendingEdit
	}
}

// emptyGitBlob reports whether id names the empty blob in a SHA-1 or SHA-256 Git repository.
// Git abbreviates object names to at least four hex digits.
func emptyGitBlob(id string) bool {
	return len(id) >= 4 && (strings.HasPrefix("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", id) ||
		strings.HasPrefix("473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813", id))
}

// isMnemonicPair reports whether oldPrefix and newPrefix form a Git diff.mnemonicPrefix pair.
func isMnemonicPair(oldPrefix, newPrefix byte) bool {
	return (oldPrefix == 'c' && (newPrefix == 'i' || newPrefix == 'w')) ||
		((oldPrefix == 'i' || oldPrefix == 'o') && newPrefix == 'w') || (oldPrefix == '1' && newPrefix == '2')
}

// reversedPrefixPattern matches the paths in a diff --git header after git diff -R swaps a/ and b/, or the letters of diff.mnemonicPrefix.
var reversedPrefixPattern = regexp.MustCompile(`^"?(?:b/.* "?a|w/.* "?[ico]|i/.* "?c|2/.* "?1)/`)

// hasReversedGitHeader reports whether git diff -R wrote patch with swapped prefixes, such as b/ before a/.
// Its line numbers usually describe the old text, so matching them against the files on disk would check the wrong lines or none.
func hasReversedGitHeader(patch []byte) bool {
	return slices.ContainsFunc(splitGitDiffSections(patch), func(section []string) bool {
		paths := strings.TrimPrefix(section[0], "diff --git ")
		mid := len(paths) / 2
		// With --no-prefix an edit repeats one path, and a folder such as "b/my a/" can look like two prefixes.
		if !reversedPrefixPattern.MatchString(paths) || paths[:mid] == paths[mid+1:] {
			return false
		}
		// A real move from b/ to a/ repeats its full destination here. Git never writes its own prefixes on these lines.
		return !slices.ContainsFunc(section[1:], func(line string) bool {
			destination, isRename := strings.CutPrefix(line, "rename to ")
			if !isRename {
				destination, isRename = strings.CutPrefix(line, "copy to ")
			}
			return isRename && strings.HasSuffix(paths, " "+destination)
		})
	})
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

// sharedGitPath returns the common path of both sides of header, including spaces, or "" for different paths.
// Without Git prefixes, the identical directory name on both sides belongs to the path.
func sharedGitPath(header string) string {
	// With --no-prefix Git repeats the same pathname on either side of the middle space, even when the name itself contains spaces.
	mid := len(header) / 2
	if mid > 0 && header[mid] == ' ' && header[:mid] == header[mid+1:] {
		return unquoteGitPath(header[:mid])
	}
	oldPrefix, newPrefix, shared, ok := samePathGitHeaderPrefixes(header)
	if !ok {
		return ""
	}
	if oldPrefix == newPrefix {
		return string(oldPrefix) + "/" + shared
	}
	if (oldPrefix == 'a' && newPrefix == 'b') || isMnemonicPair(oldPrefix, newPrefix) {
		return shared
	}
	return ""
}

// gitHeaderDestPath extracts the normalized destination path from a diff --git header body using sourcePrefix to strip mnemonic prefixes.
// It returns the cleaned relative destination path, or empty when none is present.
func gitHeaderDestPath(header string, sourcePrefix byte) string {
	// Equal-path headers (a/<p> b/<p> or mnemonic i/<p> w/<p>) preserve filenames that contain spaces or " b/".
	if shared := sharedGitPath(header); shared != "" {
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
	oldCount, okOld := parseBoundedCount(bounds[2], patchLineCount)
	newCount, okNew := parseBoundedCount(bounds[4], patchLineCount)
	oldStart, oldErr := strconv.Atoi(bounds[1])
	start, startErr := strconv.Atoi(bounds[3])
	if !okOld || !okNew || oldErr != nil || startErr != nil || start > math.MaxInt-newCount ||
		(oldStart == 0 && oldCount != 0) || (start == 0 && newCount != 0) {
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

// validateGitFileMode checks new-file and deleted-file mode lines at lineNum against Git's six-digit octal grammar.
// Returns an error when line carries a non-octal mode value, or nil otherwise.
func validateGitFileMode(line string, lineNum int) error {
	for _, prefix := range []string{"new file mode ", "deleted file mode "} {
		if value, ok := strings.CutPrefix(line, prefix); ok && !gitModePattern.MatchString(value) {
			return fmt.Errorf("stdin patch has an invalid Git file mode at line %d", lineNum)
		}
	}
	return nil
}

// isBinaryMarker reports whether line signals a complete binary change in a regular Git diff or a patch made with --binary.
func isBinaryMarker(line string) bool {
	return line == "GIT binary patch" || (strings.HasPrefix(line, "Binary files ") && strings.Contains(line, " and ") && strings.HasSuffix(line, " differ"))
}

// isGitMetadataChange reports whether line identifies a valid kind of Git change that can appear without text hunks.
func isGitMetadataChange(line string) bool {
	return strings.HasPrefix(line, "new file mode ") || strings.HasPrefix(line, "deleted file mode ") ||
		strings.HasPrefix(line, "new mode ") || strings.HasPrefix(line, "rename to ") || strings.HasPrefix(line, "copy to ") ||
		isBinaryMarker(line)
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
		state.wholeFile, state.newFile, state.modeChange, state.deleted = false, false, false, false
		state.sourcePrefix = gitSourcePrefix(gitHeaderSourcePath(header))
		state.headerDest = gitHeaderDestPath(header, state.sourcePrefix)
	// Git gives no line numbers for binary edits. Keep the whole destination so the parser can still report invalid source.
	case strings.HasPrefix(line, "new file mode "), isBinaryMarker(line):
		state.wholeFile = true
		state.newFile = state.newFile || strings.HasPrefix(line, "new file mode ")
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
		// Plain diff -u patches omit Git headers, so each source header determines whether the file is new.
		sourcePath, _, _ := strings.Cut(strings.TrimPrefix(line, "--- "), "\t")
		trimmedSource := unquoteGitPath(strings.TrimSpace(sourcePath))
		state.wholeFile = trimmedSource == "/dev/null"
		// A new file's source is /dev/null, so it keeps the prefix letter its diff --git header showed.
		if !state.wholeFile {
			state.sourcePrefix = gitSourcePrefix(trimmedSource)
		}
	case strings.HasPrefix(line, "+++ "):
		finishHunk(result, state)
		state.currentFile = parseNewFile(line, state.sourcePrefix)
		// The source header above marks the file whole only when there is no earlier file, so either condition makes this path a new one.
		markParsedFile(result, state.currentFile, state.wholeFile, state.wholeFile || state.renameTarget != "")
		state.renameTarget = ""
		state.sourcePrefix = 0
	case state.currentFile != "" && strings.HasPrefix(line, "@@ "):
		finishHunk(result, state)
		beginHunk(state, line)
	}
}

// finishSection closes any active hunk in state and records surviving destinations without text hunks in result.
// Returns no value.
func finishSection(result *ChangedLines, state *patchParseState) {
	finishHunk(result, state)
	if state.currentFile == "" && !state.deleted {
		switch {
		case state.renameTarget != "":
			markParsedFile(result, state.renameTarget, true, true)
		case state.wholeFile && state.headerDest != "":
			markParsedFile(result, state.headerDest, true, state.newFile)
		case state.modeChange && state.headerDest != "":
			markParsedFile(result, state.headerDest, false, false)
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
	oldCount, _ := parseBoundedCount(matches[2], math.MaxInt)
	start, _ := strconv.Atoi(matches[3])
	newCount, _ := parseBoundedCount(matches[4], math.MaxInt)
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

// markParsedFile records a non-empty destination file in result for whole-file or line-level review.
// When wholeFile is true, file joins WholeFiles. Otherwise it gets an empty LinesByFile entry if absent. An empty file name is ignored.
// When introduced is true, the patch creates file or renames or copies another one to it, so it joins IntroducedFiles too.
// Returns no value.
func markParsedFile(result *ChangedLines, file string, wholeFile, introduced bool) {
	if file == "" {
		return
	}
	if introduced {
		result.IntroducedFiles[file] = struct{}{}
	}
	if wholeFile {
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

// FileIntroduced reports whether a patch from stdin adds file, or renames or copies another file to it.
//
// Such a patch has no earlier version to compare, but this path had no whole-file finding before it.
// It is false for every Git mode in changed, because those compare with an earlier version instead.
func FileIntroduced(changed ChangedLines, file string) bool {
	_, introduced := changed.IntroducedFiles[file]
	return introduced && changed.Base == "stdin"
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

// gitSourcePrefix returns the possible Git prefix at the start of path, or 0 when it has none.
// A b/ source distinguishes an unprefixed path in a literal b directory from Git's usual a/ and b/ pair.
func gitSourcePrefix(path string) byte {
	if len(path) >= 2 && path[1] == '/' && strings.IndexByte("abicow", path[0]) >= 0 {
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
// A --no-prefix patch for a real folder named b/ or w/ has the same sourcePrefix on both sides.
func stripGitDestinationPrefix(path string, sourcePrefix byte) string {
	if sourcePrefix != 'b' && strings.HasPrefix(path, "b/") {
		return path[2:]
	}
	if len(path) >= 2 && path[1] == '/' && isMnemonicPair(sourcePrefix, path[0]) {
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

// conflictedFiles lists the files under paths, or all of root when paths is empty, that have an unresolved merge conflict.
// Editing a file does not resolve it; only git add or git rm does. ctx can cancel the lookup.
//
// It returns sorted paths relative to root, empty when no merge is unfinished, or an error when Git cannot read the index.
func conflictedFiles(ctx context.Context, root string, paths []string) ([]string, error) {
	output, err := runGitCommand(ctx, root, "git diff", appendGitPathArgs([]string{"diff", "--name-only", "--diff-filter=U", "--relative", "-z", "--"}, paths))
	if err != nil {
		return nil, err
	}
	conflicted := splitNullPaths(output)
	slices.Sort(conflicted)
	return slices.Compact(conflicted), nil
}

// CheckStagedFiles asks Git whether changedFiles under root have unstaged edits. An empty list skips Git, and ctx can cancel the check.
// Run it before and after parsing to catch edits while the scanner reads from disk. It returns an error on a mismatch or a failed Git check.
func CheckStagedFiles(ctx context.Context, root string, changedFiles []string) error {
	if len(changedFiles) == 0 {
		return nil
	}
	output, err := runGitCommand(ctx, root, "git diff", append([]string{"--literal-pathspecs", "diff", "--name-only", "-z", "--relative", "--"}, changedFiles...))
	if err != nil {
		return err
	}
	overlap := splitNullPaths(output)
	if len(overlap) == 0 {
		return nil
	}
	slices.Sort(overlap)
	return fmt.Errorf(
		"staged diff cannot be checked against working-tree files because %s also has unstaged edits; stage or stash unstaged changes, or use --diff working-tree",
		strings.Join(overlap, ", "),
	)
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
	gitIndexChangedPattern = regexp.MustCompile(`^index ([0-9a-f]{4,})\.\.([0-9a-f]{4,})(?: [0-7]{6})?$`)
	gitPartialIndexPattern = regexp.MustCompile(`^index [0-9a-f]*\.{0,2}[0-9a-f]* ?$`)
)
