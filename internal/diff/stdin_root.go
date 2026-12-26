// Package diff maps Git patch paths to files in the selected project.
//
// A piped Git diff may name paths from the repository root or from a nested directory.
// Compare blob IDs and surviving paths before narrowing the patch to the selected project.
package diff

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// resolveGitStdinRoot uses the Git headers in patch to return the changes in parsed relative to the selected project root.
// The second result identifies a patch whose destinations all exist outside the selected module.
// ctx can cancel Git lookups. Without a work tree, the function returns parsed unchanged and false.
func resolveGitStdinRoot(ctx context.Context, root string, patch []byte, parsed ChangedLines) (ChangedLines, bool) {
	repoRoot, repoPrefix, ok := gitRepoPrefixFor(ctx, root)
	if !ok {
		return parsed, false
	}
	launchPrefix := launchDirectoryPrefix(repoRoot)
	// Keep accepting a package-relative patch when the caller selects a package from the repository root.
	if launchPrefix == "" {
		launchPrefix = repoPrefix
	}
	if launchPrefix != "" && !patchNamesFilesBelow(ctx, repoRoot, launchPrefix, patch, parsed) {
		launchPrefix = ""
	}
	// Project the winning interpretation into the selected module, even when it sits below the launch directory.
	if launchPrefix == repoPrefix {
		return parsed, false
	}
	resolved := remapChangedLines(parsed, func(path string) (string, bool) { return strings.CutPrefix(launchPrefix+path, repoPrefix) })
	// A real sibling edit has a known destination even though it falls outside the requested module.
	siblingOnly := len(resolved.ChangedFiles) == 0 && hasMnemonicGitHeader(patch) &&
		countExistingFiles(repoRoot, launchPrefix, parsed.ChangedFiles) == len(parsed.ChangedFiles)
	return resolved, siblingOnly
}

// gitRepoPrefixFor returns the Git work tree, the prefix of root within it and whether both lookups succeeded.
// The prefix ends in a slash unless root is the top level, where it is empty. ctx can cancel either lookup.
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

// launchDirectoryPrefix returns the slash-terminated working directory below root, or "" at or outside root.
func launchDirectoryPrefix(root string) string {
	workingDir, err := os.Getwd()
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(resolvePathLinks(root), resolvePathLinks(workingDir))
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return ""
	}
	return filepath.ToSlash(rel) + "/"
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

// patchNamesFilesBelow reports whether paths in patch and parsed fit nestedPrefix better than repoRoot. ctx can cancel Git lookups.
// Count existing destinations only if neither location matches a blob ID. Ties favor repoRoot.
func patchNamesFilesBelow(ctx context.Context, repoRoot string, nestedPrefix string, patch []byte, parsed ChangedLines) bool {
	if countExistingFiles(repoRoot, nestedPrefix, patchCandidatePaths(patch, parsed)) == 0 {
		return false
	}
	contentIDs := newContentBlobIDs(patch)
	if len(contentIDs) > 0 {
		format, _ := runGitCommand(ctx, repoRoot, "git rev-parse", []string{"rev-parse", "--show-object-format"})
		newDigest := sha1.New // Git's default blob format, including repositories created before SHA-256 support.
		if strings.TrimSpace(string(format)) == "sha256" {
			newDigest = sha256.New
		}
		nestedMatches, repoMatches := countPatchMatches(ctx, repoRoot, nestedPrefix, contentIDs, newDigest)
		// Once either location matches content, extra files with the same names cannot break a tie.
		if nestedMatches > 0 || repoMatches > 0 {
			return nestedMatches > repoMatches
		}
	}
	return countExistingFiles(repoRoot, nestedPrefix, parsed.ChangedFiles) > countExistingFiles(repoRoot, "", parsed.ChangedFiles)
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
	// An added line can look like a +++ file header. Only read paths outside the hunk's declared line counts.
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
				if prefix := gitSourcePrefix(cleaned); prefix != 0 && prefix != 'b' {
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
	if shared := sharedGitPath(header); shared != "" {
		return append(out, shared)
	}
	trimmed := strings.TrimSpace(header)
	first, tail := splitGitHeaderToken(trimmed)
	second, extra := splitGitHeaderToken(strings.TrimLeft(tail, " "))
	// With unquoted spaces in a rename or copy, try the last " b/" as the boundary between the two paths.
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

// countPatchMatches returns the number of matching contentIDs under nestedPrefix and at repoRoot.
// newDigest uses the repository's object format. Cancelling ctx stops Git lookups.
func countPatchMatches(ctx context.Context, repoRoot, nestedPrefix string, contentIDs map[string]string, newDigest func() hash.Hash) (int, int) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0, 0
	}
	defer root.Close()
	nested := matchingPatchFilesIn(ctx, root, nestedPrefix, contentIDs, newDigest)
	repo := matchingPatchFilesIn(ctx, root, "", contentIDs, newDigest)
	for path, id := range contentIDs {
		if ctx.Err() != nil {
			return 0, 0
		}
		// An exact disk or index match at either location takes precedence over a possible line-ending conversion.
		if nested[path] || repo[path] || !isSafeRelativePatchPath(path) {
			continue
		}
		if matchesTextBlob(ctx, root, nestedPrefix+path, id, newDigest()) {
			nested[path] = true
		}
		if matchesTextBlob(ctx, root, path, id, newDigest()) {
			repo[path] = true
		}
	}
	return len(nested), len(repo)
}

// matchingPatchFilesIn returns paths under dirPrefix in root whose disk or index contents match the blob IDs in contentIDs.
// newDigest uses the repository's object format. Cancelling ctx stops Git lookups.
func matchingPatchFilesIn(ctx context.Context, root *os.Root, dirPrefix string, contentIDs map[string]string, newDigest func() hash.Hash) map[string]bool {
	var indexQueries, blobPrefixes []string
	matches := make(map[string]bool)
	for path, blobPrefix := range contentIDs {
		repoRelative := dirPrefix + path
		if !isSafeRelativePatchPath(path) || strings.Contains(repoRelative, "\n") {
			continue
		}
		if ctx.Err() != nil {
			return matches
		}
		if matchesDiskBlob(root, filepath.FromSlash(repoRelative), blobPrefix, newDigest()) {
			matches[path] = true
			continue
		}
		// A later edit can hide a match on disk. Ask Git for the index entry only on a miss so each path counts once.
		indexQueries = append(indexQueries, ":0:"+repoRelative)
		blobPrefixes = append(blobPrefixes, blobPrefix)
	}
	if len(blobPrefixes) == 0 {
		return matches
	}
	indexIDs := gitBatchAnswers(ctx, root.Name(), []string{"cat-file", "--batch-check=%(objectname)"}, indexQueries)
	// Git replies in query order. A failed batch leaves the disk matches intact.
	for index, blobPrefix := range blobPrefixes {
		if index < len(indexIDs) && strings.HasPrefix(indexIDs[index], blobPrefix) {
			matches[strings.TrimPrefix(indexQueries[index], ":0:"+dirPrefix)] = true
		}
	}
	return matches
}

// matchesTextBlob uses digest to compare the LF form of path under root with the expected blob prefix.
// Returns false if ctx is cancelled or Git cannot confirm text conversion. Never run a repository's clean filter to obtain the blob.
func matchesTextBlob(ctx context.Context, root *os.Root, path, prefix string, digest hash.Hash) bool {
	if ctx.Err() != nil || !isRegularFile(root, filepath.FromSlash(path)) {
		return false
	}
	eol, err := runGitCommand(ctx, root.Name(), "git ls-files", []string{"--literal-pathspecs", "ls-files", "--cached", "--others", "--eol", "-z", "--", path})
	info, _, _ := strings.Cut(string(eol), "\t")
	if err != nil || (!strings.Contains(info, "w/crlf") && !strings.Contains(info, "w/mixed")) || strings.Contains(info, "attr/-text") {
		return false
	}
	// Unlike forced text/eol, text=auto and core.autocrlf leave existing CRLF in the index alone.
	hasText := strings.Contains(info, "attr/text") || strings.Contains(info, "attr/eol=lf") || strings.Contains(info, "attr/eol=crlf")
	automatic := !hasText || strings.Contains(info, "attr/text=auto")
	if automatic && (strings.HasPrefix(info, "i/crlf") || strings.HasPrefix(info, "i/mixed")) {
		return false
	}
	if !hasText {
		mode, _ := runGitCommand(ctx, root.Name(), "git config", []string{"config", "--get", "core.autocrlf"})
		switch strings.ToLower(strings.TrimSpace(string(mode))) {
		case "true", "input", "yes", "on", "1":
		default:
			return false
		}
	}
	data, err := root.ReadFile(filepath.FromSlash(path))
	if err != nil || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	text := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	fmt.Fprintf(digest, "blob %d\x00", len(text))
	digest.Write(text)
	return strings.HasPrefix(hex.EncodeToString(digest.Sum(nil)), prefix)
}

// matchesDiskBlob reports whether the Git blob ID of path beneath root starts with prefix.
// digest covers the Git header and raw file bytes. Read both size and content from the same open file.
func matchesDiskBlob(root *os.Root, path, prefix string, digest hash.Hash) bool {
	if !isRegularFile(root, path) {
		return false
	}
	file, err := root.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if _, err := fmt.Fprintf(digest, "blob %d\x00", info.Size()); err != nil {
		return false
	}
	n, err := io.Copy(digest, file)
	return err == nil && n == info.Size() && strings.HasPrefix(hex.EncodeToString(digest.Sum(nil)), prefix)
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

// isRegularFile reports whether path is a regular file beneath root.
func isRegularFile(root *os.Root, path string) bool {
	info, err := root.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// countExistingFiles returns the number of regular files in paths under dirPrefix in repoRoot.
// It returns zero if repoRoot cannot be opened, so a failed lookup cannot favor that location.
func countExistingFiles(repoRoot string, dirPrefix string, paths []string) int {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0
	}
	defer root.Close()
	count := 0
	for _, path := range paths {
		if isSafeRelativePatchPath(path) && isRegularFile(root, filepath.FromSlash(dirPrefix+path)) {
			count++
		}
	}
	return count
}

// remapChangedLines projects every file key in changed through transform, dropping entries for which transform returns false.
func remapChangedLines(changed ChangedLines, transform func(string) (string, bool)) ChangedLines {
	remapped := ChangedLines{Base: changed.Base, LinesByFile: map[string]map[int]struct{}{}, WholeFiles: map[string]struct{}{}, IntroducedFiles: map[string]struct{}{}}
	for file := range changed.WholeFiles {
		if target, ok := transform(file); ok && target != "" {
			remapped.WholeFiles[target] = struct{}{}
		}
	}
	for file := range changed.IntroducedFiles {
		if target, ok := transform(file); ok && target != "" {
			remapped.IntroducedFiles[target] = struct{}{}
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
