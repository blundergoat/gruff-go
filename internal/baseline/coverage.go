// Package baseline checks whether a replacement would discard unexamined reviews.
package baseline

import (
	"fmt"
	"os"
	"path/filepath"
)

// Decreases returns the reviewed occurrences lost from previous when replaced by next.
// A new identity elsewhere cannot make up for a decrease on a reviewed declaration.
func Decreases(previous, next File) []Occurrence {
	counts := make(map[string]int, len(next.Occurrences))
	for _, entry := range next.Occurrences {
		counts[entry.Identity] = entry.Count
	}
	var lost []Occurrence
	for _, entry := range previous.Occurrences {
		entry.Count -= counts[entry.Identity]
		if entry.Count > 0 {
			lost = append(lost, entry)
		}
	}
	return lost
}

// AncestorCopy checks whether an external destination could hold a parent project's review for path, up to the Git worktree root.
// A different file at that path protects the review. A hard link to the file scanned under root counts as covered.
// If the destination cannot be resolved, the caller must keep the review.
func AncestorCopy(root, destination, path string) bool {
	absolute, err := filepath.Abs(destination)
	if err != nil {
		return true
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return true
	}
	rel, err := filepath.Rel(root, resolved)
	if err == nil && filepath.IsLocal(rel) {
		return false
	}
	current, _ := os.Stat(filepath.Join(root, path))
	for dir := root; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		candidate, err := os.Stat(filepath.Join(parent, path))
		if !os.IsNotExist(err) && (err != nil || !os.SameFile(current, candidate)) {
			return true
		}
	}
}

// PriorReviews loads a readable baseline of this port before an ordinary write.
// It returns an error for an unreadable path and skips inspection under force.
func PriorReviews(path string, force bool) (File, error) {
	if force {
		return File{}, nil
	}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return File{}, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return File{}, fmt.Errorf("cannot inspect baseline %s", path)
	}
	previous, err := Load(path)
	if err != nil {
		return File{}, fmt.Errorf("cannot check existing reviews at %s: %w (use --force to replace)", path, err)
	}
	if previous.ToolLanguage != "go" {
		return File{}, nil
	}
	return previous, nil
}
