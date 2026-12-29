// Package baseline checks whether a replacement would discard unexamined reviews, and which reviews in an old v3 file can still be matched.
package baseline

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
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
// It returns an error for an unreadable path or another tool's file, and skips inspection under force.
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
	// This run cannot check another tool's reviews, so replacing them would lose them unchecked.
	if previous.ToolLanguage != finding.BaselineToolLanguage {
		return File{}, foreignOverwriteError(path, previous.ToolLanguage)
	}
	return previous, nil
}

// variableRules can warn on a variable. In v3 such a warning took a number from the functions that share the variable's name.
var variableRules = map[string]bool{"naming.acronym-case": true, "naming.contextual-generic": true, "naming.identifier-quality": true}

// declaredName is one name in one file, the group within which declarations are numbered.
type declaredName struct{ path, symbol string }

// reviewedDeclaration is what a saved row's descriptive fields say it names. A file-level row has no symbol and ordinal zero.
type reviewedDeclaration struct {
	name    declaredName
	ordinal int
	// trusted is false when the fields do not hash to the row's identity, so someone edited or removed them.
	trusted bool
}

// separateUncertain splits the occurrences of baselineFile into reviews that can be matched and v3 reviews that may belong to another declaration.
//
// A name is uncertain when a function has it now and a variable came before that function, either in currentFindings or in the saved file.
// Every other v3 name was numbered as it is today. A v4 file has no uncertain review.
//
// countResolved says that the scan can account for missing findings.
// It returns the usable reviews, then the uncertain ones. Without countResolved, an uncertain review that no current finding could need is in neither.
func separateUncertain(currentFindings []finding.Finding, baselineFile File, countResolved bool) (usable, uncertain []Occurrence) {
	if baselineFile.SchemaVersion != PreviousSchemaVersion {
		return baselineFile.Occurrences, nil
	}
	live := map[string]finding.Finding{}
	for _, item := range currentFindings {
		if identity, err := item.ComputeBaselineIdentity(); err == nil && item.HasBaselineIdentity() {
			live[identity] = item
		}
	}
	moved, allTrusted := movedNames(live, baselineFile.Occurrences)
	for _, row := range baselineFile.Occurrences {
		current, present := live[row.Identity]
		declared := declarationOf(row)
		// Read an untrusted row's name from the finding that has its identity now.
		if !declared.trusted && present {
			subject, _ := current.BaselineSubject()
			declared = declarationOf(Occurrence{Identity: row.Identity, RuleID: current.RuleID, Path: current.File, Subject: subject})
		}
		// With one unreadable row, a variable's review could be hiding anywhere, so only first declarations are safe.
		if declared.trusted && !moved[declared.name] && (allTrusted || declared.ordinal <= 1) {
			usable = append(usable, row)
		} else {
			uncertain = append(uncertain, row)
		}
	}
	if !countResolved {
		uncertain = ReviewsOf(uncertain, currentFindings)
	}
	return usable, uncertain
}

// movedNames returns the names that v3 may have numbered differently, from the live findings by identity and the saved rows.
// The second result is false when any row has descriptive fields that cannot be trusted.
func movedNames(live map[string]finding.Finding, rows []Occurrence) (map[declaredName]bool, bool) {
	moved := map[declaredName]bool{}
	highest, lowestVariable := map[declaredName]int{}, map[declaredName]int{}
	allTrusted := true
	for _, row := range rows {
		declared := declarationOf(row)
		if !declared.trusted {
			allTrusted = false
			continue
		}
		highest[declared.name] = max(highest[declared.name], declared.ordinal)
		if lowest, seen := lowestVariable[declared.name]; variableRules[row.RuleID] && (!seen || declared.ordinal < lowest) {
			lowestVariable[declared.name] = declared.ordinal
		}
	}
	for _, item := range live {
		if variableRules[item.RuleID] {
			name := declaredName{item.File, item.Symbol}
			highest[name] = max(highest[name], item.SymbolOrdinal)
		}
	}
	for _, item := range live {
		name := declaredName{item.File, item.Symbol}
		// A variable saved with a function's number may have pushed up whatever has a higher number.
		lowest, hasVariable := lowestVariable[name]
		if item.OrdinalMoved || (hasVariable && lowest <= item.FunctionSlots && highest[name] > lowest) {
			moved[name] = true
		}
	}
	return moved, allTrusted
}

// declarationOf returns the declaration that row's descriptive fields name.
func declarationOf(row Occurrence) reviewedDeclaration {
	declared := reviewedDeclaration{
		name:    declaredName{path: row.Path},
		trusted: finding.BaselineIdentityOf(finding.BaselineToolLanguage, row.RuleID, row.Path, row.Subject) == row.Identity,
	}
	// A file-level message can contain #, but never a number after it, because its own numbers are replaced.
	index := strings.LastIndex(row.Subject, "#")
	if index < 0 {
		return declared
	}
	if ordinal, err := strconv.Atoi(row.Subject[index+1:]); err == nil && ordinal > 0 {
		declared.name.symbol, declared.ordinal = row.Subject[:index], ordinal
	}
	return declared
}

// ReviewsOf returns the uncertain reviews that could be about one of the findings.
//
// A review's number may have changed, so its rule and name decide. A row whose descriptive fields cannot be trusted has only its identity.
func ReviewsOf(uncertain []Occurrence, findings []finding.Finding) []Occurrence {
	type reviewedName struct {
		ruleID string
		name   declaredName
	}
	identities, names := map[string]bool{}, map[reviewedName]bool{}
	for _, item := range findings {
		if identity, err := item.ComputeBaselineIdentity(); err == nil && item.HasBaselineIdentity() {
			identities[identity] = true
			names[reviewedName{item.RuleID, declaredName{item.File, item.Symbol}}] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(uncertain), func(row Occurrence) bool {
		declared := declarationOf(row)
		return !identities[row.Identity] && !(declared.trusted && names[reviewedName{row.RuleID, declared.name}])
	})
}

// UncertainNotice returns the one warning about the uncertain reviews, or an empty string when there are none.
// anyVisible says whether the run still shows a finding, because otherwise there is nothing for the developer to review.
func UncertainNotice(uncertain []Occurrence, anyVisible bool) string {
	withheld := 0
	for _, row := range uncertain {
		withheld += row.Count
	}
	switch {
	case withheld == 0:
		return ""
	case anyVisible:
		return fmt.Sprintf("Cannot confirm declaration ownership for %d Go v3 review(s). Review affected findings or verify the original source and settings before saving v4 to a separate path.", withheld)
	default:
		return fmt.Sprintf("%d Go v3 review(s) match no current finding. There is nothing to review, but Gruff cannot count them as resolved. Save v4 to a separate path to clear this notice.", withheld)
	}
}
