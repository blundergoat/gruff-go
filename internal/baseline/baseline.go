// Package baseline reads, writes, applies, and migrates the reviewed-finding baseline a user keeps beside their code.
//
// A developer runs gruff-go baseline --out gruff-baseline.json after reviewing a scan, then gruff-go analyse --baseline gruff-baseline.json later.
//
// Each current finding is new, unchanged, a collision or ineligible. Matching by identity and count lets a finding move between lines.
// Only a complete comparison can mark excess reviewed occurrences resolved, and identities with collisions stay unresolved.
package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// SchemaVersion identifies the on-disk baseline schema this package writes.
const SchemaVersion = "gruff.baseline.v4"

// PreviousSchemaVersion is the schema 0.8 wrote. Its fields and digest are the same, but it numbered a warned variable among the functions of
// its name, so a few of its reviews cannot be matched to one declaration.
const PreviousSchemaVersion = "gruff.baseline.v3"

// LegacySchemaVersion is the 0.5 schema an explicit migration reads and nothing else does.
//
// Version 0.5 never reads later files and later versions never write 0.5; a dual writer would keep two identity rules alive and defer the break forever.
const LegacySchemaVersion = "gruff-go.baseline.v0.1"

// sensitiveReason is stored beside the sensitive counts so a reader of the file learns why no sensitive occurrence has an entry.
const sensitiveReason = "Sensitive findings are never baseline-eligible; a stored identity would be a durable suppression of a secret."

// identityPattern is the sixteen lowercase hex characters the identity contract yields.
var identityPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// toolLanguages are the five ports a baseline may name; a typo cannot invent a sixth.
var toolLanguages = []string{"go", "php", "py", "rs", "ts"}

// Status is one of the classifications a current finding receives against a baseline.
type Status string

const (
	// StatusNew marks a finding whose identity is absent from the baseline or exceeds its recorded count.
	//
	// Never suppressed: this is the sibling a reviewed occurrence must not hide.
	StatusNew Status = "new"
	// StatusUnchanged marks a finding within its identity's reviewed count.
	StatusUnchanged Status = "unchanged"
	// StatusCollision marks findings on distinct declarations that share one identity, so the identity cannot separate them. Never suppressed.
	StatusCollision Status = "collision"
	// StatusNotEligible marks a finding with no identity: a sensitive one, or one whose symbol carries the ordinal separator.
	//
	// It has no entry and no suppression whatever the baseline says.
	StatusNotEligible Status = "notEligible"
)

// File is the JSON document containing findings a user has reviewed, in the shape contracts/core/baseline.v3.json ratifies.
type File struct {
	// SchemaVersion identifies the on-disk baseline schema; must match SchemaVersion or PreviousSchemaVersion.
	SchemaVersion string `json:"schemaVersion"`
	// ToolLanguage names the one port whose findings this file records. A run by another port refuses the file rather than reporting every entry
	// resolved.
	ToolLanguage string `json:"toolLanguage"`
	// GeneratedAt is an RFC 3339 timestamp for human review only; it never enters identity or matching.
	// Regenerating with no code change keeps the occurrences array unchanged, but this timestamp can still differ.
	GeneratedAt string `json:"generatedAt"`
	// Occurrences lists reviewed ordinary occurrences, ascending by identity.
	Occurrences []Occurrence `json:"occurrences"`
	// Sensitive records non-identifying counts for findings that are never eligible.
	Sensitive SensitiveSummary `json:"sensitive"`
}

// Occurrence is one reviewed identity and how many occurrences of it were reviewed.
//
// Count-aware matching, not set membership, is what keeps one reviewed occurrence from covering a second one on the same declaration.
type Occurrence struct {
	// Identity is the sixteen-hex matching key; Count limits how many current occurrences the entry can cover.
	Identity string `json:"identity"`
	// Count is how many occurrences of Identity were reviewed.
	Count int `json:"count"`
	// RuleID is descriptive, so a human can read the file; it never matches.
	RuleID string `json:"ruleId,omitempty"`
	// Path is descriptive, same rule as RuleID.
	Path string `json:"path,omitempty"`
	// Subject is the identity's own subject, so a reviewer sees what was reviewed.
	Subject string `json:"subject,omitempty"`
}

// SensitiveSummary holds the counts and status the file keeps for sensitive findings instead of occurrence entries.
//
// It carries no identity, path, line, message, or symbol, because each of those is an occurrence-level record.
type SensitiveSummary struct {
	// Eligible is always false; it is stored rather than assumed so a file claiming otherwise fails loudly instead of being trusted.
	Eligible bool `json:"eligible"`
	// Reason explains to a reader why sensitive findings have no entries.
	Reason string `json:"reason"`
	// Counts is the audit view of how many sensitive findings the run had.
	Counts SensitiveCounts `json:"counts"`
}

// SensitiveCounts tallies sensitive findings by rule and in total.
type SensitiveCounts struct {
	// Total is the number of sensitive findings in the recorded run.
	Total int `json:"total"`
	// ByRule maps each sensitive rule id to its count; Marshal writes a nil map as an empty object, though Parse can leave it nil.
	ByRule map[string]int `json:"byRule"`
}

// ResolvedEntry is a reviewed identity whose recorded count exceeds what the current run found.
//
// It is a baseline record, not a finding: it has no live line, severity, or message to render.
type ResolvedEntry struct {
	// Identity is the reviewed identity that lost occurrences.
	Identity string
	// RuleID, Path, and Subject are the entry's descriptive fields.
	RuleID  string
	Path    string
	Subject string
	// Count is how many reviewed occurrences of Identity are no longer present.
	Count int
}

// Collision is one identity that covers findings on more than one declaration in a single run.
//
// The identity contract's declaration ordinal exists to prevent this, so every finding in it is reported and none is suppressed.
type Collision struct {
	// Identity is the shared identity.
	Identity string
	// RuleID and Path locate the colliding findings.
	RuleID string
	Path   string
	// Subjects lists the distinct identity subjects that collided.
	Subjects []string
}

// ApplyResult summarises how a baseline classified one scan's findings.
//
// Findings is the gated set the exit code fails on: new, collision, and not-eligible findings in scan order.
// Applying a baseline may only ever remove unchanged ordinary findings from that set.
type ApplyResult struct {
	// Findings holds the surviving findings after baseline suppression.
	Findings []finding.Finding
	// Unchanged holds the current findings within their reviewed counts.
	Unchanged []finding.Finding
	// Resolved holds reviewed identities whose counts exceed what is present.
	Resolved []ResolvedEntry
	// Collisions holds every identity that could not separate two declarations.
	Collisions []Collision
	// Uncertain holds the v3 reviews whose declaration cannot be confirmed. They hide nothing and are never resolved.
	Uncertain []Occurrence
	// Statuses holds one Status per input finding, in input order.
	Statuses []Status
	// NewFindings counts findings absent from the baseline or beyond its count.
	NewFindings int
	// UnchangedFindings counts findings the baseline suppressed.
	UnchangedFindings int
	// ResolvedFindings counts reviewed occurrences no longer present.
	ResolvedFindings int
	// CollisionFindings counts findings reported because their identity collided.
	CollisionFindings int
	// NotEligibleFindings counts the findings the baseline may not touch because they have no identity.
	NotEligibleFindings int
	// SuppressedFindings equals UnchangedFindings; retained for ADR-012 consumers.
	SuppressedFindings int
	// StaleEntries equals ResolvedFindings; retained for ADR-012 consumers.
	StaleEntries int
	// Entries is the number of occurrence entries the baseline contained.
	Entries int
}

// NewCount returns how many findings are classified new; zero can still come with collision or not-eligible findings that stay visible.
func (result ApplyResult) NewCount() int { return result.NewFindings }

// UnchangedCount returns how many current findings sit within their reviewed counts and are hidden; zero means the baseline hid nothing.
func (result ApplyResult) UnchangedCount() int { return result.UnchangedFindings }

// ResolvedCount returns how many reviewed occurrences are counted resolved; collided identities are left out, so zero means none outside them.
func (result ApplyResult) ResolvedCount() int { return result.ResolvedFindings }

// GatedCount returns how many findings the baseline left visible, before any later changed-region filtering; zero means none remain.
func (result ApplyResult) GatedCount() int { return len(result.Findings) }

// FromFindings builds the baseline for the current run, stamped with the current time; sensitive findings become counts rather than entries.
//
// It returns the File that FromFindingsAt builds from currentFindings, with no occurrences when no finding has a baseline identity.
// It fails with an error when a finding's baseline identity cannot be computed.
func FromFindings(currentFindings []finding.Finding) (File, error) {
	return FromFindingsAt(currentFindings, time.Now().UTC())
}

// FromFindingsAt builds a baseline stamped with an explicit time, so tests can compare whole files.
//
// Two runs over one unchanged tree produce an identical occurrences array; only GeneratedAt follows the generatedAt argument.
// The currentFindings get symbol ordinals first; sensitive ones only add to the counts, and ones without a baseline identity are skipped.
//
// The generatedAt time is stored in RFC 3339 form, and an error is returned when a finding's identity cannot be computed.
// It returns the File with one occurrence per identity in identity order, and an empty occurrence list when no finding yields an identity.
func FromFindingsAt(currentFindings []finding.Finding, generatedAt time.Time) (File, error) {
	currentFindings = finding.EnsureSymbolOrdinals(currentFindings)
	occurrenceByIdentity := map[string]*Occurrence{}
	sensitive := SensitiveSummary{Eligible: false, Reason: sensitiveReason, Counts: SensitiveCounts{ByRule: map[string]int{}}}
	for _, currentFinding := range currentFindings {
		// A sensitive finding contributes a count and nothing that could name it.
		if !currentFinding.IsBaselineEligible() {
			sensitive.Counts.Total++
			sensitive.Counts.ByRule[currentFinding.RuleID]++
			continue
		}
		// A symbol carrying the ordinal separator has no identity to store, and it is not a secret to count.
		if !currentFinding.HasBaselineIdentity() {
			continue
		}
		identity, err := currentFinding.ComputeBaselineIdentity()
		// A finding with a rule and path but neither a symbol nor a message lands here, and the whole build fails.
		if err != nil {
			return File{}, err
		}
		if existing, ok := occurrenceByIdentity[identity]; ok {
			existing.Count++
			continue
		}
		subject, _ := currentFinding.BaselineSubject()
		occurrenceByIdentity[identity] = &Occurrence{
			Identity: identity,
			Count:    1,
			RuleID:   currentFinding.RuleID,
			Path:     currentFinding.File,
			Subject:  subject,
		}
	}
	occurrences := make([]Occurrence, 0, len(occurrenceByIdentity))
	for _, occurrence := range occurrenceByIdentity {
		occurrences = append(occurrences, *occurrence)
	}
	// Stable identity ordering keeps the occurrences array unchanged across identical scans; the GeneratedAt timestamp can still change.
	slices.SortFunc(occurrences, func(left, right Occurrence) int { return strings.Compare(left.Identity, right.Identity) })
	return File{
		SchemaVersion: SchemaVersion,
		ToolLanguage:  finding.BaselineToolLanguage,
		GeneratedAt:   generatedAt.Format(time.RFC3339),
		Occurrences:   occurrences,
		Sensitive:     sensitive,
	}, nil
}

// Load reads the baseline path selected by the user and validates its JSON.
//
// The baselinePath file is read from disk and handed to Parse.
// It returns the parsed File, or a zero File and an error when the file cannot be read or Parse rejects it.
func Load(baselinePath string) (File, error) {
	// #nosec G304 -- CLI intentionally reads an explicit user-provided baseline path.
	baselineJSON, err := os.ReadFile(baselinePath)
	// A mistyped baseline path, or a file deleted mid-run, lands here with the operating system's error.
	if err != nil {
		return File{}, err
	}
	return Parse(baselineJSON)
}

// Parse decodes strict baseline JSON and rejects anything that is not a valid v4 or v3 file.
//
// A file in another tool's own format is refused by its writer's name, because no migration can read it.
// A 0.5 file is named as such and pointed at the migration command rather than misread.
// The five 0.5 shapes carried four different identity rules, and guessing at one would suppress the wrong findings.
//
// The baselineJSON bytes must decode with either schemaVersion, no unknown fields, and a passing Validate.
// It returns the decoded File, or a zero File and an error for malformed JSON, any other schemaVersion, an unknown field, or a Validate failure.
func Parse(baselineJSON []byte) (File, error) {
	var probe struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if err := json.Unmarshal(baselineJSON, &probe); err != nil {
		return File{}, err
	}
	if !readable(probe.SchemaVersion) {
		if writer := foreignWriter(baselineJSON); writer != "" {
			return File{}, foreignBaselineError(writer)
		}
		// A later family format is not a 0.5 file, so migration advice would send the developer the wrong way.
		if strings.HasPrefix(probe.SchemaVersion, "gruff.baseline.") {
			return File{}, fmt.Errorf("baseline schemaVersion %q is not %q", probe.SchemaVersion, SchemaVersion)
		}
		return File{}, fmt.Errorf("baseline schemaVersion %q is not %q; migrate it to a separate file with `gruff-go baseline --migrate-baseline <old path> --out <new path>` (the original is preserved)", probe.SchemaVersion, SchemaVersion)
	}
	var baselineFile File
	decoder := json.NewDecoder(bytes.NewReader(baselineJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&baselineFile); err != nil {
		return File{}, err
	}
	if err := Validate(baselineFile); err != nil {
		return File{}, err
	}
	return baselineFile, nil
}

// readable reports whether schemaVersion names a format this package can match against current findings.
func readable(schemaVersion string) bool {
	return schemaVersion == SchemaVersion || schemaVersion == PreviousSchemaVersion
}

// foreignWriter returns the other gruff tool that wrote baselineJSON, or an empty string when it is this tool's file or names no known writer.
func foreignWriter(baselineJSON []byte) string {
	var probe struct {
		ToolLanguage string `json:"toolLanguage"`
	}
	if json.Unmarshal(baselineJSON, &probe) != nil || probe.ToolLanguage == finding.BaselineToolLanguage || !slices.Contains(toolLanguages, probe.ToolLanguage) {
		return ""
	}
	return probe.ToolLanguage
}

// foreignBaselineError returns the error for reading the baseline of writer, another gruff tool.
func foreignBaselineError(writer string) error {
	return fmt.Errorf("baseline was written by gruff-%s and this run is gruff-%s; baselines are not shared across languages, so use a separate filename for each tool", writer, finding.BaselineToolLanguage)
}

// foreignOverwriteError returns the error for saving over the baseline of writer, another gruff tool, at path.
func foreignOverwriteError(path, writer string) error {
	return fmt.Errorf("refusing to overwrite %s written by gruff-%s; choose a separate filename or pass --force", path, writer)
}

// Validate checks one parsed file against the contract; every rule here is a way a stored baseline could expire, leak, or reorder.
//
// The baselineFile needs the v4 or v3 SchemaVersion, one of the five port toolLanguage values, a non-empty generatedAt, and sensitive.eligible false.
//
// Occurrences must have lowercase 16-hex identities in strictly ascending order with positive counts, and byRule must sum to the sensitive total.
// It returns an error describing the first violation found, and nil when the file meets the contract.
func Validate(baselineFile File) error {
	if !readable(baselineFile.SchemaVersion) {
		return fmt.Errorf("schemaVersion must be %q, found %q", SchemaVersion, baselineFile.SchemaVersion)
	}
	if !slices.Contains(toolLanguages, baselineFile.ToolLanguage) {
		return fmt.Errorf("toolLanguage must name one of %s, found %q", strings.Join(toolLanguages, ", "), baselineFile.ToolLanguage)
	}
	if baselineFile.GeneratedAt == "" {
		return fmt.Errorf("generatedAt must be a non-empty timestamp")
	}
	previous := ""
	for index, occurrence := range baselineFile.Occurrences {
		if !identityPattern.MatchString(occurrence.Identity) {
			return fmt.Errorf("occurrences[%d] identity must be 16 lowercase hex characters", index)
		}
		if occurrence.Count < 1 {
			return fmt.Errorf("occurrences[%d] count must be a positive integer", index)
		}
		// A hand-merged baseline that lists one identity twice lands here; merge the counts into one entry.
		if occurrence.Identity == previous {
			return fmt.Errorf("occurrences[%d] duplicates identity %s; counts must be merged into one entry", index, occurrence.Identity)
		}
		if occurrence.Identity < previous {
			return fmt.Errorf("occurrences[%d] breaks the ascending identity order", index)
		}
		previous = occurrence.Identity
	}
	// A hand-edited file claiming sensitive findings are eligible is refused here rather than trusted.
	if baselineFile.Sensitive.Eligible {
		return fmt.Errorf("sensitive.eligible must be false")
	}
	// A negative count can only come from a hand edit, and would let the file claim fewer secrets than it holds.
	if baselineFile.Sensitive.Counts.Total < 0 {
		return fmt.Errorf("sensitive.counts.total must not be negative")
	}
	summed := 0
	// Each per-rule count is checked the same way before the totals are compared.
	for ruleID, count := range baselineFile.Sensitive.Counts.ByRule {
		if count < 0 {
			return fmt.Errorf("sensitive.counts.byRule[%q] must not be negative", ruleID)
		}
		summed += count
	}
	if summed != baselineFile.Sensitive.Counts.Total {
		return fmt.Errorf("sensitive.counts.total is %d but byRule sums to %d", baselineFile.Sensitive.Counts.Total, summed)
	}
	return nil
}

// Write saves a baseline, creating a missing file with owner-only permissions.
//
// A refresh atomically replaces the writable target of baselinePath and preserves its permission bits.
// It returns an error when marshalling or writing fails, and nil once the file is written.
func Write(baselinePath string, baselineFile File) error {
	baselineJSON, err := Marshal(baselineFile)
	if err != nil {
		return err
	}
	target, mode, err := writableTarget(baselinePath)
	if err != nil {
		return err
	}
	// Keep the old bytes until a complete file can replace them in the same directory.
	temp, err := os.CreateTemp(filepath.Dir(target), ".gruff-baseline-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(baselineJSON)
	if writeErr == nil {
		writeErr = temp.Chmod(mode)
	}
	closeErr := temp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(temp.Name(), target)
}

// writableTarget returns the resolved path and permission bits for a baseline, or an error if path cannot be written.
// A new baseline uses the owner-only mode of a freshly created temporary file.
func writableTarget(path string) (string, os.FileMode, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		if _, statErr := os.Lstat(path); os.IsNotExist(statErr) {
			return path, 0o600, nil
		}
		return "", 0, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("cannot write baseline %s: not a regular file", path)
	}
	file, err := os.OpenFile(target, os.O_WRONLY, 0) // #nosec G304 -- verify the selected baseline is writable without changing its bytes.
	if err != nil {
		return "", 0, err
	}
	return target, info.Mode().Perm(), file.Close()
}

// Marshal renders readable baseline JSON with a trailing newline.
//
// A nil byRule map or Occurrences list in baselineFile is written as an empty object or array, never null, with two-space indentation.
// It returns the JSON bytes, or nil and an error when encoding fails.
func Marshal(baselineFile File) ([]byte, error) {
	if baselineFile.Sensitive.Counts.ByRule == nil {
		baselineFile.Sensitive.Counts.ByRule = map[string]int{}
	}
	if baselineFile.Occurrences == nil {
		baselineFile.Occurrences = []Occurrence{}
	}
	baselineJSON, err := json.MarshalIndent(baselineFile, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(baselineJSON, '\n'), nil
}

// identityGroup collects one run's findings that share an identity.
type identityGroup struct {
	identity  string
	indexes   []int
	positions map[string]bool
	subjects  []string
	ruleID    string
	path      string
}

// identityGroups is one run's eligible findings bucketed by identity, in first-seen order.
type identityGroups struct {
	byIdentity map[string]*identityGroup
	order      []string
}

// Apply classifies one scan's current findings against a reviewed baseline.
//
// Explicit section 13 exclusions are removed before this point, so the precedence left is not-eligible, then collision, then new, then unchanged.
//
// The currentFindings are one run's findings in scan order; with none, every reviewed occurrence in baselineFile is reported resolved.
//
// It returns the ApplyResult holding one status per finding, the surviving and unchanged findings, resolved entries, collisions and counts.
// It fails with an error, and a zero ApplyResult, when baselineFile names another toolLanguage or a finding's identity cannot be computed.
func Apply(currentFindings []finding.Finding, baselineFile File) (ApplyResult, error) {
	return apply(currentFindings, baselineFile, true)
}

// ApplyToPartialScan matches currentFindings against baselineFile with the same suppression rules and errors as Apply.
// Skipped files or rules can hide a reviewed finding, so it returns an ApplyResult with empty Resolved and zero ResolvedFindings and StaleEntries.
func ApplyToPartialScan(currentFindings []finding.Finding, baselineFile File) (ApplyResult, error) {
	return apply(currentFindings, baselineFile, false)
}

// apply classifies currentFindings against baselineFile, counting surplus reviewed occurrences as resolved only when countResolved is true.
//
// It returns the ApplyResult and error that Apply and ApplyToPartialScan document.
func apply(currentFindings []finding.Finding, baselineFile File, countResolved bool) (ApplyResult, error) {
	// A foreign baseline is refused before matching: reporting every entry resolved and every finding new would invite a destructive regenerate.
	if baselineFile.ToolLanguage != finding.BaselineToolLanguage {
		return ApplyResult{}, foreignBaselineError(baselineFile.ToolLanguage)
	}
	currentFindings = finding.EnsureSymbolOrdinals(currentFindings)
	statuses := make([]Status, len(currentFindings))
	result := ApplyResult{Statuses: statuses, Entries: len(baselineFile.Occurrences)}
	baselineFile.Occurrences, result.Uncertain = separateUncertain(currentFindings, baselineFile, countResolved)
	reviewed := make(map[string]int, len(baselineFile.Occurrences))
	for _, occurrence := range baselineFile.Occurrences {
		reviewed[occurrence.Identity] += occurrence.Count
	}
	groups, err := groupEligibleFindings(currentFindings, statuses, reviewed)
	if err != nil {
		return ApplyResult{}, err
	}
	collided := classifyGroups(currentFindings, groups, reviewed, statuses, &result)
	// Only a whole-project scan can tell that a reviewed finding is gone rather than unread.
	if countResolved {
		resolveSurplus(groups, baselineFile, collided, &result)
	}
	assembleResult(currentFindings, statuses, &result)
	return result, nil
}

// reviewedIdentity returns the baseline identity of item or its calculation error. An exact match in reviewed takes priority.
// A scoped scan can report a package finding on a different sibling. Try sibling paths on a copy and keep the original identity if none match.
func reviewedIdentity(item finding.Finding, reviewed map[string]int) (string, error) {
	identity, err := item.ComputeBaselineIdentity()
	if err != nil || reviewed[identity] > 0 || len(reviewed) == 0 {
		return identity, err
	}
	for _, path := range item.PackageFiles {
		item.File = path
		if candidate, err := item.ComputeBaselineIdentity(); err == nil && reviewed[candidate] > 0 {
			return candidate, nil
		}
	}
	return identity, nil
}

// groupEligibleFindings groups currentFindings by identity, using reviewed counts to match package findings across sibling files.
// The statuses slice needs one slot per finding. Writing StatusNotEligible to a missing slot panics.
// It returns groups in first-seen order, empty if none qualify, or an error if an eligible identity cannot be computed.
func groupEligibleFindings(currentFindings []finding.Finding, statuses []Status, reviewed map[string]int) (identityGroups, error) {
	groups := identityGroups{byIdentity: map[string]*identityGroup{}}
	for index, currentFinding := range currentFindings {
		// A sensitive finding, or one whose symbol carries the ordinal separator, has no identity to look up.
		if !currentFinding.HasBaselineIdentity() {
			statuses[index] = StatusNotEligible
			continue
		}
		identity, err := reviewedIdentity(currentFinding, reviewed)
		if err != nil {
			return identityGroups{}, err
		}
		subject, _ := currentFinding.BaselineSubject()
		group, ok := groups.byIdentity[identity]
		if !ok {
			group = &identityGroup{identity: identity, positions: map[string]bool{}, ruleID: currentFinding.RuleID, path: currentFinding.File}
			groups.byIdentity[identity] = group
			groups.order = append(groups.order, identity)
		}
		group.indexes = append(group.indexes, index)
		group.positions[declarationKey(currentFinding)] = true
		if !slices.Contains(group.subjects, subject) {
			group.subjects = append(group.subjects, subject)
		}
	}
	return groups, nil
}

// classifyGroups spends each identity's reviewed count over its occurrences and reports any identity that cannot separate two declarations.
//
// Reviewed counts come from reviewedByIdentity, and each finding in groups gets its status in statuses.
// A non-collided group also reads currentFindings to order its positions; an out-of-range statuses write or currentFindings read panics.
//
// It returns the collided identities so they are not also counted resolved, and each collision is appended to result.
// The returned map is empty, not nil, when no identity collided.
func classifyGroups(currentFindings []finding.Finding, groups identityGroups, reviewedByIdentity map[string]int, statuses []Status, result *ApplyResult) map[string]bool {
	collided := map[string]bool{}
	for _, identity := range groups.order {
		group := groups.byIdentity[identity]
		// One identity over two declarations cannot separate them, so neither is suppressed and the run says so by name.
		if len(group.positions) > 1 {
			collided[identity] = true
			for _, index := range group.indexes {
				statuses[index] = StatusCollision
			}
			result.Collisions = append(result.Collisions, Collision{Identity: identity, RuleID: group.ruleID, Path: group.path, Subjects: group.subjects})
			continue
		}
		// The reviewed count is spent by line then column, so two ports classify the same occurrences for identical input rather than merely the same
		// number.
		spendOrder := slices.Clone(group.indexes)
		slices.SortStableFunc(spendOrder, func(left, right int) int {
			return comparePosition(currentFindings[left], currentFindings[right])
		})
		unchanged := min(reviewedByIdentity[identity], len(spendOrder))
		for position, index := range spendOrder {
			statuses[index] = StatusNew
			if position < unchanged {
				statuses[index] = StatusUnchanged
			}
		}
	}
	return collided
}

// resolveSurplus records every reviewed occurrence the run no longer has.
//
// A collided identity is accounted for by the collision; counting it resolved as well would double-report it.
//
// Each baselineFile occurrence not in collided is compared with the size of its identity's entry in groups, zero when absent.
// Any positive surplus is appended to result as a ResolvedEntry and added to its ResolvedFindings count.
// Returns no value.
func resolveSurplus(groups identityGroups, baselineFile File, collided map[string]bool, result *ApplyResult) {
	for _, occurrence := range baselineFile.Occurrences {
		if collided[occurrence.Identity] {
			continue
		}
		present := 0
		if group, ok := groups.byIdentity[occurrence.Identity]; ok {
			present = len(group.indexes)
		}
		if surplus := occurrence.Count - present; surplus > 0 {
			result.Resolved = append(result.Resolved, ResolvedEntry{Identity: occurrence.Identity, RuleID: occurrence.RuleID, Path: occurrence.Path, Subject: occurrence.Subject, Count: surplus})
			result.ResolvedFindings += surplus
		}
	}
}

// assembleResult splits current findings in scan order, increments their status counts, and sets the suppression and stale-count aliases.
//
// It copies the ResolvedFindings that resolveSurplus already counted into StaleEntries, keeping the ADR-012 aliases in step.
//
// The statuses slice holds one Status per entry of currentFindings, and a shorter slice panics with an index error.
// result receives non-nil Findings, Unchanged and Resolved lists.
// Returns no value.
func assembleResult(currentFindings []finding.Finding, statuses []Status, result *ApplyResult) {
	result.Findings = []finding.Finding{}
	result.Unchanged = []finding.Finding{}
	for index, currentFinding := range currentFindings {
		switch statuses[index] {
		case StatusUnchanged:
			result.Unchanged = append(result.Unchanged, currentFinding)
			result.UnchangedFindings++
		case StatusNew:
			result.Findings = append(result.Findings, currentFinding)
			result.NewFindings++
		case StatusCollision:
			result.Findings = append(result.Findings, currentFinding)
			result.CollisionFindings++
		case StatusNotEligible:
			result.Findings = append(result.Findings, currentFinding)
			result.NotEligibleFindings++
		}
	}
	if result.Resolved == nil {
		result.Resolved = []ResolvedEntry{}
	}
	result.SuppressedFindings = result.UnchangedFindings
	result.StaleEntries = result.ResolvedFindings
}

// declarationKey names the declaration a finding sits on, for collision detection only.
//
// Repeated findings on one declaration share a key, and symbol-less findings share one file key and are matched by count.
// Keying file-level findings by line or message would report two measurements of one file as an unresolvable collision.
//
// It returns declaration:file when currentFinding has no Symbol, and otherwise declaration: followed by its DeclarationPosition.
func declarationKey(currentFinding finding.Finding) string {
	if currentFinding.Symbol == "" {
		return "declaration:file"
	}
	return fmt.Sprintf("declaration:%d", currentFinding.DeclarationPosition)
}

// comparePosition orders two occurrences of one identity by their position in the file.
//
// Only the spend order depends on it; no position enters an identity.
//
// It returns a negative number when left comes before right by line then column, a positive one when after, and zero for the same position.
// A finding with no location, or a line below 1, sorts after every located one.
func comparePosition(left, right finding.Finding) int {
	leftLine, leftColumn := positionOf(left)
	rightLine, rightColumn := positionOf(right)
	if leftLine != rightLine {
		return leftLine - rightLine
	}
	return leftColumn - rightColumn
}

// positionOf returns a finding's line and column, placing an unlocated finding after every located one rather than ahead of them.
//
// A currentFinding with no Location, or a line below 1, gets the largest int as its line and column zero.
func positionOf(currentFinding finding.Finding) (int, int) {
	if currentFinding.Location == nil || currentFinding.Location.Line <= 0 {
		return int(^uint(0) >> 1), 0
	}
	return currentFinding.Location.Line, currentFinding.Location.Column
}

// DefaultFilename is the one baseline name every port writes and auto-discovers.
const DefaultFilename = "gruff-baseline.json"

// RequireOverwritableDefaultPath protects outputPath before a developer regenerates the shared default baseline.
//
// Returns an error if the existing file is unreadable, legacy, from another port, or not a regular file.
// A missing file or a valid Go file can be written.
// force lets the developer explicitly replace the file they selected.
func RequireOverwritableDefaultPath(outputPath string, force bool) error {
	// An explicit overwrite or an unrelated custom filename uses the writer's normal replacement behavior.
	if force || !targetsDefaultBaselineFile(outputPath) {
		return nil
	}
	// A link to a device or a pipe holds no reviews, and reading one may never end.
	if info, err := os.Stat(outputPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite %s because it is not a regular file; remove it first", outputPath)
	}
	// #nosec G304 -- the caller's own explicit output path, read only to classify what is already there.
	existing, err := os.ReadFile(outputPath)
	// On first generation the developer has no default baseline to preserve.
	if os.IsNotExist(err) {
		return nil
	}
	// A permission error leaves the existing reviews in place and explains why generation stopped.
	if err != nil {
		return fmt.Errorf("cannot inspect existing baseline %s: %w", outputPath, err)
	}
	if writer := foreignWriter(existing); writer != "" {
		return foreignOverwriteError(outputPath, writer)
	}
	// A valid Go file can be refreshed by the same tool that will read it.
	if _, err := Parse(existing); err == nil {
		return nil
	}
	return fmt.Errorf("refusing to overwrite %s because it is not a valid Go %s baseline; migrate a 0.5 baseline with `gruff-go baseline --migrate-baseline %s --out <new path>`, or pass --force to overwrite it",
		outputPath, SchemaVersion, outputPath)
}

// errKeepPrevious is the sentence every tool prints when a save would replace its own v3 file.
var errKeepPrevious = errors.New("Keep the Go v3 baseline for rollback. Choose a separate output path for v4, even with --force.") //nolint:staticcheck // Printed as is.

// RequireSeparateDestination refuses to replace a Go v3 baseline at outputPath, through a link or not and even when the caller forces a save.
//
// Go 0.8 reads only v3, so replacing the file would leave a developer who goes back without any reviews.
// It returns an error for that file and for one it cannot read.
// It returns nil for a missing, damaged or irregular file and for any other format, which the later checks handle.
func RequireSeparateDestination(outputPath string) error {
	if info, err := os.Stat(outputPath); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	// #nosec G304 -- the caller's own explicit output path, read only to classify what is already there.
	existing, err := os.ReadFile(outputPath)
	if err != nil {
		return fmt.Errorf("cannot inspect existing baseline %s: %w", outputPath, err)
	}
	var saved struct {
		SchemaVersion string `json:"schemaVersion"`
		ToolLanguage  string `json:"toolLanguage"`
	}
	if json.Unmarshal(existing, &saved) == nil && saved.SchemaVersion == PreviousSchemaVersion && saved.ToolLanguage == finding.BaselineToolLanguage {
		return errKeepPrevious
	}
	return nil
}

// targetsDefaultBaselineFile reports whether outputPath names DefaultFilename, in any letter case, or is the same file on disk (os.SameFile).
func targetsDefaultBaselineFile(outputPath string) bool {
	// A name such as GRUFF-BASELINE.JSON still means the default file on a case-insensitive disk, so it gets the same overwrite guard.
	if strings.EqualFold(filepath.Base(outputPath), DefaultFilename) {
		return true
	}
	if target, err := filepath.EvalSymlinks(outputPath); err == nil && strings.EqualFold(filepath.Base(target), DefaultFilename) {
		return true
	}
	outputInfo, err := os.Stat(outputPath)
	if err != nil {
		return false
	}
	defaultInfo, err := os.Stat(filepath.Join(filepath.Dir(outputPath), DefaultFilename))
	if err != nil {
		return false
	}
	return os.SameFile(outputInfo, defaultInfo)
}

// LegacyFile holds the reviews a developer accepted with the 0.5 CLI.
//
// Only an explicit migration reads this format.
// An empty findings array means the developer carried no reviewed findings into the upgrade.
type LegacyFile struct {
	// SchemaVersion must equal LegacySchemaVersion.
	SchemaVersion string `json:"schemaVersion"`
	// Findings lists the reviewed rows of the 0.5 file.
	Findings []LegacyEntry `json:"findings"`
}

// LegacyEntry holds one acceptance from a 0.5 baseline.
//
// Its rule, path, and digests identify the reviewed occurrence during migration.
// A matched finding gets its new identity from the current scan.
type LegacyEntry struct {
	// RuleID is the rule whose finding was reviewed.
	RuleID string `json:"ruleId"`
	// File is the repo-relative path the reviewed finding targeted.
	File string `json:"file"`
	// Fingerprint is the 0.5 line-bearing digest.
	Fingerprint string `json:"fingerprint"`
	// StableIdentity is the 0.5 line-free digest.
	StableIdentity string `json:"stableIdentity,omitempty"`
}

// legacyRowContainers are the three keys the five 0.5 writers used for their row list.
//
// go and py wrote findings, php wrote groups, and rs and ts wrote entries.
// A file naming two of them cannot be read the same way twice, so a migration refuses it.
var legacyRowContainers = []string{"findings", "groups", "entries"}

// ParseLegacy reads baselineJSON when a developer migrates reviews from version 0.5.
//
// It requires the legacy schema and an explicit findings array. An empty array means there were no reviews to carry forward.
// Returns the legacy data or a zero file and an error when a field or row fails validation.
func ParseLegacy(baselineJSON []byte) (LegacyFile, error) {
	// A file with two row lists is ambiguous across ports. The developer must supply one legacy baseline.
	if err := requireOneRowContainer(baselineJSON); err != nil {
		return LegacyFile{}, err
	}
	var legacyFile LegacyFile
	decoder := json.NewDecoder(bytes.NewReader(baselineJSON))
	decoder.DisallowUnknownFields()
	// Truncated JSON or an unfamiliar field stops migration before any destination is written.
	if err := decoder.Decode(&legacyFile); err != nil {
		return LegacyFile{}, err
	}
	// A current file already uses the active format and cannot serve as a 0.5 migration source.
	if legacyFile.SchemaVersion != LegacySchemaVersion {
		return LegacyFile{}, fmt.Errorf("baseline schemaVersion %q is not readable as a 0.5 baseline; expected %q", legacyFile.SchemaVersion, LegacySchemaVersion)
	}
	// An explicit empty array represents zero reviews. A missing array could silently drop reviews.
	if legacyFile.Findings == nil {
		return LegacyFile{}, fmt.Errorf("a 0.5 Go baseline must contain a findings array")
	}
	// Each legacy acceptance needs enough information to identify its rule and file in the current scan.
	for index, entry := range legacyFile.Findings {
		// Point the developer to the incomplete row before building an upgraded baseline.
		if entry.RuleID == "" || entry.File == "" {
			return LegacyFile{}, fmt.Errorf("findings[%d] must include ruleId and file", index)
		}
	}
	return legacyFile, nil
}

// requireOneRowContainer refuses a 0.5 input naming more than one recognised row container.
//
// The five 0.5 writers used three container keys, so a file carrying two of them migrates differently in different ports; refusing it is the only
// reading that is the same everywhere.
//
// The baselineJSON is decoded as a top-level object and checked for the findings, groups and entries keys.
// It returns an error when decoding baselineJSON fails or it names two or more of those keys, and nil otherwise.
func requireOneRowContainer(baselineJSON []byte) error {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(baselineJSON, &document); err != nil {
		return err
	}
	present := make([]string, 0, len(legacyRowContainers))
	for _, container := range legacyRowContainers {
		if _, ok := document[container]; ok {
			present = append(present, container)
		}
	}
	if len(present) > 1 {
		return fmt.Errorf("baseline carries more than one row container (%s); a migration input must name exactly one", strings.Join(present, ", "))
	}
	return nil
}

// matchLegacyFindings returns the findings from current that the legacy rows identify one-to-one.
// It recovers a moved finding only when its line-free identity is unique in both scans. An empty result carries no reviews forward.
func matchLegacyFindings(rows []LegacyEntry, current []finding.Finding) []finding.Finding {
	type key struct{ rule, path, digest string }
	fingerprints := map[key][]int{}
	currentIdentities := map[key][]int{}
	// Index both exact fingerprints and 0.5 contract-stable identities so a review can follow an unchanged or unambiguously moved finding.
	for index, item := range current {
		exact := key{item.RuleID, item.File, item.ComputeFingerprint()}
		stable := key{item.RuleID, item.File, item.ComputeContractStableIdentity()}
		fingerprints[exact] = append(fingerprints[exact], index)
		currentIdentities[stable] = append(currentIdentities[stable], index)
	}
	reviewedIdentities := map[key]int{}
	matched := make([]bool, len(current))
	unmatched := []LegacyEntry{}
	// Spend one reviewed row on one exact occurrence before trying a line-free match.
	for _, row := range rows {
		reviewedIdentities[key{row.RuleID, row.File, row.StableIdentity}]++
		exact := key{row.RuleID, row.File, row.Fingerprint}
		indices := fingerprints[exact]
		// If the source moved or changed, defer the legacy row until exact matches have used their occurrences.
		if len(indices) == 0 {
			unmatched = append(unmatched, row)
			continue
		}
		matched[indices[0]] = true
		fingerprints[exact] = indices[1:]
	}
	// Try to recover reviews whose original positions no longer identify them.
	for _, row := range unmatched {
		stable := key{row.RuleID, row.File, row.StableIdentity}
		indices := currentIdentities[stable]
		// A duplicate on either side prevents guessing which finding the developer reviewed.
		if reviewedIdentities[stable] == 1 && len(indices) == 1 {
			matched[indices[0]] = true
		}
	}
	accepted := []finding.Finding{}
	// Return the matched reviews in scan order for deterministic baseline output.
	for index, item := range current {
		// A newly introduced sibling stays visible unless a specific legacy acceptance identified it.
		if matched[index] {
			accepted = append(accepted, item)
		}
	}
	return accepted
}

// MigrationResult reports what an explicit migration wrote.
type MigrationResult struct {
	// Accepted is how many current findings the 0.5 rows covered.
	Accepted int
	// Occurrences is how many entries were written.
	Occurrences int
	// Sensitive is how many accepted findings became counts rather than entries.
	Sensitive int
	// File is the document that was written.
	File File
}

// Migrate carries identifiable 0.5 reviews from inputPath into a separate v4 file at outputPath for gruff-go baseline --migrate-baseline.
// It matches currentFindings to legacy rows, rebuilds their identities, stamps the output with generatedAt, and passes the proposed file to write.
//
// Returns the new file and accepted, occurrence, and sensitive counts. Unidentified findings never become entries.
// An empty path, a destination alias, an invalid input, or a failed write returns an error. A concurrent input change is detected after writing.
func Migrate(inputPath, outputPath string, currentFindings []finding.Finding, generatedAt time.Time, write func(string, File) error) (MigrationResult, error) {
	if inputPath == "" || outputPath == "" {
		return MigrationResult{}, fmt.Errorf("migration needs both a 0.5 input path and a separate output path")
	}
	if err := requireDistinctPaths(inputPath, outputPath); err != nil {
		return MigrationResult{}, err
	}
	// #nosec G304 -- CLI intentionally reads an explicit user-provided baseline path.
	before, err := os.ReadFile(inputPath)
	if err != nil {
		return MigrationResult{}, err
	}
	legacyFile, err := ParseLegacy(before)
	if err != nil {
		return MigrationResult{}, err
	}
	accepted := matchLegacyFindings(legacyFile.Findings, currentFindings)
	migrated, err := FromFindingsAt(accepted, generatedAt)
	if err != nil {
		return MigrationResult{}, err
	}
	if err := write(outputPath, migrated); err != nil {
		return MigrationResult{}, err
	}
	// The input is the retreat path; prove it survived rather than assume it.
	after, err := os.ReadFile(inputPath) // #nosec G304 -- same explicit path as above.
	if err != nil {
		return MigrationResult{}, err
	}
	// Another process editing the 0.5 file during the run lands here, after the v3 output has already been written.
	if !bytes.Equal(before, after) {
		return MigrationResult{}, fmt.Errorf("migration changed the 0.5 input %s; the retreat path is no longer intact", inputPath)
	}
	return MigrationResult{
		Accepted:    len(accepted),
		Occurrences: len(migrated.Occurrences),
		Sensitive:   migrated.Sensitive.Counts.Total,
		File:        migrated,
	}, nil
}

// requireDistinctPaths refuses an output that is the input by spelling, resolved link target, or inode.
//
// A spelling check alone lets a symlink turn an out-of-place migration into an in-place one and destroy the retreat copy.
// It returns an error when inputPath and outputPath match by absolute spelling or os.SameFile, or cannot be checked; a missing output passes.
func requireDistinctPaths(inputPath, outputPath string) error {
	absoluteInput, err := filepath.Abs(inputPath)
	if err != nil {
		return err
	}
	absoluteOutput, err := filepath.Abs(outputPath)
	if err != nil {
		return err
	}
	if absoluteInput == absoluteOutput {
		return fmt.Errorf("migration input and output path are the same file: %s; choose a separate output path", absoluteInput)
	}
	inputInfo, err := os.Stat(absoluteInput)
	// A missing input, or one whose file information cannot be read, stops the migration before any output is written.
	if err != nil {
		return err
	}
	outputInfo, err := os.Stat(absoluteOutput)
	if err != nil {
		// A missing output is the ordinary case: nothing exists to collide with.
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if os.SameFile(inputInfo, outputInfo) {
		return fmt.Errorf("migration output path resolves to the input path: %s; choose a separate output path", absoluteOutput)
	}
	return nil
}
