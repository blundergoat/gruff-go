// Package cli prepares prior findings for agent-hook new-only filtering.
//
// The hook matches each current finding to at most one occurrence in a baseline file or a Git revision.
// A Git scan also supplies the previous line counts needed for --report-size-crossings.
package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/blundergoat/gruff-go/internal/analysis"
	"github.com/blundergoat/gruff-go/internal/baseline"
	"github.com/blundergoat/gruff-go/internal/diff"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/rule"
	"github.com/blundergoat/gruff-go/internal/source"
)

// hookFindingBaseline stores the optional prior findings used by hook new-only.
//
// An enabled value with an empty file means the user selected a base that held no findings.
// A disabled value means the hook skips baseline classification and keeps every finding.
type hookFindingBaseline struct {
	enabled bool
	file    baseline.File
	// path is the user-supplied baseline path with forward slashes, or empty for a git-derived baseline.
	path string
	// sizes is nil unless the caller requests size crossings. A stored baseline has no line measurements.
	sizes map[string]functionSize
}

// runBaseline reports the baseline the user selected, for the audit block a consumer reads before trusting the run.
//
// A consumer can identify an applied baseline by its schema and, for a file-based baseline, its user-supplied path.
// This is rendered only after classification succeeds.
//
// It returns the zero value, with Applied false and nil SchemaVersion and Path, when no baseline is enabled.
// Otherwise the result has Applied true, the baseline schema version, and a Path only for a file-based baseline.
func (hookBaseline hookFindingBaseline) runBaseline() hookRunBaseline {
	// Without a baseline there is nothing to name, and the contract asks for null rather than an empty string.
	if !hookBaseline.enabled {
		return hookRunBaseline{}
	}

	// The format read, not the one written, tells a consumer whether some reviews need checking again.
	schemaVersion := hookBaseline.file.SchemaVersion
	applied := hookRunBaseline{Applied: true, SchemaVersion: &schemaVersion}

	// A git-derived base has no file the user can open, so its path stays null rather than naming a temporary export.
	if hookBaseline.path != "" {
		path := hookBaseline.path
		applied.Path = &path
	}

	return applied
}

// newFindings returns all currentFindings without a baseline. Otherwise it returns the findings that survive comparison and their baseline statuses.
// The second result holds the v3 reviews that match by name but may belong to another declaration.
// If baseline.Apply cannot classify the findings, the hook returns an error instead of treating them all as new.
func (hookBaseline hookFindingBaseline) newFindings(currentFindings []finding.Finding) ([]finding.Finding, []baseline.Occurrence, error) {
	// Without a baseline or git base, every current finding remains hook-visible and none carries a status.
	if !hookBaseline.enabled {
		return currentFindings, nil, nil
	}
	result, err := baseline.Apply(currentFindings, hookBaseline.file)
	// A baseline from another language may load but cannot classify Go findings, so the caller publishes a fatal diagnostic.
	if err != nil {
		return nil, nil, err
	}
	if len(hookBaseline.sizes) != 0 {
		currentSizes := uniqueFunctionSizes(currentFindings)
		// Restore crossings that baseline.Apply hid. They stay marked unchanged because the finding already existed.
		for index, status := range result.Statuses {
			if status != baseline.StatusUnchanged || currentFindings[index].RuleID != "size.function-length" {
				continue
			}
			key, err := currentFindings[index].ComputeBaselineIdentity()
			if err == nil && hookBaseline.sizes[key].crossedBy(currentSizes[key]) {
				result.Findings = append(result.Findings, currentFindings[index])
			}
		}
	}
	return stampHookBaselineStatuses(currentFindings, result), result.Uncertain, nil
}

// stampHookBaselineStatuses records on each surviving finding what the baseline made of it.
//
// A consumer that cannot see why a finding survived cannot tell a genuinely new problem from one the baseline could not identify, so the status
// travels with the finding rather than only in a count.
//
// currentFindings is the slice passed to baseline.Apply, and result is its output; result.Statuses is read by index against currentFindings.
//
// It returns a copy of result.Findings with each BaselineStatus set from the status of the current finding sharing its Fingerprint.
// A survivor with no matching fingerprint gets an empty status, and an empty result.Findings gives an empty, non-nil slice.
func stampHookBaselineStatuses(currentFindings []finding.Finding, result baseline.ApplyResult) []finding.Finding {
	statusByFingerprint := map[string]string{}

	// Findings that share a Fingerprint share one entry, so every survivor with that Fingerprint shows the status of the last of them.
	for index, status := range result.Statuses {
		if index < len(currentFindings) {
			statusByFingerprint[currentFindings[index].Fingerprint] = string(status)
		}
	}

	stamped := make([]finding.Finding, 0, len(result.Findings))

	for _, survivor := range result.Findings {
		survivor.BaselineStatus = statusByFingerprint[survivor.Fingerprint]
		stamped = append(stamped, survivor)
	}

	return stamped
}

// resolveHookChanged returns the lines eligible for hook findings. hookFlags gives explicit ranges for scannedPaths priority over stdin and Git.
// scanContext can cancel Git in projectRoot before the hook publishes its report.
//
// Returns true when a comparison resolved, false with empty lines when none was requested, or false and an error when a comparison fails.
func resolveHookChanged(scanContext context.Context, projectRoot string, scannedPaths []string, hookFlags hookFlagValues) (diff.ChangedLines, bool, error) {
	switch {
	case hookFlags.changedRangesSet || hookFlags.changedRanges != "":
		changedLines, err := diff.ExplicitRanges("explicit", hookFlags.changedRanges, scannedPaths)
		return changedLines, err == nil, err
	case hookFlags.diffMode == "-":
		changedLines, err := diff.ParseStdinInRoot(scanContext, projectRoot, hookFlags.diffPatch)
		return changedLines, err == nil, err
	case hookFlags.diffMode != "" && hookFlags.allPathsExcluded:
		// Validate the comparison independently of an explicit findings baseline.
		base, _, err := hookBaseTreeish(scanContext, projectRoot, hookFlags.diffMode)
		if err == nil {
			_, err = gitTreeHasPath(scanContext, projectRoot, base, ".")
		}
		return diff.ChangedLines{}, err == nil, err
	case hookFlags.diffMode != "":
		changedLines, err := diff.FromMode(scanContext, projectRoot, hookFlags.diffMode, hookFlags.paths)
		return changedLines, err == nil, err
	default:
		return diff.ChangedLines{}, false, nil
	}
}

// hookBaseScan groups the scan policy the git-base run shares with the primary hook run.
//
// It holds the configured registry, the discovery ignore patterns, the sensitive exclusions and the deep-scan budget.
// They are grouped rather than passed one by one so the base resolver keeps a reviewable parameter list.
type hookBaseScan struct {
	// registry is the config-resolved rule registry both runs execute.
	registry rule.Registry
	// ignoredPathPatterns are the discovery ignore globs both runs apply.
	ignoredPathPatterns []string
	// baseAliases keeps the original name of each linked input when the export contains only regular files.
	baseAliases map[int]string
	// sensitiveExclusions are the section 13a scopes both runs suppress.
	sensitiveExclusions []analysis.SensitiveExclusion
	// deepScanBudget keeps base-tree and current-tree analysis under identical cost policy.
	deepScanBudget analysis.DeepScanBudget
}

// resolveHookFindingBaseline loads the baseline file or scans the Git base chosen in hookFlags before a new-only hook run.
// scanContext controls Git resolution and export in projectRoot. scan reuses the edited tree's rules, ignores, exclusions, and scan budget.
// current supplies the package context for newly added files.
//
// Returns an enabled comparison, a disabled one if none was requested, or an error if the base cannot be loaded, scanned, or turned into reviews.
// A file missing from the base is expected for a new edit. Other fatal base diagnostics prevent a trustworthy comparison.
func resolveHookFindingBaseline(scanContext context.Context, projectRoot string, hookFlags hookFlagValues, scan hookBaseScan, current []finding.Finding) (hookFindingBaseline, error) {
	// An explicit baseline takes precedence over any git-derived hook base.
	if hookFlags.baselinePath != "" {
		return hookFindingBaselineFromFile(projectRoot, hookFlags.baselinePath)
	}
	if hookFlags.allPathsExcluded && hookFlags.diffMode != "" && hookFlags.diffMode != "-" {
		return hookFindingBaselineFromFindings(nil)
	}
	baseRevision, hasBaseRevision, err := hookBaseTreeish(scanContext, projectRoot, hookFlags.diffMode)
	// Only --diff unstaged fails here, when git cannot write the index tree; the hook then emits a fatal baseline diagnostic and exits 2.
	if err != nil {
		return hookFindingBaseline{}, err
	}
	// An empty diff mode or a stdin patch supplies no git base, so baseline classification stays disabled.
	if !hasBaseRevision {
		return hookFindingBaseline{}, nil
	}
	baseProjectRoot, cleanupBaseProject, err := exportGitTree(scanContext, projectRoot, baseRevision, hookFlags.paths)
	// An unavailable base tree cannot provide reliable prior findings.
	if err != nil {
		return hookFindingBaseline{}, err
	}
	defer cleanupBaseProject()
	includeBasePackageFiles(baseProjectRoot, &hookFlags, current)
	baseAnalysisReport, err := analysis.Analyze(analysis.Options{
		Root:                baseProjectRoot,
		Paths:               hookFlags.paths,
		PathAliases:         scan.baseAliases,
		Format:              "json",
		FailOn:              finding.FailThresholdNone,
		Registry:            scan.registry,
		IgnorePaths:         scan.ignoredPathPatterns,
		SensitiveExclusions: scan.sensitiveExclusions,
		DeepScanBudget:      scan.deepScanBudget,
		IncludeIgnored:      hookFlags.includeIgnored,
		ScopeFilesActive:    hookFlags.scopeFilesActive,
		ScopeFiles:          hookFlags.scopeFiles,
	})
	if err != nil {
		return hookFindingBaseline{}, err
	}
	// Only a usable base scan can tell a hook which findings the developer already had.
	for _, diagnostic := range baseAnalysisReport.Diagnostics {
		// A new file is absent in the base by design, so there is no older finding to review for it.
		if diagnostic.Stage == "discovery" && slices.Contains(baseAnalysisReport.Paths.Missing, diagnostic.File) {
			continue
		}
		// A syntax error or bounded-deep-scan degradation prevents reliable prior findings or size measurements.
		if diagnostic.InvalidatesRun == nil || *diagnostic.InvalidatesRun || (hookFlags.sizeCrossings && diagnostic.DiagnosticType == "bounded-deep-scan") {
			return hookFindingBaseline{}, fmt.Errorf("cannot build a baseline from %s: %s: %s", baseRevision, diagnostic.File, diagnostic.Message)
		}
	}
	prior, err := hookFindingBaselineFromFindings(baseAnalysisReport.Findings)
	if hookFlags.sizeCrossings {
		prior.sizes = uniqueFunctionSizes(baseAnalysisReport.Findings)
	}
	return prior, err
}

// canCompareSizes reports whether hookFlags asks for size crossings and current has no fatal input error.
// Such an error already fails the run, and a size comparison could only replace it with a less useful message.
func canCompareSizes(hookFlags hookFlagValues, current analysis.Report) bool {
	return hookFlags.sizeCrossings && current.Summary.ExitCode != 2
}

// hasBoundedDeepScan reports whether diagnostics contain a bounded-deep-scan skip that invalidates size comparisons.
func hasBoundedDeepScan(diagnostics []analysis.Diagnostic) bool {
	for _, diagnostic := range diagnostics {
		if diagnostic.DiagnosticType == "bounded-deep-scan" {
			return true
		}
	}
	return false
}

// includeBasePackageFiles lets the hook compare a package finding in current even when the file that reports it is new.
// It adds one sibling from the exported root to the base scan's flags so discovery can load the package. Returns no value.
func includeBasePackageFiles(root string, flags *hookFlagValues, current []finding.Finding) {
	for _, packageFinding := range current {
		if len(packageFinding.PackageFiles) < 2 || !filepath.IsLocal(packageFinding.File) {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, packageFinding.File)); !os.IsNotExist(err) {
			continue
		}
		for _, path := range packageFinding.PackageFiles {
			if path == packageFinding.File || !filepath.IsLocal(path) {
				continue
			}
			if info, err := os.Stat(filepath.Join(root, path)); err == nil && info.Mode().IsRegular() {
				flags.scopeFiles = append(flags.scopeFiles, path)
				// An empty path list already covers the whole export. Adding a path would narrow discovery to that file.
				if len(flags.paths) > 0 {
					flags.paths = append(flags.paths, path)
				}
				break
			}
		}
	}
}

// pathsRelativeToProject keeps the hook operands usable in both root and its exported Git base.
//
// skipped lists live exclusions. An ignored symlink and its target must stay out of the comparison.
// It returns the surviving paths and their link names by output index. Two inputs can resolve to the same path.
// Paths outside root stay absolute so discovery can report the original input.
func pathsRelativeToProject(root string, paths []string, skipped []analysis.SkippedPath) ([]string, map[int]string) {
	excluded := make(map[string]bool)
	// Carry the scan’s explicit config exclusions into the Git comparison.
	for _, entry := range skipped {
		// Git and default ignores follow their own rules during discovery.
		if entry.Source == source.OriginConfig {
			excluded[entry.Path] = true
		}
	}
	var relative []string
	aliases := make(map[int]string)
	// Translate each requested path for use in the exported revision.
	for _, path := range paths {
		// An ignored alias must stay excluded even when the file it points to would be eligible.
		typed := checkIgnoreRel(root, path)
		if excluded[typed] {
			continue
		}
		path = source.ResolveTarget(root, path)
		// A file inside the project has a matching name in the exported tree. External paths keep their absolute name.
		if filepath.IsAbs(path) && isSameOrDescendant(path, root) {
			// Use the relative name when both trees can address the same file.
			if inside, err := filepath.Rel(root, path); err == nil {
				path = inside
			}
		}
		// An allowed alias can also point at a file the project explicitly excludes.
		physical := filepath.ToSlash(filepath.Clean(path))
		if excluded[physical] {
			continue
		}
		if typed != physical && filepath.IsLocal(typed) {
			aliases[len(relative)] = typed
		}
		relative = append(relative, path)
	}
	return relative, aliases
}

// hookFindingBaselineFromFile loads baselinePath for the agent hook and resolves a relative path against projectRoot.
//
// Returns an enabled comparison with a project-relative report path when available. An external file leaves that optional path empty.
// Returns a zero baseline and an error for a missing, unreadable, malformed, or incompatible file.
func hookFindingBaselineFromFile(projectRoot, baselinePath string) (hookFindingBaseline, error) {
	resolvedBaselinePath := baselinePath
	// Relative paths are resolved from the project the user asked hook to scan.
	if !filepath.IsAbs(resolvedBaselinePath) {
		resolvedBaselinePath = filepath.Join(projectRoot, resolvedBaselinePath)
	}
	resolvedBaselinePath = filepath.Clean(resolvedBaselinePath)
	baselineFile, err := baseline.Load(resolvedBaselinePath)
	// Invalid or missing baseline files retain hook's fatal diagnostic behavior.
	if err != nil {
		return hookFindingBaseline{}, err
	}
	displayPath := ""
	// Only publish a project-relative name. A baseline stored outside the repo can still be used.
	if relative, err := filepath.Rel(projectRoot, resolvedBaselinePath); err == nil &&
		isSameOrDescendant(resolvedBaselinePath, projectRoot) {
		displayPath = filepath.ToSlash(relative)
	}
	return hookFindingBaseline{enabled: true, file: baselineFile, path: displayPath}, nil
}

// hookFindingBaselineFromFindings converts a git-base scan to baseline entries.
//
// FromFindings supplies deterministic ordering and the ratified line-free identity.
//
// priorFindings are the findings from scanning the git base tree, which baseline.FromFindings converts to entries.
//
// It returns an enabled baseline with an empty path, since a git-derived base has no file the user can open.
// The error is returned, with a zero baseline, when baseline.FromFindings fails, as when a prior finding cannot be identified.
func hookFindingBaselineFromFindings(priorFindings []finding.Finding) (hookFindingBaseline, error) {
	file, err := baseline.FromFindings(priorFindings)
	// A prior finding that cannot be identified means no base can be trusted.
	if err != nil {
		return hookFindingBaseline{}, err
	}
	return hookFindingBaseline{enabled: true, file: file}, nil
}

// hookBaseTreeish selects the prior git tree used for user-facing new-only results.
//
// Working-tree and staged modes use HEAD, unstaged uses the index tree, and any other mode is taken as an explicit ref.
// While a merge conflict remains, Git cannot write the index as a tree, so unstaged lists the staged files instead (see conflictedIndex).
// Empty or stdin modes intentionally have no base.
//
// diffMode is the hook's diff mode; scanContext and projectRoot go to gitWriteTree, which writes the index tree for unstaged mode.
//
// It returns the treeish and true when a base applies, and an empty string with false for an empty or stdin mode.
// The error is returned, with an empty string and false, when git fails to write the index tree for unstaged mode.
func hookBaseTreeish(scanContext context.Context, projectRoot, diffMode string) (string, bool, error) {
	switch diffMode {
	case "", "-":
		return "", false, nil
	case "working-tree", "staged":
		return "HEAD", true, nil
	case "unstaged":
		if hasMergeConflict(scanContext, projectRoot) {
			return conflictedIndex, true, nil
		}
		indexTree, err := gitWriteTree(scanContext, projectRoot)
		// If git cannot write the index tree, --diff unstaged gets a fatal baseline diagnostic and exit 2.
		if err != nil {
			return "", false, err
		}
		return indexTree, true, nil
	default:
		return diffMode, true, nil
	}
}
