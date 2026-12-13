// CLI support helpers turn what the user typed into analysis inputs, so cli.go stays focused on command dispatch.
//
// They cover four areas.
//   - The project root and config directory, picked from the scan targets.
//   - The rule registry, configured from the project's config file.
//   - Output-format and flag checks, so a typo fails before any config load or scan.
//   - The rule and pillar display filters, checked against the known rule IDs and pillars.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/blundergoat/gruff-go/internal/analysis"
	cfgpkg "github.com/blundergoat/gruff-go/internal/config"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/pathfilter"
	"github.com/blundergoat/gruff-go/internal/rule"
	"github.com/blundergoat/gruff-go/internal/source"
)

// errTargetsSpanProjects reports scan targets that belong to different projects, which leaves no single root for their paths and policy.
var errTargetsSpanProjects = errors.New("scan targets do not share a project root")

// errTargetsSpanFilesystems reports scan targets on different filesystem roots, such as two Windows drives, which no directory contains.
var errTargetsSpanFilesystems = errors.New("scan targets do not share a filesystem root")

// projectRootFromTargets finds the directory that owns the scan paths the user passed, so report paths and policy resolve together.
//
// Explicit targets in a marked project use its root across launches. Unmarked targets inside the launch directory keep that directory.
// Returns the chosen directory, or an error when the targets cannot share a root; that error is errTargetsSpanProjects or errTargetsSpanFilesystems.
func projectRootFromTargets(paths []string) (string, error) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	workingDirectory = source.ResolveLinks(workingDirectory)
	// Omitting the operand scans the same directory as naming "." explicitly.
	if len(paths) == 0 {
		paths = []string{"."}
	}
	common, err := commonTargetDirectory(workingDirectory, paths)
	if err != nil {
		return "", err
	}
	inside := isSameOrDescendant(common, workingDirectory)
	if len(paths) > 1 && (!inside || nearestProjectMarkerRoot(workingDirectory) == "") {
		// Targets outside a marked launch project must belong to one project to share its paths and configuration.
		if !inside && common == filepath.Dir(common) {
			return "", errTargetsSpanProjects
		}
		markerRoot, shared := externalTargetsShareProject(workingDirectory, paths)
		if !shared {
			return "", errTargetsSpanProjects
		}
		if markerRoot != "" {
			return markerRoot, nil
		}
	} else if markerRoot := nearestProjectMarkerRoot(common); markerRoot != "" {
		return markerRoot, nil
	}
	if inside {
		return workingDirectory, nil
	}
	return common, nil
}

// projectRootForScan keeps an explicitly excluded operand under its launch project's paths.ignore policy.
//
// paths are the requested targets. A relative configPath starts in the launch directory and noConfig skips the policy lookup.
// The project an excluded operand resolves into never decides the root, so a launch-project file named beside an ignored link into another project is still scanned.
// Returns the target project when it can honour the launch exclusions, or an error if the root or policy cannot be read.
func projectRootForScan(paths []string, configPath string, noConfig bool) (string, error) {
	projectRoot, rootErr := projectRootFromTargets(paths)
	spansRoots := errors.Is(rootErr, errTargetsSpanProjects) || errors.Is(rootErr, errTargetsSpanFilesystems)
	// A scan without targets or with --no-config can use its ordinary root. Only targets spread over several projects or drives may still be scanned below.
	if noConfig || len(paths) == 0 || (rootErr != nil && !spansRoots) {
		return projectRoot, rootErr
	}
	cwd, err := os.Getwd()
	// A removed working directory leaves no place to resolve the ignore policy or an explicit relative config.
	if err != nil {
		return "", err
	}
	cwd = source.ResolveLinks(cwd)
	launchRoot := nearestProjectMarkerRoot(cwd)
	// An explicit --config can supply exclusions even when the launch directory has no project marker.
	if launchRoot == "" && configPath != "" {
		launchRoot = cwd
	}
	// There is no second project policy to compare when both roots coincide or the launch directory has no marker.
	if launchRoot == "" || launchRoot == projectRoot {
		return projectRoot, rootErr
	}
	launchRelative, insideLaunch := launchRelativeOperands(launchRoot, paths)
	// External targets use the policy from their own project.
	if !insideLaunch {
		return projectRoot, rootErr
	}
	patterns, found, err := launchIgnorePatterns(launchRoot, cwd, configPath)
	// A launch config that cannot be located or read stops the scan before it can treat an excluded path as eligible.
	if err != nil {
		// Targets that already span projects keep that error, because an unreadable policy cannot show that an exclusion would rescue them.
		if rootErr != nil {
			return "", rootErr
		}
		return "", err
	}
	// A missing config leaves the target root in charge.
	if !found {
		return projectRoot, rootErr
	}
	eligible := operandsOutsideExclusions(launchRoot, paths, launchRelative, patterns)
	// With no operand excluded, the targets keep their own root, or their failure to share one.
	if len(eligible) == len(paths) {
		return projectRoot, rootErr
	}
	// A mixed file list in one module needs its local exclusions too. Keep that root only if
	// translating the launch patterns preserves exactly which operands they exclude.
	if len(eligible) > 0 && rootErr == nil && isSameOrDescendant(projectRoot, launchRoot) {
		inherited := inheritedIgnorePatterns(launchRoot, projectRoot, paths, patterns)
		relative, _ := launchRelativeOperands(projectRoot, paths)
		if slices.Equal(eligible, operandsOutsideExclusions(projectRoot, paths, relative, inherited)) {
			return projectRoot, nil
		}
	}
	// Otherwise keep the exclusion anchored to the launch project, including links into another project.
	return rootBesideExclusions(eligible, launchRoot, rootErr)
}

// rootBesideExclusions decides the scan root once the launch project's exclusions have set some operands aside.
//
// eligible are the operands the exclusions left, launchRoot is the project that set them, and rootErr is the error the full target list gave, or nil.
// Returns launchRoot when every remaining operand sits inside it. Otherwise the targets still span projects, and it returns rootErr, or errTargetsSpanProjects when the full list had shared a root.
func rootBesideExclusions(eligible []string, launchRoot string, rootErr error) (string, error) {
	// With every operand excluded, the scan only reports the skips, from the project that set them.
	if len(eligible) == 0 {
		return launchRoot, nil
	}
	remainingRoot, err := projectRootFromTargets(eligible)
	if err == nil && isSameOrDescendant(remainingRoot, launchRoot) {
		return launchRoot, nil
	}
	// A remaining operand in another project cannot join a scan pinned to the launch project: that root would report it by absolute path under the wrong policy.
	switch {
	case rootErr != nil:
		return "", rootErr
	case err != nil:
		return "", err
	}
	return "", errTargetsSpanProjects
}

// launchRelativeOperands expresses each scan target relative to the project the command was launched from.
//
// launchRoot is that project's root and paths the operands as typed, before any link in them is followed.
// It returns one entry per operand, empty for a target outside the launch project, and whether any target lies inside it.
func launchRelativeOperands(launchRoot string, paths []string) ([]string, bool) {
	relative := make([]string, len(paths))
	inside := false
	// Check the paths the caller typed before following links into a different project.
	for index, input := range targetsForRoot(launchRoot, paths) {
		rel := checkIgnoreRel(launchRoot, input)
		// Only targets inside the launch project can match its path exclusions.
		if filepath.IsLocal(rel) {
			relative[index] = rel
			inside = true
		}
	}
	return relative, inside
}

// nestedIgnorePatterns carries launch exclusions into a nested module's own policy.
// root is the config root. An explicit absolute configPath requires resolving targets separately.
// Returns launch patterns relative to the module followed by local exclusions, or a config or root error.
func nestedIgnorePatterns(root, configPath string, targets, local []string) ([]string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	cwd = source.ResolveLinks(cwd)
	launch := nearestProjectMarkerRoot(cwd)
	if configPath != "" {
		root, err = projectRootForScan(targets, configPath, false)
		if err != nil {
			return nil, err
		}
		if launch == "" {
			launch = cwd
		}
	}
	if launch == "" || root == launch || !isSameOrDescendant(root, launch) {
		return local, nil
	}
	patterns := local
	if configPath == "" {
		patterns, _, err = launchIgnorePatterns(launch, cwd, "")
	} else {
		// Naming the discovered launch config selects its rules, but its globs still belong to the launch root.
		var discovered string
		discovered, _, err = cfgpkg.ResolvePath(launch, "")
		if err == nil && discovered != "" && source.ResolveLinks(discovered) == source.ResolveLinks(configPath) {
			local, _, err = launchIgnorePatterns(root, cwd, "")
		}
	}
	if err != nil {
		return nil, err
	}
	return append(inheritedIgnorePatterns(launch, root, targets, patterns), local...), nil
}

// inheritedIgnorePatterns translates launch exclusions to the nested root for physical and linked targets.
// Returns the patterns that can match inside the selected module.
func inheritedIgnorePatterns(launch, root string, targets, patterns []string) []string {
	inherited := ignorePatternsBelow(patterns, checkIgnoreRel(launch, root), ".")
	// A walk follows a named link. Carry exclusions under its typed name to the directory the walker visits.
	for _, target := range targetsForRoot(launch, targets) {
		real := source.ResolveTarget(launch, target)
		if real == target {
			continue
		}
		typed := checkIgnoreRel(launch, target)
		destination := checkIgnoreRel(root, real)
		if filepath.IsLocal(typed) && filepath.IsLocal(destination) {
			inherited = append(inherited, ignorePatternsBelow(patterns, typed, destination)...)
		}
	}
	return inherited
}

// ignorePatternsBelow translates launch patterns below prefix to paths below destination in the selected module.
// Returns only patterns with an unmatched suffix, retaining their directory semantics.
func ignorePatternsBelow(patterns []string, prefix, destination string) []string {
	depth := strings.Count(prefix, "/") + 1
	var inherited []string
	for _, pattern := range patterns {
		parts := strings.Split(filepath.ToSlash(filepath.Clean(pattern)), "/")
		if len(parts) <= depth || !pathfilter.Matches(strings.Join(parts[:depth], "/"), prefix) {
			continue
		}
		suffix := filepath.ToSlash(filepath.Join(destination, strings.Join(parts[depth:], "/")))
		if strings.HasSuffix(pattern, "/") {
			suffix += "/"
		}
		inherited = append(inherited, suffix)
	}
	return inherited
}

// launchIgnorePatterns reads the paths.ignore patterns of the project the command was launched from.
//
// launchRoot is that project's root and cwd the launch directory, which a relative configPath starts from; an empty configPath means discovery.
// It returns the patterns and true, false when the launch project has no config, or an error when the config cannot be located or loaded.
func launchIgnorePatterns(launchRoot, cwd, configPath string) ([]string, bool, error) {
	// An explicit relative config keeps the same meaning when the target belongs to a nested project.
	if configPath != "" && !filepath.IsAbs(configPath) {
		configPath = filepath.Join(cwd, configPath)
	}
	configFile, found, err := cfgpkg.ResolvePath(launchRoot, configPath)
	// Without a config file there are no exclusions to apply. An error locating an explicit config goes back to the caller.
	if err != nil || !found {
		return nil, false, err
	}
	defaults := rule.Defaults()
	policy, err := cfgpkg.Load(configFile, defaults.Definitions())
	// A malformed launch config stops the scan before it can treat an excluded path as eligible.
	if err != nil {
		return nil, false, err
	}
	return policy.IgnorePaths, true, nil
}

// operandsOutsideExclusions drops the scan targets that the launch project's paths.ignore patterns exclude.
//
// launchRoot anchors physical paths. paths are the operands as typed, launchRelative their launch-project paths from launchRelativeOperands, and patterns the paths.ignore globs.
// It returns the remaining operands in order; a target outside the launch project is always kept.
func operandsOutsideExclusions(launchRoot string, paths, launchRelative, patterns []string) []string {
	var eligible []string
	for index, rel := range launchRelative {
		// A target outside the launch project cannot match its exclusions.
		if rel == "" {
			eligible = append(eligible, paths[index])
			continue
		}
		// For example, naming an ignored nested module directly still reports it as skipped.
		real := checkIgnoreRel(launchRoot, source.ResolveTarget(launchRoot, rel))
		if !pathfilter.MatchesAny(patterns, rel) && (!filepath.IsLocal(real) || !pathfilter.MatchesAny(patterns, real)) {
			eligible = append(eligible, paths[index])
		}
	}
	return eligible
}

// commonTargetDirectory computes the deepest directory containing every operand in paths resolved relative to workingDirectory.
// It returns that cleaned directory path, or the error errTargetsSpanFilesystems when targets live on different filesystem roots (such as Windows drives C: and D:).
func commonTargetDirectory(workingDirectory string, paths []string) (string, error) {
	common := ""
	for _, path := range paths {
		absolute := path
		// A relative target such as internal/cli resolves from the directory the user ran gruff-go in.
		if !filepath.IsAbs(absolute) {
			absolute = filepath.Join(workingDirectory, absolute)
		}
		absolute = filepath.Clean(source.ResolveLinks(absolute))
		directory := absolute
		// A single file target such as main.go, or a missing path, contributes its parent folder to the common directory.
		if info, statErr := os.Stat(absolute); statErr != nil || !info.IsDir() {
			directory = filepath.Dir(absolute)
		}
		if common == "" {
			common = directory
			continue
		}
		for !isSameOrDescendant(directory, common) {
			parent := filepath.Dir(common)
			// Targets on different filesystem roots (such as Windows drives C: and D:) can never share a single root.
			if parent == common {
				return "", errTargetsSpanFilesystems
			}
			common = parent
		}
	}
	return common, nil
}

// externalTargetsShareProject resolves whether every target in paths shares one enclosing project marker when markers exist.
//
// workingDirectory resolves relative entries before inspecting ancestors for project markers.
// Returns the shared marker root (empty when unmarked) and true when compatible, or empty and false when targets span distinct or mixed roots.
func externalTargetsShareProject(workingDirectory string, paths []string) (string, bool) {
	sharedRoot := ""
	hasUnmarked := false
	for _, target := range paths {
		targetPath := target
		if !filepath.IsAbs(targetPath) {
			targetPath = filepath.Join(workingDirectory, targetPath)
		}
		targetPath = filepath.Clean(source.ResolveLinks(targetPath))
		targetDir := targetPath
		// File targets anchor to their containing directory when searching upward for a project marker.
		if info, err := os.Stat(targetPath); err != nil || !info.IsDir() {
			targetDir = filepath.Dir(targetPath)
		}
		markerRoot := nearestProjectMarkerRoot(targetDir)
		// Reject mixing a marked repository with an external target outside any repository.
		if markerRoot == "" {
			if sharedRoot != "" {
				return "", false
			}
			hasUnmarked = true
			continue
		}
		if hasUnmarked {
			return "", false
		}
		if sharedRoot == "" {
			sharedRoot = markerRoot
			continue
		}
		if sharedRoot != markerRoot {
			return "", false
		}
	}
	return sharedRoot, true
}

// nearestProjectMarkerRoot returns the nearest ancestor of dir (or dir itself) holding a Gruff config, Go module, or Git marker.
// Returns an empty string when walking up to the filesystem root finds none of those markers.
func nearestProjectMarkerRoot(dir string) string {
	for candidate := dir; ; candidate = filepath.Dir(candidate) {
		// A linked worktree has a .git file. A repository directory carries HEAD, even before its first commit.
		for _, marker := range []string{defaultConfigFileName, "go.mod", ".git", ".git/HEAD"} {
			if info, err := os.Stat(filepath.Join(candidate, marker)); err == nil && info.Mode().IsRegular() {
				return candidate
			}
		}
		// Stop once filepath.Dir stops advancing at the filesystem root (/ or volume root).
		if filepath.Dir(candidate) == candidate {
			return ""
		}
	}
}

// targetsForRoot rewrites each relative target as an absolute path from the launch directory when the project root is somewhere else.
//
// The analyzer reads operands against the root, so .. typed from proj/src, meaning proj, would otherwise scan the directory above proj.
//
// projectRoot is the chosen project root and paths are the targets as typed; absolute targets are always kept as they are.
// It returns paths unchanged when projectRoot is the launch directory or that cannot be read. An implicit target still scans the launch directory.
func targetsForRoot(projectRoot string, paths []string) []string {
	workingDirectory, err := os.Getwd()
	if err != nil {
		return paths
	}
	workingDirectory = source.ResolveLinks(workingDirectory)
	// Inside the launch directory the root and the operands already agree, so they are passed on exactly as typed.
	if workingDirectory == projectRoot {
		return paths
	}
	if len(paths) == 0 {
		return []string{workingDirectory}
	}
	resolved := make([]string, len(paths))
	for index, path := range paths {
		resolved[index] = path
		if !filepath.IsAbs(path) {
			resolved[index] = filepath.Join(workingDirectory, path)
		}
	}
	return resolved
}

// baselinePathForRun picks the baseline this run applies: the path --baseline names, or a regular gruff-baseline.json at projectRoot.
//
// The default file applies without being asked for, so committed accepted debt is honoured and the report names it.
// This follows ADR-006 and FAMILY-CONTRACT.md section 13c; --no-baseline declines it.
//
// values holds the parsed analyse flags: once baselinePath, noBaseline or generateBaselinePath is set, no default file is looked up.
//
// It returns the --baseline path passed through rootRelativePath, which keeps an absolute path absolute, or the default file's bare name.
// The result is an empty string when no baseline applies, such as --no-baseline alone or a project without the default file.
func baselinePathForRun(projectRoot string, values analyseFlagValues) string {
	if values.baselinePath != "" || values.noBaseline || values.generateBaselinePath != "" {
		return rootRelativePath(projectRoot, values.baselinePath)
	}
	if info, err := os.Stat(filepath.Join(projectRoot, analysis.DefaultBaselineFileName)); err == nil && info.Mode().IsRegular() {
		return analysis.DefaultBaselineFileName
	}
	return ""
}

// rootRelativePath rewrites a relative path the user typed, such as --baseline, so that joined to projectRoot it names the file they meant.
//
// It returns path unchanged when it is empty or absolute, when projectRoot is the launch directory, or when that directory cannot be read.
// Otherwise the result is path rewritten relative to projectRoot, falling back to path joined onto the launch directory when filepath.Rel fails.
//
// A re-anchored path stays relative, so the report does not publish a host path, and a file outside the project keeps its ../ form.
//
// JSON and summary-json omit baseline path and diagnostic file fields for that ../ form; SARIF and GitHub retain diagnostic paths.
// An absolute input and the filepath.Rel fallback stay absolute and can carry a host path.
func rootRelativePath(projectRoot, path string) string {
	workingDirectory, err := os.Getwd()
	// projectRoot has its links resolved, so a launch directory reached through a link must be resolved the same way to match it.
	workingDirectory = source.ResolveLinks(workingDirectory)
	// Inside the launch directory the root and the typed path already agree, so the path is passed on as typed.
	if path == "" || filepath.IsAbs(path) || err != nil || workingDirectory == projectRoot {
		return path
	}
	relativePath, err := filepath.Rel(projectRoot, filepath.Join(workingDirectory, path))
	// Rel fails only when the two cannot share a base; the absolute path still names the right file.
	if err != nil {
		return filepath.Join(workingDirectory, path)
	}
	return relativePath
}

// analyseFromTargets runs the requested scan under the project root that owns its path policy.
//
// Run from a sibling directory, summary ../proj --format=json then reports paths inside proj, as it would from proj itself.
// A baseline generated that way keys its identities by paths inside the project, not absolute host paths.
//
// options carries the run's settings; Root is set to the chosen project root, and Paths and BaselinePath are rewritten to match it.
// It returns the analysis report and true, or an empty Report and false once the reason has been written to stderr.
// configPath and noConfig select the launch exclusions used when resolving an explicit target.
func analyseFromTargets(options analysis.Options, configPath string, noConfig bool, stderr io.Writer) (analysis.Report, bool) {
	projectRoot, err := projectRootForScan(options.Paths, configPath, noConfig)
	// An unreadable launch directory, or targets with no shared filesystem root, lands here and the run stops with a project root error.
	if err != nil {
		fmt.Fprintf(stderr, "project root: %v\n", err)
		return analysis.Report{}, false
	}
	options.Root = projectRoot
	options.Paths = targetsForRoot(projectRoot, options.Paths)
	options.BaselinePath = rootRelativePath(projectRoot, options.BaselinePath)
	analysisReport, err := analysis.Analyze(options)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return analysis.Report{}, false
	}
	return analysisReport, true
}

// targetOutsideLaunchDirectory returns the first of several targets that sits outside the launch directory.
//
// One target outside it is supported: gruff-go analyse /srv/checkout makes that target the project root.
// The analyse caller refuses a run with several targets when any lies outside the launch directory, and this helper names the first one.
//
// paths are the targets as typed, relative ones read from the launch directory.
//
// It returns that target as typed and true.
// It gives an empty string and false with fewer than two targets, when none is outside, or when the launch directory cannot be read.
func targetOutsideLaunchDirectory(paths []string) (string, bool) {
	workingDirectory, err := os.Getwd()
	// One target may sit outside the launch directory; with no readable launch directory the run goes on and fails where it always did.
	if err != nil || len(paths) < 2 {
		return "", false
	}
	for _, path := range paths {
		absolute := path
		// A relative target is meant relative to where the command was typed.
		if !filepath.IsAbs(absolute) {
			absolute = filepath.Join(workingDirectory, absolute)
		}
		if !isSameOrDescendant(filepath.Clean(absolute), workingDirectory) {
			return path, true
		}
	}
	return "", false
}

// isSameOrDescendant reports whether candidate is ancestor or sits inside it.
//
// Comparison is by whole path segment, so a sibling folder like /work/apidocs is never mistaken for something inside /work/api.
// candidate is the path being tested and ancestor the directory it may sit in; both are compared as given, without cleaning or resolving links.
func isSameOrDescendant(candidate, ancestor string) bool {
	// Identical paths need no segment work, and this is the common case for a single scan target.
	if candidate == ancestor {
		return true
	}
	separator := string(filepath.Separator)
	return strings.HasPrefix(candidate, strings.TrimSuffix(ancestor, separator)+separator)
}

// configDiscoveryRoot names the directory the configuration is read from.
//
// An explicit --config path keeps the meaning the user typed, relative to the launch directory.
// Otherwise the config is the project's own, at the root its targets name, so gruff-go analyse /srv/checkout run from elsewhere finds it.
//
// With no explicit config, targets select the scan root and noConfig skips its launch-policy lookup.
// Returns the launch directory if root discovery fails, or an error if that directory is also unavailable.
func configDiscoveryRoot(configPath string, noConfig bool, targets []string) (string, error) {
	// An explicit --config is interpreted from the directory where the user ran the command.
	if configPath != "" {
		return os.Getwd()
	}
	root, err := projectRootForScan(targets, configPath, noConfig)
	// When target root discovery fails, the launch directory stands in; if it cannot be read either, that error is returned.
	if err != nil {
		return os.Getwd()
	}
	return root, nil
}

// configuredRegistry builds the rule registry that honours the project's config file.
//
// It also returns the loaded Config so callers can consult MinimumSeverity.
// With no config file the returned Config is zero-valued, so a MinimumSeverity lookup yields an empty string, which callers read as no value set.
//
// configPath and noConfig are passed to the config loader as given, and targets decide the discovery root through configDiscoveryRoot.
// stderr receives one notice per rule retired in 0.7.0 that the config still names.
//
// The string slice holds launch exclusions relative to the selected project followed by its own IgnorePaths.
// It fails, returning zero values, when the launch directory cannot be read, the config does not load, or its rule options are rejected.
func configuredRegistry(configPath string, noConfig bool, targets []string, stderr io.Writer) (rule.Registry, []string, cfgpkg.Config, error) {
	defaults := rule.Defaults()
	root, err := configDiscoveryRoot(configPath, noConfig, targets)
	if err != nil {
		return rule.Registry{}, nil, cfgpkg.Config{}, err
	}
	loaded, err := cfgpkg.LoadAuto(root, configPath, noConfig, defaults.Definitions())
	if err != nil {
		return rule.Registry{}, nil, cfgpkg.Config{}, err
	}
	patterns := loaded.Config.IgnorePaths
	if !noConfig && len(targets) > 0 {
		if configPath != "" {
			configPath = filepath.FromSlash(loaded.Path)
		}
		patterns, err = nestedIgnorePatterns(root, configPath, targets, patterns)
		if err != nil {
			return rule.Registry{}, nil, cfgpkg.Config{}, err
		}
	}
	if loaded.Path == "" {
		return defaults, patterns, cfgpkg.Config{}, nil
	}
	cfg := loaded.Config
	registry, err := rule.DefaultsConfigured(cfg.RuleOptions())
	if err != nil {
		return rule.Registry{}, nil, cfgpkg.Config{}, err
	}
	for _, id := range cfg.RetiredRuleIDs() {
		fmt.Fprintf(stderr, "config: %s was retired in 0.7.0 and will not run.\n", id)
	}
	return registry, patterns, cfg, nil
}

// sensitiveExclusionsFor converts the loaded config's validated section 13a entries into the analysis-side scopes.
//
// The config package owns every rule, path, key, and rationale check, so this is a shape change only.
//
// cfg is the loaded config; it returns one entry per SensitiveExclusions item, in order, copying Rule, Path, Symbol and Reason.
// The slice is empty, not nil, when cfg has no sensitive exclusions.
func sensitiveExclusionsFor(cfg cfgpkg.Config) []analysis.SensitiveExclusion {
	exclusions := make([]analysis.SensitiveExclusion, 0, len(cfg.SensitiveExclusions))
	for _, entry := range cfg.SensitiveExclusions {
		exclusions = append(exclusions, analysis.SensitiveExclusion{
			Rule:   entry.Rule,
			Path:   entry.Path,
			Symbol: entry.Symbol,
			Reason: entry.Reason,
		})
	}
	return exclusions
}

// supportedAnalysisFormat reports whether format names a known analyse output.
func supportedAnalysisFormat(format string) bool {
	switch format {
	case "text", "json", "summary-json", "sarif", "github", "html", "markdown", "md":
		return true
	default:
		return false
	}
}

// supportedEditorLink reports whether value names a supported editor-link mode.
func supportedEditorLink(value string) bool {
	switch value {
	case "none", "vscode", "phpstorm":
		return true
	default:
		return false
	}
}

// validateAnalyseEnums rejects a bad --format, --report-editor-link or --changed-scope value, so a typo fails before any config load or scan.
//
// The message on stderr uses the same wording the inline parser used.
// format, editorLink and changedScope carry those flag values; only the first unsupported one is described on stderr.
//
// It reports false after writing that message, or true when every value is supported.
// Supported values are the known output formats, none, vscode or phpstorm for editorLink, and symbol or hunk for changedScope.
func validateAnalyseEnums(format, editorLink, changedScope string, stderr io.Writer) bool {
	if !supportedAnalysisFormat(format) {
		fmt.Fprintf(stderr, "unsupported format %q\n", format)
		return false
	}
	if !supportedEditorLink(editorLink) {
		fmt.Fprintf(stderr, "unsupported --report-editor-link %q (want none, vscode, or phpstorm)\n", editorLink)
		return false
	}
	if changedScope != "symbol" && changedScope != "hunk" {
		fmt.Fprintf(stderr, "unsupported --changed-scope %q (want symbol or hunk)\n", changedScope)
		return false
	}
	return true
}

// parseDisplayFilter validates the rule and pillar filter flags into a DisplayFilter.
//
// includeRules and excludeRules are comma-separated rule IDs, and every one must match the ID of an entry in definitions.
//
// includePillars and excludePillars are comma-separated pillar names; an empty string leaves that part of the filter empty.
// It returns the filled DisplayFilter, or a zero DisplayFilter and an error naming the first unknown rule or invalid pillar.
func parseDisplayFilter(includeRules, excludeRules, includePillars, excludePillars string, definitions []rule.Definition) (analysis.DisplayFilter, error) {
	ruleIDs := map[string]struct{}{}
	for _, definition := range definitions {
		ruleIDs[definition.ID] = struct{}{}
	}
	filter := analysis.DisplayFilter{
		IncludeRules: splitCSV(includeRules),
		ExcludeRules: splitCSV(excludeRules),
	}
	for _, id := range append(append([]string{}, filter.IncludeRules...), filter.ExcludeRules...) {
		if _, ok := ruleIDs[id]; !ok {
			return analysis.DisplayFilter{}, fmt.Errorf("unknown rule %q", id)
		}
	}
	var err error
	filter.IncludePillars, err = parsePillars(includePillars)
	if err != nil {
		return analysis.DisplayFilter{}, err
	}
	filter.ExcludePillars, err = parsePillars(excludePillars)
	if err != nil {
		return analysis.DisplayFilter{}, err
	}
	return filter, nil
}

// parsePillars converts a comma-separated pillar list into validated Pillar values.
//
// input is split by splitCSV, so blank items are dropped; it returns the pillars in order, an empty non-nil slice when input has none.
// It fails with an error naming the first value that is not a valid Pillar, returning nil.
func parsePillars(input string) ([]finding.Pillar, error) {
	values := splitCSV(input)
	pillars := make([]finding.Pillar, 0, len(values))
	for _, value := range values {
		pillar := finding.Pillar(value)
		if !pillar.Valid() {
			return nil, fmt.Errorf("unknown pillar %q", value)
		}
		pillars = append(pillars, pillar)
	}
	return pillars, nil
}

// splitCSV splits a comma-separated input string and trims surrounding whitespace.
// It returns the non-empty trimmed items in order; the result is nil for an empty input and an empty, non-nil slice when every item is blank.
func splitCSV(input string) []string {
	if input == "" {
		return nil
	}
	parts := strings.Split(input, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}
