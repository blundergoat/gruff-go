// Package cli implements the gruff-go command-line interface.
//
// The baseline command writes a baseline JSON file from a full scan with no baseline or diff filtering.
// The same helper backs analyse --generate-baseline, so both entry points run the same scan and write path.
// With --migrate-baseline it instead carries a 0.5 baseline's reviewed findings into a new file and leaves the original untouched.
package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/blundergoat/gruff-go/internal/analysis"
	"github.com/blundergoat/gruff-go/internal/baseline"
	cfgpkg "github.com/blundergoat/gruff-go/internal/config"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/report"
	"github.com/blundergoat/gruff-go/internal/rule"
	"github.com/blundergoat/gruff-go/internal/source"
)

// runBaseline handles gruff-go baseline: it parses flags, loads config, and writes --out from a scan without baseline or diff filtering.
//
// With --migrate-baseline, or its superseded spelling --migrate, it carries a 0.5 baseline's reviewed findings into --out instead.
//
// args holds the baseline flags and the paths to scan; stdout gets the success summary, and stderr gets usage text, warnings and errors.
// It returns the command's exit code: 2 when parsing fails, --out is missing, or the config or deep-scan budget cannot be resolved.
// Otherwise the writer gates unsaved findings and returns 2 on a scan or write failure.
func runBaseline(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("baseline", flag.ContinueOnError)
	flags.SetOutput(stderr)
	outPath := flags.String("out", "", "baseline output path")
	migrateBaselinePath := flags.String("migrate-baseline", "", "0.5 baseline to migrate; its reviewed findings are re-identified from the current scan and written to --out, and the original is left untouched")
	migratePath := flags.String("migrate", "", "superseded spelling of --migrate-baseline; identical behaviour")
	configPath := flags.String("config", "", "gruff config file (.gruff-go.yaml)")
	force := flags.Bool("force", false, "allow replacing another baseline or dropping unchecked reviews")
	noConfig := flags.Bool("no-config", false, "skip auto-loading default gruff config")
	includeIgnored := flags.Bool("include-ignored", false, "include gitignored and default-ignored files; paths.ignore still applies")
	deepScanBudgetRaw := flags.String("deep-scan-budget", "", "override both deep-scan bounds as LINES:BYTES, or disable with off")
	// A mistyped flag, such as --output for --out, lands here and gruff-go baseline exits 2.
	if err := parseCommandArguments(flags, args); err != nil {
		return 2
	}
	warnSupersededSpellings(flags, stderr)
	// Running gruff-go baseline without --out lands here; there is no default path, so nothing is scanned or written.
	if *outPath == "" {
		fmt.Fprintln(stderr, "baseline requires --out")
		return 2
	}
	registry, ignorePaths, cfg, err := configuredRegistry(*configPath, *noConfig, flags.Args(), stderr)
	// With config loading on, a mistyped --config path or a config file gruff-go rejects lands here, and the command exits 2 before scanning.
	if err != nil {
		fmt.Fprintf(stderr, "config: %v\n", err)
		return 2
	}
	deepScanBudget, err := resolveDeepScanBudget(*deepScanBudgetRaw, cfg)
	// A non-empty --deep-scan-budget value that is neither LINES:BYTES nor off lands here, and the command exits 2 before scanning.
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	failOn, ok := resolveFailOn(string(finding.DefaultFailThresholdFor("analyse")), false, cfg, "analyse", stderr)
	if !ok {
		return 2
	}
	// When both spellings carry a non-empty value, --migrate-baseline wins over --migrate.
	return writeBaselineFromScan(baselineScanOptions{
		configPath: *configPath, noConfig: *noConfig,
		gate:                analysis.ExitGate{FailOn: failOn},
		paths:               flags.Args(),
		outPath:             *outPath,
		migratePath:         firstNonEmpty(*migrateBaselinePath, *migratePath),
		force:               *force,
		registry:            registry,
		ignorePaths:         ignorePaths,
		includeIgnored:      *includeIgnored,
		sensitiveExclusions: sensitiveExclusionsFor(cfg),
		deepScanBudget:      deepScanBudget,
	}, stdout, stderr)
}

// baselineScanOptions groups the inputs shared by the baseline command and the analyse-side baseline generator.
//
// Both entry points hand writeBaselineFromScan this one struct, so a baseline from either one is built by the same scan and write path.
// For gruff-go baseline, paths and outPath come from the command line and the rest from flags and the loaded config.
type baselineScanOptions struct {
	gate       analysis.ExitGate
	format     string
	restricted bool
	configPath string
	noConfig   bool
	paths      []string
	outPath    string
	// migratePath names a 0.5 baseline whose reviewed findings are carried into
	// the new file at outPath; empty means generate from the scan alone.
	migratePath string
	// force permits dropping unchecked reviews and replacing a protected destination.
	force               bool
	registry            rule.Registry
	ignorePaths         []string
	includeIgnored      bool
	sensitiveExclusions []analysis.SensitiveExclusion
	deepScanBudget      analysis.DeepScanBudget
}

// writeBaselineFromScan runs the selected rules and only replaces the destination after a complete scan.
// opts supplies the scan and gates. stdout receives the receipt and stderr receives failures.
// It returns the unsaved findings' gate result, or 2 on an incomplete scan or failed write.
func writeBaselineFromScan(opts baselineScanOptions, stdout, stderr io.Writer) int {
	scan, ok := analyseFromTargets(analysis.Options{
		Paths: opts.paths, Format: opts.format, FailOn: opts.gate.FailOn, MinConfidence: opts.gate.MinConfidence,
		Registry: opts.registry, IgnorePaths: opts.ignorePaths, SensitiveExclusions: opts.sensitiveExclusions,
		DeepScanBudget: opts.deepScanBudget, IncludeIgnored: opts.includeIgnored,
	}, opts.configPath, opts.noConfig, stderr)
	if !ok {
		return 2
	}
	if scan.Summary.ExitCode == 2 {
		if err := report.WriteText(stderr, scan); err != nil {
			fmt.Fprintln(stderr, err)
		}
		return 2
	}
	root := scan.Run.WorkingDirectory
	if opts.outPath == "" {
		opts.outPath = filepath.Join(root, baseline.DefaultFilename)
	}
	if err := baseline.RequireSeparateDestination(opts.outPath); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := baseline.RequireOverwritableDefaultPath(opts.outPath, opts.force); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	write := func(path string, file baseline.File) error {
		if err := opts.checkReplacement(scan, file); err != nil {
			return err
		}
		return baseline.Write(path, file)
	}
	if opts.migratePath != "" {
		result, err := baseline.Migrate(opts.migratePath, opts.outPath, scan.Findings, time.Now().UTC(), write)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		fmt.Fprintf(stdout, "baseline: migrated %d reviewed findings from %s into %d entries at %s; %d sensitive findings counted, not baselined; original preserved\n",
			result.Accepted, opts.migratePath, result.Occurrences, opts.outPath, result.Sensitive)
		return 0
	}
	file, err := baseline.FromFindings(scan.Findings)
	if err == nil {
		err = write(opts.outPath, file)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return opts.writeReceipt(scan, file, stdout, stderr)
}

// checkReplacement refuses to lose reviews that scan did not check.
// file is the proposed replacement. An error preserves the existing destination.
func (opts baselineScanOptions) checkReplacement(scan analysis.Report, file baseline.File) error {
	previous, err := baseline.PriorReviews(opts.outPath, opts.force)
	if err != nil {
		return err
	}
	lost := baseline.Decreases(previous, file)
	if len(lost) == 0 {
		return nil
	}
	root := scan.Run.WorkingDirectory
	override := opts.noConfig || opts.configPath != ""
	normal := opts.registry
	var stillReported map[string]int
	if override || opts.restricted {
		var ignored []string
		var cfg cfgpkg.Config
		normal, ignored, cfg, err = configuredRegistry("", false, opts.paths, io.Discard)
		if err != nil {
			return err
		}
		if override {
			var comparison []analysis.Diagnostic
			stillReported, comparison, err = opts.normalReviews(root, normal, ignored, cfg)
			if err != nil {
				return err
			}
			scan.Diagnostics = append(scan.Diagnostics, comparison...)
		}
	}
	count := opts.uncheckedCount(scan, lost, file, enabledRules(normal), stillReported)
	if count > 0 {
		return fmt.Errorf("refusing to drop %d unchecked reviews from %s; rerun the full scan or use --force", count, opts.outPath)
	}
	return nil
}

// uncheckedCount counts lost reviews that scan did not check against the settings used for file.
// projectEnabledRules includes project configuration. stillReported counts occurrences under ordinary thresholds when settings were overridden.
func (opts baselineScanOptions) uncheckedCount(scan analysis.Report, lost []baseline.Occurrence, file baseline.File, projectEnabledRules map[string]bool, stillReported map[string]int) int {
	override := stillReported != nil
	root := scan.Run.WorkingDirectory
	enabled := enabledRules(opts.registry)
	scanned := map[string]bool{}
	for _, path := range scan.Paths.Scanned {
		scanned[path] = true
	}
	bounded := map[string]bool{}
	for _, d := range scan.Diagnostics {
		if d.DiagnosticType == parser.BoundedDeepScanDiagnosticType {
			bounded[d.File] = true
		}
	}
	current := map[string]int{}
	for _, row := range file.Occurrences {
		current[row.Identity] = row.Count
	}
	unchecked := 0
	for _, row := range lost {
		if row.Path == "" || row.RuleID == "" || !filepath.IsLocal(row.Path) {
			unchecked += row.Count
			continue
		}
		if baseline.AncestorCopy(root, opts.outPath, row.Path) {
			unchecked += row.Count
			continue
		}
		if _, err := os.Stat(filepath.Join(root, row.Path)); os.IsNotExist(err) {
			continue
		}
		if !override && !projectEnabledRules[row.RuleID] && !enabled[row.RuleID] {
			continue
		}
		if !scanned[row.Path] && !override && opts.ignoredReview(root, row.Path, scan.Paths.IgnoredPaths) {
			continue
		}
		if !enabled[row.RuleID] || !scanned[row.Path] || bounded[row.Path] {
			unchecked += row.Count
			continue
		}
		// Protect only the part of this decrease that the ordinary scan still reports and the replacement omits.
		unchecked += min(row.Count, max(0, stillReported[row.Identity]-current[row.Identity]))
	}
	return unchecked
}

// ignoredReview reports whether project settings retired path under root.
// ignored includes directory exclusions that stopped discovery before it saw the file.
func (opts baselineScanOptions) ignoredReview(root, path string, ignored []string) bool {
	for _, dir := range ignored {
		if path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/") {
			return true
		}
	}
	return source.ContextIgnore(root, path, source.Options{IgnorePatterns: opts.ignorePaths, IncludeIgnored: opts.includeIgnored}).Ignored
}

// enabledRules returns the active rule IDs from registry after project and CLI selection.
func enabledRules(registry rule.Registry) map[string]bool {
	active := map[string]bool{}
	for _, def := range registry.Definitions() {
		active[def.ID] = def.DefaultEnabled
	}
	return active
}

// normalReviews compares only a potentially destructive config override with the project's usual settings.
// root and the same targets keep identities stable. registry, ignored and cfg come from ordinary discovery.
// It returns occurrence counts and diagnostics identifying files the ordinary scan could not check in full, or an error if that scan fails.
func (opts baselineScanOptions) normalReviews(root string, registry rule.Registry, ignored []string, cfg cfgpkg.Config) (map[string]int, []analysis.Diagnostic, error) {
	budget, err := resolveDeepScanBudget("", cfg)
	if err != nil {
		return nil, nil, err
	}
	scan, err := analysis.Analyze(analysis.Options{Root: root, Paths: targetsForRoot(root, opts.paths), Registry: registry, IgnorePaths: ignored,
		IncludeIgnored: opts.includeIgnored, SensitiveExclusions: sensitiveExclusionsFor(cfg), DeepScanBudget: budget})
	if err != nil {
		return nil, nil, err
	}
	if scan.Summary.ExitCode == 2 {
		return nil, nil, fmt.Errorf("cannot verify reviews with the project's settings")
	}
	normal, err := baseline.FromFindings(scan.Findings)
	if err != nil {
		return nil, nil, err
	}
	counts := map[string]int{}
	for _, row := range normal.Occurrences {
		counts[row.Identity] = row.Count
	}
	return counts, scan.Diagnostics, nil
}

// shellSafePath matches a filename the shell parses as one literal argument without quotes.
var shellSafePath = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// writeReceipt gates the findings scan could not save to file and leaves structured output intact.
// It writes the receipt to stdout and output errors to stderr, returning the gate or failure code.
func (opts baselineScanOptions) writeReceipt(scan analysis.Report, file baseline.File, stdout, stderr io.Writer) int {
	var remaining []finding.Finding
	for _, item := range scan.Findings {
		if !item.HasBaselineIdentity() {
			item.BaselineStatus = "notEligible"
			remaining = append(remaining, item)
		}
	}
	status := analysis.ResolveGatedExitCode(scan.Diagnostics, remaining, opts.gate)
	accepted := len(scan.Findings) - len(remaining)
	sensitive := file.Sensitive.Counts.Total
	path := rootRelativePath(scan.Run.WorkingDirectory, opts.outPath)
	if opts.format != "" && opts.format != "text" {
		scan.Summary.ExitCode = status
		scan.Baseline = analysis.BaselineSummary{Generated: true, Source: "generated", Entries: accepted, Path: path}
		if err := writeAnalysisReport(stdout, opts.format, scan, report.HTMLOptions{}); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return status
	}
	defaultPath := filepath.Join(scan.Run.WorkingDirectory, baseline.DefaultFilename)
	dest := opts.outPath
	absolute, _ := filepath.Abs(dest)
	if absolute == defaultPath {
		dest = baseline.DefaultFilename
	}
	fmt.Fprintf(stdout, "Baseline saved to %s (%d accepted, %d sensitive, %d with #).\n", dest, accepted, sensitive, len(remaining)-sensitive)
	if absolute != defaultPath {
		argument := dest
		if !shellSafePath.MatchString(dest) {
			argument = "'" + strings.ReplaceAll(dest, "'", "'\\''") + "'"
		}
		fmt.Fprintf(stdout, "Load this file with --baseline %s.\n", argument)
	}
	for _, item := range remaining {
		fmt.Fprintf(stdout, "- [%s] %s %s\n", item.Severity, item.File, item.RuleID)
	}
	return status
}
