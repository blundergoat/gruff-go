// Package cli implements the gruff-go command-line interface.
//
// The report command runs analysis once and routes the result through the selected report writer.
// gruff-go report writes an html page by default, or json with --format json, to stdout or to the file --output names.
package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/blundergoat/gruff-go/internal/analysis"
	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/report"
	"github.com/blundergoat/gruff-go/internal/rule"
)

// reportDisplayFlagPointers holds the canonical and superseded display-filter flag pointers for gruff-go report.
type reportDisplayFlagPointers struct {
	showRules      *string
	hideRules      *string
	showPillars    *string
	hidePillars    *string
	includeRules   *string
	excludeRules   *string
	includePillars *string
	excludePillars *string
}

// registerReportDisplayFlags binds canonical --show-*/--hide-* and superseded plural display flags onto flags.
// It returns the bound flag pointer bundle for post-parse resolution via parse.
func registerReportDisplayFlags(flags *flag.FlagSet) reportDisplayFlagPointers {
	return reportDisplayFlagPointers{
		showRules:      flags.String("show-rule", "", "comma-separated rule IDs to display; never changes execution or the score"),
		hideRules:      flags.String("hide-rule", "", "comma-separated rule IDs to hide from display"),
		showPillars:    flags.String("show-pillar", "", "comma-separated pillars to display"),
		hidePillars:    flags.String("hide-pillar", "", "comma-separated pillars to hide from display"),
		includeRules:   flags.String("include-rules", "", "superseded by --show-rule; comma-separated rule IDs to display"),
		excludeRules:   flags.String("exclude-rules", "", "superseded by --hide-rule; comma-separated rule IDs to hide from display"),
		includePillars: flags.String("include-pillars", "", "superseded by --show-pillar; comma-separated pillars to display"),
		excludePillars: flags.String("exclude-pillars", "", "superseded by --hide-pillar; comma-separated pillars to hide from display"),
	}
}

// parse resolves the bound display-filter flags against definitions, preferring canonical spellings over superseded plurals.
// It returns the validated DisplayFilter, or an error when any rule ID or pillar name is unrecognised.
func (p reportDisplayFlagPointers) parse(definitions []rule.Definition) (analysis.DisplayFilter, error) {
	return parseDisplayFilter(
		firstNonEmpty(*p.showRules, *p.includeRules),
		firstNonEmpty(*p.hideRules, *p.excludeRules),
		firstNonEmpty(*p.showPillars, *p.includePillars),
		firstNonEmpty(*p.hidePillars, *p.excludePillars),
		definitions,
	)
}

// runReport handles gruff-go report: it parses report flags, runs analysis once, and writes the selected report format.
//
// args holds the report flags and target paths; with no target paths, the current working directory is scanned.
//
// interactive allows the first-run config prompt through configuredRegistryInteractive.
// stdout receives the report unless --output names a file, and stderr receives diagnostics and any config prompt.
//
// Returns the analysis summary exit code once the report is written, or 2 for any flag, config, analysis or report-writing failure.
func runReport(args []string, stdout, stderr io.Writer, interactive bool) int {
	if helpRequested(args, reportFlagHasSeparateValue) {
		writeCommandHelp("report", commandUsages["report"], stdout, ansiStyler{})
		return 0
	}
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { writeCommandHelp("report", commandUsages["report"], stderr, ansiStyler{}) }
	format := flags.String("format", "html", "report format: html or json")
	output := flags.String("output", "", "write the report to this file (default: stdout)")
	editorLink := flags.String("report-editor-link", "none", "html report file:line link mode: none, vscode, or phpstorm")
	reportInteractive := flags.Bool("report-interactive", false, "enable interactive findings filter UI in html output")
	// The default comes from DefaultFailThresholdFor("report"), which is none: report generates an artifact and is not a CI gate.
	// failOn.report in .gruff-go.yaml overrides that default, and --fail-on wins over both (ADR-010).
	failOnFlag := string(finding.DefaultFailThresholdFor("report"))
	flags.StringVar(&failOnFlag, "min-severity", failOnFlag, minSeverityFlagHelp)
	flags.StringVar(&failOnFlag, "fail-on", failOnFlag, "lowest severity that causes exit 1")
	configPath := flags.String("config", "", "gruff config file (.gruff-go.yaml)")
	noConfig := flags.Bool("no-config", false, "skip auto-loading default gruff config")
	baselinePath := flags.String("baseline", "", "baseline file to apply")
	diffBase := flags.String("diff-base", "", "git base ref for changed-line filtering")
	profile := registerProfile(flags)
	displayFlags := registerReportDisplayFlags(flags)
	includeIgnored := flags.Bool("include-ignored", false, "include gitignored and default-ignored files; paths.ignore still applies")
	deepScanBudgetRaw := flags.String("deep-scan-budget", "", "override both deep-scan bounds as LINES:BYTES, or disable with off")
	if err := parseCommandArguments(flags, args); err != nil {
		return 2
	}
	// Reject the old exit threshold flag so scripts must choose --fail-on explicitly when migrating.
	if refuseMinSeverity(flags, stderr) {
		return 2
	}
	warnSupersededSpellings(flags, stderr)
	if !validateReportEnums(*format, *editorLink, stderr) {
		return 2
	}
	failOnExplicit, ok := checkMinSeverityFlag(flags, failOnFlag, stderr)
	if !ok {
		return 2
	}
	registry, ignorePaths, cfg, err := configuredRegistryInteractive(*configPath, *noConfig, interactive, stderr, flags.Args())
	if err != nil {
		// A typo in --config, or a .gruff-go.yaml with invalid YAML, lands here and report exits 2 before scanning.
		fmt.Fprintf(stderr, "config: %v\n", err)
		return 2
	}
	// The profile controls which rules run and count toward the grade. Display filters apply only after analysis.
	registry, cfg, ok = selectedRegistryFor(analyseFlagValues{profile: *profile}, registry, cfg, stderr)
	if !ok {
		return 2
	}
	failOn, ok := resolveFailOn(failOnFlag, failOnExplicit, cfg, "report", stderr)
	if !ok {
		return 2
	}
	deepScanBudget, err := resolveDeepScanBudget(*deepScanBudgetRaw, cfg)
	// An empty --deep-scan-budget keeps the config or default bounds; a value that is neither LINES:BYTES nor off stops report with exit 2.
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	displayFilter, err := displayFlags.parse(registry.Definitions())
	// A bad --show-rule, --hide-rule, --show-pillar or --hide-pillar (or superseded plural) value stops report here with exit 2, before any scan.
	if err != nil {
		fmt.Fprintf(stderr, "display filter: %v\n", err)
		return 2
	}
	analysisReport, ok := analyseFromTargets(analysis.Options{
		Paths:               flags.Args(),
		Format:              *format,
		FailOn:              failOn,
		Registry:            registry,
		RestrictedRules:     *profile == "security",
		ScorePillars:        scoredProfilePillars(*profile, registry),
		IgnorePaths:         ignorePaths,
		SensitiveExclusions: sensitiveExclusionsFor(cfg),
		DeepScanBudget:      deepScanBudget,
		IncludeIgnored:      *includeIgnored,
		BaselinePath:        *baselinePath,
		DiffBase:            *diffBase,
	}, *configPath, *noConfig, stderr)
	if !ok {
		return 2
	}
	displayFilter.MinimumSeverity, _ = cfg.MinimumSeverity.Severity()
	analysis.ApplyDisplayFilter(&analysisReport, displayFilter)

	htmlOpts := report.HTMLOptions{EditorLink: *editorLink, Interactive: *reportInteractive}
	if err := emitReport(stdout, *output, analysisReport, *format, htmlOpts); err != nil {
		// An --output path in a missing directory, or one the user cannot write, fails here and report exits 2 after the scan.
		fmt.Fprintln(stderr, err)
		return 2
	}
	return analysisReport.Summary.ExitCode
}

// validateReportEnums checks the two closed vocabularies this command accepts, explaining any rejection on stderr.
//
// Rejecting an unsupported format here skips config loading, analysis and output-file creation for a report writeReport would refuse to write.
//
// format must be html or json, and editorLink must pass supportedEditorLink; stderr gets one message naming the first rejected value.
// Reports true when both values are accepted and false after the first rejection, with format checked before editorLink.
func validateReportEnums(format, editorLink string, stderr io.Writer) bool {
	if format != "html" && format != "json" {
		fmt.Fprintf(stderr, "unsupported format %q (want html or json)\n", format)
		return false
	}

	if !supportedEditorLink(editorLink) {
		fmt.Fprintf(stderr, "unsupported --report-editor-link %q (want none, vscode, or phpstorm)\n", editorLink)
		return false
	}

	return true
}

// emitReport opens the requested destination and writes one complete report.
//
// path names the output file, or is empty to write to stdout; analysisReport is serialised as format, with htmlOpts applied to html output.
// Returns an error when the file cannot be created or writeReport fails; a created file is always closed before returning.
func emitReport(stdout io.Writer, path string, analysisReport analysis.Report, format string, htmlOpts report.HTMLOptions) error {
	writer, closer, err := openReportWriter(stdout, path)
	if err != nil {
		return err
	}
	defer closer()
	// If the write fails partway, the --output file keeps whatever was written before the failure and is not removed.
	return writeReport(writer, analysisReport, format, htmlOpts)
}

// openReportWriter selects stdout or a created file as the report writer.
//
// An empty path selects stdout with a no-op closer; any other path is created or truncated with os.Create.
//
// Returns the writer and a never-nil closer func, which closes a created file and drops its close error.
// The error is non-nil only when os.Create fails, and the writer is then nil with a no-op closer.
func openReportWriter(stdout io.Writer, path string) (io.Writer, func(), error) {
	if path == "" {
		return stdout, func() {}, nil
	}
	// #nosec G304 -- CLI intentionally writes to a user-supplied path.
	file, err := os.Create(path)
	if err != nil {
		return nil, func() {}, err
	}
	return file, func() { _ = file.Close() }, nil
}

// writeReport serialises the analysis report in the requested format.
//
// format json writes analysisReport to writer with report.WriteJSON, and format html uses report.WriteHTML with htmlOpts.
// Returns an error when the selected report function fails or format is neither json nor html.
func writeReport(writer io.Writer, analysisReport analysis.Report, format string, htmlOpts report.HTMLOptions) error {
	switch format {
	case "json":
		return report.WriteJSON(writer, analysisReport)
	case "html":
		return report.WriteHTML(writer, analysisReport, htmlOpts)
	// Unreachable from runReport, which validates format first; kept so any other caller gets an error instead of an empty report.
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

// reportFlagHasSeparateValue reports whether flagArgument is a report flag that consumes the next CLI token as its value.
//
// The help pre-scan consults it so a value resembling --help (such as --output --help) stays a flag value instead of printing help.
// Returns false for empty arguments, inline --flag=value forms, boolean flags, or unknown flags.
func reportFlagHasSeparateValue(flagArgument string) bool {
	if strings.Contains(flagArgument, "=") {
		return false
	}
	switch strings.TrimLeft(flagArgument, "-") {
	case "profile", "format", "output", "report-editor-link", "fail-on", "min-severity", "config", "baseline", "diff-base",
		"show-rule", "hide-rule", "show-pillar", "hide-pillar",
		"include-rules", "exclude-rules", "include-pillars", "exclude-pillars", "deep-scan-budget":
		return true
	default:
		return false
	}
}
