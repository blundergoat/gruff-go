// Package cli implements the gruff-go command-line interface.
//
// This file holds the help screens: usage lists commands and global options, and helpForCommand describes one command and its flags.
// usage and commandUsages both read commandCatalogue, so a command's description and flag list are written once.
package cli

import (
	"fmt"
	"io"
	"regexp"
	"strings"
)

// commandEntry is one subcommand as every public surface sees it: the usage screen, the shell completion script, and the per-command flag list.
//
// Within this file, usage lists only entries with a description, and commandUsages keeps only entries with a non-empty usage.
// Nothing here checks the dispatch switch in cli.go, so a command added only there is missing from both help views.
//
// An empty description means the name is an alias and the usage screen does not list it.
// An empty usage leaves the command out of per-command help, whether or not it has flags of its own.
type commandEntry struct {
	name        string
	description string
	usage       string
}

// optionDescription pairs a flag name with its short help text.
type optionDescription struct {
	flag        string
	description string
}

// commandCatalogue is the one list of subcommands gruff-go ships, in the order the usage screen prints them.
//
// Every entry must have a case in the dispatch switch in cli.go, and every case must have an entry here.
// Each usage string supplies the arguments gruff-go help <command> prints after the command name; a flag omitted here is absent from that line.
var commandCatalogue = []commandEntry{
	{name: "analyse", description: "Run the rule registry over the supplied paths and emit a report. A bare --generate-baseline saves gruff-baseline.json at the project root. Use --force to replace another tool's baseline or drop unchecked reviews.", usage: "[--format text|json|summary-json|sarif|github|html|markdown] [--fail-on severity] [--deep-scan-budget lines:bytes|off] [--profile default|security] [--report-editor-link none|vscode|phpstorm] [--report-interactive] [--config path|--no-config] [--baseline path|--no-baseline|--generate-baseline [path]] [--force] [--baseline-show] [--changed-ranges ranges|--since ref|--diff mode] [--changed-scope symbol|hunk] [--diff-base ref] [--show-rule ids] [--hide-rule ids] [--show-pillar names] [--hide-pillar names] [--include-rule ids] [--exclude-rule ids] [--include-pillar names] [--exclude-pillar names] [--min-confidence low|medium|high] [--fail-on-new] [--scan-timeout duration (accepted for cross-port compatibility)] [--history-file path (accepted for cross-port compatibility; not implemented in gruff-go)] [--include-ignored] [path ...]"},
	{name: "analyze", usage: "[--format text|json|summary-json|sarif|github|html|markdown] [--fail-on severity] [--deep-scan-budget lines:bytes|off] [--profile default|security] [--report-editor-link none|vscode|phpstorm] [--report-interactive] [--config path|--no-config] [--baseline path|--no-baseline|--generate-baseline [path]] [--force] [--baseline-show] [--changed-ranges ranges|--since ref|--diff mode] [--changed-scope symbol|hunk] [--diff-base ref] [--show-rule ids] [--hide-rule ids] [--show-pillar names] [--hide-pillar names] [--include-rule ids] [--exclude-rule ids] [--include-pillar names] [--exclude-pillar names] [--min-confidence low|medium|high] [--fail-on-new] [--scan-timeout duration (accepted for cross-port compatibility)] [--history-file path (accepted for cross-port compatibility; not implemented in gruff-go)] [--include-ignored] [path ...]"},
	{name: "baseline", description: "Write a JSON baseline of current findings for use with --baseline.", usage: "--out path [--migrate-baseline path] [--force] [--config path|--no-config] [--deep-scan-budget lines:bytes|off] [--include-ignored] [path ...]"},
	{name: "check-ignore", description: "Report whether paths.ignore / gitignore would exclude given paths, and why.", usage: "[--format text|json] [--config path|--no-config] [--include-ignored] <path> ..."},
	{name: "completion", description: "Dump a shell completion script.", usage: "[bash|zsh|fish]"},
	{name: "dashboard", description: "Serve the local gruff-go dashboard.", usage: "[--host host] [--port port] [--scan-timeout seconds] [--project path] [--paths csv] [--config path|--no-config] [--deep-scan-budget lines:bytes|off] [--baseline path|--no-baseline] [--diff] [--include-ignored] [--fail-on severity] [--report-interactive] [--report-editor-link none|vscode|phpstorm] [--allow-public]"},
	{name: "help", description: "Display help for a command, or the command list if none is given."},
	{name: "hook", description: "Emit the gruff.hook.v2 agent-hook JSON contract for edited regions.", usage: "[--format json] [--capabilities] [--config path|--no-config] [--deep-scan-budget lines:bytes|off] [--changed-ranges ranges] [--diff ref|working-tree|staged|unstaged|-] [--report-size-crossings] [--baseline path] [--fail-on severity] [--min-confidence low|medium|high] [--fail-on-new] [--fail-on-diagnostics] [--include-ignored] [path ...]"},
	{name: "init", description: "Generate a compact .gruff-go.yaml that inherits rule defaults.", usage: "[--force [--reset]]"},
	{name: "list", description: "List the available commands."},
	{name: "list-rules", description: "List gruff rules or explain one rule.", usage: "[rule-id] [--format text|json] [--config path|--no-config]"},
	{name: "migrate-config", description: "Rewrite a 0.5 config for the current schema, writing the result to a different file.", usage: "--config path --output path [--dry-run]"},
	{name: "report", description: "Render a gruff report to stdout or a file.", usage: "[--format html|json] [--output path] [--deep-scan-budget lines:bytes|off] [--profile default|security] [--report-editor-link none|vscode|phpstorm] [--report-interactive] [--config path|--no-config] [--baseline path] [--diff-base ref] [--fail-on severity] [--show-rule ids] [--hide-rule ids] [--show-pillar names] [--hide-pillar names] [--include-ignored] [path ...]"},
	{name: "summary", description: "Print a compact digest of a scan: score, per-pillar counts, top rules and offenders.", usage: "[--format text|json] [--top N] [--baseline path|--no-baseline] [--fail-on severity] [--deep-scan-budget lines:bytes|off] [--config path|--no-config] [--include-ignored] [path ...]"},
}

// flagInUsage finds each long flag that a command's usage string names.
var flagInUsage = regexp.MustCompile(`--[a-z][a-z-]*`)

// flagDescriptions explains the flags in the usage strings above, for the options list under a command's help.
//
// A key that starts with a command name, such as "hook --diff", replaces the shared text for that command only.
// TestCommandCatalogueReachesEverySurface fails when a usage string names a flag that has no text here.
var flagDescriptions = map[string]string{
	"--allow-public":          "Allow binding to an address other machines can reach.",
	"--baseline":              "Apply this baseline file instead of the project's gruff-baseline.json.",
	"--baseline-show":         "List the unchanged and resolved baseline entries. Counts are always reported.",
	"--capabilities":          "Print what this hook supports as JSON, without scanning.",
	"--changed-ranges":        "Report only findings on these lines, such as 3-3,8-10.",
	"--changed-scope":         "How far a changed line reaches: symbol (default) for its whole function, or hunk for the changed lines.",
	"--config":                "Read this config file instead of .gruff-go.yaml.",
	"--deep-scan-budget":      "Skip deep checks on files above LINES:BYTES. Use off to remove both limits.",
	"--diff":                  "Report only changed code: working-tree, staged, unstaged, a Git ref, or - for a patch on stdin.",
	"--diff-base":             "Report only lines changed since this Git ref.",
	"--dry-run":               "Print what would change and write nothing.",
	"--exclude-pillar":        "Do not run these comma-separated pillars.",
	"--exclude-rule":          "Do not run these comma-separated rule IDs.",
	"--fail-on":               "Exit 1 when a finding has at least this severity: advisory, warning, error, or none (default).",
	"--fail-on-diagnostics":   "Exit 1 when the run reports any diagnostic.",
	"--fail-on-new":           "Exit 1 when a finding is not in the applied baseline.",
	"--force":                 "Allow replacing another tool's baseline or dropping unchecked reviews.",
	"--format":                "Output format. The usage line above lists the choices.",
	"--generate-baseline":     "Save current findings as reviewed. Without a path, writes gruff-baseline.json at the project root.",
	"--hide-pillar":           "Hide these comma-separated pillars. The score and exit code stay the same.",
	"--hide-rule":             "Hide these comma-separated rule IDs. The score and exit code stay the same.",
	"--history-file":          "Accepted for cross-port compatibility; not implemented in gruff-go.",
	"--host":                  "Address to serve on (default 127.0.0.1).",
	"--include-ignored":       "Also scan files that Git or the built-in list ignores. paths.ignore still applies.",
	"--include-pillar":        "Run only these comma-separated pillars. This changes the score.",
	"--include-rule":          "Run only these comma-separated rule IDs. This changes the score.",
	"--migrate-baseline":      "Read this 0.5 baseline and carry its reviews over. The original stays unchanged.",
	"--min-confidence":        "Lowest confidence that can cause exit 1: low, medium, or high.",
	"--no-baseline":           "Do not apply any baseline.",
	"--no-config":             "Ignore .gruff-go.yaml and use the built-in defaults.",
	"--out":                   "Write the baseline to this file.",
	"--output":                "Write the report to this file instead of stdout.",
	"--paths":                 "Comma-separated paths the first scan covers.",
	"--port":                  "Port to serve on (default 8765).",
	"--profile":               "default keeps the configured rules. security runs and scores only security and sensitive-data rules.",
	"--project":               "Project root the first scan covers.",
	"--report-editor-link":    "Editor that file links in the HTML report open: none, vscode, or phpstorm.",
	"--report-interactive":    "Add finding filters to the HTML report.",
	"--report-size-crossings": "Also report a function that was already too long and grew into the upper size band since the compared commit.",
	"--reset":                 "With --force, discard local settings and write fresh defaults.",
	"--scan-timeout":          "Accepted for cross-port compatibility; not implemented in gruff-go.",
	"--show-pillar":           "Show only these comma-separated pillars. The score and exit code stay the same.",
	"--show-rule":             "Show only these comma-separated rule IDs. The score and exit code stay the same.",
	"--since":                 "Report only code changed since this Git ref.",
	"--top":                   "How many rules and files to list (default 10).",

	"analyse --fail-on":              "Exit 1 when a finding has at least this severity: advisory (default), warning, error, or none.",
	"check-ignore --include-ignored": "Answer for a scan that uses --include-ignored, where only paths.ignore excludes files.",
	"dashboard --diff":               "Start with a scan of changed code only.",
	"dashboard --scan-timeout":       "Stop a scan after this many seconds (default 120). Use 0 for no limit.",
	"hook --baseline":                "Report only findings that are not in this baseline file. No baseline applies unless you name one.",
	"init --force":                   "Replace an existing config. Keeps local overrides and lists the settings it removes.",
	"migrate-config --config":        "The 0.5 config to read. It is never changed.",
	"migrate-config --output":        "Write the migrated config to this new file.",
	"report --baseline":              "Apply this baseline file. No baseline applies unless you name one.",
}

// globalOptions enumerates the cross-command flags shown in the usage screen.
var globalOptions = []optionDescription{
	{"-h, --help", "Display help. Use \"gruff-go help <command>\" for command-specific help."},
	{"-V, --version", "Display the gruff-go version."},
	{"-q, --quiet", "Only errors are displayed; non-error output is suppressed."},
	{"    --silent", "Alias for --quiet."},
	{"-n, --no-interaction", "Skip the bootstrap prompt when no .gruff-go.yaml is found."},
	{"    --ansi", "Force ANSI colour output."},
	{"    --no-ansi", "Disable ANSI colour output."},
	{"-v, --verbose", "Accepted for cross-gruff parity; currently no output change."},
}

// commandNameWidth is the column width used when aligning subcommand names.
// Longer names, such as check-ignore and migrate-config, get no padding, so their descriptions start out of line on the usage screen.
const commandNameWidth = 10

// commandFlagWidth aligns the options list under a command's help; --report-size-crossings is the longest name.
const commandFlagWidth = 23

// optionFlagWidth is the column width used when aligning option flag names.
// The longest global option name (`-n, --no-interaction`) sets the floor.
const optionFlagWidth = 20

// usage prints the top-level help screen describing commands and global options.
//
// writer receives the whole screen, including each catalogue command that has a description and every entry in globalOptions.
// style colours the tool name, headings and names; padding is measured on the plain names, so colour codes do not shift the columns.
// helpForCommand also sends it to stderr after an unknown command name.
// Returns no value.
func usage(writer io.Writer, style ansiStyler) {
	fmt.Fprintf(writer, "%s %s\n\n", style.bold("gruff-go"), toolVersion)
	fmt.Fprintln(writer, style.yellow("Usage:"))
	fmt.Fprintln(writer, "  gruff-go [--version] [-q|--quiet|--silent] [-n|--no-interaction] [--ansi|--no-ansi] [-v|--verbose] <command> [options] [arguments]")
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, style.yellow("Available commands:"))
	for _, entry := range commandCatalogue {
		// An entry with no description is an alias the usage screen deliberately does not repeat.
		if entry.description != "" {
			fmt.Fprintf(writer, "  %s  %s\n", padCommandName(style.green(entry.name), entry.name), entry.description)
		}
	}
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, style.yellow("Global options:"))
	for _, opt := range globalOptions {
		fmt.Fprintf(writer, "  %s  %s\n", padOptionName(style.green(opt.flag), opt.flag), opt.description)
	}
	fmt.Fprintln(writer)
	fmt.Fprintf(writer, "Run %s for the per-command flag list.\n", style.green("\"gruff-go help <command>\""))
}

// helpForCommand prints the usage line for a specific subcommand, then describes each flag that line names.
//
// name is looked up in commandUsages, so a catalogue command with no usage string counts as unknown too.
// Both gruff-go help <command> and gruff-go <command> --help end here.
// It returns 0 after writing the help to stdout, styled with stdoutStyle.
// For an unknown name it writes an unknown command message and the top-level help screen to stderr, styled with stderrStyle, and returns 2.
func helpForCommand(name string, stdout, stderr io.Writer, stdoutStyle, stderrStyle ansiStyler) int {
	commandUsage, ok := commandUsages[name]
	// A mistyped name such as anaylse lands here, so the user sees the full help screen on stderr instead of a usage line.
	if !ok {
		fmt.Fprintf(stderr, "unknown command %q\n", name)
		usage(stderr, stderrStyle)
		return 2
	}
	writeCommandHelp(name, commandUsage, stdout, stdoutStyle)
	writeCommandOptions(name, commandUsage, stdout, stdoutStyle)
	return 0
}

// commandHelpRequested reports whether arguments ask for help with command instead of a run.
//
// It returns true for -h or --help anywhere before a bare - or --.
// analyse, hook, report and summary know which of their flags take a value, so hook --config --help reads --help as the config path.
func commandHelpRequested(command string, arguments []string) bool {
	switch command {
	case "analyse", "analyze":
		return analyseHelpRequested(arguments)
	case "hook":
		return hookHelpRequested(arguments)
	case "report":
		return helpRequested(arguments, reportFlagHasSeparateValue)
	case "summary":
		return helpRequested(arguments, summaryFlagHasSeparateValue)
	default:
		return helpRequested(arguments, func(string) bool { return false })
	}
}

// writeCommandOptions lists the flags in commandUsage on writer, one described flag per line, with the Options heading and flag names coloured by style.
//
// Flags keep the order of the usage line, which groups related ones, and a flag named twice there is listed once.
// name picks the command's own text from flagDescriptions where it has one. A command without flags, such as completion, prints nothing.
// Returns no value.
func writeCommandOptions(name, commandUsage string, writer io.Writer, style ansiStyler) {
	// analyze is only another spelling, so it shares the text written for analyse.
	if name == "analyze" {
		name = "analyse"
	}
	listed := make(map[string]bool)
	for _, flagName := range flagInUsage.FindAllString(commandUsage, -1) {
		if listed[flagName] {
			continue
		}
		if len(listed) == 0 {
			fmt.Fprintf(writer, "\n%s\n", style.yellow("Options:"))
		}
		listed[flagName] = true
		description, commandSpecific := flagDescriptions[name+" "+flagName]
		if !commandSpecific {
			description = flagDescriptions[flagName]
		}
		padding := strings.Repeat(" ", max(0, commandFlagWidth-len(flagName)))
		fmt.Fprintf(writer, "  %s%s  %s\n", style.green(flagName), padding, description)
	}
}

// commandUsages maps catalogue command names to their non-empty per-command usage strings.
// helpForCommand looks names up here, so help and list, which have no usage string, are reported as unknown commands.
var commandUsages = buildCommandUsages()

// buildCommandUsages collects the catalogue entries that carry a flag list.
// It returns a non-nil map from command name to usage string, holding only catalogue entries whose usage is non-empty.
func buildCommandUsages() map[string]string {
	usages := make(map[string]string, len(commandCatalogue))
	for _, entry := range commandCatalogue {
		// An empty usage string leaves the command out of per-command help, so gruff-go help <command> reports it as unknown.
		if entry.usage != "" {
			usages[entry.name] = entry.usage
		}
	}
	return usages
}

// writeCommandHelp renders the stable one-line command usage that opens a help screen and follows a usage error.
//
// It intentionally advertises GNU double-dash flags even though Go's flag package also accepts single-dash forms for backward compatibility.
// It writes one indented line to writer: gruff-go and name, coloured by style, then a space and commandUsage as given.
// Returns no value.
func writeCommandHelp(name, commandUsage string, writer io.Writer, style ansiStyler) {
	fmt.Fprintf(writer, "  %s %s\n", style.green("gruff-go "+name), commandUsage)
}

// padCommandName right-pads a command name to commandNameWidth for table layout.
//
// coloured is the command name as printed, possibly with ANSI codes, and plain is the same text without them, whose byte length sets the padding.
// It returns coloured padded with commandNameWidth minus len(plain) spaces, or coloured unchanged when plain is at least that long.
func padCommandName(coloured, plain string) string {
	if width := commandNameWidth - len(plain); width > 0 {
		return coloured + strings.Repeat(" ", width)
	}
	return coloured
}

// padOptionName right-pads an option flag name to optionFlagWidth for table layout.
//
// coloured is the flag name as printed, possibly with ANSI codes, and plain is the same text without them, whose byte length sets the padding.
// It returns coloured padded with optionFlagWidth minus len(plain) spaces, or coloured unchanged when plain is at least that long.
func padOptionName(coloured, plain string) string {
	if width := optionFlagWidth - len(plain); width > 0 {
		return coloured + strings.Repeat(" ", width)
	}
	return coloured
}
