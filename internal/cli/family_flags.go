// Package cli handles shared flags for rule selection, display and exit codes.
//
// Older scripts used --min-severity to decide whether CI failed. Reject it before scanning so the user can set the gate explicitly.
// Plural display flags still have their original meaning and get a migration warning.
package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// minSeverityBreakMessage distinguishes the exit threshold from the display floor. The hook only uses the exit threshold.
const minSeverityBreakMessage = `--min-severity is no longer supported. Use --fail-on <severity> to set the exit threshold.
To hide lower-severity findings in analyse, summary or report, set minimumSeverity in .gruff-go.yaml (for example, minimumSeverity: warning).`

// minSeverityFlagHelp describes the legacy flag in the registered flag set.
const minSeverityFlagHelp = "unsupported flag, use --fail-on for the exit threshold"

// supersededSpellings maps each superseded flag name to the family spelling that replaces it.
//
// Every one of these keeps working with identical behaviour, which is what makes them warnings rather than breaks: the
// old forms did exactly what the family names describe, so only the name is going away.
var supersededSpellings = map[string]string{
	"include-rules":   "--show-rule",
	"exclude-rules":   "--hide-rule",
	"include-pillars": "--show-pillar",
	"exclude-pillars": "--hide-pillar",
	"migrate":         "--migrate-baseline",
}

// refuseMinSeverity checks the parsed flags for an explicit --min-severity.
// It writes migration guidance to stderr and returns true so the caller can exit 2. Otherwise it returns false without writing.
func refuseMinSeverity(flags *flag.FlagSet, stderr io.Writer) bool {
	refused := false

	flags.Visit(func(passed *flag.Flag) {
		if passed.Name == "min-severity" {
			refused = true
		}
	})

	// Only the message goes to stderr; the caller owns the exit code so every command refuses the same way.
	if refused {
		fmt.Fprintln(stderr, minSeverityBreakMessage)
	}

	return refused
}

// warnSupersededSpellings prints one line per superseded flag name the user passed.
//
// The run continues: behaviour is identical under the family spelling, so refusing would break a working command line for a rename.
// The warning is what tells the user the old name is going away.
//
// flags is the parsed flag set; only flags actually passed are visited, in lexical order, and each is looked up in supersededSpellings.
// stderr receives one warning per match naming the old flag and its replacement; nothing is written when no superseded name was passed.
// Returns no value.
func warnSupersededSpellings(flags *flag.FlagSet, stderr io.Writer) {
	flags.Visit(func(passed *flag.Flag) {
		if replacement, superseded := supersededSpellings[passed.Name]; superseded {
			fmt.Fprintf(stderr, "--%s is now %s. The old name still works.\n", passed.Name, replacement)
		}
	})
}

// familyGateValues carries the two exit gates gruff-go gains from the family contract.
//
// parseFamilyGates fills it from --min-confidence and --fail-on-new before a scan starts; a blank --min-confidence is stored as low.
// reachesFamilyGate compares each finding's confidence against minConfidence and never reads failOnNew.
type familyGateValues struct {
	// minConfidence is the lowest confidence a finding needs to reach the exit gate, independent of severity.
	minConfidence string
	// failOnNew exits 1 when any finding carries baseline status new, whatever its severity.
	failOnNew bool
}

// parseFamilyGates validates the two new gate flags before a scan starts.
//
// An unparseable confidence is a usage error rather than a silent fallback, for the same reason a mistyped severity is:
// a gate the user did not get is worse than a command that refused.
//
// minConfidence is trimmed and lowercased, and a blank value becomes finding.ConfidenceLow; failOnNew is copied into the gates unchanged.
// It returns the normalised gates and true, or zero familyGateValues and false after writing an unknown confidence message to stderr.
func parseFamilyGates(minConfidence string, failOnNew bool, stderr io.Writer) (familyGateValues, bool) {
	gates := familyGateValues{minConfidence: strings.ToLower(strings.TrimSpace(minConfidence)), failOnNew: failOnNew}

	// An empty value means the user set no confidence floor, which is the permissive default rather than an error.
	if gates.minConfidence == "" {
		gates.minConfidence = string(finding.ConfidenceLow)
		return gates, true
	}

	// A typo such as --min-confidence hgh lands here; the message quotes the value exactly as typed, before trimming and lowercasing.
	if !validConfidenceFloor(gates.minConfidence) {
		fmt.Fprintf(stderr, "unknown confidence %q: want one of low, medium, high\n", minConfidence)
		return familyGateValues{}, false
	}

	return gates, true
}

// validConfidenceFloor reports whether a confidence floor names one of the three ratified levels.
//
// candidate is compared exactly, with no trimming or case folding, against finding.ConfidenceLow, ConfidenceMedium and ConfidenceHigh.
// It returns false for any other value, including the empty string.
func validConfidenceFloor(candidate string) bool {
	switch candidate {
	case string(finding.ConfidenceLow), string(finding.ConfidenceMedium), string(finding.ConfidenceHigh):
		return true
	default:
		return false
	}
}

// confidenceRank orders the three confidence levels so a floor can be compared against a finding.
//
// confidence is the level to rank, such as a finding's confidence or the gate floor; it is lowercased with strings.ToLower but not trimmed.
// It returns 0 for finding.ConfidenceLow and 1 for ConfidenceMedium; every other value, ConfidenceHigh and the empty string included, ranks 2.
// An unrecognised value ranks highest, because a finding whose confidence nobody rated must not slip under a gate.
func confidenceRank(confidence string) int {
	switch strings.ToLower(string(confidence)) {
	case string(finding.ConfidenceLow):
		return 0
	case string(finding.ConfidenceMedium):
		return 1
	default:
		return 2
	}
}

// reachesFamilyGate reports whether one finding reaches the confidence floor; it does not look at severity.
//
// Severity is already decided by the caller's threshold comparison; this adds the independent confidence dimension the
// family contract introduces, so neither floor alone decides the exit code.
//
// findingConfidence is the finding's confidence level, and gates supplies the floor through minConfidence; failOnNew is not consulted.
// It returns true when confidenceRank of findingConfidence is at least the rank of gates.minConfidence, and false otherwise.
// An unrecognised or empty findingConfidence ranks highest, so it always reaches the floor.
func reachesFamilyGate(findingConfidence string, gates familyGateValues) bool {
	return confidenceRank(findingConfidence) >= confidenceRank(gates.minConfidence)
}
