package analysis

import (
	"path/filepath"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/source"
)

// diagnosticsFromAllSkippedInputs reports exclusions the caller named in inputs under root.
// Children skipped while walking an otherwise empty directory are ordinary discovery exclusions.
// Returns the matching discovery diagnostics, or nil when the selected paths reached analysis.
func diagnosticsFromAllSkippedInputs(root string, inputs []string, discovery source.Result) []Diagnostic {
	if len(inputs) == 0 || len(discovery.Files) > 0 || len(discovery.Missing) > 0 || len(discovery.Skipped) == 0 {
		return nil
	}
	explicit := make(map[string]bool, len(inputs))
	for _, input := range inputs {
		if !filepath.IsAbs(input) {
			input = filepath.Join(root, input)
		}
		explicit[filepath.Clean(input)] = true
		// Discovery records the target of a symlink the caller named explicitly.
		if target, err := filepath.EvalSymlinks(input); err == nil {
			explicit[target] = true
		}
	}
	var diagnostics []Diagnostic
	for _, skipped := range discovery.Skipped {
		path := skipped.Path
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		if !explicit[filepath.Clean(path)] {
			continue
		}
		details := []string{"reason=" + skipped.Reason}
		if skipped.Source != "" {
			details = append(details, "source="+skipped.Source)
		}
		if skipped.Pattern != "" {
			details = append(details, "pattern="+skipped.Pattern)
		}
		diagnostics = append(diagnostics, Diagnostic{
			Stage:    "discovery",
			Message:  "explicit input skipped before parsing (" + strings.Join(details, ", ") + "); run from the target project root, pass --include-ignored for generated/git/default skips, or remove the matching paths.ignore entry",
			File:     skipped.Path,
			Severity: finding.SeverityError,
		})
	}
	return diagnostics
}
