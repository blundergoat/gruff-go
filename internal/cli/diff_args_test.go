// Package cli implements the gruff-go command-line interface.
//
// This file exercises normalizeAnalyseDiffArgs, which rewrites a bare --diff on the analyse command line.
// A failure means a user typing analyse --diff followed by a path or ref gets a different base ref or scan path than expected.
package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// TestNormalizeAnalyseDiffArgs covers the bare --diff optional-value rewrite and the filesystem fallback.
//
// A prefix-less token that names an existing file stays a positional scan path, while an unknown token is consumed as the base ref.
// Returns no value.
func TestNormalizeAnalyseDiffArgs(t *testing.T) {
	// scanme.go must exist in the working directory so the existing-path row is kept as a scan path instead of read as a ref.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "scanme.go"), []byte("package x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"stdin sentinel", []string{"--diff", "-"}, []string{"--diff=-"}},
		{"bare diff at end", []string{"--diff"}, []string{"--diff=working-tree"}},
		{"bare diff before flag", []string{"--diff", "--format", "json"}, []string{"--diff=working-tree", "--format", "json"}},
		{"dot-prefixed path", []string{"--diff", "./x"}, []string{"--diff=working-tree", "./x"}},
		{"existing relative path stays a path", []string{"--diff", "scanme.go"}, []string{"--diff=working-tree", "scanme.go"}},
		{"unknown ref consumed as base", []string{"--diff", "no-such-ref-xyz"}, []string{"--diff", "no-such-ref-xyz"}},
		{"explicit value untouched", []string{"--diff=staged"}, []string{"--diff=staged"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeAnalyseDiffArgs(tt.args)
			if len(got) != len(tt.want) {
				t.Fatalf("normalizeAnalyseDiffArgs(%q) = %q, want %q", tt.args, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("normalizeAnalyseDiffArgs(%q) = %q, want %q", tt.args, got, tt.want)
				}
			}
		})
	}
}
