// Package rule tests the parser-only go.mod dependency-posture rule.
//
// These tests feed go.mod text to GoModRemoteReplaceRule and count its findings.
// A failure means a user's replace directive is missed, misclassified or counted from a comment, or a file other than go.mod gets scanned.
package rule

import (
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// goModUnit builds a go.mod text unit for dependency-rule tests.
//
// It returns a parser.Unit whose File is the go.mod path typed as source.FileTypeText and whose Source is src unchanged.
// An empty src gives a go.mod unit with empty Source.
func goModUnit(src string) parser.Unit {
	return parser.Unit{
		File:   source.File{Path: "go.mod", Type: source.FileTypeText},
		Source: src,
	}
}

// TestGoModReplaceRules covers local and remote replace directives in single-line and block forms, plus absent and commented-out directives.
// Absolute and quoted local paths stay quiet.
// Returns no value.
func TestGoModReplaceRules(t *testing.T) {
	tests := []struct {
		name       string
		src        string
		wantRemote int
	}{
		{
			name:       "single local replace",
			src:        "module example.com/app\n\ngo 1.25.0\n\nreplace example.com/lib => ../lib\n",
			wantRemote: 0,
		},
		{
			name:       "parent folder",
			src:        "module example.com/app/tools\n\nreplace example.com/app => ..\n",
			wantRemote: 0,
		},
		{
			name:       "single remote replace",
			src:        "module example.com/app\n\nreplace example.com/lib v1.0.0 => example.com/fork v1.0.1\n",
			wantRemote: 1,
		},
		{
			name:       "block with both",
			src:        "module example.com/app\n\nreplace (\n\texample.com/a => ./vendored/a\n\texample.com/b v1.2.0 => example.com/b-fork v1.2.1\n)\n",
			wantRemote: 1,
		},
		{
			name:       "absolute local path",
			src:        "module example.com/app\n\nreplace example.com/lib => /opt/lib\n",
			wantRemote: 0,
		},
		{
			// go.mod permits a quoted replace target; the quotes must be stripped
			// before classifying or "../lib" reads as a remote module path.
			name:       "quoted local path",
			src:        "module example.com/app\n\nreplace example.com/lib => \"../lib\"\n",
			wantRemote: 0,
		},
		{
			name:       "no replace directives",
			src:        "module example.com/app\n\ngo 1.25.0\n\nrequire example.com/dep v1.0.0\n",
			wantRemote: 0,
		},
		{
			name:       "commented-out replace is ignored",
			src:        "module example.com/app\n\n// replace example.com/lib => ../lib\nrequire example.com/dep v1.0.0 // see replace note a => b\n",
			wantRemote: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := goModUnit(tt.src)
			if got := (GoModRemoteReplaceRule{}).AnalyzeUnit(unit, Context{}); len(got) != tt.wantRemote {
				t.Fatalf("remote findings = %#v, want %d", got, tt.wantRemote)
			}
		})
	}
}

// TestGoModRulesIgnoreNonGoMod checks that replace directives in other files stay quiet.
// Returns no value.
func TestGoModRulesIgnoreNonGoMod(t *testing.T) {
	unit := parser.Unit{
		File:   source.File{Path: "notes.txt", Type: source.FileTypeText},
		Source: "replace example.com/lib => example.com/fork v1.0.1\n",
	}
	if got := (GoModRemoteReplaceRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
		t.Fatalf("remote findings on non-go.mod = %#v, want none", got)
	}
}
