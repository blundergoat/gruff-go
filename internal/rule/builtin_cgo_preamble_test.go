// Package rule holds gruff-go's rules, which turn a parsed Go file into findings.
//
// This file tests that a cgo preamble counts as code, not as documentation, in FileLengthRule's line count.
// The C declarations above import "C" are real code, so a large mixed Go/C file must still be reported as too long.
package rule

import (
	"fmt"
	"strings"
	"testing"
)

// TestFileLengthCountsCgoPreamble pins that C source in a cgo preamble reaches the substantive line count while ordinary prose stays masked.
//
// go/parser reports both as comments, so masking indiscriminately let large mixed Go/C files go unreported.
// Each case runs twice: parsed, and as the AST-less unit the deep-scan budget leaves behind, because the largest files take that second path.
// A failure means a large mixed Go/C file goes unreported again, or a prose-heavy file gets a length finding it should not.
// Returns no value.
func TestFileLengthCountsCgoPreamble(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "single import preamble counts",
			code: "// Package sample is a test package.\npackage sample\n\n/*\n" +
				repeatLines("int c_decl_%d(void);", 12) +
				"*/\nimport \"C\"\n\nfunc Use() {}\n",
			want: 1,
		},
		{
			name: "grouped import preamble counts",
			code: "// Package sample is a test package.\npackage sample\n\nimport (\n\t/*\n" +
				repeatLines("int c_decl_%d(void);", 12) +
				"\t*/\n\t\"C\"\n)\n\nfunc Use() {}\n",
			want: 1,
		},
		{
			name: "ordinary block comment stays masked",
			code: "// Package sample is a test package.\npackage sample\n\n/*\n" +
				repeatLines("prose line %d", 12) +
				"*/\nfunc Use() {}\n",
			want: 0,
		},
		{
			name: "ordinary line comments stay masked",
			code: "// Package sample is a test package.\npackage sample\n\n" +
				repeatLines("// prose line %d", 12) +
				"\nfunc Use() {}\n",
			want: 0,
		},
		{
			name: "cgo import without a preamble masks other comments",
			code: "// Package sample is a test package.\npackage sample\n\nimport \"C\"\n\n/*\n" +
				repeatLines("prose line %d", 12) +
				"*/\nfunc Use() {}\n",
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "sample.go", tt.code)
			findings := FileLengthRule{MaxLines: 10}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
			// A file over the deep-scan budget keeps its source but loses its AST, and must still count the same lines.
			unit.AST, unit.FileSet = nil, nil
			findings = FileLengthRule{MaxLines: 10}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("budget-limited findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}

// repeatLines builds count numbered lines from a printf-style template.
//
// Each line formats template with its 1-based index as the single argument and ends with a newline.
// It returns the lines concatenated in order, or the empty string when count is zero or negative.
func repeatLines(template string, count int) string {
	var builder strings.Builder
	for index := 1; index <= count; index++ {
		fmt.Fprintf(&builder, template+"\n", index)
	}
	return builder.String()
}
