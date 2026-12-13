// Package rule tests the archive path traversal rule against inline extraction code.
//
// Each case parses one archive.go source and checks how many archive findings the rule reports.
package rule

import "testing"

// TestArchivePathTraversalRule checks that joining an archive entry name onto a destination path is flagged as a zip-slip risk.
//
// A prefix test against a separator-ended base, a ".." and IsAbs guard on the entry, or a same-package helper with a checked Rel keeps a join quiet.
// So do files without an archive import, fixed names, entry.Name() calls and a configured Name that is no archive entry.
//
// A bare prefix test, a ".." test on the joined path, a helper whose name alone sounds safe
// and an unguarded join inside a function literal still report.
// Returns no value.
func TestArchivePathTraversalRule(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "zip entry join",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
)

func extract(reader *zip.ReadCloser, dest string) {
	for _, file := range reader.File {
		target := filepath.Join(dest, file.Name)
		_ = target
	}
}
`,
			want: 1,
		},
		{
			name: "tar entry assigned name",
			code: `// Package sample is a test package.
package sample

import (
	"archive/tar"
	"path/filepath"
)

func extract(reader *tar.Reader, dest string) {
	header, _ := reader.Next()
	name := header.Name
	target := filepath.Join(dest, name)
	_ = target
}
`,
			want: 1,
		},
		{
			name: "path join",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path"
)

func extract(file *zip.File, dest string) {
	target := path.Join(dest, file.Name)
	_ = target
}
`,
			want: 1,
		},
		{
			name: "containment check",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
)

func extract(file *zip.File, dest string) {
	target := filepath.Join(dest, file.Name)
	clean := filepath.Clean(target)
	if !strings.HasPrefix(clean, filepath.Clean(dest)+string(os.PathSeparator)) {
		return
	}
	_ = clean
}
`,
			want: 0,
		},
		{
			name: "containment check does not suppress another archive join",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
)

func extract(safeFile *zip.File, unsafeFile *zip.File, dest string) {
	safeTarget := filepath.Join(dest, safeFile.Name)
	clean := filepath.Clean(safeTarget)
	if !strings.HasPrefix(clean, filepath.Clean(dest)+string(os.PathSeparator)) {
		return
	}
	unsafeTarget := filepath.Join(dest, unsafeFile.Name)
	_ = unsafeTarget
}
`,
			want: 1,
		},
		{
			name: "non archive name",
			code: `// Package sample is a test package.
package sample

import "path/filepath"

func store(user User, dest string) {
	target := filepath.Join(dest, user.Name)
	_ = target
}
`,
			want: 0,
		},
		{
			name: "archive import fixed path",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
)

func extract(file *zip.File, dest string) {
	target := filepath.Join(dest, "fixed.txt")
	_ = target
}
`,
			want: 0,
		},
		{
			name: "directory entry name call",
			code: `// Package sample is a test package.
package sample

import "path/filepath"

func read(entry Entry, dest string) {
	target := filepath.Join(dest, entry.Name())
	_ = target
}
`,
			want: 0,
		},
		{
			name: "prefix check without a trailing separator reports",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
	"strings"
)

func extract(file *zip.File, dest string) {
	target := filepath.Join(dest, file.Name)
	if !strings.HasPrefix(target, filepath.Clean(dest)) {
		return
	}
	_ = target
}
`,
			want: 1,
		},
		{
			name: "dot-dot test on the joined path reports",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
	"strings"
)

func extract(file *zip.File, dest string) {
	target := filepath.Join(dest, file.Name)
	if strings.Contains(target, "..") {
		return
	}
	_ = target
}
`,
			want: 1,
		},
		{
			name: "tar restore with a separator-ended prefix base stays quiet",
			code: `// Package sample is a test package.
package sample

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func restore(r io.Reader, sdir string) error {
	sdirCheck := filepath.Clean(sdir) + string(os.PathSeparator)
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		fpath := filepath.Join(sdir, filepath.Clean(hdr.Name))
		if !strings.HasPrefix(fpath, sdirCheck) {
			return os.ErrInvalid
		}
	}
}
`,
			want: 0,
		},
		{
			name: "tar restore without any check reports",
			code: `// Package sample is a test package.
package sample

import (
	"archive/tar"
	"io"
	"path/filepath"
)

func restore(r io.Reader, sdir string) error {
	tr := tar.NewReader(r)
	hdr, err := tr.Next()
	if err != nil {
		return err
	}
	_ = filepath.Join(sdir, hdr.Name)
	return nil
}
`,
			want: 1,
		},
		{
			name: "tar header from a reader held in a struct field reports",
			code: `// Package sample is a test package.
package sample

import (
	"archive/tar"
	"path/filepath"
)

type extractor struct{ tr *tar.Reader }

func (e *extractor) restore(sdir string) error {
	hdr, err := e.tr.Next()
	if err != nil {
		return err
	}
	_ = filepath.Join(sdir, hdr.Name)
	return nil
}
`,
			want: 1,
		},
		{
			name: "tar header from a reader returned by a same-file function reports",
			code: `// Package sample is a test package.
package sample

import (
	"archive/tar"
	"io"
	"path/filepath"
)

func openTar(r io.Reader) *tar.Reader { return tar.NewReader(r) }

func restore(r io.Reader, sdir string) error {
	tr := openTar(r)
	hdr, err := tr.Next()
	if err != nil {
		return err
	}
	_ = filepath.Join(sdir, hdr.Name)
	return nil
}
`,
			want: 1,
		},
		{
			name: "configured name in an archive-importing file stays quiet",
			code: `// Package sample is a test package.
package sample

import (
	"archive/tar"
	"path/filepath"
)

type streamConfig struct{ Name string }

var _ tar.Header

func storeDir(base string, cfg streamConfig) string {
	return filepath.Join(base, "streams", cfg.Name)
}
`,
			want: 0,
		},
		{
			name: "extraction inside a function literal reports",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
)

func extract(reader *zip.Reader, dest string) {
	write := func(f *zip.File) {
		_ = filepath.Join(dest, f.Name)
	}
	for _, f := range reader.File {
		write(f)
	}
}
`,
			want: 1,
		},
		{
			name: "function literal rejecting parent-escaping names stays quiet",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
	"strings"
)

func extract(reader *zip.Reader, dest string) {
	write := func(f *zip.File) {
		if filepath.IsAbs(f.Name) || strings.Contains(f.Name, "..") {
			return
		}
		_ = filepath.Join(dest, f.Name)
	}
	for _, f := range reader.File {
		write(f)
	}
}
`,
			want: 0,
		},
		{
			name: "same-package helper with a checked Rel body stays quiet",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
	"strings"
)

func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && !strings.HasPrefix(rel, "..")
}

func extract(file *zip.File, dest string) {
	target := filepath.Join(dest, file.Name)
	if !within(dest, target) {
		return
	}
	_ = target
}
`,
			want: 0,
		},
		{
			name: "checking the destination alone leaves the entry unchecked",
			code: `package sample
import ("archive/zip"; "path/filepath")
func allowed(root, target string) bool { return filepath.IsLocal(root) }
func extract(file *zip.File, dest string) {
	target := filepath.Join(dest, file.Name)
	if !allowed(dest, target) { return }
	_ = target
}
`,
			want: 1,
		},
		{
			name: "safe-named helper without a check reports",
			code: `// Package sample is a test package.
package sample

import (
	"archive/zip"
	"path/filepath"
)

func isSafePath(target string) bool { return target != "" }

func extract(file *zip.File, dest string) {
	target := filepath.Join(dest, file.Name)
	if !isSafePath(target) {
		return
	}
	_ = target
}
`,
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "archive.go", tt.code)
			findings := ArchivePathTraversalRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}
