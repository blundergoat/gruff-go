// Package rule tests the path-traversal evidence displayed in scan reports.
//
// The fixtures pin findings for request-controlled paths, normalization and inspected containment evidence.
package rule

import (
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// TestPathTraversalFileAccessRule checks the finding a user sees when a request value reaches os.Open, os.ReadFile or http.ServeFile.
//
// filepath.Clean alone, url.Parse, a helper whose name sounds safe but whose body checks nothing, and a check after the sink all still fire.
// So do a helper that throws its containment answer away and a helper declared only in a _test.go file, which production code cannot call.
//
// filepath.Base, a fixed literal, and a filepath.Rel or IsLocal check before the sink, inline or in a same-package helper, stay quiet,
// including a helper that checks a path it builds from its parameter.
//
// sibling, when set, is a second file of the same package that the scan sees as project context; siblingName names it, helpers.go by default.
// Returns no value.
func TestPathTraversalFileAccessRule(t *testing.T) {
	tests := []struct {
		name        string
		code        string
		sibling     string
		siblingName string
		want        int
	}{
		{
			name: "open form path",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
)

func read(w http.ResponseWriter, r *http.Request) {
	_, _ = os.Open(r.FormValue("file"))
}
`,
			want: 1,
		},
		{
			name: "joined request path",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func read(w http.ResponseWriter, r *http.Request) {
	full := filepath.Join("/srv", r.URL.Query().Get("name"))
	_, _ = os.ReadFile(full)
}
`,
			want: 1,
		},
		{
			name: "serve file from url path",
			code: `// Package handler is a test package.
package handler

import "net/http"

func serve(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "."+r.URL.Path)
}
`,
			want: 1,
		},
		{
			name: "clean alone still flags",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func read(w http.ResponseWriter, r *http.Request) {
	clean := filepath.Clean(r.FormValue("file"))
	_, _ = os.Open(clean)
}
`,
			want: 1,
		},
		{
			name: "inline clean alone still flags",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func read(w http.ResponseWriter, r *http.Request) {
	_, _ = os.Open(filepath.Clean(r.FormValue("file")))
}
`,
			want: 1,
		},
		{
			name: "URL parsing does not remove path taint",
			code: `// Package handler models file paths submitted through a web UI.
// This fixture parses a URL before opening its path, proving syntax work does
// not remove the user's control from the path-traversal report.
package handler

import (
	"net/http"
	"net/url"
	"os"
)

// read models the user's file selection reaching a filesystem operation.
func read(w http.ResponseWriter, r *http.Request) {
	parsed, err := url.Parse(r.FormValue("file"))
	// A malformed user path stops before any filesystem access.
	if err != nil {
		return
	}
	_, _ = os.Open(parsed.Path)
}
`,
			want: 1,
		},
		{
			name: "clean plus containment helper",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func isWithinBase(p string) bool {
	rel, err := filepath.Rel("/srv", p)
	return err == nil && filepath.IsLocal(rel)
}

func read(w http.ResponseWriter, r *http.Request) {
	clean := filepath.Clean(r.FormValue("file"))
	if !isWithinBase(clean) {
		return
	}
	_, _ = os.Open(clean)
}
`,
			want: 0,
		},
		{
			name: "basename only",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func read(w http.ResponseWriter, r *http.Request) {
	_, _ = os.Open(filepath.Base(r.FormValue("file")))
}
`,
			want: 0,
		},
		{
			name: "fixed path literal",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
)

func read(w http.ResponseWriter, r *http.Request) {
	_ = r
	_, _ = os.ReadFile("/etc/config.yaml")
}
`,
			want: 0,
		},
		{
			name: "containment helper on tainted path",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func isWithinBase(p string) bool {
	rel, err := filepath.Rel("/srv", p)
	return err == nil && filepath.IsLocal(rel)
}

func read(w http.ResponseWriter, r *http.Request) {
	name := filepath.Join("/srv", r.FormValue("file"))
	if !isWithinBase(name) {
		return
	}
	_, _ = os.Open(name)
}
`,
			want: 0,
		},
		{
			name: "unsafe-named helper is not a sanitizer",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
)

func unsafePath(s string) string { return s }

func read(w http.ResponseWriter, r *http.Request) {
	_, _ = os.Open(unsafePath(r.FormValue("file")))
}
`,
			want: 1,
		},
		{
			name: "safe-named helper without containment reports",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
)

func safePath(s string) string { return s }

func read(w http.ResponseWriter, r *http.Request) {
	_, _ = os.Open(safePath(r.FormValue("file")))
}
`,
			want: 1,
		},
		{
			name: "containment helper after sink does not cleanse",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func isWithinBase(p string) bool {
	rel, err := filepath.Rel("/srv", p)
	return err == nil && filepath.IsLocal(rel)
}

func read(w http.ResponseWriter, r *http.Request) {
	name := filepath.Join("/srv", r.FormValue("file"))
	_, _ = os.Open(name)
	_ = isWithinBase(name)
}
`,
			want: 1,
		},
		{
			name: "validate-named helper without containment reports",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
)

func validatePath(s string) bool { return s != "" }

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if !validatePath(name) {
		return
	}
	_, _ = os.Open(name)
}
`,
			want: 1,
		},
		{
			name: "allow-named helper without containment reports",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"strings"
)

func allowedPath(s string) bool { return strings.HasSuffix(s, ".txt") }

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if !allowedPath(name) {
		return
	}
	_, _ = os.Open(name)
}
`,
			want: 1,
		},
		{
			name: "inline IsLocal check over the same value stays quiet",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if !filepath.IsLocal(name) {
		return
	}
	_, _ = os.Open(filepath.Join("/srv", name))
}
`,
			want: 0,
		},
		{
			name: "Rel check on another value does not suppress",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func read(w http.ResponseWriter, r *http.Request) {
	if _, err := filepath.Rel("/srv", "/srv/static"); err != nil {
		return
	}
	_, _ = os.Open(filepath.Join("/srv", r.FormValue("file")))
}
`,
			want: 1,
		},
		{
			name: "same-package helper in a sibling file is inspected",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
)

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if !isLocalName(name) {
		return
	}
	_, _ = os.Open(name)
}
`,
			sibling: `// Package handler is a test package.
package handler

import "path/filepath"

func isLocalName(p string) bool { return filepath.IsLocal(p) }
`,
			want: 0,
		},
		{
			name: "helper that checks a path built from its parameter stays quiet",
			code: `// Package handler is a test package.
package handler

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func within(root, name string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	target := filepath.Join(absRoot, name)
	rel, err := filepath.Rel(absRoot, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return errors.New("outside root")
	}
	return nil
}

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if err := within("/srv", name); err != nil {
		return
	}
	_, _ = os.Open(filepath.Join("/srv", name))
}
`,
			want: 0,
		},
		{
			name: "a helper that checks only the base leaves the request path unchecked",
			code: `package handler
import ("net/http"; "os"; "path/filepath")
func allowed(root, name string) bool { return filepath.IsLocal(root) }
func read(w http.ResponseWriter, r *http.Request) {
	root := "files"
	name := r.FormValue("name")
	if !allowed(root, name) { return }
	_, _ = os.ReadFile(filepath.Join(root, name))
}
`,
			want: 1,
		},
		{
			name: "helper that throws its containment answer away reports",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func checkPath(p string) bool {
	filepath.IsLocal(p)
	return true
}

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if !checkPath(name) {
		return
	}
	_, _ = os.Open(name)
}
`,
			want: 1,
		},
		{
			name: "helper declared only in a test file reports",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
)

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if !isLocalName(name) {
		return
	}
	_, _ = os.Open(name)
}
`,
			sibling: `// Package handler is a test package.
package handler

import "path/filepath"

func isLocalName(p string) bool { return filepath.IsLocal(p) }
`,
			siblingName: "helpers_test.go",
			want:        1,
		},
		{
			name: "helper that delegates to a second helper is not followed",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

func isLocalName(p string) bool { return filepath.IsLocal(p) }

func checkName(p string) bool { return isLocalName(p) }

func read(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("file")
	if !checkName(name) {
		return
	}
	_, _ = os.Open(name)
}
`,
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", tt.code)
			ctx := Context{}
			if tt.sibling != "" {
				siblingName := tt.siblingName
				if siblingName == "" {
					siblingName = "helpers.go"
				}
				ctx.ProjectUnits = []parser.Unit{unit, parseOne(t, siblingName, tt.sibling)}
			}
			findings := PathTraversalFileAccessRule{}.AnalyzeUnit(unit, ctx)
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}
