// Package rule tests the parser-only rules that flag request-controlled URLs in outbound HTTP calls and redirects.
//
// Each case parses one inline handler and counts findings; a mismatch means a user would see a missed or a false finding.
package rule

import "testing"

// TestOpenRedirectHTTPSUpgrade keeps the autocert-style HTTPS upgrade to the same request host quiet.
// Submitted destinations, hosts or paths, a request host overwritten first, and a helper that is given one still produce one finding.
// Returns no value.
func TestOpenRedirectHTTPSUpgrade(t *testing.T) {
	// helper mirrors the observed autocert port helper: it keeps the request host and only swaps the port to 443.
	helper := `func stripPort(hostport string) string {
 host, _, err := net.SplitHostPort(hostport)
 if err != nil { return hostport }
 return net.JoinHostPort(host, "443")
}`
	cases := []struct {
		name   string
		target string
		helper string
		before string
		want   int
	}{
		{"observed autocert upgrade", `"https://" + stripPort(r.Host) + r.URL.RequestURI()`, helper, "", 0},
		{"direct same host", `"https://" + r.Host + r.URL.RequestURI()`, "", "", 0},
		{"submitted host", `"https://" + r.FormValue("host") + r.URL.RequestURI()`, "", "", 1},
		{"request host overwritten before the upgrade", `"https://" + r.Host + r.URL.RequestURI()`, "", `r.Host = r.FormValue("host")`, 1},
		{"submitted destination", `r.FormValue("next")`, "", "", 1},
		{"helper returns a fixed host", `"https://" + stripPort(r.Host) + r.URL.RequestURI()`, `func stripPort(string) string { return "another.example" }`, "", 0},
		{"port helper has an extra destination input", `"https://" + stripPort(r.Host, r.FormValue("next")) + r.URL.RequestURI()`, `func stripPort(host, next string) string { return next }`, "", 1},
		{"query is not an escaped request URI", `"https://" + r.Host + r.FormValue("path")`, "", "", 1},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", `package handler
import ("net/http"; "net")
`+test.helper+`
func upgrade(w http.ResponseWriter, r *http.Request) {
 `+test.before+`
 target := `+test.target+`
 http.Redirect(w, r, target, http.StatusFound)
}`)
			findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
			if len(findings) != test.want {
				t.Fatalf("findings = %#v, want %d", findings, test.want)
			}
		})
	}
}

// TestRequestControlledURLRule checks that a request value reaching an outbound HTTP call is flagged as server-side request forgery.
// Fixed, validated, or later-assigned URLs stay quiet, and path.Clean or aliasing does not clear the taint.
// Returns no value.
func TestRequestControlledURLRule(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "direct form value to http.Get",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get(r.FormValue("url"))
}
`,
			want: 1,
		},
		{
			name: "tainted local to http.Get",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("u")
	_, _ = http.Get(target)
}
`,
			want: 1,
		},
		{
			name: "new request with request url",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	_, _ = http.NewRequest("GET", r.URL.Query().Get("u"), nil)
}
`,
			want: 1,
		},
		{
			name: "client method with request url",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Timeout: 0}
	_, _ = client.Get(r.FormValue("u"))
}
`,
			want: 1,
		},
		{
			name: "request value picks a path on a fixed host",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get("https://api.example.com/" + r.URL.Query().Get("p"))
}
`,
			want: 0,
		},
		{
			name: "function that sends the request it was given is a client",
			code: `// Package client is a test package.
package client

import "net/http"

func send(client *http.Client, req *http.Request) {
	_, _ = client.Do(req)
	_, _ = http.NewRequest("GET", req.URL.String(), nil)
}
`,
			want: 0,
		},
		{
			name: "function that forwards a received request is not a client",
			code: `// Package proxy is a test package.
package proxy

import "net/http"

func forward(client *http.Client, req *http.Request) {
	req.RequestURI = ""
	_, _ = client.Do(req)
	_, _ = http.NewRequest("GET", req.URL.String(), nil)
}

func relay(transport http.RoundTripper, req *http.Request) {
	_, _ = transport.RoundTrip(req)
	_, _ = http.NewRequest("GET", req.URL.String(), nil)
}

func audited(audit *auditor, req *http.Request) {
	audit.Do(req)
	_, _ = http.NewRequest("GET", req.URL.String(), nil)
}
`,
			want: 3,
		},
		{
			name: "fixed literal url",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	_ = r
	_, _ = http.Get("https://fixed.example.com/status")
}
`,
			want: 0,
		},
		{
			name: "validated before fetch",
			code: `// Package handler is a test package.
package handler

import "net/http"

func validateURL(string) bool { return true }

func fetch(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("u")
	if !validateURL(target) {
		return
	}
	_, _ = http.Get(target)
}
`,
			want: 0,
		},
		{
			name: "non request url helper",
			code: `// Package handler is a test package.
package handler

import "net/http"

func buildURL() string { return "https://internal" }

func fetch(w http.ResponseWriter, r *http.Request) {
	_ = r
	_, _ = http.Get(buildURL())
}
`,
			want: 0,
		},
		{
			name: "validated after fetch still flags",
			code: `// Package handler is a test package.
package handler

import "net/http"

func validateURL(string) bool { return true }

func fetch(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("u")
	_, _ = http.Get(target)
	_ = validateURL(target)
}
`,
			want: 1,
		},
		{
			name: "auth check on request does not suppress inline ssrf",
			code: `// Package handler is a test package.
package handler

import "net/http"

func validateSession(*http.Request) bool { return true }

func fetch(w http.ResponseWriter, r *http.Request) {
	if !validateSession(r) {
		return
	}
	_, _ = http.Get(r.FormValue("url"))
}
`,
			want: 1,
		},
		{
			name: "request value assigned after sink is not tainted at sink",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	target := "https://fixed.example.com/status"
	_, _ = http.Get(target)
	target = r.FormValue("u")
	_ = target
}
`,
			want: 0,
		},
		{
			name: "cleaned request url is still request controlled",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"path"
)

func fetch(w http.ResponseWriter, r *http.Request) {
	target := path.Clean(r.FormValue("u"))
	_, _ = http.Get(target)
}
`,
			want: 1,
		},
		{
			name: "value aliased before its source is tainted is not a sink",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	a := "https://fixed.example.com/status"
	b := a
	_, _ = http.Get(b)
	a = r.FormValue("u")
	_ = a
}
`,
			want: 0,
		},
		{
			name: "value wrapped before its source is tainted is not a sink",
			code: `// Package handler is a test package.
package handler

import (
	"fmt"
	"net/http"
)

func fetch(w http.ResponseWriter, r *http.Request) {
	a := "https://fixed.example.com/status"
	b := fmt.Sprintf("%s", a)
	_, _ = http.Get(b)
	a = r.FormValue("u")
	_ = a
}
`,
			want: 0,
		},
		{
			name: "forward alias of a tainted value still flags",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	a := r.FormValue("u")
	b := a
	_, _ = http.Get(b)
}
`,
			want: 1,
		},
		{
			name: "test file skipped",
			code: `// Package handler is a test package.
package handler

import "net/http"

func fetch(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get(r.FormValue("url"))
}
`,
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := "handler.go"
			// The skip case reuses a flagged handler under a _test.go name, so a finding there means test files are no longer exempt.
			if tt.name == "test file skipped" {
				path = "handler_test.go"
			}
			unit := parseOne(t, path, tt.code)
			findings := RequestControlledURLRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}

// TestOpenRedirectRule expects a finding for a request value used as a redirect target, or as a Location header followed by a redirect status.
// Fixed paths, relative paths with a request query, and validated targets stay quiet; a bare "/" prefix or path.Clean is not enough.
// Returns no value.
func TestOpenRedirectRule(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "redirect to request value",
			code: `// Package handler is a test package.
package handler

import "net/http"

func redirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
}
`,
			want: 1,
		},
		{
			name: "redirect to tainted local",
			code: `// Package handler is a test package.
package handler

import "net/http"

func redirect(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("next")
	http.Redirect(w, r, target, 302)
}
`,
			want: 1,
		},
		{
			name: "location header from request",
			code: `// Package handler is a test package.
package handler

import "net/http"

func redirect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.FormValue("u"))
	w.WriteHeader(302)
}
`,
			want: 1,
		},
		{
			name: "location set on request header is not a response sink",
			code: `// Package handler is a test package.
package handler

import "net/http"

func handle(w http.ResponseWriter, r *http.Request) {
	_ = w
	r.Header.Set("Location", r.FormValue("u"))
}
`,
			want: 0,
		},
		{
			name: "fixed relative path",
			code: `// Package handler is a test package.
package handler

import "net/http"

func redirect(w http.ResponseWriter, r *http.Request) {
	_ = r
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}
`,
			want: 0,
		},
		{
			name: "relative path with request query",
			code: `// Package handler is a test package.
package handler

import "net/http"

func redirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/dashboard?ref="+r.URL.Query().Get("ref"), 302)
}
`,
			want: 0,
		},
		{
			name: "validated redirect target",
			code: `// Package handler is a test package.
package handler

import "net/http"

func isLocalRedirect(string) bool { return true }

func redirect(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("next")
	if isLocalRedirect(target) {
		http.Redirect(w, r, target, 302)
	}
}
`,
			want: 0,
		},
		{
			name: "bare slash prefix with request suffix",
			code: `// Package handler is a test package.
package handler

import "net/http"

func redirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/"+r.URL.Query().Get("next"), 302)
}
`,
			want: 1,
		},
		{
			name: "inline clean redirect target still flags",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"path"
)

func redirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, path.Clean(r.FormValue("next")), 302)
}
`,
			want: 1,
		},
		{
			name: "stored clean redirect target still flags",
			code: `// Package handler is a test package.
package handler

import (
	"net/http"
	"path"
)

func redirect(w http.ResponseWriter, r *http.Request) {
	target := path.Clean(r.FormValue("next"))
	http.Redirect(w, r, target, 302)
}
`,
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", tt.code)
			findings := OpenRedirectRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}
