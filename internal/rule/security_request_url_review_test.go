// Package rule pins request-URL and open-redirect regressions around destination checks and client bindings.
//
// The cases cover SSRF and open-redirect findings on handler fixtures, plus assignment-root attribution for guard-invalidating writes.
// They pin both directions: shapes that must still report and safe shapes that must stay quiet.
package rule

import (
	goparser "go/parser"
	"testing"
)

// TestRequestURLReviewRegressions keeps unsafe values visible until validation
// is tied to the value and control-flow path that actually reaches the sink.
// Returns no value.
func TestRequestURLReviewRegressions(t *testing.T) {
	testCases := []struct {
		name string
		body string
	}{
		{
			name: "conjunctive rejecting guard is not an allowlist",
			body: `target := r.FormValue("url")
	parsed, _ := url.Parse(target)
	if parsed.Scheme != "https" && parsed.Hostname() != "api.internal" {
		return
	}
	_, _ = http.Get(target)`,
		},
		{
			name: "validation before tainted reassignment does not protect sink",
			body: `target := "https://api.internal"
	parsed, _ := url.Parse(target)
	if parsed.Scheme != "https" || parsed.Hostname() != "api.internal" {
		return
	}
	target = r.FormValue("url")
	_, _ = http.Get(target)`,
		},
		{
			name: "ignored validator result is not protection",
			body: `target := r.FormValue("url")
	_ = validatedDestination(target)
	_, _ = http.Get(target)`,
		},
		{
			name: "inverted validator guard is not protection",
			body: `target := r.FormValue("url")
	if validatedDestination(target) {
		return
	}
	_, _ = http.Get(target)`,
		},
		{
			name: "parsed String local remains tainted",
			body: `parsed, _ := url.Parse(r.FormValue("url"))
	target := parsed.String()
	_, _ = http.Get(target)`,
		},
		{
			name: "parsed allowlist becomes stale after parsed result reassignment",
			body: `target := r.FormValue("url")
	parsed, _ := url.Parse(target)
	parsed, _ = url.Parse("https://api.internal")
	if parsed.Scheme != "https" || parsed.Hostname() != "api.internal" {
		return
	}
	_, _ = http.Get(target)`,
		},
		{
			name: "validator inside optional branch does not protect later sink",
			body: `target := r.FormValue("url")
	if r.Method == "POST" {
		if !validatedDestination(target) {
			return
		}
	}
	_, _ = http.Get(target)`,
		},
		{
			name: "mixed sanitizer result and raw value still flags",
			body: `target := r.FormValue("url")
	_, _ = http.Get(sanitizedURL(target) + target)`,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", requestURLConstraintSource("fetch", testCase.body))
			findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
			// Each case must keep one SSRF finding: the parsing, checks or sanitizing in its body leave the URL that reaches http.Get request-controlled.
			if len(findings) != 1 {
				t.Fatalf("findings = %#v, want one SSRF finding", findings)
			}
		})
	}
}

// TestRequestURLNestedValidatorProtectsSinkInSameBranch preserves the safe nested form where every path to the sink passes through the validator.
// Returns no value.
func TestRequestURLNestedValidatorProtectsSinkInSameBranch(t *testing.T) {
	body := `target := r.FormValue("url")
	if r.Method == "POST" {
		if !validatedDestination(target) {
			return
		}
		_, _ = http.Get(target)
	}`
	unit := parseOne(t, "handler.go", requestURLConstraintSource("fetch", body))
	findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want no SSRF finding", findings)
	}
}

// TestRequestURLParsedAllowlistSurvivesLaterHelperReuse keeps valid evidence
// when only the parsed helper local changes after it has constrained the sink value.
// Returns no value.
func TestRequestURLParsedAllowlistSurvivesLaterHelperReuse(t *testing.T) {
	body := `target := r.FormValue("url")
	parsed, _ := url.Parse(target)
	if parsed.Scheme != "https" || parsed.Hostname() != "api.internal" {
		return
	}
	parsed, _ = url.Parse("https://audit.internal")
	_ = parsed
	_, _ = http.Get(target)`
	unit := parseOne(t, "handler.go", requestURLConstraintSource("fetch", body))
	findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want no SSRF finding", findings)
	}
}

// TestRequestURLAcceptsWholeInlineSanitizerResult expects no finding when an inline sanitizer supplies the entire HTTP request URL.
// Returns no value.
func TestRequestURLAcceptsWholeInlineSanitizerResult(t *testing.T) {
	body := `_, _ = http.Get(sanitizedURL(r.FormValue("url")))`
	unit := parseOne(t, "handler.go", requestURLConstraintSource("fetch", body))
	findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want no SSRF finding", findings)
	}
}

// TestRequestURLRecognizesTypedHTTPClient covers usable value declarations while keeping an unusable nil pointer out of the outbound-sink set.
// Returns no value.
func TestRequestURLRecognizesTypedHTTPClient(t *testing.T) {
	testCases := []struct {
		name string
		body string
		want int
	}{
		{
			name: "zero value client",
			body: "var client http.Client",
			want: 1,
		},
		{
			name: "typed factory result",
			body: "var client http.Client = newClient()",
			want: 1,
		},
		{
			name: "typed client reassigned from factory",
			body: `var client http.Client
	client = newClient()`,
			want: 1,
		},
		{
			name: "nil pointer client",
			body: "var client *http.Client",
			want: 0,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", `package handler

import "net/http"

func newClient() http.Client { return http.Client{} }

func fetch(w http.ResponseWriter, r *http.Request) {
	`+testCase.body+`
	_, _ = client.Get(r.FormValue("url"))
}
`)
			findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
			if len(findings) != testCase.want {
				t.Fatalf("findings = %#v, want %d SSRF findings", findings, testCase.want)
			}
		})
	}
}

// TestRequestURLHTTPClientBindingRespectsLexicalScope expects one finding across an inner custom client and an outer HTTP client.
// Returns no value.
func TestRequestURLHTTPClientBindingRespectsLexicalScope(t *testing.T) {
	unit := parseOne(t, "handler.go", `package handler

import "net/http"

type localClient struct{}

func (localClient) Get(string) (*http.Response, error) { return nil, nil }

func fetch(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{}
	if r.Method == "POST" {
		client := localClient{}
		_, _ = client.Get(r.FormValue("inner"))
	}
	_, _ = client.Get(r.FormValue("outer"))
}
`)
	findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want only the outer HTTP-client finding", findings)
	}
}

// TestRequestURLRecognizesInjectedHTTPClient keeps dependency-injected clients
// in the outbound sink set even though their declaration sits outside the body.
// Returns no value.
func TestRequestURLRecognizesInjectedHTTPClient(t *testing.T) {
	unit := parseOne(t, "handler.go", `package handler

import "net/http"

func fetch(client *http.Client, r *http.Request) {
	_, _ = client.Get(r.FormValue("url"))
}
`)
	findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want one injected HTTP-client finding", findings)
	}
}

// TestRequestURLHTTPClientAssignmentOrder expects one finding across calls made before and after assigning an HTTP client to an interface.
// Returns no value.
func TestRequestURLHTTPClientAssignmentOrder(t *testing.T) {
	unit := parseOne(t, "handler.go", `package handler

import "net/http"

type getter interface {
	Get(string) (*http.Response, error)
}

type localClient struct{}

func (localClient) Get(string) (*http.Response, error) { return nil, nil }

func fetch(r *http.Request) {
	var client getter = localClient{}
	_, _ = client.Get(r.FormValue("local"))
	client = &http.Client{}
	_, _ = client.Get(r.FormValue("remote"))
}
`)
	findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want only the request made after assigning the HTTP client", findings)
	}
}

// TestRequestURLHTTPClientBranchState keeps possible HTTP-client paths visible
// while allowing an unconditional custom-client write to clear earlier state.
// Returns no value.
func TestRequestURLHTTPClientBranchState(t *testing.T) {
	testCases := []struct {
		name         string
		clientSetup  string
		wantFindings int
	}{
		{
			name: "optional HTTP client assignment can reach request",
			clientSetup: `var client getter = localClient{}
	if r.Method == "POST" {
		client = &http.Client{}
	}`,
			wantFindings: 1,
		},
		{
			name: "unconditional custom assignment replaces HTTP client",
			clientSetup: `var client getter = &http.Client{}
	client = localClient{}`,
			wantFindings: 0,
		},
		{
			name: "custom assignment dominates request inside optional branch",
			clientSetup: `var client getter = &http.Client{}
	if r.Method == "POST" {
		client = localClient{}
		_, _ = client.Get(r.FormValue("branch-url"))
	}
	client = localClient{}`,
			wantFindings: 0,
		},
		{
			name: "mixed short declaration does not change existing static type",
			clientSetup: `var client getter = localClient{}
	client, marker := &http.Client{}, 1
	_ = marker
	client = localClient{}`,
			wantFindings: 0,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", `package handler

import "net/http"

type getter interface {
	Get(string) (*http.Response, error)
}

type localClient struct{}

func (localClient) Get(string) (*http.Response, error) { return nil, nil }

func fetch(r *http.Request) {
	`+testCase.clientSetup+`
	_, _ = client.Get(r.FormValue("url"))
}
`)
			findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
			if len(findings) != testCase.wantFindings {
				t.Fatalf("findings = %#v, want %d", findings, testCase.wantFindings)
			}
		})
	}
}

// TestRequestURLParsedReceiverBindingRespectsLexicalScope prevents an inner
// fixed-value String method from inheriting an outer parsed URL's request taint.
// Returns no value.
func TestRequestURLParsedReceiverBindingRespectsLexicalScope(t *testing.T) {
	unit := parseOne(t, "handler.go", `package handler

import (
	"net/http"
	"net/url"
)

type localURL struct{}

func (localURL) String() string { return "https://fixed.example.com/status" }

func fetch(r *http.Request) {
	parsed, _ := url.Parse(r.FormValue("url"))
	{
		parsed := localURL{}
		_, _ = http.Get(parsed.String())
	}
	_ = parsed
}
`)
	findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want no finding for the inner fixed-value receiver", findings)
	}
}

// TestAssignedRootNameFindsTheWrittenValue pins which identifier a guard-invalidating write is attributed to.
//
// The index expression is the discriminating case: assigning into cache at index target writes cache and leaves the guard evidence on target intact.
// Rooting at the subscript instead would invalidate guards that nothing overwrote, so gruff-go would report URLs the user had validated.
// Returns no value.
func TestAssignedRootNameFindsTheWrittenValue(t *testing.T) {
	tests := []struct {
		target string
		want   string
	}{
		{target: "parsed", want: "parsed"},
		{target: "parsed.Host", want: "parsed"},
		{target: "parsed.URL.Host", want: "parsed"},
		{target: "targets[0]", want: "targets"},
		{target: "cache[target]", want: "cache"},
		{target: "*parsed", want: "parsed"},
		{target: "(parsed).Host", want: "parsed"},
		{target: "url.Parse(x).Host", want: ""},
	}
	for _, test := range tests {
		t.Run(test.target, func(t *testing.T) {
			expression, err := goparser.ParseExpr(test.target)
			if err != nil {
				t.Fatalf("parse %q: %v", test.target, err)
			}
			rootName, hasRoot := assignedRootName(expression)
			if !hasRoot {
				rootName = ""
			}
			if rootName != test.want {
				t.Fatalf("assignedRootName(%q) = %q, want %q", test.target, rootName, test.want)
			}
		})
	}
}

// TestOpenRedirectConstraintDominance keeps optional prefix checks and normalization loops from hiding a later open redirect outside their branch.
// Returns no value.
func TestOpenRedirectConstraintDominance(t *testing.T) {
	t.Run("committed prefix guard inside optional branch does not protect later redirect", func(t *testing.T) {
		body := `target := r.FormValue("next")
	if r.Method == "POST" {
		if !strings.HasPrefix(target, "/account/") {
			return
		}
	}
	http.Redirect(w, r, target, http.StatusFound)`
		unit := parseOne(t, "handler.go", requestURLConstraintSource("redirect", body))
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})

	t.Run("normalization loop inside optional branch does not protect later redirect", func(t *testing.T) {
		body := `target := r.FormValue("next")
	if r.Method == "POST" {
		target = strings.ReplaceAll(target, "\\", "/")
		for strings.HasPrefix(target, "//") {
			target = strings.TrimPrefix(target, "/")
		}
	}
	http.Redirect(w, r, target, http.StatusFound)`
		unit := parseOne(t, "handler.go", requestURLConstraintSource("redirect", body))
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})
}

// TestOpenRedirectReviewRegressions rejects incomplete slash normalization and stale prefix guards in open-redirect handlers.
// A Location header counts as a browser sink only when the same writer also sends a redirect status or a status the rule cannot resolve.
// Returns no value.
func TestOpenRedirectReviewRegressions(t *testing.T) {
	t.Run("redirect status on a shadowed writer does not activate Location", func(t *testing.T) {
		unit := parseOne(t, "handler.go", `package handler

import "net/http"

type localWriter struct{}

func (localWriter) WriteHeader(int) {}

func handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.FormValue("next"))
	{
		w := localWriter{}
		w.WriteHeader(http.StatusFound)
	}
}
`)
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 0 {
			t.Fatalf("findings = %#v, want no redirect finding for a different writer binding", findings)
		}
	})

	t.Run("normalization loop can exit early", func(t *testing.T) {
		body := `target := r.FormValue("next")
	target = strings.ReplaceAll(target, "\\", "/")
	for strings.HasPrefix(target, "//") {
		if r.Method == "GET" {
			break
		}
		target = strings.TrimPrefix(target, "/")
	}
	http.Redirect(w, r, target, http.StatusFound)`
		unit := parseOne(t, "handler.go", requestURLConstraintSource("redirect", body))
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})

	t.Run("normalization loop can skip the trim with a labelled continue", func(t *testing.T) {
		body := `target := r.FormValue("next")
outer:
	for attempt := 0; attempt < 2; attempt++ {
		target = strings.ReplaceAll(target, "\\", "/")
		for strings.HasPrefix(target, "//") {
			if r.Method == "GET" {
				continue outer
			}
			target = strings.TrimPrefix(target, "/")
		}
	}
	http.Redirect(w, r, target, http.StatusFound)`
		unit := parseOne(t, "handler.go", requestURLConstraintSource("redirect", body))
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})

	t.Run("normalization loop with an unlabelled continue stays affirmative", func(t *testing.T) {
		body := `target := r.FormValue("next")
	target = strings.ReplaceAll(target, "\\", "/")
	for strings.HasPrefix(target, "//") {
		if r.Method == "GET" {
			continue
		}
		target = strings.TrimPrefix(target, "/")
	}
	http.Redirect(w, r, target, http.StatusFound)`
		unit := parseOne(t, "handler.go", requestURLConstraintSource("redirect", body))
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 0 {
			t.Fatalf("findings = %#v, want no open-redirect finding; an unlabelled continue re-tests the loop condition", findings)
		}
	})

	t.Run("committed prefix guard becomes stale after reassignment", func(t *testing.T) {
		body := `target := r.FormValue("next")
	if !strings.HasPrefix(target, "/account/") {
		return
	}
	target = r.FormValue("fallback")
	http.Redirect(w, r, target, http.StatusFound)`
		unit := parseOne(t, "handler.go", requestURLConstraintSource("redirect", body))
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})

	t.Run("normalization loop becomes stale after reassignment", func(t *testing.T) {
		body := `target := r.FormValue("next")
	target = strings.ReplaceAll(target, "\\", "/")
	for strings.HasPrefix(target, "//") {
		target = strings.TrimPrefix(target, "/")
	}
	target = r.FormValue("fallback")
	http.Redirect(w, r, target, http.StatusFound)`
		unit := parseOne(t, "handler.go", requestURLConstraintSource("redirect", body))
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})

	t.Run("Location header with OK response is not a redirect", func(t *testing.T) {
		unit := parseOne(t, "handler.go", `package handler

import "net/http"

func handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.FormValue("next"))
	w.WriteHeader(http.StatusOK)
}
`)
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 0 {
			t.Fatalf("findings = %#v, want no open-redirect finding", findings)
		}
	})

}

// TestOpenRedirectLocationStatusResolution pins which response statuses turn a Location header into a browser sink.
//
// Resolvable non-redirect codes suppress the finding, while a status this parser-only rule cannot read keeps it.
// Returns no value.
func TestOpenRedirectLocationStatusResolution(t *testing.T) {
	t.Run("Location header with an unresolved status stays a redirect candidate", func(t *testing.T) {
		// The status is chosen at runtime, which this parser-only rule cannot read.
		//
		// An unresolved status may still redirect, so the request-controlled Location stays an open-redirect candidate in the user's report.
		unit := parseOne(t, "handler.go", `package handler

import "net/http"

func handle(w http.ResponseWriter, r *http.Request) {
	code := http.StatusFound
	if r.FormValue("permanent") == "1" {
		code = http.StatusMovedPermanently
	}
	w.Header().Set("Location", r.FormValue("next"))
	w.WriteHeader(code)
}
`)
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})

	t.Run("Location header with Created response is not a redirect", func(t *testing.T) {
		// 201 carries Location as resource metadata, not a browser destination.
		unit := parseOne(t, "handler.go", `package handler

import "net/http"

func handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.FormValue("next"))
	w.WriteHeader(http.StatusCreated)
}
`)
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 0 {
			t.Fatalf("findings = %#v, want no open-redirect finding", findings)
		}
	})

	t.Run("Location header and redirect status in exclusive branches", func(t *testing.T) {
		unit := parseOne(t, "handler.go", `package handler

import "net/http"

func handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		w.Header().Set("Location", r.FormValue("next"))
	} else {
		w.WriteHeader(http.StatusFound)
	}
}
`)
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 0 {
			t.Fatalf("findings = %#v, want no open-redirect finding", findings)
		}
	})

	t.Run("Location header and redirect status in same branch", func(t *testing.T) {
		unit := parseOne(t, "handler.go", `package handler

import "net/http"

func handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		w.Header().Set("Location", r.FormValue("next"))
		w.WriteHeader(http.StatusFound)
	}
}
`)
		findings := (OpenRedirectRule{}).AnalyzeUnit(unit, Context{})
		if len(findings) != 1 {
			t.Fatalf("findings = %#v, want one open-redirect finding", findings)
		}
	})
}
