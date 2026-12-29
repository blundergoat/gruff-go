// Package rule tests explicit-boolean and error-returning validator guards on request-driven URLs.
//
// A handler that guards http.Get by comparing a validator result with true or false gets no request-controlled URL finding.
// A comparison against a variable, or a guard through a local named true, proves nothing and still gets one.
package rule

import (
	"strings"
	"testing"
)

// TestRequestControlledURLBooleanComparisonGuards pins that comparing a validator result with a boolean literal guards the sink as negation does.
// A comparison that proves nothing still reports; a failure means a guarded fetch was flagged or an unproven one went unreported.
// Returns no value.
func TestRequestControlledURLBooleanComparisonGuards(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "equals false rejects then fetches",
			code: booleanGuardSource(`if validateURL(target) == false {
		return
	}
	_, _ = http.Get(target)`),
			want: 0,
		},
		{
			name: "equals true fetches inside the guarded branch",
			code: booleanGuardSource(`if validateURL(target) == true {
		_, _ = http.Get(target)
	}`),
			want: 0,
		},
		{
			name: "not equal true rejects then fetches",
			code: booleanGuardSource(`if validateURL(target) != true {
		return
	}
	_, _ = http.Get(target)`),
			want: 0,
		},
		{
			name: "not equal false fetches inside the guarded branch",
			code: booleanGuardSource(`if validateURL(target) != false {
		_, _ = http.Get(target)
	}`),
			want: 0,
		},
		{
			name: "parenthesised comparison still guards",
			code: booleanGuardSource(`if (validateURL(target)) == (false) {
		return
	}
	_, _ = http.Get(target)`),
			want: 0,
		},
		{
			name: "literal on the left still guards",
			code: booleanGuardSource(`if false == validateURL(target) {
		return
	}
	_, _ = http.Get(target)`),
			want: 0,
		},
		{
			name: "comparison against a variable proves nothing",
			code: booleanGuardSource(`allowed := target != ""
	if validateURL(target) == allowed {
		return
	}
	_, _ = http.Get(target)`),
			want: 1,
		},
		{
			name: "shadowed true is not the predeclared constant",
			code: booleanGuardSource(`true := validateURL(target) == false
	if true {
		return
	}
	_, _ = http.Get(target)`),
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", tt.code)
			findings := RequestControlledURLRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}

// TestRequestControlledURLErrorGuards checks validators that return an error, the usual form in Go.
// The error must stop the request before the fetch, and nothing may replace it first.
// Returns no value.
func TestRequestControlledURLErrorGuards(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
	}{
		{"error stops the request", `if err := validateURL(target); err != nil { return }
	http.Get(target)`, 0},
		{"fetch inside the branch without an error", `if err := validateURL(target); err == nil { http.Get(target) }`, 0},
		{"second error set only after the validator passed", `err := validateURL(target)
	if err == nil && target == "" { err = errEmpty }
	if err != nil { return }
	http.Get(target)`, 0},
		{"error is only logged", `if err := validateURL(target); err != nil { log(err) }
	http.Get(target)`, 1},
		{"error replaced before the check", `err := validateURL(target)
	err = prepare()
	if err != nil { return }
	http.Get(target)`, 1},
		{"error replaced in the check of another call", `err := validateURL(target)
	if err = prepare(); err == nil { log(err) }
	if err != nil { return }
	http.Get(target)`, 1},
		{"error replaced by a range loop", `err := validateURL(target)
	for _, err = range warnings { log(err) }
	if err != nil { return }
	http.Get(target)`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := strings.Replace(booleanGuardSource(tt.body), "raw string) bool { return raw != \"\" }", "raw string) error { return check(raw) }", 1)
			unit := parseOne(t, "handler.go", source)
			if findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{}); len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}

// TestRequestControlledURLNilResults checks that nil means success only for an error.
// A validator that returns the parsed address uses nil to refuse the text.
// Returns no value.
func TestRequestControlledURLNilResults(t *testing.T) {
	const parsed = `func validateURL(raw string) *url.URL { return allowed[raw] }`
	const failing = `func validateURL(raw string) error { return check(raw) }`
	tests := []struct {
		name      string
		validator string
		body      string
		want      int
	}{
		{"nil address refuses the text", parsed, `checked := validateURL(target)
	if checked == nil { http.Get(target) }`, 1},
		{"nil address named like an error", parsed, `err := validateURL(target)
	if err != nil { return }
	http.Get(target)`, 1},
		{"error under another name", failing, `problem := validateURL(target)
	if problem != nil { return }
	http.Get(target)`, 0},
		{"unknown result from another package", "", `checked := urls.Validate(target)
	if checked == nil { http.Get(target) }`, 1},
		{"error from another package", "", `err := urls.Validate(target)
	if err != nil { return }
	http.Get(target)`, 0},
		{"declared error from another package", "", `var problem error
	problem = urls.Validate(target)
	if problem != nil { return }
	http.Get(target)`, 0},
		{"declared address from another package", "", `var err *url.URL
	err = urls.Validate(target)
	if err == nil { http.Get(target) }`, 1},
		{"numbered error from another file", "", `err2 := validateURL(target)
	if err2 != nil { return }
	http.Get(target)`, 0},
		{"short error name from another file", "", `e := validateURL(target)
	if e != nil { return }
	http.Get(target)`, 0},
		{"address whose name starts like a problem", "", `issuer := validateURL(target)
	if issuer != nil { return }
	http.Get(target)`, 1},
		{"list of errors", `func validateURL(raw string) []error { return check(raw) }`, `found := validateURL(target)
	if found != nil { return }
	http.Get(target)`, 0},
		{"own error type", `type refusal struct{}
func (*refusal) Error() string { return "refused" }
func validateURL(raw string) *refusal { return check(raw) }`, `answer := validateURL(target)
	if answer != nil { return }
	http.Get(target)`, 0},
		{"own type without an error method", `type address struct{}
func validateURL(raw string) *address { return check(raw) }`, `answer := validateURL(target)
	if answer != nil { return }
	http.Get(target)`, 1},
		{"error type of another package", `func validateURL(raw string) *model.AppError { return check(raw) }`, `answer := validateURL(target)
	if answer != nil { return }
	http.Get(target)`, 0},
		{"error from a method", `type checker struct{}
func (checker) validateURL(raw string) error { return check(raw) }`, `var rules checker
	answer := rules.validateURL(target)
	if answer != nil { return }
	http.Get(target)`, 0},
		{"address from a method", `type checker struct{}
func (checker) validateURL(raw string) *url.URL { return allowed[raw] }`, `var rules checker
	err := rules.validateURL(target)
	if err != nil { return }
	http.Get(target)`, 1},
		{"field whose type is declared elsewhere", `type checker struct{ urls other.Checker }
func (checker) validateURL(raw string) error { return check(raw) }`, `var rules checker
	checked := rules.urls.validateURL(target)
	if checked == nil { http.Get(target) }`, 1},
		{"package function named like a method", `type checker struct{}
func (checker) Validate(raw string) error { return check(raw) }`, `answer := urls.Validate(target)
	if answer != nil { return }
	http.Get(target)`, 1},
		{"error from a function variable", `var validateURL = func(raw string) error { return check(raw) }`, `answer := validateURL(target)
	if answer != nil { return }
	http.Get(target)`, 0},
		{"address from a local function", "", `validateURL := func(raw string) *url.URL { return allowed[raw] }
	err := validateURL(target)
	if err != nil { return }
	http.Get(target)`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := strings.Replace(booleanGuardSource(tt.body), "func validateURL(raw string) bool { return raw != \"\" }", tt.validator, 1)
			unit := parseOne(t, "handler.go", source)
			if findings := (RequestControlledURLRule{}).AnalyzeUnit(unit, Context{}); len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}

// booleanGuardSource wraps a handler body with a request-derived target and a stub boolean validator; the body supplies the guard and the fetch.
// It returns the full Go source of package handler, with body inserted verbatim into fetch after target is read from the url form value.
func booleanGuardSource(body string) string {
	return `// Package handler is a test package.
package handler

import "net/http"

func validateURL(raw string) bool { return raw != "" }

func fetch(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("url")
	` + body + `
}
`
}
