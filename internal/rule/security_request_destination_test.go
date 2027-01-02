// Package rule tests which redirect targets and request URLs let a visitor choose the site.
//
// Each case is the body of one handler. A mismatch means gruff-go flags a target that cannot leave the site, or misses one that can.
package rule

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDestinationSiteSettledBeforeVisitorText checks both request rules on targets that mix fixed text with request data.
//
// Routing a request does not establish that its decoded path is a local redirect target.
// Returns no value.
func TestDestinationSiteSettledBeforeVisitorText(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"own host, port and path through Sprintf", `http.Redirect(w, r, fmt.Sprintf("https://%s:%d%s", r.Host, port, r.RequestURI), 301)`, 0},
		{"own query added in a branch", `target := "/login"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, 302)`, 0},
		{"own URL with its host replaced", `target := *r.URL
	target.Host = "app.example"
	http.Redirect(w, r, target.String(), 302)`, 0},
		{"own path behind a configured address and a question mark", `http.Redirect(w, r, base+"?next="+r.URL.Path, 302)`, 0},
		{"write to a value without a name", `target := r.FormValue("page")
	(<-boxes).label = "sent"
	http.Redirect(w, r, "/pages/"+target, 302)`, 0},
		{"own path with a slash added", `http.Redirect(w, r, r.URL.Path+"/", 301)`, 1},
		{"own URL with a slash added to its path", `target := *r.URL
	target.Path += "/"
	http.Redirect(w, r, target.String(), 301)`, 1},
		{"own URL with a fixed path", `target := *r.URL
	target.Path = "/login"
	http.Redirect(w, r, target.String(), 302)`, 0},
		{"own path in a page that serves a fixed handler", `page := func(http.ResponseWriter, string) {}
	if r.URL.Path != "/" {
		http.Redirect(w, r, r.URL.Path+"/", 301)
		return
	}
	visits.count(w, r)
	page(w, "index")
	profiler.ServeHTTP(w, r)`, 1},

		{"own path in middleware", `if r.URL.Path != "/" {
		http.Redirect(w, r, r.URL.Path+"/", 301)
		return
	}
	next.ServeHTTP(w, r)`, 1},
		{"own URL with a slash added in middleware around a function", `if r.URL.Path != "/" {
		target := *r.URL
		target.Path += "/"
		http.Redirect(w, r, target.String(), 301)
		return
	}
	next(w, r.WithContext(ctx))`, 1},
		{"own path after a slash", `http.Redirect(w, r, "/"+r.URL.Path, 301)`, 1},
		{"own path without its folder", `http.Redirect(w, r, r.URL.Path[4:], 302)`, 1},
		{"own path before submitted text", `http.Redirect(w, r, r.URL.Path+r.FormValue("page"), 302)`, 1},
		{"own URL with a scheme but no host", `target := *r.URL
	target.Scheme = "https"
	http.Redirect(w, r, target.String(), 301)`, 1},
		{"own URL with a submitted path", `target := *r.URL
	target.Path = r.FormValue("page")
	http.Redirect(w, r, target.String(), 302)`, 1},
		{"own query cleaned together with the path", `http.Redirect(w, r, path.Join("", "/query?"+r.URL.RawQuery), 302)`, 1},
		{"slash after a configured address that may be empty", `http.Redirect(w, r, base+"/"+r.FormValue("page"), 302)`, 1},
		{"own URL with a submitted host", `target := *r.URL
	target.Host = r.FormValue("host")
	http.Redirect(w, r, target.String(), 302)`, 1},
		{"fixed folder dropped in a branch", `target := "/pages/"
	if port == 443 {
		target = ""
	}
	http.Redirect(w, r, target+r.FormValue("page"), 302)`, 1},

		{"request to a path on a configured address", `http.Get(base + r.URL.Path + "?" + r.URL.RawQuery)`, 0},
		{"request to the path alone on a fixed host", `http.Get("https://api.example.com" + r.URL.Path)
	http.Get("https://api.example.com" + r.URL.EscapedPath())`, 0},
		{"request to a page of a configured address", `http.Get(base + "&page=" + r.FormValue("page"))`, 0},
		{"next page behind a configured login address", `http.Redirect(w, r, base+"&next="+r.FormValue("next"), 302)`, 0},
		{"next page behind a relative login address", `http.Redirect(w, r, "login&next="+r.FormValue("next"), 302)`, 0},
		// "GET a:@evil.example/ HTTP/1.1" is a valid request line, and "https://api.example.com" + "a:@evil.example/" is a request to evil.example.
		{"request to a fixed host with the raw request line", `http.Get("https://api.example.com" + r.RequestURI)`, 1},
		{"request to a fixed host with the visitor's whole address", `http.Get("https://api.example.com" + r.URL.String())`, 1},
		{"request to a fixed host with the address without its scheme", `http.Get("https://api.example.com" + r.URL.RequestURI())`, 1},
		{"request to a fixed host followed by an ampersand", `http.Get("https://example.com&" + r.FormValue("page"))`, 1},
		{"redirect to a fixed host followed by an ampersand", `http.Redirect(w, r, "https://example.com&"+r.FormValue("next"), 302)`, 1},
		{"request to a fixed host without a slash", `http.Get("https://api.example.com" + r.FormValue("page"))`, 1},
		{"request to a fixed host after the first slash was cut off", `r.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")
	http.Get("https://api.example.com" + r.URL.String())`, 1},
		{"request to the host the visitor named", `http.Get("https://" + r.Host + "/status")`, 1},
		// Without its domain, evil.example.proxy.example leads to evil.example.
		{"own host without its domain", `http.Redirect(w, r, "https://" + strings.TrimSuffix(r.Host, ".proxy.example") + r.URL.Path, 301)`, 1},
		{"own host with its domain replaced by nothing", `http.Redirect(w, r, "https://" + strings.Replace(r.Host, ".proxy.example", "", 1), 301)`, 1},
		{"own host without its domain in a variable", `host := strings.TrimSuffix(r.Host, ".proxy.example")
	http.Redirect(w, r, "https://" + strings.ToLower(host) + r.URL.Path, 301)`, 1},
		{"own host moved to another domain", `http.Redirect(w, r, "https://" + strings.TrimSuffix(r.Host, ".old.example") + ".new.example" + r.URL.Path, 301)
	http.Redirect(w, r, "https://" + strings.Replace(r.Host, "old.example", "new.example", 1) + r.URL.Path, 301)`, 0},
		{"own host without its port or www", `http.Redirect(w, r, "https://" + strings.TrimSuffix(r.Host, ":80") + r.URL.Path, 301)
	http.Redirect(w, r, "https://" + strings.Split(r.Host, ":")[0] + r.URL.Path, 301)
	http.Redirect(w, r, "https://" + strings.TrimPrefix(r.Host, "www.") + r.URL.Path, 301)`, 0},
		{"address that a range loop replaces", `target := "https://api.example.com/"
	for _, target = range r.URL.Query()["url"] {
		http.Get(target + "?q=" + r.URL.RawQuery)
	}`, 1},
		{"address that a loop replaces for its next round", `target := "https://api.example.com/"
	for page := 0; page < 2; page++ {
		http.Get(target + "?q=" + r.URL.RawQuery)
		target = r.FormValue("url")
	}`, 1},
		{"address that a loop replaces together with another value", `target, page := "https://api.example.com/", 0
	for page < 2 {
		http.Get(target + "?q=" + r.URL.RawQuery)
		page, target = 2, r.FormValue("url")
	}`, 1},
		{"address that the header of a statement replaces", `target := "https://api.example.com/"
	if target = r.FormValue("url"); target == "" {
		return
	} else {
		http.Get(target + "?q=" + r.URL.RawQuery)
	}
	switch target = r.FormValue("url"); {
	case target != "":
		http.Get(target + "?q=" + r.URL.RawQuery)
	}
	for target = r.FormValue("url"); target != ""; {
		http.Get(target + "?q=" + r.URL.RawQuery)
	}`, 3},
		{"address that the header of a loop replaces for the next round", `for target := "https://api.example.com/"; target != ""; target = r.FormValue("url") {
		http.Get(target + "?q=" + r.URL.RawQuery)
	}`, 1},
		{"address that a loop starts with and then replaces", `var target string
	for target = "https://api.example.com/"; target != ""; {
		http.Get(target + "?q=" + r.URL.RawQuery)
		target = r.FormValue("url")
	}`, 1},
		{"visitor's address that the header of an if replaces with a fixed one", `target := r.FormValue("url")
	if target = "https://api.example.com/"; target != "" {
		http.Get(target + "?q=" + r.URL.RawQuery)
	}`, 0},
		{"field whose address a function gets", `var target struct{ url, label string }
	target.url = "https://api.example.com/"
	fill(&target.label, r)
	http.Get(target.url + "?q=" + r.URL.RawQuery)
	fill(&target.url, r)
	http.Get(target.url + "?q=" + r.URL.RawQuery)`, 2},
		{"field beside one whose address a function gets", `var target struct{ url, label string }
	target.url = "https://api.example.com/"
	fill(&target.label, r)
	http.Get(target.url + "?q=" + r.URL.RawQuery)`, 0},
		{"field that a closure replaces", `var target struct{ url string }
	target.url = "https://api.example.com/"
	change := func() { target.url = r.FormValue("url") }
	change()
	http.Get(target.url + "?q=" + r.URL.RawQuery)`, 1},
		{"address that a loop sets again in every round", `target := ""
	for page := 0; page < 2; page++ {
		target = "https://api.example.com/"
		http.Get(target + "?q=" + r.URL.RawQuery)
		target = r.FormValue("url")
	}`, 0},
		{"fixed address with the visitor's text in its query, built for the next round", `target := "https://api.example.com/"
	for page := 0; page < 2; page++ {
		http.Get(target + "?q=" + r.URL.RawQuery)
		target = "https://api.example.com/?page=" + r.FormValue("page")
	}`, 0},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			unit := parseOne(t, "handler.go", `package handler

import (
	"fmt"
	"net/http"
	"path"
	"strings"
)

var base string
var profiler http.Handler

func handle(w http.ResponseWriter, r *http.Request, port int, boxes chan *box, visits *counter, next http.HandlerFunc) {
	`+test.body+`
}`)
			findings := append(OpenRedirectRule{}.AnalyzeUnit(unit, Context{}), RequestControlledURLRule{}.AnalyzeUnit(unit, Context{})...)
			if len(findings) != test.want {
				t.Fatalf("findings = %#v, want %d", findings, test.want)
			}
		})
	}
}

// TestRequestHostFollowsWritesInTheFunction checks which writes can change the host before a request, including writes in statement headers.
//
// A line marked "reports" is reached after the visitor's text was written to that host. The other requests keep a host the visitor did not pick.
// Returns no value.
func TestRequestHostFollowsWritesInTheFunction(t *testing.T) {
	code := `package handler

import (
	"net/http"
	"strings"
)

var shared string

type service struct{ host, Domain, Host, HostName string }

func parameter(r *http.Request, host string) {
	http.Get("https://" + host + "/before?" + r.URL.RawQuery)
	host = r.FormValue("host")
	http.Get("https://" + host + "/after?" + r.URL.RawQuery) // reports
}

func result(r *http.Request) (host string) {
	host = r.FormValue("host")
	http.Get("https://" + host + "/status?" + r.URL.RawQuery) // reports
	return host
}

func variable(r *http.Request) {
	shared = r.FormValue("host")
	http.Get("https://" + shared + "/status?" + r.URL.RawQuery) // reports
}

func plainSwitch(r *http.Request, v int) {
	target := "https://api.example.com/" + r.FormValue("page")
	switch target = r.FormValue("url"); v {
	case 1:
		http.Get(target) // reports
	}
}

func typeSwitch(r *http.Request, v any) {
	target := "https://api.example.com/" + r.FormValue("page")
	switch target = r.FormValue("url"); v.(type) {
	case int:
		http.Get(target) // reports
	}
}

func loop(r *http.Request, pages int) {
	target := "https://api.example.com/" + r.FormValue("page")
	for i := 0; i < pages; target = r.FormValue("url") {
		http.Get(target) // reports
		i++
	}
}

func nestedLoop(r *http.Request, pages int) {
	target := "https://api.example.com/" + r.FormValue("page")
	for range 3 {
		for i := 0; i < pages; target = r.FormValue("url") {
			http.Get(target) // reports
			i++
		}
	}
}

func (s *service) field(r *http.Request) {
	http.Get("https://" + s.host + "/before?" + r.URL.RawQuery)
	s.host = r.FormValue("host")
	http.Get("https://" + s.host + "/after?" + r.URL.RawQuery) // reports
	http.Get("https://" + strings.TrimSpace(s.host) + "/after?" + r.URL.RawQuery) // reports
}

func (s *service) neighbour(r *http.Request) {
	s.Domain = r.FormValue("domain")
	s.Host = "api.example.com"
	http.Get("https://" + s.Domain + "/status?" + r.URL.RawQuery) // reports
}

func (s *service) longerName(r *http.Request) {
	s.HostName = r.FormValue("host")
	s.Host = "api.example.com"
	http.Get("https://" + s.HostName + "/status?" + r.URL.RawQuery) // reports
}

func (s *service) appended(r *http.Request) {
` + strings.Repeat("\ts.host = s.host + \"a\"\n", 9) + `	http.Get("https://" + s.host + "/status?" + r.URL.RawQuery)
}
`
	want := []int{}
	for index, line := range strings.Split(code, "\n") {
		if strings.HasSuffix(line, "// reports") {
			want = append(want, index+1)
		}
	}
	got := []int{}
	for _, found := range (RequestControlledURLRule{}).AnalyzeUnit(parseOne(t, "handler.go", code), Context{}) {
		got = append(got, found.Location.Line)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("reported lines = %v, want %v", got, want)
	}
}

// TestDestinationTextStopsGrowing keeps a value that doubles on every line from filling the memory: 28 such lines once took 802 MB.
//
// The first loop fails as soon as a text passes the limit, before the scan of 60 lines below could exhaust the machine that runs this test.
// Returns no value.
func TestDestinationTextStopsGrowing(t *testing.T) {
	shapes := []string{textVisitor}
	for line := 1; line <= 60; line++ {
		shapes = joinShapes(shapes, shapes)
		if longest := len(slices.MaxFunc(shapes, func(a, b string) int { return len(a) - len(b) })); longest > 2*destinationLengthLimit {
			t.Fatalf("text has %d characters after %d lines, want at most %d", longest, line, 2*destinationLengthLimit)
		}
	}
	unit := parseOne(t, "handler.go", `package handler

import "net/http"

func handle(r *http.Request) {
	target := r.FormValue("target")
`+strings.Repeat("\ttarget += target\n", 60)+`	http.Get("https://api.example.com/" + target)
	http.Get(target)
}
`)
	findings := RequestControlledURLRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 || findings[0].Location.Line != 68 {
		t.Fatalf("findings = %#v, want only the request on line 68, which the visitor picks completely", findings)
	}
}

// TestRepeatedURLRewritesAreReadQuickly rewrites the request's URL 24 times from its own parts, which once doubled the work with every line.
//
// The first target of each handler is still reported and the second, on a fixed site, is not. Returns no value.
func TestRepeatedURLRewritesAreReadQuickly(t *testing.T) {
	for _, rewrite := range []string{
		`r.URL = &url.URL{Path: r.URL.Path + "/a"}`,
		`if r.Method == "PUT" { r.URL = &url.URL{Path: r.URL.Path + "/a"} }`,
		`r.URL = &url.URL{Path: r.URL.Path, RawQuery: r.URL.String()}`,
		`r = &http.Request{URL: r.URL}`,
		`*r.URL = url.URL{Path: r.URL.Path}`,
	} {
		unit := parseOne(t, "handler.go", "package handler\n\nimport (\n\t\"net/http\"\n\t\"net/url\"\n)\n\nfunc handle(w http.ResponseWriter, r *http.Request) {\n"+
			strings.Repeat(rewrite+"\n", 24)+`http.Redirect(w, r, r.URL.Path, 302)
http.Redirect(w, r, "https://app.example/"+r.URL.Path, 302)
}
`)
		started := time.Now()
		findings := OpenRedirectRule{}.AnalyzeUnit(unit, Context{})
		if elapsed := time.Since(started); elapsed > 2*time.Second {
			t.Fatalf("%s: read in %s, want at most 2s", rewrite, elapsed)
		}
		if len(findings) != 1 || findings[0].Location.Line != 33 {
			t.Errorf("%s: findings = %#v, want only the redirect on line 33", rewrite, findings)
		}
	}
}
