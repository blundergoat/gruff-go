// Package rule tests security.plaintext-transport-literal.
//
// These fixtures pin when an http:// URL passed to a net/http client becomes a finding, and when a loopback, unresolved or unsent URL stays quiet.
package rule

import (
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// TestPlaintextTransportLiteralRule checks the finding a developer sees when a net/http client is given an http:// URL for a remote host.
//
// Package-level calls, request constructors, http.DefaultClient, a local http.Client, a constant and a Sprintf format all report.
// Loopback, link-local and metadata hosts, https, a host from a variable, URLs never sent and non-client receivers stay quiet.
// Returns no value.
func TestPlaintextTransportLiteralRule(t *testing.T) {
	tests := []struct {
		name     string
		code     string
		want     int
		wantHost string
	}{
		{
			name: "http.Get with a remote literal reports",
			code: `package sample

import "net/http"

func status() (*http.Response, error) {
	return http.Get("http://api.example.org/v1/status")
}
`,
			want: 1,
		},
		{
			name: "request constructors with a remote literal report",
			code: `package sample

import (
	"context"
	"io"
	"net/http"
)

func build(ctx context.Context, body io.Reader) {
	_, _ = http.NewRequest(http.MethodPost, "http://payments.internal:8080/charge", body)
	_, _ = http.NewRequestWithContext(ctx, http.MethodGet, "http://user:secret@reports.example.net/daily", nil)
}
`,
			want: 2,
		},
		{
			name: "each call uses its current local URL binding",
			code: `package sample
import "net/http"
const endpoint = "http://shadowed.example.org"
func fetch() {
	endpoint := "http://api.example.org"
	_, _ = http.Get(endpoint)
	endpoint = "https://api.example.org"
	_, _ = http.Get(endpoint)
}
func accepts(endpoint string) { _, _ = http.Get(endpoint) }
`,
			want:     1,
			wantHost: "api.example.org",
		},
		{
			name: "closure can use a captured client and stable URL",
			code: `package sample
import "net/http"
func fetch() func() {
	url := "http://api.example.org"
	client := &http.Client{}
	return func() { _, _ = client.Get(url) }
}
`,
			want: 1,
		},
		{
			name: "package constant with a path appended reports",
			code: `package sample

import "net/http"

const baseURL = "http://api.example.org"

func fetch(path string) (*http.Response, error) {
	return http.Get(baseURL + "/v1/" + path)
}
`,
			want: 1,
		},
		{
			name: "local client, DefaultClient and Sprintf report",
			code: `package sample

import (
	"fmt"
	"net/http"
	"time"
)

func send(name string) {
	client := &http.Client{Timeout: time.Second}
	_, _ = client.Post("http://ingest.example.net/events", "application/json", nil)
	_, _ = http.DefaultClient.Head("http://ingest.example.net/health")
	endpoint := "http://metrics.example.net/push"
	_, _ = client.Get(endpoint)
	_, _ = http.Get(fmt.Sprintf("http://metrics.example.net/%s", name))
}
`,
			want: 4,
		},
		{
			name: "loopback hosts stay quiet",
			code: `package sample

import "net/http"

func probe() {
	_, _ = http.Get("http://localhost:8080/healthz")
	_, _ = http.Get("http://127.0.0.1:9000/metrics")
	_, _ = http.Get("http://[::1]:8443/ready")
	_, _ = http.Get("http://[::ffff:127.0.0.1]:8080/")
	_, _ = http.Get("http://dev.localhost/")
}
`,
			want: 0,
		},
		{
			name: "names that no public name server knows stay quiet",
			code: `package sample

import "net/http"

func dialUnixSocket(client *http.Client) {
	restart, _ := http.NewRequest(http.MethodPost, "http://unused/restart", nil)
	status, _ := http.NewRequest(http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status", nil)
	_, _ = client.Do(restart)
	_, _ = client.Do(status)
}
`,
			want: 0,
		},
		{
			name: "DNS names that only start like local addresses report",
			code: `package sample

import "net/http"

func fetch() {
	_, _ = http.Get("http://127.api.example/v1/")
	_, _ = http.Get("http://169.254.example.net/v1/")
}
`,
			want: 2,
		},
		{
			name: "link-local and cloud metadata hosts stay quiet",
			code: `package sample

import "net/http"

const identityMetadataURL = "http://metadata/computeMetadata/v1/instance/service-accounts/default/identity"

func identity() {
	_, _ = http.NewRequest(http.MethodGet, identityMetadataURL, nil)
	_, _ = http.Get("http://169.254.169.254/latest/meta-data/")
	_, _ = http.Get("http://[fe80::a9fe:a9fe]/latest/meta-data/")
	_, _ = http.Get("http://metadata.google.internal/computeMetadata/v1/")
}
`,
			want: 0,
		},
		{
			name: "host that only starts like a metadata name reports",
			code: `package sample

import "net/http"

func fetch() {
	_, _ = http.Get("http://metadata.example.org/v1/")
}
`,
			want: 1,
		},
		{
			name: "https and a host supplied by a variable stay quiet",
			code: `package sample

import (
	"fmt"
	"net/http"
)

func fetch(host, path string) {
	_, _ = http.Get("https://api.example.org/v1/status")
	_, _ = http.NewRequest(http.MethodGet, "http://"+host+path, nil)
	_, _ = http.Get(fmt.Sprintf("http://%s/status", host))
}
`,
			want: 0,
		},
		{
			name: "URLs never sent to a client stay quiet",
			code: `package sample

import (
	"fmt"
	"net/http"
)

// docsURL points at the public manual, see http://docs.example.org/manual.
const docsURL = "http://docs.example.org/manual"

type envelope struct {
	Body string ` + "`xml:\"http://schemas.example.org/soap Body\"`" + `
}

func describe(w http.ResponseWriter) {
	fmt.Fprintln(w, "read the manual at", docsURL)
}
`,
			want: 0,
		},
		{
			name: "Get on a value that is not an http client stays quiet",
			code: `package sample

import "net/http"

type cache struct{}

func (cache) Get(key string) string { return key }

func lookup(store cache, _ *http.Request) string {
	return store.Get("http://api.example.org/v1/status")
}
`,
			want: 0,
		},
		{
			name: "file without net/http stays quiet",
			code: `package sample

type client struct{}

func (client) Get(url string) string { return url }

func fetch(http client) string {
	return http.Get("http://api.example.org/v1/status")
}
`,
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "sample.go", tt.code)
			findings := PlaintextTransportLiteralRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
			if tt.wantHost != "" && findings[0].Metadata["host"] != tt.wantHost {
				t.Errorf("host = %v, want %q", findings[0].Metadata["host"], tt.wantHost)
			}
		})
	}
}

// TestPlaintextTransportReadsSiblingConstants checks that a URL constant declared in another file of the package is resolved.
//
// A remote http:// constant in a sibling file reports at the client call. A same-named constant in another package's file does not,
// and neither does one declared only in a _test.go file, which a production build never compiles.
// Returns no value.
func TestPlaintextTransportReadsSiblingConstants(t *testing.T) {
	code := "package sample\n\nimport \"net/http\"\n\nfunc fetch() { _, _ = http.Get(serviceURL) }\n"
	sibling := parseOne(t, "nested/pkg/config.go", "package sample\n\nconst serviceURL = \"http://billing.example.net/api\"\n")
	otherPackage := parseOne(t, "other/config.go", "package other\n\nconst serviceURL = \"http://billing.example.net/api\"\n")
	testFile := parseOne(t, "nested/pkg/config_test.go", "package sample\n\nconst serviceURL = \"http://billing.example.net/api\"\n")
	tests := []struct {
		name     string
		siblings []parser.Unit
		want     int
	}{
		{"sibling constant reports", []parser.Unit{sibling}, 1},
		{"constant in another package stays quiet", []parser.Unit{otherPackage}, 0},
		{"constant in a test file stays quiet", []parser.Unit{testFile}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "nested/pkg/fetch.go", code)
			findings := PlaintextTransportLiteralRule{}.AnalyzeUnit(unit, Context{ProjectUnits: tt.siblings})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}
