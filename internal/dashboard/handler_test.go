// Package dashboard handler tests cover routing, scan execution, and form state.
//
// They run the handler behind local httptest servers and call the package's form, command and scan helpers directly.
// A failure means the page, report, form defaults or command that gruff-go dashboard gives a user has drifted.
package dashboard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/report"
)

// TestHandlerServesShellOnRoot verifies the root path returns the dashboard shell HTML.
// A failure means a user opening the dashboard root no longer gets the page title, controls panel, scan form or report frame.
// Returns no value.
func TestHandlerServesShellOnRoot(t *testing.T) {
	handler := NewHandler(Options{ProjectRoot: "/tmp/proj"})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	resp, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if contentType := resp.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "text/html") {
		t.Fatalf("Content-Type = %q", contentType)
	}
	body, _ := io.ReadAll(resp.Body)
	for _, fragment := range []string{
		`<title>gruff-go dashboard</title>`,
		`id="controls-toggle"`,
		`id="controls-panel"`,
		`id="report-frame"`,
		`<form id="scan-form"`,
	} {
		if !strings.Contains(string(body), fragment) {
			t.Errorf("shell missing fragment %q", fragment)
		}
	}
}

// TestHandlerScanRendersReportWithMetadata asserts /scan returns HTML with embedded metadata.
// A failure means a scan run from the dashboard form no longer returns a report page carrying the gruff-scan-complete metadata.
// Returns no value.
func TestHandlerScanRendersReportWithMetadata(t *testing.T) {
	tempDir := t.TempDir()
	handler := NewHandler(Options{ProjectRoot: tempDir, FailOn: "medium"})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	resp, err := http.Get(server.URL + "/scan?project=" + tempDir + "&paths=&scanScope=full&failOn=medium")
	if err != nil {
		t.Fatalf("GET /scan: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	if !strings.Contains(html, "<!DOCTYPE html>") {
		t.Errorf("scan response is not HTML; body: %s", html)
	}
	if !strings.Contains(html, `id="gruff-dashboard-meta"`) {
		t.Error("scan response should include postMessage metadata script")
	}
	if !strings.Contains(html, `"type":"gruff-scan-complete"`) {
		t.Error("scan response metadata should declare gruff-scan-complete")
	}
}

// TestHandlerScanMetadataCommandIncludesParityFlags verifies CLI parity flags appear in metadata.
//
// The warning threshold makes the fixture's upper-band warning produce exit code 1.
// A failure means the metadata command text differs from the expected flags and path; it is compared as text, not rerun as a scan.
// Returns no value.
func TestHandlerScanMetadataCommandIncludesParityFlags(t *testing.T) {
	project := t.TempDir()
	writeFile(t, filepath.Join(project, ".gitignore"), "ignored/\n")
	writeFile(t, filepath.Join(project, "ignored", "complex.go"), dashboardComplexFixture())

	handler := NewHandler(Options{ProjectRoot: project, FailOn: "warning"})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	query := url.Values{
		"project":           {project},
		"paths":             {"ignored/complex.go"},
		"scanScope":         {"full"},
		"failOn":            {"warning"},
		"includeIgnored":    {"1"},
		"reportInteractive": {"1"},
	}

	resp, err := http.Get(server.URL + "/scan?" + query.Encode())
	if err != nil {
		t.Fatalf("GET /scan: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	// The request names this file directly, which bypasses .gitignore, so this finding does not prove includeIgnored reached discovery.
	if !strings.Contains(html, "complexity.cognitive") {
		t.Fatalf("scan should include ignored fixture finding; body:\n%s", html)
	}
	metadata := extractScanMetadata(t, html)
	// Exit code 1 is the failing exit for a finding at or above failOn, here the fixture's upper-band warning.
	if metadata.ExitCode != 1 {
		t.Fatalf("metadata exitCode = %d, want 1", metadata.ExitCode)
	}
	wantCommand := "gruff-go analyse --format html --report-interactive --include-ignored --fail-on warning ignored/complex.go"
	if metadata.Command != wantCommand {
		t.Fatalf("metadata command = %q, want %q", metadata.Command, wantCommand)
	}
}

// TestRunScanUsesProjectRootConfigWithoutChangingWorkingDirectory checks runScan reads the project's .gruff-go.yaml and leaves cwd as it was.
// A failure means the size.file-length finding from maxLines 1 is missing, the report root is not the project, or the cwd moved.
// Returns no value.
func TestRunScanUsesProjectRootConfigWithoutChangingWorkingDirectory(t *testing.T) {
	originalWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	// Restoring the cwd here keeps a runScan that wrongly calls chdir from breaking later tests in this package.
	t.Cleanup(func() {
		if err := os.Chdir(originalWD); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	})

	project := t.TempDir()
	writeFile(t, filepath.Join(project, ".gruff-go.yaml"), `
schemaVersion: gruff-go.config.v0.1
rules:
  size.file-length:
    thresholds:
      maxLines: 1
`)
	writeFile(t, filepath.Join(project, "short.go"), "package sample\n\nfunc ok() {}\n")

	reportData, err := runScan(context.Background(), scanRunOptions{
		projectRoot: project,
		paths:       []string{"."},
		failOn:      "medium",
	})
	if err != nil {
		t.Fatalf("runScan: %v", err)
	}
	if got, err := os.Getwd(); err != nil || got != originalWD {
		t.Fatalf("cwd after runScan = %q, %v; want %q", got, err, originalWD)
	}
	if !hasFinding(reportData.Findings, "size.file-length") {
		t.Fatalf("findings missing size.file-length from project .gruff-go.yaml: %#v", reportData.Findings)
	}
	if reportData.Run.WorkingDirectory != filepath.ToSlash(project) {
		t.Fatalf("report root = %q, want %q", reportData.Run.WorkingDirectory, filepath.ToSlash(project))
	}
}

// hasFinding reports whether the slice contains any finding with the given rule ID.
// It compares ruleID with the RuleID of each entry in findings exactly, so a nil or empty findings slice gives false.
func hasFinding(findings []finding.Finding, ruleID string) bool {
	for _, item := range findings {
		if item.RuleID == ruleID {
			return true
		}
	}
	return false
}

// TestRunScanRespectsCanceledContext checks runScan returns context.Canceled on cancel.
// A failure means runScan ignored the canceled context or wrapped the error, which the direct err != context.Canceled check rejects.
// Returns no value.
func TestRunScanRespectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := runScan(ctx, scanRunOptions{
		projectRoot: t.TempDir(),
		failOn:      "medium",
	})
	if err == nil {
		t.Fatal("expected runScan to return context cancellation")
	}
	if err != context.Canceled {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// TestHandlerScanReturnsErrorDocOnInvalidProject ensures invalid projects produce an error page.
// A failure means a user who enters a missing project path gets something other than the Scan failed page.
// Returns no value.
func TestHandlerScanReturnsErrorDocOnInvalidProject(t *testing.T) {
	handler := NewHandler(Options{})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	resp, err := http.Get(server.URL + "/scan?project=/nonexistent/path/to/project")
	if err != nil {
		t.Fatalf("GET /scan: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	if !strings.Contains(html, "Scan failed") {
		t.Errorf("invalid project should produce error doc; got: %s", html)
	}
}

// writeFile writes a file in the test tree, creating directories as needed.
// It writes content to path, truncating an existing file, and calls t.Fatalf if parent-directory creation or writing fails.
// Returns no value.
func writeFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

// TestHandlerRejectsPostOnRoot ensures the root path returns 405 for POST requests.
// Returns no value.
func TestHandlerRejectsPostOnRoot(t *testing.T) {
	handler := NewHandler(Options{})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	resp, err := http.Post(server.URL+"/", "text/plain", strings.NewReader(""))
	if err != nil {
		t.Fatalf("POST /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
}

// TestHandlerUnknownPathIs404 ensures unrecognised routes return a 404 response.
// Returns no value.
func TestHandlerUnknownPathIs404(t *testing.T) {
	handler := NewHandler(Options{})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	resp, err := http.Get(server.URL + "/unknown")
	if err != nil {
		t.Fatalf("GET /unknown: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

// TestStateFromQueryAppliesDefaults verifies missing query keys fall back to option defaults.
// A failure means a dashboard opened without query parameters no longer pre-fills the project, paths and failOn it was started with.
// Returns no value.
func TestStateFromQueryAppliesDefaults(t *testing.T) {
	opts := Options{
		ProjectRoot:  "/repo",
		Paths:        []string{"internal"},
		ConfigPath:   ".gruff-go.yaml",
		BaselinePath: "baseline.json",
		FailOn:       "error",
	}
	values := map[string][]string{}
	state := stateFromQuery(opts, values)
	if state.Project != "/repo" {
		t.Errorf("project = %q, want /repo", state.Project)
	}
	if state.Paths != "internal" {
		t.Errorf("paths = %q, want internal", state.Paths)
	}
	if state.FailOn != "error" {
		t.Errorf("failOn = %q, want error", state.FailOn)
	}
}

// TestStateFromQueryOverridesDefaults verifies explicit query values override defaults.
// A failure means a scan request that sets project, failOn or reportInteractive would get the server defaults instead.
// Returns no value.
func TestStateFromQueryOverridesDefaults(t *testing.T) {
	opts := Options{ProjectRoot: "/repo", FailOn: "advisory"}
	values := map[string][]string{
		"project":           {"/elsewhere"},
		"failOn":            {"error"},
		"reportInteractive": {"1"},
	}
	state := stateFromQuery(opts, values)
	if state.Project != "/elsewhere" {
		t.Errorf("project override failed: %q", state.Project)
	}
	if state.FailOn != "error" {
		t.Errorf("failOn override failed: %q", state.FailOn)
	}
	if state.ReportInteractive != "1" {
		t.Errorf("reportInteractive should be 1, got %q", state.ReportInteractive)
	}
}

// TestBuildScanOptionsIncludeIgnoredFromQuery checks query state propagates IncludeIgnored.
// A failure means includeIgnored=1 from the form would not reach the scan, so gitignored files would stay skipped.
// Returns no value.
func TestBuildScanOptionsIncludeIgnoredFromQuery(t *testing.T) {
	state := report.DashboardState{
		Project:        "/repo",
		FailOn:         "warning",
		IncludeIgnored: "1",
	}
	scan := buildScanOptions(Options{}, state)
	if !scan.includeIgnored {
		t.Fatalf("includeIgnored should be true when query/state sets it")
	}
}

// TestBuildScanOptionsIncludeIgnoredFromOptionsDefault checks an unset state falls back to Options.IncludeIgnored.
// A failure means a server started with IncludeIgnored on would skip gitignored files whenever the form leaves includeIgnored unset.
// Returns no value.
func TestBuildScanOptionsIncludeIgnoredFromOptionsDefault(t *testing.T) {
	state := report.DashboardState{Project: "/repo", FailOn: "warning"}
	scan := buildScanOptions(Options{IncludeIgnored: true}, state)
	if !scan.includeIgnored {
		t.Fatalf("includeIgnored should be true when Options.IncludeIgnored is true and state is unset")
	}
}

// TestStateFromQueryIncludeIgnoredOverride verifies includeIgnored=1 round-trips.
// Returns no value.
func TestStateFromQueryIncludeIgnoredOverride(t *testing.T) {
	values := map[string][]string{"includeIgnored": {"1"}}
	state := stateFromQuery(Options{}, values)
	if state.IncludeIgnored != "1" {
		t.Fatalf("includeIgnored=1 query should round-trip, got %q", state.IncludeIgnored)
	}
}

// TestDefaultStatePicksUpFailOnFromConfig asserts ADR-010 precedence when the dashboard starts without a --fail-on flag.
//
// defaultState then reads failOn.dashboard from the project config, so the form shows the committed level, not the binary default.
// Returns no value.
func TestDefaultStatePicksUpFailOnFromConfig(t *testing.T) {
	project := t.TempDir()
	writeFile(t, filepath.Join(project, ".gruff-go.yaml"), `
schemaVersion: gruff-go.config.v0.1
failOn:
  dashboard: error
`)
	state := defaultState(Options{ProjectRoot: project})
	if state.FailOn != "error" {
		t.Fatalf("defaultState.FailOn = %q, want %q (from config failOn.dashboard)", state.FailOn, "error")
	}
}

// TestDefaultStateFallsBackToBinaryDefaultWithoutConfig asserts failOn falls back to the binary default none when the project has no config.
// Per the user philosophy that viewing commands are artifact generators, findings never fail a dashboard scan by default; run errors still can.
// Returns no value.
func TestDefaultStateFallsBackToBinaryDefaultWithoutConfig(t *testing.T) {
	project := t.TempDir()
	// No .gruff-go.yaml in project.
	state := defaultState(Options{ProjectRoot: project})
	if state.FailOn != "none" {
		t.Fatalf("defaultState.FailOn = %q, want %q (binary default for dashboard)", state.FailOn, "none")
	}
}

// TestDefaultStateServerFlagBeatsConfig asserts opts.FailOn, the --fail-on flag given when starting the dashboard, wins over failOn.dashboard.
// That is the flag over config over default precedence; a failure means a committed config would override the user's --fail-on flag.
// Returns no value.
func TestDefaultStateServerFlagBeatsConfig(t *testing.T) {
	project := t.TempDir()
	writeFile(t, filepath.Join(project, ".gruff-go.yaml"), `
schemaVersion: gruff-go.config.v0.1
failOn:
  dashboard: error
`)
	state := defaultState(Options{ProjectRoot: project, FailOn: "warning"})
	if state.FailOn != "warning" {
		t.Fatalf("defaultState.FailOn = %q, want %q (opts.FailOn wins over config)", state.FailOn, "warning")
	}
}

// TestDisplayCommandIncludesKeyFlags ensures common CLI flags appear in the rendered command.
//
// ScanScope diff must render as --diff-base HEAD, and the editor link comes from the server Options.
// A failure means a checked flag or path is missing from the display string, which is compared as text, not run.
// Returns no value.
func TestDisplayCommandIncludesKeyFlags(t *testing.T) {
	command := displayCommand(report.DashboardState{
		Project:           "/repo",
		Paths:             "src,internal",
		Config:            ".gruff-go.yaml",
		Baseline:          "baseline.json",
		FailOn:            "high",
		ScanScope:         "diff",
		SkipBaseline:      "",
		IncludeIgnored:    "1",
		ReportInteractive: "1",
	}, Options{EditorLink: "vscode"})
	for _, fragment := range []string{
		"gruff-go analyse --format html",
		"--report-interactive",
		"--report-editor-link vscode",
		"--config .gruff-go.yaml",
		"--baseline baseline.json",
		"--diff-base HEAD",
		"--include-ignored",
		"--fail-on high",
		"src",
		"internal",
	} {
		if !strings.Contains(command, fragment) {
			t.Errorf("displayCommand missing %q in %q", fragment, command)
		}
	}
}

// extractScanMetadata pulls the gruff-dashboard-meta payload out of an HTML response.
//
// It returns the decoded Type, ExitCode and Command fields of the JSON inside that script element in html.
// It stops the test through t instead when the script is missing or unclosed, its JSON does not decode, or Type is not gruff-scan-complete.
func extractScanMetadata(t *testing.T, html string) struct {
	Type     string `json:"type"`
	ExitCode int    `json:"exitCode"`
	Command  string `json:"command"`
} {
	t.Helper()
	startMarker := `<script id="gruff-dashboard-meta" type="application/json">`
	start := strings.Index(html, startMarker)
	if start < 0 {
		t.Fatalf("metadata script missing from HTML:\n%s", html)
	}
	start += len(startMarker)
	end := strings.Index(html[start:], `</script>`)
	if end < 0 {
		t.Fatalf("metadata script is not closed:\n%s", html)
	}
	var payload struct {
		Type     string `json:"type"`
		ExitCode int    `json:"exitCode"`
		Command  string `json:"command"`
	}
	if err := json.Unmarshal([]byte(html[start:start+end]), &payload); err != nil {
		t.Fatalf("metadata JSON: %v", err)
	}
	if payload.Type != "gruff-scan-complete" {
		t.Fatalf("metadata type = %q, want gruff-scan-complete", payload.Type)
	}
	return payload
}

// dashboardComplexFixture returns Go source intentionally violating complexity rules.
func dashboardComplexFixture() string {
	// Forty branches put cognitive complexity at 40, past one and a half times the limit of 25,
	// so the finding keeps its warning severity instead of becoming a lower-band advisory notice.
	return "// Package sample is a test package.\npackage sample\n\nfunc risky(a bool) {\n" +
		strings.Repeat("\tif a {}\n", 40) +
		"}\n"
}

// TestSplitPaths exercises comma-separated path normalisation cases.
// A failure means stray commas or spaces in a paths value would leave blank or space-padded entries in the result.
// Returns no value.
func TestSplitPaths(t *testing.T) {
	cases := []struct {
		input string
		want  []string
	}{
		{"", nil},
		{"a", []string{"a"}},
		{"a,b,c", []string{"a", "b", "c"}},
		{"  a , b  , c ", []string{"a", "b", "c"}},
		{",,a,,", []string{"a"}},
	}
	for _, tc := range cases {
		got := splitPaths(tc.input)
		if !equalSlices(got, tc.want) {
			t.Errorf("splitPaths(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}

// equalSlices reports whether two string slices have equal length and elements.
// It gives false when a and b differ in length or at any index, so a nil slice and an empty slice count as equal.
func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestHandlerRelativeProjectResolvesAbsoluteEditorLinks ensures relative --project . yields absolute vscode:// editor URIs.
// Returns no value.
func TestHandlerRelativeProjectResolvesAbsoluteEditorLinks(t *testing.T) {
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(project)
	absProject, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Options{ProjectRoot: ".", EditorLink: "vscode"})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	resp, err := http.Get(server.URL + "/scan?project=.&scanScope=full")
	if err != nil {
		t.Fatalf("GET /scan: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	if strings.Contains(html, "vscode://file./") {
		t.Fatalf("relative editor URI leaked into HTML:\n%s", html)
	}
	if !strings.Contains(html, "vscode://file"+filepath.ToSlash(absProject)+"/main.go") {
		t.Fatalf("expected absolute vscode:// URI for %s/main.go", absProject)
	}
}

// TestHandlerEnforcesLoopbackHostAndFramingHeaders blocks DNS-rebinding Host headers on local-only dashboards and sets framing headers.
// Returns no value.
func TestHandlerEnforcesLoopbackHostAndFramingHeaders(t *testing.T) {
	handler := NewHandler(Options{ProjectRoot: t.TempDir()})
	req := httptest.NewRequest(http.MethodGet, "http://evil.example:8765/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback Host status = %d, want 403", rec.Code)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Fatalf("X-Frame-Options = %q, want SAMEORIGIN", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'self'") {
		t.Fatalf("Content-Security-Policy = %q, want frame-ancestors 'self'", got)
	}

	publicHandler := NewHandler(Options{ProjectRoot: t.TempDir(), AllowPublic: true})
	pubRec := httptest.NewRecorder()
	publicHandler.ServeHTTP(pubRec, req)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("AllowPublic status = %d, want 200", pubRec.Code)
	}
}

// TestDashboardErrorMetadataNoBaselineCommandAndQueryFailOn covers error metadata injection, --no-baseline display, and query failOn resolution.
// Returns no value.
func TestDashboardErrorMetadataNoBaselineCommandAndQueryFailOn(t *testing.T) {
	project := t.TempDir()
	writeFile(t, filepath.Join(project, ".gruff-go.yaml"), "schemaVersion: gruff-go.config.v0.1\nfailOn:\n  dashboard: error\n")

	// stateFromQuery must consult failOn.dashboard in the requested ?project= and honor ?noConfig=1.
	state := stateFromQuery(Options{}, map[string][]string{"project": {project}})
	if state.FailOn != "error" {
		t.Fatalf("stateFromQuery(?project) FailOn = %q, want error", state.FailOn)
	}
	noCfgState := stateFromQuery(Options{}, map[string][]string{"project": {project}, "noConfig": {"1"}})
	if noCfgState.FailOn != "none" {
		t.Fatalf("stateFromQuery(?project&noConfig=1) FailOn = %q, want none", noCfgState.FailOn)
	}
	// Startup --no-config must not be undone by ?noConfig=0 during failOn lookup.
	startupNoCfg := stateFromQuery(Options{SkipConfig: true}, map[string][]string{"project": {project}, "noConfig": {"0"}})
	if startupNoCfg.FailOn != "none" {
		t.Fatalf("stateFromQuery(SkipConfig=true, ?noConfig=0) FailOn = %q, want none", startupNoCfg.FailOn)
	}

	// displayCommand must emit --no-baseline/--no-config exclusively without conflicting --baseline/--config flags.
	cmd := displayCommand(report.DashboardState{SkipBaseline: "1", Baseline: "old.json", SkipConfig: "1", Config: "custom.yaml"}, Options{})
	if !strings.Contains(cmd, "--no-baseline") || strings.Contains(cmd, "--baseline old.json") {
		t.Fatalf("displayCommand(SkipBaseline=1) = %q, want --no-baseline without --baseline", cmd)
	}
	if !strings.Contains(cmd, "--no-config") || strings.Contains(cmd, "--config custom.yaml") {
		t.Fatalf("displayCommand(SkipConfig=1) = %q, want --no-config without --config", cmd)
	}

	// Scan error responses must carry gruff-dashboard-meta so the parent frame updates status and exit code.
	handler := NewHandler(Options{ProjectRoot: project})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/scan?project=/nonexistent-gruff-dashboard-dir", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	meta := extractScanMetadata(t, rec.Body.String())
	if meta.ExitCode != 2 {
		t.Fatalf("error page metadata exitCode = %d, want 2", meta.ExitCode)
	}
}
