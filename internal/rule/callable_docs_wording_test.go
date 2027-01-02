// Package rule tests the doc-comment wording that explains a parameter or result without naming it word for word.
//
// Each fixture pairs summaries that already answer the reader with near misses that must still report.
package rule

import (
	"strings"
	"testing"
)

// TestCallableDocAdviceMatchesDefaults catches a catalogue that calls enabled checks opt-in
// or asks the author to rename a parameter just to make the prose match.
// Returns no value.
func TestCallableDocAdviceMatchesDefaults(t *testing.T) {
	registry := Defaults()
	definitions := make(map[string]Definition)
	for _, def := range registry.Definitions() {
		definitions[def.ID] = def
	}
	for _, id := range []string{"docs.missing-param-doc", "docs.missing-return-doc"} {
		def := definitions[id]
		if !def.DefaultEnabled || len(def.FalsePositiveShapes) != 1 {
			t.Fatalf("%s must publish an enabled check with its precision guidance, got %+v", id, def)
		}
		mitigation := def.FalsePositiveShapes[0].Mitigation
		if strings.Contains(mitigation, "opt-in") || strings.Contains(mitigation, "rename") {
			t.Errorf("%s should suggest a comment repair, got %q", id, mitigation)
		}
	}
	input := definitions["docs.missing-param-doc"].Remediation
	if !strings.Contains(input, "plain prose") || !strings.Contains(input, "controls") {
		t.Errorf("parameter advice should explain the role in Go prose, got %q", input)
	}
}

// TestCallableDocAdviceCoversEffectsAndErrors checks that the same guidance can repair
// a function without results and one whose error and value have distinct meanings.
// Returns no value.
func TestCallableDocAdviceCoversEffectsAndErrors(t *testing.T) {
	exported := (ExportedSymbolCommentRule{}).Definition().Remediation
	if !strings.Contains(exported, "returns no value, say so") || !strings.Contains(exported, "effect") {
		t.Errorf("exported advice must ask for both the absence of a result and the effect, got %q", exported)
	}
	advice := (MissingReturnDocRule{}).Definition().Remediation
	for _, ask := range []string{"returns no value", "what it does", "when it returns an error"} {
		if !strings.Contains(advice, ask) {
			t.Errorf("result advice %q leaves out %q", advice, ask)
		}
	}
	findings := analyseMissingReturnDoc(t, "cache/cache.go", `package cache

// Reset clears the cache. It returns no value.
func Reset() { clear(cache) }

// Get returns the cached bytes for key, or an error when the key is absent.
func Get(key string) ([]byte, error) {
	if value, ok := cache[key]; ok { return value, nil }
	return nil, ErrCacheMiss
}
`)
	if len(findings) != 0 {
		t.Fatalf("a complete effect or result and error description should clear the check, got %#v", findings)
	}
}

// TestMissingParamDocRuleReadsConventionalAbbreviations confirms the full word covers a short parameter name such as dir or req.
// A short name whose full word is absent, or that only looks like an abbreviation, still reports.
// Returns no value.
func TestMissingParamDocRuleReadsConventionalAbbreviations(t *testing.T) {
	findings := analyseMissingParamDoc(t, "store/store.go", `package store

// Open opens the log in the target directory with the given options.
func Open(dir string, opts ...int) {}

// Send posts the request to the server address.
func Send(req int, serverAddr string) {}

// Scan walks the target and reports progress.
func Scan(dir string, cmd int) {}

// Wrap adds the caller's name to the error.
func Wrap(err error) {}
`)
	if len(findings) != 1 || findings[0].message != `doc comment on function "Scan" does not name parameters "dir", "cmd"` {
		t.Fatalf("findings = %#v, want only Scan's dir and cmd", findings)
	}
}

// TestMissingReturnDocRuleReadsNamedErrors confirms a sentence that returns a Go error by name covers the error half.
// It covers the error half only: a value beside that error still needs its own description, unless the named error type is the value.
// An error only mentioned in passing, or a callable whose own name looks like an error, still reports.
// Returns no value.
func TestMissingReturnDocRuleReadsNamedErrors(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "cache/cache.go", `package cache

// Get returns the cached bytes, or ErrCacheMiss when the key is absent.
func Get(key string) ([]byte, error) { return nil, nil }

// Next advances the parser. At the end of the input it returns io.EOF.
func Next() error { return nil }

// Parse parses the key. An encrypted key makes it return a PassphraseMissingError.
func Parse() error { return nil }

// Wait blocks until the reader hits io.EOF.
func Wait() error { return nil }

// AbortWithError returns the wrapped context.
func AbortWithError() (string, error) { return "", nil }

// Load returns ErrCacheMiss when the key is absent.
func Load(key string) ([]byte, error) { return nil, nil }

// Read returns io.EOF at the end.
func Read() ([]byte, error) { return nil, nil }

// Last returns the SyntaxError of the last parse.
func Last() *SyntaxError { return nil }

// LastOrFail returns the SyntaxError of the last parse, or an error when nothing was parsed.
func LastOrFail() (*SyntaxError, error) { return nil, nil }
`)
	assertReturnDocMessages(t, findings, []string{
		`doc comment on function "Wait" does not say when an error is returned`,
		`doc comment on function "AbortWithError" does not say when an error is returned`,
		`doc comment on function "Load" does not describe the returned value`,
		`doc comment on function "Read" does not describe the returned value`,
	})
}

// TestMissingReturnDocRuleLookup checks both partial repairs and a concise description of all three outcomes.
// Returns no value.
func TestMissingReturnDocRuleLookup(t *testing.T) {
	const source = `package client
// Find returns the milestone by title. COMMENT
func Find(title string) (*Milestone, error) {
	rows, err := list()
	if err != nil { return nil, err }
	for _, row := range rows {
		if row != nil && row.Title == title { return row, nil }
	}
	return nil, nil
}`
	const miss = "It returns nil without error if no milestone matches."
	const failure = "It returns an error when the API request fails."
	const prefix = `doc comment on function "Find" does not `
	const askMiss = "say that no match returns nil without error"
	const askFailure = "say when an error is returned"
	for _, tc := range []struct {
		comment string
		want    []string
	}{
		{"", []string{prefix + askMiss + " or " + askFailure}},
		{miss, []string{prefix + askFailure}},
		{failure, []string{prefix + askMiss}},
		{miss + " " + failure, nil},
		{"It returns nil without error if there is no matching milestone. " + failure, nil},
		{"Nil on a miss, error on API failure.", nil},
		{"It returns nil, nil if the title is not found.", []string{prefix + askFailure}},
		{"It returns nil if no milestone is found and fails on API errors.", nil},
		{"It returns nil with a nil error on a miss.", []string{prefix + askFailure}},
		{"It returns nil on API failure.", []string{prefix + askMiss}},
		{"It returns nil with no error when absent, or ErrRequest on failure.", nil},
	} {
		t.Run(tc.comment, func(t *testing.T) {
			got := analyseMissingReturnDoc(t, "client/find.go", strings.Replace(source, "COMMENT", tc.comment, 1))
			assertReturnDocMessages(t, got, tc.want)
		})
	}
}

// TestMissingReturnDocRulePagedLookup requires the page exit and all three returns to belong to the search.
// Returns no value.
func TestMissingReturnDocRulePagedLookup(t *testing.T) {
	const source = `package client
// Find returns a milestone by title or an error if listing fails.
func Find(title string) (*Milestone, error) {
	opts := &Options{}
	for {
		rows, reply, err := fetch(func() error { return nil })
		if err != nil { return nil, err }
		for _, row := range rows {
			if row != nil && row.Title != nil && *row.Title == title { return row, nil }
		}
		if reply == nil || reply.Next == 0 { break }
		opts.Page = reply.Next
	}
	return nil, nil
}`
	got := analyseMissingReturnDoc(t, "client/page.go", source)
	assertReturnDocMessages(t, got, []string{`doc comment on function "Find" does not say that no match returns nil without error`})
	for _, change := range [][2]string{
		{"reply.Next == 0", "cancelled"},
		{"return row, nil", "return other, nil"},
		{"return nil, err", "return nil, otherErr"},
		{"range rows", "range cached"},
		{"return nil, nil", "return nil, ErrNotFound"},
	} {
		got := analyseMissingReturnDoc(t, "client/page.go", strings.Replace(source, change[0], change[1], 1))
		assertReturnDocMessages(t, got, nil)
	}
}

// TestMissingReturnDocRuleLookupBoundaries keeps unrelated nil results and other callables out of the lookup check.
// Returns no value.
func TestMissingReturnDocRuleLookupBoundaries(t *testing.T) {
	got := analyseMissingReturnDoc(t, "client/list.go", `package client

// Load returns a milestone or an error on failure.
func Load(title string) (*Milestone, error) { return find(title) }

// Empty returns a milestone or an error.
func Empty() (*Milestone, error) { return nil, nil }

// Reset clears the current milestone and returns no value.
func Reset() { clear(cache) }

// Read returns a milestone or an error on failure.
func Read(title string) (*Milestone, error) {
	lookup := func() (*Milestone, error) {
		rows, err := list()
		if err != nil { return nil, err }
		for _, row := range rows {
			if row.Title == title { return row, nil }
		}
		return nil, nil
	}
	return lookup()
}

// Get returns a milestone or an error on failure.
func Get(title string) (*Milestone, error) {
	if disabled { return nil, nil }
	rows, err := list()
	if err != nil { return nil, err }
	for _, row := range rows {
		if row.Title == title { return row, nil }
	}
	return nil, nil
}

// First returns the first active milestone or an error on failure.
func First(title string) (*Milestone, error) {
	rows, err := list()
	if err != nil { return nil, err }
	for _, row := range rows {
		if row.Active == true { return row, nil }
	}
	return nil, nil
}
`)
	assertReturnDocMessages(t, got, nil)
}

// TestMissingReturnDocRuleReadsProducingSummaries confirms a summary whose verb hands the value back describes it.
// Returns no value.
func TestMissingReturnDocRuleReadsProducingSummaries(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "audit/audit.go", `package audit

type Sink struct{}

type Clause struct{}

// NewSink constructs a new sink for the audit log.
func NewSink() *Sink { return nil }

// NewFileSink should be used to create a FileSink.
func NewFileSink() *FileSink { return nil }

// generateKeyID computes a stable ID.
func generateKeyID() string { return "" }

// readClauses attempts to read all clauses from storage.
func readClauses() []*Clause { return nil }

// isOnNewLine tests whether the second token starts a new line.
func isOnNewLine() bool { return false }

// expired reads the clock and says whether the deadline has passed.
func expired() bool { return false }

// Helper to check if the journal
// is still open.
func journalOpen() bool { return false }

// Closed is true once the journal stops taking entries.
func Closed() bool { return false }

// Error returns the error message with its cause.
func (e *sinkError) Error() string { return "" }

// pickClause picks the clause that matches best.
func pickClause() *Clause { return nil }

// Helper function to create a sink that drops every entry.
func discardSink() *Sink { return nil }

// findSink is a test helper to find a sink by name.
func findSink() *Sink { return nil }

// Clone makes a deep copy of the sink.
func (s *Sink) Clone() *Sink { return s }

// findIndex finds the index of the first gap.
func findIndex() int { return 0 }

// SinkSeed is the seed for the sink's delay.
func SinkSeed() []byte { return nil }

// Limit is the hard limit on open sinks.
func Limit() int { return 0 }

// openSinks counts the sinks that still accept entries.
func openSinks() uint64 { return 0 }

// Clauses of the sink.
func (s *Sink) Clauses() []*Clause { return nil }

// Parent is the sink this one reports to.
func (s *Sink) Parent() *Sink { return nil }

// findClause looks up the clause stored under a key.
func findClause() (*Clause, bool) { return nil, false }

// newKeyPair generates a certificate and its private key.
func newKeyPair() (*Certificate, *PrivateKey) { return nil, nil }

// newIndex instantiates an empty map.
func newIndex() *Map[string, *Clause] { return nil }

// sampleClauses provides example clauses for the audit endpoint.
func sampleClauses() *Map[string, *Clause] { return nil }

// newClausePager lists the clauses of a sink.
func newClausePager() *Pager[Clause] { return nil }

// openList opens an empty list.
func openList() *List[string] { return nil }

// newCheck constructs a function that accepts only known sinks.
func newCheck() func(*Sink) bool { return nil }

// auditClauses is a middleware that records each clause.
func auditClauses() func(Handler) Handler { return nil }
`)
	assertReturnDocMessages(t, findings, []string{})
}

// TestMissingReturnDocRuleKeepsUndescribedResults keeps near misses of the producing summaries reported.
// Each summary describes work, a side effect or another value, so the reader still cannot tell what comes back.
// Returns no value.
func TestMissingReturnDocRuleKeepsUndescribedResults(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "audit/audit.go", `package audit

type Sink struct{}

type Report struct{}

// Flush writes the pending entries.
func Flush() *Report { return nil }

// OpenPeriod opens a new period in the sink.
func (s *Sink) OpenPeriod() *Sink { return s }

// syncUsers retrieves every user into the cache.
func syncUsers() *Report { return nil }

// readInto reads data into the buffer.
func readInto() int { return 0 }

// detectLoop detects a loop in the graph.
func detectLoop() bool { return false }

// finish tells the scheduler that the job has completed.
func finish() bool { return false }

// ReadSink is a thin wrapper around os.ReadSink.
func ReadSink() []byte { return nil }

// newFailure constructs an error for a blank input.
func newFailure() string { return "" }

// validName returns an error when the name is blank.
func validName() Option { return nil }

// wrapClause wraps the clause method of the sink.
func wrapClause() *Clause { return nil }

// assertOpen asserts that the open flag is true.
func assertOpen() bool { return true }

// ReportSink is the resolver for the report field.
func ReportSink() *Report { return nil }

// newReport is the constructor for Report.
func newReport() *Report { return nil }

// auditRequests is a middleware that records each request.
func auditRequests() http.Handler { return nil }

// Snapshot clones the sink.
func (s *Sink) Snapshot() *Sink { return s }

// isPath is the validation function for checking if the value is a path.
func isPath() bool { return false }

// tally counts what each sink holds.
func tally() *Report { return nil }

// Version of the service.
func Version() Option { return nil }

// EncodeJSON makes Sink implement json.Marshaler.
func EncodeJSON() []byte { return nil }

// acquireLock acquires the lock that guards the journal.
func acquireLock() func() { return nil }

// OpenPeriod opens a new period in the stack.
func (s *Stack[T]) OpenPeriod() *Stack[T] { return s }

// readRange reads the range from the header.
func readRange() (from, to string) { return "", "" }

// loadNext reads the next line of the journal.
func loadNext() (*Report, bool) { return nil, false }

// splitPath reads the path and its parent.
func splitPath() (string, string) { return "", "" }

// checkUpgrade looks for an upgrade to the current term.
func checkUpgrade() (bool, uint32) { return false, 0 }
`)
	want := []string{}
	for _, name := range []string{"Flush", "Sink.OpenPeriod", "syncUsers", "readInto", "detectLoop", "finish", "ReadSink", "newFailure", "validName", "wrapClause", "assertOpen", "ReportSink", "newReport", "auditRequests", "Sink.Snapshot", "isPath", "tally", "Version", "EncodeJSON", "acquireLock", "Stack.OpenPeriod"} {
		kind := "function"
		if strings.Contains(name, ".") {
			kind = "method"
		}
		want = append(want, "doc comment on "+kind+" \""+name+"\" does not describe the returned value")
	}
	for _, name := range []string{"readRange", "loadNext", "splitPath", "checkUpgrade"} {
		want = append(want, "doc comment on function \""+name+"\" does not describe the returned values")
	}
	assertReturnDocMessages(t, findings, want)
}
