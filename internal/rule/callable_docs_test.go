// Package rule defines gruff-go's rule registry and analysers.
//
// This file tests docs.missing-param-doc and docs.missing-return-doc across callable forms, skipped handles, result shapes and natural prose.
// A failure means default scans would report wrong or missing callable documentation findings.
package rule

import (
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// analyseMissingParamDoc parses one source file and runs the docs.missing-param-doc rule over it.
//
// path is the file path handed to parseOne and source is the Go source text parsed under that path.
// It returns one view per finding with its symbol, message and line, or an empty, non-nil slice when the rule reports nothing.
func analyseMissingParamDoc(t *testing.T, path string, source string) []callableDocView {
	t.Helper()
	unit := parseOne(t, path, source)
	views := []callableDocView{}
	for _, current := range (MissingParamDocRule{}).AnalyzeUnit(unit, Context{}) {
		views = append(views, callableDocView{symbol: current.Symbol, message: current.Message, line: current.Location.Line})
	}
	return views
}

// callableDocView keeps the fields these tests assert on.
type callableDocView struct {
	// symbol is the reported callable name.
	symbol string
	// message is the rendered finding message.
	message string
	// line is the reported line.
	line int
}

// TestMissingParamDocRuleIsDefaultOn pins the rule as shipped on by default, so default scans check parameter prose.
// Returns no value.
func TestMissingParamDocRuleIsDefaultOn(t *testing.T) {
	definition := (MissingParamDocRule{}).Definition()
	if definition.ID != "docs.missing-param-doc" || !definition.DefaultEnabled {
		t.Fatalf("definition = %#v, want docs.missing-param-doc with DefaultEnabled true", definition)
	}
}

// TestInterfaceMethodDocs checks each method at its own declaration, including private methods of an exported interface.
// Returns no value.
func TestInterfaceMethodDocs(t *testing.T) {
	source := `package store
import "context"
type (
	// Store saves records.
	Store (interface {
		reader
		Save(ctx context.Context, name string) (int, error)
		// load ...
		load() int
		// Find looks up a stored record.
		Find(name string) int
		// Close returns an error if flushing fails.
		Close() error
	})
	reader interface { Read(name string) int }
)
`
	assertExportedFuncMessages(t, exportedFuncMessages(t, source), map[string]string{
		"Store.Save": `interface method "Store.Save" has no doc comment; describe parameter "name"; describe the returned value; say when an error is returned`,
		"Store.load": `interface method "Store.load" has no doc comment; describe the returned value`,
	})
	for _, findings := range [][]callableDocView{
		analyseMissingParamDoc(t, "store.go", source),
		analyseMissingReturnDoc(t, "store.go", source),
	} {
		if len(findings) != 1 || findings[0].symbol != "Store.Find" || findings[0].line != 11 {
			t.Errorf("findings = %#v, want only Store.Find on line 11", findings)
		}
	}
}

// TestMissingParamDocRuleAcceptsNaturalProse confirms a doc comment that names every parameter in plain
// sentences, in any letter case, produces no finding.
// Returns no value.
func TestMissingParamDocRuleAcceptsNaturalProse(t *testing.T) {
	findings := analyseMissingParamDoc(t, "pricing/pricing.go", `package pricing

// ConvertCents multiplies an amount in cents by a whole-number rate.
// Amount must not be negative; the rate comes from the [rate] table.
func ConvertCents(amount int, rate int) int { return amount * rate }
`)
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none when prose names every parameter", findings)
	}
}

// TestMissingParamDocRuleNamesEachMissingParameterOnPublicFunction confirms one finding per callable that
// names every parameter the doc comment leaves out, in signature order, without calling the callable public.
// Returns no value.
func TestMissingParamDocRuleNamesEachMissingParameterOnPublicFunction(t *testing.T) {
	findings := analyseMissingParamDoc(t, "pricing/pricing.go", `package pricing

// ConvertCents converts a value using the amount.
func ConvertCents(amount int, rate int, scale int) int { return amount * rate * scale }
`)
	want := `doc comment on function "ConvertCents" does not name parameters "rate", "scale"`
	if len(findings) != 1 || findings[0].message != want || findings[0].symbol != "ConvertCents" || findings[0].line != 4 {
		t.Fatalf("findings = %#v, want one finding %q on line 4", findings, want)
	}
}

// TestMissingParamDocRuleReportsPrivateFunction confirms unexported functions are inspected and the message
// uses the singular noun without calling the function public or exported.
// Returns no value.
func TestMissingParamDocRuleReportsPrivateFunction(t *testing.T) {
	findings := analyseMissingParamDoc(t, "internal/pricing/pricing.go", `package pricing

// convertCents converts the amount into cents.
func convertCents(amount int, rate int) int { return amount * rate }
`)
	want := `doc comment on function "convertCents" does not name parameter "rate"`
	if len(findings) != 1 || findings[0].message != want {
		t.Fatalf("findings = %#v, want %q", findings, want)
	}
	if strings.Contains(findings[0].message, "public") || strings.Contains(findings[0].message, "exported") {
		t.Fatalf("message %q must not call a private callable public", findings[0].message)
	}
}

// TestMissingParamDocRuleReportsMethodAsTypeMethod confirms methods, generic receivers included, are
// reported as Type.Method and the receiver is never treated as a parameter.
// Returns no value.
func TestMissingParamDocRuleReportsMethodAsTypeMethod(t *testing.T) {
	findings := analyseMissingParamDoc(t, "box/box.go", `package box

type Box[T any] struct{ items []T }

// Put stores a value in the box.
func (b *Box[T]) Put(item T, slot int) { b.items = append(b.items, item) }
`)
	want := `doc comment on method "Box.Put" does not name parameters "item", "slot"`
	if len(findings) != 1 || findings[0].message != want || findings[0].symbol != "Box.Put" {
		t.Fatalf("findings = %#v, want %q", findings, want)
	}
}

// TestMissingParamDocRuleReadsPackageLevelFuncLiteralVarDoc confirms a package-level var holding a function
// literal is read through the var's doc comment, ungrouped and grouped, while local closures stay out.
// Returns no value.
func TestMissingParamDocRuleReadsPackageLevelFuncLiteralVarDoc(t *testing.T) {
	findings := analyseMissingParamDoc(t, "hooks/hooks.go", `package hooks

// format renders the label for display.
var format = func(label string, width int) string { return label }

var (
	// parse reads the raw input text.
	parse = func(raw string, strict bool) error { return nil }
)

// Run executes the job with its options.
func Run(job string, options int) {
	// local closure is not a declaration.
	local := func(unnamed int) int { return unnamed }
	_ = local
}
`)
	want := []string{
		`doc comment on function variable "format" does not name parameter "width"`,
		`doc comment on function variable "parse" does not name parameter "strict"`,
	}
	if len(findings) != len(want) {
		t.Fatalf("findings = %#v, want %d function-variable findings", findings, len(want))
	}
	for index, message := range want {
		if findings[index].message != message {
			t.Fatalf("findings[%d] = %q, want %q", index, findings[index].message, message)
		}
	}
}

// TestMissingParamDocRuleSkipsHandlesBlankAndUnnamedParameters confirms context, HTTP request and response,
// and testing handles, blank parameters, and unnamed parameters never need naming.
// Returns no value.
func TestMissingParamDocRuleSkipsHandlesBlankAndUnnamedParameters(t *testing.T) {
	findings := analyseMissingParamDoc(t, "server/server.go", `package server

import (
	"context"
	"net/http"
	"testing"
)

// Serve answers the request for the given id.
func Serve(ctx context.Context, w http.ResponseWriter, r *http.Request, id string) {}

// check verifies the fixture named by id.
func check(t *testing.T, tb testing.TB, id string, _ int) {}

// handle reacts to an event without naming its signature.
func handle(int, string) {}
`)
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for handles, blank, and unnamed parameters", findings)
	}
}

// TestMissingParamDocRuleMatchesMeaningfulTokensAndSuffixes confirms camelCase and snake_case tokens match singular or plural prose.
//
// Trailing boilerplate suffixes after a stem are ignored, while standalone short names and partly mentioned parameters still report.
// Returns no value.
func TestMissingParamDocRuleMatchesMeaningfulTokensAndSuffixes(t *testing.T) {
	findings := analyseMissingParamDoc(t, "auth/auth.go", `package auth

// IsEmailAllowed checks if an email is in the allowed list.
// It checks both specific email addresses and domain patterns.
func IsEmailAllowed(email string, allowedEmails, allowedDomains []string) bool { return false }

// envString reads the key from the environment, returning the default if unset.
func envString(keyStr string, defaultVal string, tagList []string, headerMap map[string]string) string { return defaultVal }

// applyTags attaches tags and headers to the items.
func applyTags(tagList []string, headerMap map[string]string, itemSlice []string) {}

// lookupUser reads the user id from storage.
func lookupUser(user_id string) string { return user_id }

// deleteArticles removes the given article IDs.
func deleteArticles(articleIDs []int, articleIDsList []int) {}

// ValidateGoogleIDToken validates a Google ID token and returns the claims.
func ValidateGoogleIDToken(idToken, clientID string) error { return nil }

// Clamp bounds the input within the allowed range.
func Clamp(val int) int { return val }

// ListAllArticles returns all articles including drafts.
func ListAllArticles(queries any) {}
`)
	want := []string{
		`doc comment on function "envString" does not name parameters "tagList", "headerMap"`,
		`doc comment on function "ValidateGoogleIDToken" does not name parameter "clientID"`,
		`doc comment on function "Clamp" does not name parameter "val"`,
		`doc comment on function "ListAllArticles" does not name parameter "queries"`,
	}
	if len(findings) != len(want) {
		t.Fatalf("findings = %#v, want %d findings %q", findings, len(want), want)
	}
	for index, message := range want {
		if findings[index].message != message {
			t.Fatalf("findings[%d] = %q, want %q", index, findings[index].message, message)
		}
	}
}

// TestMissingParamDocRuleLeavesUndocumentedCallablesToOtherRules confirms a callable with no doc comment,
// or one that only repeats its name, is not reported by this rule.
// Returns no value.
func TestMissingParamDocRuleLeavesUndocumentedCallablesToOtherRules(t *testing.T) {
	findings := analyseMissingParamDoc(t, "pricing/pricing.go", `package pricing

func ConvertCents(amount int, rate int) int { return amount * rate }

// convert
func convert(amount int) int { return amount }
`)
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for undocumented callables", findings)
	}
}

// analyseMissingReturnDoc parses one source file and runs the docs.missing-return-doc rule over it.
//
// path is the file path handed to parseOne and source is the Go source text parsed under that path.
// It returns one view per finding with its symbol, message and line, or an empty, non-nil slice when the rule reports nothing.
func analyseMissingReturnDoc(t *testing.T, path string, source string) []callableDocView {
	t.Helper()
	unit := parseOne(t, path, source)
	views := []callableDocView{}
	for _, current := range (MissingReturnDocRule{}).AnalyzeUnit(unit, Context{}) {
		views = append(views, callableDocView{symbol: current.Symbol, message: current.Message, line: current.Location.Line})
	}
	return views
}

// assertReturnDocMessages fails unless the findings carry exactly the wanted messages in order.
//
// findings holds the views under test and want lists the expected messages in order; a nil or empty want requires no findings.
// Only messages are compared, never symbols or lines, and the first mismatch stops the test through t.Fatalf.
// Returns no value.
func assertReturnDocMessages(t *testing.T, findings []callableDocView, want []string) {
	t.Helper()
	if len(findings) != len(want) {
		t.Fatalf("findings = %#v, want %d findings %q", findings, len(want), want)
	}
	for index, message := range want {
		if findings[index].message != message {
			t.Fatalf("findings[%d] = %q, want %q", index, findings[index].message, message)
		}
	}
}

// TestMissingReturnDocRuleIsDefaultOn pins the return-prose rule as shipped on by default, so default scans check it.
// Returns no value.
func TestMissingReturnDocRuleIsDefaultOn(t *testing.T) {
	definition := (MissingReturnDocRule{}).Definition()
	if definition.ID != "docs.missing-return-doc" || !definition.DefaultEnabled {
		t.Fatalf("definition = %#v, want docs.missing-return-doc with DefaultEnabled true", definition)
	}
}

// TestMissingReturnDocRuleAcceptsNaturalProse confirms plain sentences that say what comes back and when the
// callable fails, a "reports whether" summary, and a named result all count, with no tag format required.
// Returns no value.
func TestMissingReturnDocRuleAcceptsNaturalProse(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "config/config.go", `package config

// Load reads the file at path and returns the parsed settings. It fails when the file is missing.
func Load(path string) (map[string]string, error) { return nil, nil }

// Has reports whether key is present.
func Has(key string) bool { return key != "" }

// split cuts the line once; head is the text before the separator.
func split(line string) (head string) { return line }
`)
	assertReturnDocMessages(t, findings, nil)
}

// TestMissingReturnDocRuleChecksCallablesThatReturnNothing checks a commented function with no results is reported until its prose says so.
// Reset gets the "does not say that it returns no value" finding, while store, which says it returns no value, gets none.
// Returns no value.
func TestMissingReturnDocRuleChecksCallablesThatReturnNothing(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "cache/cache.go", `package cache

// Reset clears the cache entries.
func Reset() {}

// store saves the value for later.
// It returns no value.
func store(value int) {}
// Clear empties the cache. No value is returned.
func Clear() {}
// Value handles overflow.
// +Inf is returned on positive overflow.
func Value() float64 { return 0 }
// Ratio divides the totals.
// +Inf: positive infinity is returned when the denominator is zero.
func Ratio() float64 { return 0 }
`)
	assertReturnDocMessages(t, findings, []string{
		`doc comment on function "Reset" does not say that it returns no value`,
	})
}

// TestUnexportedFunctionCommentRuleUsesDefaultRegistry checks a default scan reports each uncommented unexported function or method.
// It expects reset, cache.Reset and Cache.reset in order; the exported Cache.Reset and the commented function documented get none.
// Returns no value.
func TestUnexportedFunctionCommentRuleUsesDefaultRegistry(t *testing.T) {
	unit := parseOne(t, "internal/cache/cache.go", `package cache

type cache struct{}
type Cache struct{}

func reset() {}
func (cache) Reset() {}
func (Cache) reset() {}
func (Cache) Reset() {}

// documented clears the cache and returns no value.
func documented() {}
`)
	var symbols, messages []string
	registry := Defaults()
	for _, result := range registry.Analyze([]parser.Unit{unit}, Context{}) {
		if result.RuleID == "docs.unexported-function-comment" {
			symbols = append(symbols, result.Symbol)
			messages = append(messages, result.Message)
		}
	}
	if got := strings.Join(symbols, ", "); got != "reset, cache.Reset, Cache.reset" {
		t.Fatalf("unexported symbols = %q, want reset, cache.Reset, Cache.reset", got)
	}
	// The exported method on the unexported type is named by its type, not called unexported itself.
	if len(messages) != 3 || messages[1] != `method "Reset" on unexported type "cache" has no doc comment` {
		t.Fatalf("messages = %q", messages)
	}
}

// TestMissingReturnDocRuleAsksOnlyForWhatTheSignatureHas confirms the message asks only for the prose the signature needs.
//
// Value prose is requested only when a non-error result exists, and error prose only when a result is an error.
// Methods and function variables are covered, and no message calls a private callable public.
// Returns no value.
func TestMissingReturnDocRuleAsksOnlyForWhatTheSignatureHas(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "store/store.go", `package store

// Store keeps rows in memory.
type Store struct{ rows []string }

// Close releases the memory the store holds.
func (s *Store) Close() error { return nil }

// bounds measures the stored rows.
func (s *Store) bounds() (int, int) { return 0, len(s.rows) }

// fetch looks up a row by its index.
var fetch = func(index int) (string, error) { return "", nil }
`)
	assertReturnDocMessages(t, findings, []string{
		`doc comment on method "Store.Close" does not say when an error is returned`,
		`doc comment on method "Store.bounds" does not describe the returned values`,
		`doc comment on function variable "fetch" does not describe the returned value or say when an error is returned`,
	})
	for _, current := range findings {
		if strings.Contains(current.message, "public") || strings.Contains(current.message, "exported") {
			t.Fatalf("message %q must not call a private callable public", current.message)
		}
	}
}

// TestMissingReturnDocRuleReportsWhenOnlyOneHalfOfTheProseIsMissing confirms "returns an error when ..." does
// not describe the returned value, and value prose alone does not explain the error case.
// Returns no value.
func TestMissingReturnDocRuleReportsWhenOnlyOneHalfOfTheProseIsMissing(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "config/config.go", `package config

// Load returns an error when the file at path is missing.
func Load(path string) (string, error) { return "", nil }

// Parse returns the settings read from the text.
func Parse(text string) (string, error) { return text, nil }
`)
	assertReturnDocMessages(t, findings, []string{
		`doc comment on function "Load" does not describe the returned value`,
		`doc comment on function "Parse" does not say when an error is returned`,
	})
}

// TestMissingReturnDocGroupedResults checks that names and prose can explain a group together. Describing one result twice leaves a gap.
// "A pair of Cartesian coordinates" covers x and y. Adding z to the signature leaves one result undocumented.
// An incomplete group gets one finding. Returns no value.
func TestMissingReturnDocGroupedResults(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "orders.go", `package orders

// Bounds returns the low and high values in display order.
func Bounds() (low, high int) { return 1, 3 }

// Heights returns the left and right heights of the tree.
func Heights() (l, r int) { return 1, 3 }

// BoundsOf reports the minimum and maximum readings.
func BoundsOf() (lo, hi int) { return 1, 3 }

// MinMax scans the readings once, returning the smallest and largest.
func MinMax() (lo, hi int) { return 1, 3 }

// LimitsOf returns the lower bound. It also returns the upper bound.
func LimitsOf() (lo, hi int) { return 1, 3 }

// Edges computes the range. The smallest and largest readings are returned.
func Edges() (lo, hi int) { return 1, 3 }

// Counts returns the number of reads/writes.
func Counts() (nr, nw int) { return 1, 3 }

// State returns min, max and number of set items.
func State() (min, max, num uint64) { return 1, 3, 2 }

// Mixed uses low as the lower bound. It returns the upper bound.
func Mixed() (low, high int) { return 1, 3 }

// Split parses the key and value.
func Split() (k, v string) { return "a", "b" }

// First returns the first key and the first value.
func First() (k, v string) { return "a", "b" }

// OneBound returns the value of low.
func OneBound() (low, high int) { return 1, 3 }

// Repeated returns the minimum reading. The minimum reading is returned unchanged.
func Repeated() (lo, hi int) { return 1, 3 }

// Partial returns the minimum reading and reports an error if the input is empty.
func Partial() (lo, hi int, err error) { return 1, 3, nil }

// Floor uses low for the smallest observed reading.
func Floor() (low, high int) { return 1, 3 }

// Ceiling returns high, the largest observed reading. It fails when the sample is empty.
func Ceiling() (low, high int, err error) { return 1, 3, nil }

// Range returns low and an error if the sample is empty.
func Range() (low, high int, err error) { return 1, 3, nil }

// Sample returns the low and high readings.
func Sample() (low, high, count int) { return 1, 3, 2 }

// Status returns the minimum and maximum values, or an error if the sample is empty.
func Status() (lo, hi, count int, err error) { return 1, 3, 2, nil }

// Top returns high when the sample is valid and non-empty.
func Top() (low, high int) { return 1, 3 }

// Read returns an error and low if the sample is empty.
func Read() (low, high int, err error) { return 1, 3, nil }

// Limits converts readings into display units.
func Limits() (low, high int) { return 1, 3 }

// Coords returns the coordinates of the cursor.
func Coords() (x, y int) { return 1, 2 }

// Coordinates returns a pair of Cartesian coordinates.
func Coordinates() (x, y float64) { return 1, 2 }

// Position returns a pair of Cartesian coordinates.
func Position() (x, y, z float64) { return 1, 2, 3 }

// Point returns a pair of planar coordinates and the elevation.
func Point() (x, y, z float64) { return 1, 2, 3 }

// RepeatedPair returns a pair of coordinates and a pair of coordinates.
func RepeatedPair() (x, y, z float64) { return 1, 2, 3 }

// Corners returns two corners and the width.
func Corners() (x, y, w, h int) { return 1, 2, 3, 4 }

// Failures returns a pair of errors.
func Failures() (low, high int, err error) { return 1, 2, nil }

// Halves returns the two halves of the name.
func Halves() (before, after string) { return "a", "b" }

// Readings returns both readings, or an error if the sensor is offline.
func Readings() (first, second int, err error) { return 1, 2, nil }

// Spread returns the readings.
func Spread() (lo, hi, count int) { return 1, 3, 2 }

// Lowest returns the two smallest readings.
func Lowest() (a, b, c int) { return 1, 2, 3 }

// Health returns the status of the sample.
func Health() (code, detail int) { return 1, 2 }
`)
	assertReturnDocMessages(t, findings, []string{
		`doc comment on function "OneBound" does not describe the returned values`,
		`doc comment on function "Repeated" does not describe the returned values`,
		`doc comment on function "Partial" does not describe the returned values`,
		`doc comment on function "Floor" does not describe the returned values`,
		`doc comment on function "Ceiling" does not describe the returned values`,
		`doc comment on function "Range" does not describe the returned values`,
		`doc comment on function "Sample" does not describe the returned values`,
		`doc comment on function "Status" does not describe the returned values`,
		`doc comment on function "Top" does not describe the returned values`,
		`doc comment on function "Read" does not describe the returned values`,
		`doc comment on function "Limits" does not describe the returned values`,
		`doc comment on function "Position" does not describe the returned values`,
		`doc comment on function "RepeatedPair" does not describe the returned values`,
		`doc comment on function "Corners" does not describe the returned values`,
		`doc comment on function "Failures" does not describe the returned values`,
		`doc comment on function "Lowest" does not describe the returned values`,
		`doc comment on function "Health" does not describe the returned values`,
	})
}

// TestMissingReturnDocConversion checks that the result can be in the summary or a separate sentence.
// Describing only the conversion inputs and the error leaves the caller guessing what comes back. Returns no value.
func TestMissingReturnDocConversion(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "pricing.go", `package pricing

// Convert converts a ledger price by a whole-number factor.
// It returns an error when the amount is negative.
func Convert(amount int) (int, error) { return amount, nil }

// Total converts a ledger price by a whole-number factor.
// It returns the charged total in cents. It returns an error when the amount is negative.
func Total(amount int) (int, error) { return amount, nil }

// Cents converts a ledger price to cents.
func Cents(amount int) int { return amount }

// Variable converts a db.Variable to an api.Variable.
func Variable(value int) int { return value }

// Store converts the value. Writes it to disk.
func Store(value int) int { return value }

// Cartesian converts polar input into Cartesian coordinates.
func Cartesian() (x, y float64) { return 1, 2 }

// Project transforms a point into Cartesian coordinates in metres.
func Project() (x, y float64) { return 1, 2 }

// Polar transforms a point to a radius and an angle.
func Polar() (r, theta float64) { return 1, 2 }

// Readings converts readings to display units, returning both readings.
func Readings() (low, high float64) { return 1, 2 }

// Measures converts readings to display units. It returns the minimum.
func Measures() (low, high float64) { return 1, 2 }

// Scale converts two readings to avoid rounding errors.
func Scale() (low, high int) { return 1, 2 }

// Bounds returns only errors.
func Bounds() (low, high int, err error) { return 1, 2, nil }

// Rounded converts a ledger price by a whole-number factor to avoid rounding drift.
// It returns an error when the amount is negative.
func Rounded(amount int) (int, error) { return amount, nil }

// Build builds.
func Build() int { return 1 }
`)
	assertReturnDocMessages(t, findings, []string{
		`doc comment on function "Convert" does not describe the returned value`,
		`doc comment on function "Store" does not describe the returned value`,
		`doc comment on function "Measures" does not describe the returned values`,
		`doc comment on function "Scale" does not describe the returned values`,
		`doc comment on function "Bounds" does not describe the returned values`,
		`doc comment on function "Rounded" does not describe the returned value`,
		`doc comment on function "Build" does not describe the returned value`,
	})
}

// TestMissingReturnDocRuleAcceptsIdiomaticGoVerbs confirms third-person Go doc verbs satisfy value prose
// while keeping error-clause separation intact for both error-only objects and missing failure descriptions.
// Returns no value.
func TestMissingReturnDocRuleAcceptsIdiomaticGoVerbs(t *testing.T) {
	findings := analyseMissingReturnDoc(t, "config/config.go", `package config

// newDefaultConfig creates a Config with sensible defaults.
func newDefaultConfig() string { return "" }

// IsEmailAllowed checks if an email is in the allowed list.
func IsEmailAllowed(email string) bool { return email != "" }

// envStringList parses a comma-separated list from an environment variable.
func envStringList(key string) []string { return nil }

// toResponse converts a row into an API payload.
func toResponse(row string) string { return row }

// mergeSettings merges environment values with defaults.
func mergeSettings(env string) string { return env }

// fetchAccount fetches the account record and fails when the lookup misses.
func fetchAccount(id string) (string, error) { return id, nil }

// parsePositive parses a positive integer from an environment variable.
func parsePositive(key string) (int, error) { return 0, nil }

// newError creates an error when the input is blank.
func newError(input string) (string, error) { return input, nil }
`)
	assertReturnDocMessages(t, findings, []string{
		`doc comment on function "parsePositive" does not say when an error is returned`,
		`doc comment on function "newError" does not describe the returned value`,
	})
}
