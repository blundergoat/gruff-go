// Package rule defines gruff-go's rule registry and analysers.
//
// This file covers Definition validation and Registry dispatch semantics.
// The tests keep catalogue errors actionable before a user starts a scan.
package rule

import (
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// TestDefinitionValidationRejectsBadIDs ensures Definition.Validate refuses malformed rule IDs.
// A failure means Validate accepted the malformed rule ID bad_id.
// Returns no value.
func TestDefinitionValidationRejectsBadIDs(t *testing.T) {
	definition := validDefinition("bad_id")
	if err := definition.Validate(); err == nil {
		t.Fatal("expected invalid id error")
	}
}

// TestDefinitionValidateDefaultsCapability confirms an empty Capability defaults to CapabilityParser.
// A failure means Validate rejected the blank Capability or left it blank instead of filling in the parser default.
// Returns no value.
func TestDefinitionValidateDefaultsCapability(t *testing.T) {
	definition := validDefinition("size.file-length")
	definition.Capability = ""

	if err := definition.Validate(); err != nil {
		t.Fatal(err)
	}
	if definition.Capability != CapabilityParser {
		t.Fatalf("capability = %q, want %q", definition.Capability, CapabilityParser)
	}
}

// TestDefinitionValidateRejectsInvalidCapability ensures unknown capability values are rejected.
// A failure means Validate accepted the made-up capability magic.
// Returns no value.
func TestDefinitionValidateRejectsInvalidCapability(t *testing.T) {
	definition := validDefinition("size.file-length")
	definition.Capability = Capability("magic")

	if err := definition.Validate(); err == nil {
		t.Fatal("expected invalid capability error")
	}
}

// TestDefinitionValidateRejectsIncompleteFalsePositiveShapes ensures catalogue
// guidance always tells users both what can misfire and how to mitigate it.
// Returns no value.
func TestDefinitionValidateRejectsIncompleteFalsePositiveShapes(t *testing.T) {
	testCases := []struct {
		name       string
		knownShape FalsePositiveShape
	}{
		{name: "missing shape", knownShape: FalsePositiveShape{Mitigation: "Rephrase the message."}},
		{name: "missing mitigation", knownShape: FalsePositiveShape{Shape: "A leading product token."}},
	}

	// Validate each incomplete catalogue entry independently for a precise startup error.
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			definition := validDefinition("test-quality.skipped-test")
			definition.FalsePositiveShapes = []FalsePositiveShape{testCase.knownShape}
			// An accepted blank would surface unusable guidance in list-rules output.
			if err := definition.Validate(); err == nil {
				t.Fatal("expected incomplete false-positive shape error")
			}
		})
	}
}

// TestRegistryRejectsDuplicateIDs verifies NewRegistry returns an error when two rules share an ID.
// Returns no value.
func TestRegistryRejectsDuplicateIDs(t *testing.T) {
	ruleA := fakeUnitRule{id: "size.file-length"}
	ruleB := fakeUnitRule{id: "size.file-length"}
	if _, err := NewRegistry([]UnitRule{ruleA, ruleB}, nil); err == nil {
		t.Fatal("expected duplicate rule error")
	}
}

// TestRegistrySortsAndDispatchesRuleShapes checks Registry sorts definitions and dispatches both unit and project rules.
// It also checks that every finding leaves Analyze with a non-empty Fingerprint.
// Returns no value.
func TestRegistrySortsAndDispatchesRuleShapes(t *testing.T) {
	unit := parser.Unit{File: source.File{Path: "b.go", Type: source.FileTypeGo}}
	unitRule := fakeUnitRule{id: "size.file-length"}
	projectRule := fakeProjectRule{id: "design.project-shape"}

	registry, err := NewRegistry([]UnitRule{unitRule}, []ProjectRule{projectRule})
	if err != nil {
		t.Fatal(err)
	}

	definitions := registry.Definitions()
	// Definitions sort by rule ID, so design.project-shape comes first even though the unit rule was passed first.
	if len(definitions) != 2 || definitions[0].ID != "design.project-shape" || definitions[1].ID != "size.file-length" {
		t.Fatalf("definitions = %#v, want sorted definitions", definitions)
	}

	findings := registry.Analyze([]parser.Unit{unit}, Context{})
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	if findings[0].Fingerprint == "" || findings[1].Fingerprint == "" {
		t.Fatalf("findings missing fingerprints: %#v", findings)
	}
}

// TestRegistryCachesDefinitionsForDispatch ensures Definition() is invoked only once per rule.
// A failure means NewRegistry did not call Definition exactly once, or Analyze called it again instead of reusing the cached copy.
// Returns no value.
func TestRegistryCachesDefinitionsForDispatch(t *testing.T) {
	calls := 0
	registry, err := NewRegistry([]UnitRule{countedUnitRule{id: "size.file-length", calls: &calls}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Definition calls after construction = %d, want 1", calls)
	}

	unit := parser.Unit{File: source.File{Path: "a.go", Type: source.FileTypeGo}}
	registry.Analyze([]parser.Unit{unit, unit}, Context{})
	if calls != 1 {
		t.Fatalf("Definition calls after dispatch = %d, want cached definition reuse", calls)
	}
}

// TestRegistryDoesNotDispatchDisabledRules confirms rules with DefaultEnabled=false are skipped during Analyze.
// A failure means Analyze, given a zero Context, still ran a rule that is off by default.
// Returns no value.
func TestRegistryDoesNotDispatchDisabledRules(t *testing.T) {
	calls := 0
	registry, err := NewRegistry([]UnitRule{disabledUnitRule{id: "size.parameter-count", calls: &calls}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	unit := parser.Unit{File: source.File{Path: "a.go", Type: source.FileTypeGo}}
	registry.Analyze([]parser.Unit{unit}, Context{})
	if calls != 0 {
		t.Fatalf("disabled rule dispatch calls = %d, want 0", calls)
	}
}

// TestDefaultsCapability asserts every built-in rule advertises CapabilityParser.
// Returns no value.
func TestDefaultsCapability(t *testing.T) {
	defaults := Defaults()
	definitions := defaults.Definitions()
	// An empty catalogue would pass the loop below without checking anything, so it fails here first.
	if len(definitions) == 0 {
		t.Fatal("expected built-in definitions")
	}
	for _, definition := range definitions {
		if definition.Capability != CapabilityParser {
			t.Fatalf("rule %s capability = %q, want %q", definition.ID, definition.Capability, CapabilityParser)
		}
	}
}

// TestDefaultsPrecisionGuidance ensures every medium- or low-confidence rule tells catalogue users how to spot and mitigate its known context limit.
//
// The totals 79 and 45 are pinned so catalogue or confidence changes are visible.
// Returns no value.
func TestDefaultsPrecisionGuidance(t *testing.T) {
	defaults := Defaults()
	definitions := defaults.Definitions()
	if len(definitions) != 79 {
		t.Fatalf("definitions = %d, want 79", len(definitions))
	}

	precisionRuleCount := 0
	for _, definition := range definitions {
		if definition.Confidence != finding.ConfidenceMedium && definition.Confidence != finding.ConfidenceLow {
			continue
		}
		precisionRuleCount++
		if len(definition.FalsePositiveShapes) == 0 {
			t.Errorf("rule %s has no false-positive guidance", definition.ID)
			continue
		}
		for shapeIndex, knownShape := range definition.FalsePositiveShapes {
			if strings.TrimSpace(knownShape.Shape) == "" || strings.TrimSpace(knownShape.Mitigation) == "" {
				t.Errorf("rule %s has incomplete false-positive guidance at index %d", definition.ID, shapeIndex)
			}
		}
	}
	if precisionRuleCount != 45 {
		t.Fatalf("medium/low-confidence rules = %d, want 45", precisionRuleCount)
	}
}

// TestRegistryDefinitionsCapabilityInvariant verifies a freshly built Registry exposes parser-capability definitions.
// The stub leaves Capability blank, so a failure means NewRegistry stopped filling in the CapabilityParser default.
// Returns no value.
func TestRegistryDefinitionsCapabilityInvariant(t *testing.T) {
	registry, err := NewRegistry([]UnitRule{fakeUnitRule{id: "size.file-length"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	definitions := registry.Definitions()
	if len(definitions) != 1 {
		t.Fatalf("definitions = %d, want 1", len(definitions))
	}
	if definitions[0].Capability != CapabilityParser {
		t.Fatalf("definition capability = %q, want %q", definitions[0].Capability, CapabilityParser)
	}
}

// fakeUnitRule is a minimal UnitRule stub used to exercise registry plumbing.
type fakeUnitRule struct{ id string }

// Definition returns a valid Definition keyed by the stub's id.
func (r fakeUnitRule) Definition() Definition {
	return validDefinition(r.id)
}

// AnalyzeUnit returns a single canned unit-level finding for the given unit.
func (r fakeUnitRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	return []finding.Finding{{
		Message:  "unit finding",
		File:     unit.File.Path,
		Location: &finding.Location{Line: 1},
	}}
}

// fakeProjectRule is a minimal ProjectRule stub used to exercise registry plumbing.
type fakeProjectRule struct{ id string }

// Definition returns a valid Definition keyed by the stub's id.
func (r fakeProjectRule) Definition() Definition {
	return validDefinition(r.id)
}

// AnalyzeProject returns a single canned project-level finding for the given units.
// The finding takes its file from the first unit, so an empty units slice panics.
func (r fakeProjectRule) AnalyzeProject(units []parser.Unit, _ Context) []finding.Finding {
	return []finding.Finding{{
		Message: "project finding",
		File:    units[0].File.Path,
	}}
}

// countedUnitRule records each Definition invocation in calls so tests can assert caching.
type countedUnitRule struct {
	id    string
	calls *int
}

// Definition increments the call counter and returns a valid Definition for the stub id.
func (r countedUnitRule) Definition() Definition {
	(*r.calls)++
	return validDefinition(r.id)
}

// AnalyzeUnit returns a single canned unit-level finding for the given unit.
func (countedUnitRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	return []finding.Finding{{
		Message:  "unit finding",
		File:     unit.File.Path,
		Location: &finding.Location{Line: 1},
	}}
}

// disabledUnitRule advertises DefaultEnabled=false and records dispatch attempts in calls.
type disabledUnitRule struct {
	id    string
	calls *int
}

// Definition returns a Definition that opts the rule out of default execution.
func (r disabledUnitRule) Definition() Definition {
	definition := validDefinition(r.id)
	definition.DefaultEnabled = false
	return definition
}

// AnalyzeUnit increments the call counter so tests can assert the registry skipped this rule.
// It always returns nil, reporting no findings, because the test only checks how many times the registry called it.
func (r disabledUnitRule) AnalyzeUnit(parser.Unit, Context) []finding.Finding {
	(*r.calls)++
	return nil
}

// validDefinition builds a minimal Definition that passes Validate using the supplied id.
//
// Validate still rejects the result when id is not a well-formed rule ID, as TestDefinitionValidationRejectsBadIDs checks.
//
// It returns a Definition titled Test rule that holds id, the size pillar, warning severity, high confidence and DefaultEnabled true.
// Every other field is left at its zero value, including Capability, which Validate defaults to CapabilityParser.
func validDefinition(id string) Definition {
	return Definition{
		ID:             id,
		Title:          "Test rule",
		Pillar:         finding.PillarSize,
		Severity:       finding.SeverityWarning,
		Confidence:     finding.ConfidenceHigh,
		DefaultEnabled: true,
	}
}

// codeLineProbeRule records the code-bearing line set its Context hands out for each file, so a test can see which rules share one set.
type codeLineProbeRule struct {
	id string
	// guard protects seen, which the registry's workers write for several files at once.
	guard *sync.Mutex
	seen  map[string][]map[int]bool
}

// Definition returns a valid Definition for the stub id.
func (r codeLineProbeRule) Definition() Definition {
	return validDefinition(r.id)
}

// AnalyzeUnit appends the line set ctx gives for unit to seen under the unit's path, and returns no finding.
func (r codeLineProbeRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	lines := ctx.sharedCodeBearingLines(unit)
	r.guard.Lock()
	defer r.guard.Unlock()
	r.seen[unit.File.Path] = append(r.seen[unit.File.Path], lines)
	return nil
}

// TestRegistrySharesCodeBearingLinesWithinEachFile checks the registry computes a file's code-bearing lines once for all of its rules.
//
// Two rules of one file must receive the very same set, because a second computation would return an equal but separate one.
// Each file must still get its own lines, so no file reads another file's set, whether one worker or four analyse the files.
// Returns no value.
func TestRegistrySharesCodeBearingLinesWithinEachFile(t *testing.T) {
	units := workerTestUnits(6)
	// Every file has one more code line than the file before it, so no two files share a line set.
	for index := range units {
		units[index].Source += strings.Repeat("var total = 1\n", index)
	}
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("%d-workers", workers), func(t *testing.T) {
			useGoCPUs(t, workers)
			seen := map[string][]map[int]bool{}
			guard := &sync.Mutex{}
			registry, err := NewRegistry([]UnitRule{
				codeLineProbeRule{id: "size.file-length", guard: guard, seen: seen},
				codeLineProbeRule{id: "size.parameter-count", guard: guard, seen: seen},
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			registry.Analyze(units, Context{})

			for _, unit := range units {
				sets := seen[unit.File.Path]
				if len(sets) != 2 {
					t.Fatalf("%s: %d rules recorded a line set, want 2", unit.File.Path, len(sets))
				}
				if reflect.ValueOf(sets[0]).Pointer() != reflect.ValueOf(sets[1]).Pointer() {
					t.Errorf("%s: the two rules received separately computed line sets", unit.File.Path)
				}
				if want := codeBearingLines(unit.Source); !maps.Equal(sets[0], want) {
					t.Errorf("%s: shared lines = %v, want %v", unit.File.Path, sets[0], want)
				}
			}
		})
	}
}

// useGoCPUs makes Go run on count CPUs until the test ends, which fixes how many workers the registry starts.
//
// The setting covers the whole process, so a test that calls it must not run in parallel with other tests.
// Returns no value.
func useGoCPUs(t *testing.T, count int) {
	t.Helper()
	previous := runtime.GOMAXPROCS(count)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
}

// workerTestUnits returns count Go units named file-00.go onwards, each with a one-line source of its own.
func workerTestUnits(count int) []parser.Unit {
	units := make([]parser.Unit, 0, count)
	for index := range count {
		units = append(units, parser.Unit{
			File:   source.File{Path: fmt.Sprintf("file-%02d.go", index), Type: source.FileTypeGo},
			Source: fmt.Sprintf("package p%d\n", index),
		})
	}
	return units
}

// TestUnitWorkerCountFollowsGoCPUsUpToEightAndNeverExceedsFiles pins how many rule workers a scan starts.
//
// A scan gets one worker for each CPU Go may use and at most eight.
// One file gets one worker, so the agent hook starts no goroutine, and no scan gets more workers than it has files.
// Returns no value.
func TestUnitWorkerCountFollowsGoCPUsUpToEightAndNeverExceedsFiles(t *testing.T) {
	testCases := []struct {
		cpus  int
		files int
		want  int
	}{
		{cpus: 1, files: 12, want: 1},
		{cpus: 4, files: 12, want: 4},
		{cpus: 4, files: 1, want: 1},
		{cpus: 4, files: 3, want: 3},
		{cpus: 8, files: 100, want: 8},
		{cpus: 16, files: 100, want: 8},
	}
	for _, testCase := range testCases {
		t.Run(fmt.Sprintf("%d-cpus-%d-files", testCase.cpus, testCase.files), func(t *testing.T) {
			useGoCPUs(t, testCase.cpus)
			if got := unitWorkerCount(testCase.files); got != testCase.want {
				t.Errorf("unitWorkerCount(%d) on %d CPUs = %d, want %d", testCase.files, testCase.cpus, got, testCase.want)
			}
		})
	}
}

// heldCallRule holds every AnalyzeUnit call until release closes, so a test can count how many files are analysed at once.
type heldCallRule struct {
	// started receives one value as each call begins; its buffer holds one value for every file.
	started chan struct{}
	// release lets every held call return once the test closes it.
	release chan struct{}
}

// Definition returns a valid Definition for the stub.
func (heldCallRule) Definition() Definition {
	return validDefinition("size.file-length")
}

// AnalyzeUnit reports that it started, waits for release, and returns no finding.
func (r heldCallRule) AnalyzeUnit(parser.Unit, Context) []finding.Finding {
	r.started <- struct{}{}
	<-r.release
	return nil
}

// TestRegistryAnalysesAsManyFilesAtOnceAsItHasWorkers runs the registry on twelve files with one worker and with four.
//
// Each call is held until the test releases it, so the calls that have started are exactly the files being analysed at once.
// A failure means the registry ignored the worker policy: it analysed fewer files at once than it has workers, or more.
// Returns no value.
func TestRegistryAnalysesAsManyFilesAtOnceAsItHasWorkers(t *testing.T) {
	units := workerTestUnits(12)
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("%d-workers", workers), func(t *testing.T) {
			useGoCPUs(t, workers)
			held := heldCallRule{started: make(chan struct{}, len(units)), release: make(chan struct{})}
			registry, err := NewRegistry([]UnitRule{held}, nil)
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				registry.Analyze(units, Context{})
			}()
			// The held calls must be released on every path, or the analysis goroutine would outlive the test.
			defer func() {
				close(held.release)
				<-finished
			}()

			for index := range workers {
				select {
				case <-held.started:
				case <-time.After(10 * time.Second):
					t.Fatalf("only %d files were being analysed at once, want %d", index, workers)
				}
			}
			// Every worker is now held, so a call that starts within this wait comes from a worker the policy does not allow.
			select {
			case <-held.started:
				t.Errorf("more than %d files were being analysed at once", workers)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

// lastFirstFileRule reports one finding for each file and, when holdFirst is set, finishes the first file after all the others.
type lastFirstFileRule struct {
	firstPath string
	// holdFirst makes the first file wait for othersDone; it is off for one worker, which would wait for ever.
	holdFirst bool
	// remaining counts the files other than the first that have not finished, and othersDone closes when it reaches zero.
	remaining  *sync.WaitGroup
	othersDone chan struct{}
}

// Definition returns a valid Definition for the stub.
func (lastFirstFileRule) Definition() Definition {
	return validDefinition("size.file-length")
}

// AnalyzeUnit returns one finding whose message is the path of unit, after the other files when unit is the held first file.
func (r lastFirstFileRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if unit.File.Path != r.firstPath {
		defer r.remaining.Done()
	} else if r.holdFirst {
		// The wait is bounded so a registry that analyses the files one after another fails the test and does not hang it.
		select {
		case <-r.othersDone:
		case <-time.After(10 * time.Second):
		}
	}
	return []finding.Finding{{Message: unit.File.Path, File: unit.File.Path, Location: &finding.Location{Line: 1}}}
}

// findingOrderProbeRule records the order in which a composite rule receives the scan's findings, before the registry sorts them.
type findingOrderProbeRule struct {
	received *[]string
}

// Definition returns a valid Definition for the stub.
func (findingOrderProbeRule) Definition() Definition {
	return validDefinition("design.finding-order")
}

// AnalyzeFindings stores the file of every finding it is given, in the order given, and returns no finding.
func (r findingOrderProbeRule) AnalyzeFindings(findings []finding.Finding, _ Context) []finding.Finding {
	for _, item := range findings {
		*r.received = append(*r.received, item.File)
	}
	return nil
}

// TestRegistryJoinsUnitFindingsInFileOrderWhicheverFileFinishesFirst makes the first of twelve files finish last under four workers.
//
// Composite rules read the unit findings before the final sort, so they must receive them in file order however the workers finish.
// The sorted result must also equal the result one worker gives.
//
// A failure means findings were joined in the order the workers finished, which differs from run to run.
// Returns no value.
func TestRegistryJoinsUnitFindingsInFileOrderWhicheverFileFinishesFirst(t *testing.T) {
	units := workerTestUnits(12)
	wantOrder := make([]string, 0, len(units))
	for _, unit := range units {
		wantOrder = append(wantOrder, unit.File.Path)
	}
	analyse := func(t *testing.T, workers int) ([]finding.Finding, []string) {
		t.Helper()
		useGoCPUs(t, workers)
		received := []string{}
		remaining := &sync.WaitGroup{}
		remaining.Add(len(units) - 1)
		othersDone := make(chan struct{})
		go func() {
			remaining.Wait()
			close(othersDone)
		}()
		unitRule := lastFirstFileRule{firstPath: units[0].File.Path, holdFirst: workers > 1, remaining: remaining, othersDone: othersDone}
		registry, err := NewRegistryWithComposite([]UnitRule{unitRule}, nil, []CompositeRule{findingOrderProbeRule{received: &received}})
		if err != nil {
			t.Fatal(err)
		}
		return registry.Analyze(units, Context{}), received
	}

	oneWorkerFindings, oneWorkerOrder := analyse(t, 1)
	fourWorkerFindings, fourWorkerOrder := analyse(t, 4)
	if !slices.Equal(oneWorkerOrder, wantOrder) {
		t.Errorf("one worker handed composite rules the files in order %v, want %v", oneWorkerOrder, wantOrder)
	}
	if !slices.Equal(fourWorkerOrder, wantOrder) {
		t.Errorf("four workers handed composite rules the files in order %v, want %v", fourWorkerOrder, wantOrder)
	}
	if len(fourWorkerFindings) != len(units) {
		t.Fatalf("four workers returned %d findings, want one for each of %d files", len(fourWorkerFindings), len(units))
	}
	if !reflect.DeepEqual(oneWorkerFindings, fourWorkerFindings) {
		t.Errorf("four workers returned %#v, want the one-worker result %#v", fourWorkerFindings, oneWorkerFindings)
	}
}

// panicOnFileRule panics while it analyses the file at path and reports nothing for any other file.
type panicOnFileRule struct{ path string }

// Definition returns a valid Definition for the stub.
func (panicOnFileRule) Definition() Definition {
	return validDefinition("size.file-length")
}

// AnalyzeUnit panics with a message naming the file when unit is the file at path, and otherwise returns no finding.
func (r panicOnFileRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if unit.File.Path == r.path {
		panic("rule failed on " + unit.File.Path)
	}
	return nil
}

// TestRegistryRaisesARulePanicOnTheCallingGoroutine makes a rule panic on one of twelve files, with one worker and with four.
//
// The dashboard runs a scan inside a request handler, which survives a panic only when the panic reaches the handler's own goroutine.
// A failure with four workers ends the test process, as it would end the dashboard: the panic stayed on the worker.
// Returns no value.
func TestRegistryRaisesARulePanicOnTheCallingGoroutine(t *testing.T) {
	units := workerTestUnits(12)
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("%d-workers", workers), func(t *testing.T) {
			useGoCPUs(t, workers)
			registry, err := NewRegistry([]UnitRule{panicOnFileRule{path: units[7].File.Path}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			var raised any
			func() {
				defer func() { raised = recover() }()
				registry.Analyze(units, Context{})
			}()
			if raised == nil {
				t.Fatal("Analyze returned without panicking, want the rule's panic")
			}
			if message := fmt.Sprint(raised); !strings.Contains(message, "rule failed on file-07.go") {
				t.Errorf("panic = %q, want one that carries the rule's message", message)
			}
		})
	}
}

// TestRegistryReturnsAnEmptySliceWhenNoRuleFires checks a scan without findings gives an empty slice with one worker and with four.
//
// A nil slice would reach a JSON consumer as null where it expects an empty list.
// Returns no value.
func TestRegistryReturnsAnEmptySliceWhenNoRuleFires(t *testing.T) {
	units := workerTestUnits(12)
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("%d-workers", workers), func(t *testing.T) {
			useGoCPUs(t, workers)
			// The rule panics only on a path no unit has, so it reports nothing for every file.
			registry, err := NewRegistry([]UnitRule{panicOnFileRule{path: "no-such-file.go"}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if findings := registry.Analyze(units, Context{}); findings == nil || len(findings) != 0 {
				t.Errorf("findings = %#v, want an empty slice that is not nil", findings)
			}
		})
	}
}
