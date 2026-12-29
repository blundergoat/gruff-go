// Package rule tests the parser-only test-quality.sleep-in-test rule.
//
// Each fixture is inline Go source parsed as a _test.go file, except one production file that checks the rule stays out of non-test code.
// A failing test points at a change in what the rule reports: its finding count, the Symbol it names, its file scope, or its shipped definition.
package rule

import (
	"testing"

	"github.com/blundergoat/gruff-go/internal/finding"
)

// TestSleepInTestRuleNamesTheEnclosingTest asserts a reported sleep carries the enclosing test function as its Symbol.
// t fails on any finding count other than one, or on a Symbol other than TestSleepy, for a sleep that follows a go statement.
// Returns no value.
func TestSleepInTestRuleNamesTheEnclosingTest(t *testing.T) {
	unit := parseOne(t, "sleep_test.go", `package sample

import (
	"testing"
	"time"
)

func TestSleepy(t *testing.T) {
	go func() {}()
	time.Sleep(100 * time.Millisecond)
}
`)
	findings := SleepInTestRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want one sleep finding", findings)
	}
	if findings[0].Symbol != "TestSleepy" {
		t.Errorf("symbol = %q, want %q", findings[0].Symbol, "TestSleepy")
	}
}

// TestSleepInTestRuleRespectsImportAlias verifies aliased time imports are still detected.
// Returns no value.
func TestSleepInTestRuleRespectsImportAlias(t *testing.T) {
	unit := parseOne(t, "alias_test.go", `package sample

import t2 "time"

func waitAlias() {
	go func() {}()
	t2.Sleep(t2.Second)
}
`)
	findings := SleepInTestRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want aliased-sleep finding", findings)
	}
}

// TestSleepInTestRuleSkipsProductionFiles confirms the rule is scoped to _test.go.
// t fails on any finding from the service.go fixture, where this test-quality rule must stay silent.
// Returns no value.
func TestSleepInTestRuleSkipsProductionFiles(t *testing.T) {
	unit := parseOne(t, "service.go", `package sample

import "time"

func Wait() {
	go func() {}()
	time.Sleep(time.Second)
}
`)
	findings := SleepInTestRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for production code", findings)
	}
}

// TestSleepInTestRuleIgnoresShadowedReceiver verifies a local value named time with its own Sleep method does not fire.
// The fixture has no time import, so t checks that path only; a shadowed time in a file that also imports time is not covered here.
// Returns no value.
func TestSleepInTestRuleIgnoresShadowedReceiver(t *testing.T) {
	unit := parseOne(t, "shadow_test.go", `package sample

import "testing"

type fakeTime struct{}

func (fakeTime) Sleep(any) {}

func TestShadow(t *testing.T) {
	time := fakeTime{}
	go func() {}()
	time.Sleep(10)
}
`)
	findings := SleepInTestRule{}.AnalyzeUnit(unit, Context{})
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none for shadowed time receiver", findings)
	}
}

// TestSleepInTestRuleIsDefaultEnabled asserts the rule ships enabled with parser capability at advisory severity.
// t reports each of those three Definition fields that differs from what the rule ships with.
// Returns no value.
func TestSleepInTestRuleIsDefaultEnabled(t *testing.T) {
	def := SleepInTestRule{}.Definition()
	if !def.DefaultEnabled {
		t.Error("test-quality.sleep-in-test must be default-enabled")
	}
	if def.Capability != CapabilityParser {
		t.Errorf("capability = %q, want parser", def.Capability)
	}
	if def.Severity != finding.SeverityAdvisory {
		t.Errorf("severity = %q, want advisory", def.Severity)
	}
}

// TestSleepInTestRuleReportsGuessedWaits covers each kind of evidence that a sleep guesses how long started work takes.
// t requires exactly one finding per case.
// Returns no value.
func TestSleepInTestRuleReportsGuessedWaits(t *testing.T) {
	cases := map[string]string{
		"after a go statement": `func TestWorker(t *testing.T) {
	go work()
	time.Sleep(10 * time.Millisecond)
	check(t)
}`,
		"after a Start method": `func TestServer(t *testing.T) {
	server.Start()
	time.Sleep(time.Second)
}`,
		"after a wait group's Go": `func TestGroup(t *testing.T) {
	group.Go(work)
	time.Sleep(time.Second)
}`,
		"after a start helper, in a helper without a testing handle": `func launch() {
	startWorkers()
	time.Sleep(time.Second * 2)
}`,
		"after workers started in a loop": `func TestPool(t *testing.T) {
	for range 3 {
		go work()
	}
	time.Sleep(time.Duration(5) * (time.Second + 500*time.Millisecond))
}`,
		"after workers started in a loop header": `func TestWorkers(t *testing.T) {
	for _, worker := range startWorkers() {
		defer worker.Stop()
	}
	time.Sleep(time.Second)
}`,
		"in a table test's subtest": `func TestTable(t *testing.T) {
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			go work()
			time.Sleep(10 * time.Millisecond)
		})
	}
}`,
		"start time never read again": `func TestStartOnly(t *testing.T) {
	start := time.Now()
	go work()
	time.Sleep(10 * time.Millisecond)
	_ = start
}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			unit := parseOne(t, "guess_test.go", sleepFixture(body))
			if got := (SleepInTestRule{}).AnalyzeUnit(unit, Context{}); len(got) != 1 {
				t.Fatalf("findings = %#v, want one", got)
			}
		})
	}
}

// TestSleepInTestRuleLeavesOtherSleepsAlone covers sleeps without that evidence, most of which need real time to pass or stand in for slow work.
// t requires each case to yield no finding.
// Returns no value.
func TestSleepInTestRuleLeavesOtherSleepsAlone(t *testing.T) {
	cases := map[string]string{
		"nothing was started": `func TestExpiry(t *testing.T) {
	store(t)
	time.Sleep(2 * time.Second)
	check(t)
}`,
		"the work starts afterwards": `func TestLate(t *testing.T) {
	time.Sleep(10 * time.Millisecond)
	go work()
}`,
		"a call that was only named for a past start": `func TestStarted(t *testing.T) {
	started()
	time.Sleep(10 * time.Millisecond)
}`,
		"inside the started work": `func TestSlowWork(t *testing.T) {
	go func() {
		time.Sleep(50 * time.Millisecond)
	}()
}`,
		"in a callback that cannot fail the test": `func TestSlowHandler(t *testing.T) {
	server.Start()
	server.Handle(func() { time.Sleep(50 * time.Millisecond) })
}`,
		"between the tries of a poll": `func TestPoll(t *testing.T) {
	go work()
	for range 10 {
		if ready() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < 3; i++ {
		time.Sleep(time.Millisecond)
	}
}`,
		"for a duration the test shares with the code": `func TestIdle(t *testing.T) {
	server.Start()
	time.Sleep(2 * idleTimeout)
}`,
		"synctest test bubble": `func TestBubble(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		go work()
		time.Sleep(time.Second)
		synctest.Wait()
	})
}`,
		"synctest run bubble": `func TestRun(t *testing.T) {
	synctest.Run(func() {
		t.Run("evicts", func(t *testing.T) {
			go evict()
			time.Sleep(time.Second)
		})
	})
}`,
		"sleep the test times": `func TestElapsed(t *testing.T) {
	start := time.Now()
	go work()
	time.Sleep(10 * time.Millisecond)
	if time.Since(start) < 10*time.Millisecond {
		t.Fatal("slept too little")
	}
}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			unit := parseOne(t, "deliberate_test.go", sleepFixture(body))
			if got := (SleepInTestRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
				t.Fatalf("findings = %#v, want none", got)
			}
		})
	}
}

// sleepFixture wraps one case body in a test file importing every package the cases name.
// It returns the fixture source: the package sample clause and imports, then body and a newline.
func sleepFixture(body string) string {
	return `package sample

import (
	"testing"
	"testing/synctest"
	"time"
)

var _ = synctest.Wait

` + body + "\n"
}
