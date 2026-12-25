// Package rule defines gruff-go's rule registry and analysers.
//
// This file implements test-quality.sleep-in-test, a parser-only check for time.Sleep calls in Go tests that guess how long other work takes.
// Such a guess is too short on a slow machine, which makes the test flaky, and longer than needed everywhere else.
package rule

import (
	"go/ast"
	"go/token"
	"strings"
	"unicode"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// SleepInTestRule flags a test's time.Sleep that guesses how long background work takes, reported as test-quality.sleep-in-test findings.
//
// The parser cannot see why a test sleeps, and many tests need real time to pass, for example until a token expires.
// The rule therefore asks for evidence of a guess: the function started some work, and then waits for a duration written out on the spot.
type SleepInTestRule struct{}

// Definition declares the test-quality.sleep-in-test rule that gruff-go analyse reports and lists among the run's rules.
//
// Its tags mark it as a flake check, and its remediation points maintainers at channel, WaitGroup, polling or fake-clock alternatives.
// It returns the same advisory, medium-confidence, parser-capability, default-enabled Definition on every call.
func (SleepInTestRule) Definition() Definition {
	return Definition{
		ID:                  "test-quality.sleep-in-test",
		Title:               "Sleep in test",
		Description:         "Flags time.Sleep calls in _test.go files. Sleeps are the dominant source of test flakiness; prefer explicit synchronisation primitives or fake clocks.",
		Pillar:              finding.PillarTestQuality,
		Severity:            finding.SeverityAdvisory,
		Confidence:          finding.ConfidenceMedium,
		FalsePositiveShapes: []FalsePositiveShape{{Shape: "A `time.Sleep` that crosses a deadline or supplies measured latency can still be reported, and the measured-sleep exemption requires a standalone sleep after a `time.Now()` assignment in the same block, with a later statement in that block containing a `time.Since` call whose sole argument matches the assigned identifier by name, even if that name is shadowed in a nested block or closure.", Mitigation: "When measuring the delay, put `start := time.Now()` before the standalone `time.Sleep(delay)` and use `time.Since(start)` in the elapsed-time assertion that follows in the same block."}, {Shape: "A `time.Sleep` that backs off a retry, throttles a workload, or models device latency can still be reported when it falls outside the rule's syntactic exemptions for polling and test-double delays.", Mitigation: "Document what the delay paces and keep any readiness check or completion channel explicit."}},
		Capability:          CapabilityParser,
		DefaultEnabled:      true,
		Tags:                []string{"tests", "flake"},
		Remediation:         "Replace time.Sleep with channel/WaitGroup synchronisation, polling against an observable condition, or a fake clock that advances deterministically.",
	}
}

// AnalyzeUnit emits one finding per time.Sleep call that guesses how long started work takes, in source order.
//
// It walks each declared function's body, closures included, so Symbol names the enclosing test or helper, faster to triage than file:line alone.
//
// unit is the parsed file, analysed only when it is a Go test file with an AST and a file set, and ctx decides whether a generated unit is skipped.
//
// It returns an empty slice when no sleep is reported.
// It returns nil when unit is skipped or imports time only through a dot or blank import, or not at all.
func (SleepInTestRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil || !isGoTestFile(unit.File.Path) || shouldSkipGeneratedUnit(unit, ctx) {
		return nil
	}
	timePackages := packageImportNames(unit.AST, "time", "time")
	if len(timePackages) == 0 {
		return nil
	}
	packages := sleepPackages{
		time:     timePackages,
		testing:  testingPackageNames(unit.AST),
		synctest: packageImportNames(unit.AST, "testing/synctest", "synctest"),
	}
	findings := []finding.Finding{}
	for _, decl := range unit.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		timed := map[token.Pos]bool{}
		recordTimedSleeps(fn.Body, timePackages, timed)
		search := sleepSearch{packages: packages}
		search.visit(fn.Body, true)
		for _, call := range search.guesses {
			if timed[call.Pos()] {
				continue
			}
			position := unit.FileSet.Position(call.Pos())
			findings = append(findings, finding.Finding{
				Message:  "test calls time.Sleep; replace with explicit synchronisation",
				File:     unit.File.Path,
				Location: &finding.Location{Line: position.Line, Column: position.Column},
				Symbol:   functionName(fn),
				Metadata: map[string]any{"call": "time.Sleep"},
			})
		}
	}
	return findings
}

// sleepPackages holds the import aliases the sleep checks resolve calls through.
type sleepPackages struct {
	time     map[string]bool
	testing  map[string]bool
	synctest map[string]bool
}

// sleepSearch walks one declared function for sleeps that wait a fixed time for work the function started.
type sleepSearch struct {
	packages sleepPackages
	// started turns true at the first go statement or call that startsWork accepts.
	started bool
	// guesses holds the sleeps found after that point, in source order.
	guesses []*ast.CallExpr
}

// visit walks node in source order and adds the sleeps that hold up the test to guesses.
//
// holdsUpTest is false for a node whose sleeps do something else. In a loop a sleep paces a poll or a workload, and in a closure without
// a testing handle it usually stands in for slow work. A closure with a handle, such as a subtest, is a test body of its own.
// Returns no value.
func (s *sleepSearch) visit(node ast.Node, holdsUpTest bool) {
	ast.Inspect(node, func(child ast.Node) bool {
		switch current := child.(type) {
		case *ast.ForStmt:
			s.visit(current.Body, false)
			return false
		case *ast.RangeStmt:
			// for _, w := range startWorkers(t) starts the work before the loop body runs.
			s.visit(current.X, false)
			s.visit(current.Body, false)
			return false
		case *ast.FuncLit:
			s.visit(current.Body, len(scopedTestingHandlesForFuncType(nil, current.Type, s.packages.testing)) > 0)
			return false
		case *ast.GoStmt:
			s.started = true
		case *ast.CallExpr:
			// Inside a synctest bubble time.Sleep advances a fake clock, so the test is not waiting on real time.
			if selectorCallMatches(current, s.packages.synctest, "Test") || selectorCallMatches(current, s.packages.synctest, "Run") {
				return false
			}
			s.started = s.started || startsWork(current)
			if holdsUpTest && s.started && selectorCallMatches(current, s.packages.time, "Sleep") && len(current.Args) == 1 &&
				isWrittenOutDuration(current.Args[0], s.packages.time) {
				s.guesses = append(s.guesses, current)
			}
		}
		return true
	})
}

// startsWork reports whether call is named for starting something, as in server.Start(), startWorkers(t) or wg.Go(work).
// By Go convention such a call returns before the work is done, as exec.Cmd.Start does.
func startsWork(call *ast.CallExpr) bool {
	name := callFunctionName(call)
	if name == "Go" {
		return true
	}
	rest, ok := strings.CutPrefix(name, "Start")
	if !ok {
		rest, ok = strings.CutPrefix(name, "start")
	}
	// Another lower-case letter makes a different word, as in started.
	return ok && (rest == "" || !unicode.IsLower(rune(rest[0])))
}

// isWrittenOutDuration reports whether expr is made of literals and constants from the time package, as in 2*time.Second.
//
// timePackages holds the time import names. A named duration such as tokenTTL reports false: the test shares it with the code it configures,
// so waiting that long is usually the point.
func isWrittenOutDuration(expr ast.Expr, timePackages map[string]bool) bool {
	switch current := expr.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return isWrittenOutDuration(current.X, timePackages)
	case *ast.BinaryExpr:
		return isWrittenOutDuration(current.X, timePackages) && isWrittenOutDuration(current.Y, timePackages)
	case *ast.SelectorExpr:
		name, ok := current.X.(*ast.Ident)
		return ok && timePackages[name.Name]
	case *ast.CallExpr:
		return selectorCallMatches(current, timePackages, "Duration") && len(current.Args) == 1 && isWrittenOutDuration(current.Args[0], timePackages)
	}
	return false
}

// recordTimedSleeps marks a sleep the test times itself, so a test measuring elapsed time around a sleep raises no finding for it.
//
// The sleep must be its own statement after a time.Now() assignment and before a later statement in the same block calling time.Since on that name.
// body is searched block by block, timePackages holds the time import names, and skipped receives each timed sleep's call position.
// Returns no value.
func recordTimedSleeps(body *ast.BlockStmt, timePackages map[string]bool, skipped map[token.Pos]bool) {
	ast.Inspect(body, func(node ast.Node) bool {
		block, ok := node.(*ast.BlockStmt)
		if !ok {
			return true
		}
		started := map[string]bool{}
		for index, stmt := range block.List {
			if name, isStart := timeNowAssignment(stmt, timePackages); isStart {
				started[name] = true
				continue
			}
			call, isSleep := sleepStatementCall(stmt, timePackages)
			if isSleep && laterStatementsReadElapsed(block.List[index+1:], started, timePackages) {
				skipped[call.Pos()] = true
			}
		}
		return true
	})
}

// timeNowAssignment returns the name a start := time.Now() statement assigns, so recordTimedSleeps can match a later time.Since.
//
// stmt must be a single-target assignment whose right side is a time.Now call through one of timePackages, the time import names.
// Any other statement gives an empty name and false.
func timeNowAssignment(stmt ast.Stmt, timePackages map[string]bool) (string, bool) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return "", false
	}
	name, isIdent := assign.Lhs[0].(*ast.Ident)
	call, isCall := assign.Rhs[0].(*ast.CallExpr)
	if !isIdent || !isCall || !selectorCallMatches(call, timePackages, "Now") {
		return "", false
	}
	return name.Name, true
}

// sleepStatementCall returns the time.Sleep call a statement makes on its own, the only sleep shape recordTimedSleeps skips.
//
// stmt counts only as an expression statement calling time.Sleep through one of timePackages, the time import names.
// Otherwise the bool is false, and the call is nil unless stmt is a call statement to another function.
func sleepStatementCall(stmt ast.Stmt, timePackages map[string]bool) (*ast.CallExpr, bool) {
	expression, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return nil, false
	}
	call, isCall := expression.X.(*ast.CallExpr)
	return call, isCall && selectorCallMatches(call, timePackages, "Sleep")
}

// laterStatementsReadElapsed reports whether a statement after the sleep calls time.Since with one of the recorded start times.
//
// statements follow the sleep, started holds names assigned from time.Now, and timePackages holds the time import names Since must resolve through.
// A call nested anywhere in those statements counts, including inside a closure.
func laterStatementsReadElapsed(statements []ast.Stmt, started map[string]bool, timePackages map[string]bool) bool {
	found := false
	for _, stmt := range statements {
		ast.Inspect(stmt, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if ok && selectorCallMatches(call, timePackages, "Since") && len(call.Args) == 1 {
				if start, isIdent := call.Args[0].(*ast.Ident); isIdent && started[start.Name] {
					found = true
				}
			}
			return !found
		})
	}
	return found
}

// exprIsIdent reports whether expr is the named identifier.
// name is the identifier text to match; any expr that is not an identifier reports false.
func exprIsIdent(expr ast.Expr, name string) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == name
}
