package main

import (
	"os"
	"runtime"
	"runtime/debug"

	"github.com/blundergoat/gruff-go/internal/cli"
)

// main is the process entrypoint for every gruff-go subcommand, such as analyse, hook, baseline and dashboard.
//
// It passes the arguments after the program name to cli.Main and exits with the code it returns, which the shell or CI job then sees.
// The startup setting applies only to this process. Tests can call cli.Main without changing the test runner's collector.
// Returns no value.
func main() {
	delayFirstCollection()
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}

// delayFirstCollection raises the initial heap target to roughly 64 MB for short hook scans.
//
// The runtime can collect sooner under a memory limit. A finalizer restores the usual target when it runs after collection.
// An explicit GOGC setting takes precedence. Returns no value.
func delayFirstCollection() {
	if os.Getenv("GOGC") != "" {
		return
	}
	// The runtime scales its usual 4 MB minimum heap with GOGC.
	usual := debug.SetGCPercent(1600)
	// The collector schedules the finalizer when it finds this object unreachable.
	first := new([16]byte)
	runtime.SetFinalizer(first, func(*[16]byte) { debug.SetGCPercent(usual) })
}
