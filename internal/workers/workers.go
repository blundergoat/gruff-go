// Package workers runs independent per-file jobs on a bounded number of goroutines.
// Parsing and rule checks use the same limit and preserve input order in their result slots.
package workers

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// maxWorkers caps how many files are handled at once, however many CPUs the machine has.
const maxWorkers = 8

// Count returns the number of workers for count jobs, capped by available CPUs and the scan limit.
func Count(count int) int {
	return min(count, maxWorkers, runtime.GOMAXPROCS(0))
}

// Each calls job once for every index below count and returns when all calls have finished.
//
// job runs for several indexes at the same moment, so each call may write only what belongs to its own index.
// The first panic in a job is raised again on the calling goroutine, so a dashboard request can recover from it.
// Returns no value.
func Each(count int, job func(index int)) {
	workerCount := Count(count)
	if workerCount <= 1 {
		for index := range count {
			job(index)
		}
		return
	}
	var started atomic.Int64
	var jobPanic atomic.Pointer[string]
	var pool sync.WaitGroup
	for range workerCount {
		pool.Go(func() {
			defer func() {
				if cause := recover(); cause != nil {
					message := fmt.Sprintf("%v\n\nstack of the worker:\n%s", cause, debug.Stack())
					jobPanic.CompareAndSwap(nil, &message)
				}
			}()
			for index := int(started.Add(1)) - 1; index < count; index = int(started.Add(1)) - 1 {
				job(index)
			}
		})
	}
	pool.Wait()
	if message := jobPanic.Load(); message != nil {
		panic(*message)
	}
}
