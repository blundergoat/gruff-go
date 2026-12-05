---
category: build-artifacts
last_reviewed: 2026-10-03
---

# Build-Artifact Footguns

No active entries. Agents scan only entries above `## Resolved Entries`.

## Resolved Entries

## Footgun: the `gruff-go` binary in `bin/` was committed, not a build-output scratch file

**Status:** resolved | **Created:** 2026-06-04 | **Resolved:** 2026-06-06 | **Evidence:** OBSERVED

**Resolution (2026-06-06):** the binary is now gitignored. The `!/bin/gruff-go`
un-ignore exception was removed from `.gitignore` (search: `bin/ holds the tracked family launcher`)
and the blob untracked with `git rm --cached` on that path, so the binary is
build-only output while `bin/gruff-go.sh` remains the tracked launcher. Build the
binary on demand with `scripts/build-bin-gruff-go.sh` or the performance harness
`scripts/test-performance.sh` (search: `A performance baseline must never bind a stale ignored binary`);
both `go build` into `bin/` on every run, and `go build -o` creates the directory. `.gitattributes` (search: `Release archive hygiene`)
also carries a `/bin export-ignore` backstop so a force-added binary can never reach a
release archive.

**Original trap (historical):** the binary was tracked in git - a ~12 MB committed
blob - while `.goat-flow/code-map.md` (search: `Local build output directory`) described
`bin/` as scratch output. So `go build -o` into `bin/` overwrote a committed file and
produced a spurious `Bin … bytes` diff; a follow-up `rm` then showed it as a deletion of
a tracked file. (Triggered 2026-06-04 while building a logging wrapper for a hook e2e
test - the wrapper clobbered the committed binary, which then showed as a `D` status;
restored with `git checkout HEAD --` on that path.) That clobber risk no longer applies
now that the binary is untracked.
