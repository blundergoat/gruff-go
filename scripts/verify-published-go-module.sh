#!/usr/bin/env bash
# verify-published-go-module.sh - confirm a released version installs from the Go proxy.
#
# Usage:
#   scripts/verify-published-go-module.sh [version]
#
# Requests the version from proxy.golang.org, installs it with `go install`, and
# checks the version the binary reports. The request matters on its own:
# pkg.go.dev lists a version only after someone asks the proxy for it.
#
# Run it once the v* tag is on GitHub; it never creates or pushes tags. The
# version defaults to toolVersion in internal/cli/cli.go.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PROXY_ATTEMPTS=6
PROXY_DELAY_SECONDS=5
TMP_DIR=""

usage() {
    cat <<'USAGE'
Usage: scripts/verify-published-go-module.sh [version]

Requests a released gruff-go version from proxy.golang.org, installs it, and
checks the version the binary reports. Never creates or pushes tags.

The version may start with "v" and defaults to toolVersion in
internal/cli/cli.go.
USAGE
}

log()  { printf '%s\n' "$*" >&2; }
ok()   { printf '[ok] %s\n' "$*" >&2; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [[ -n "$TMP_DIR" ]]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

# Run go against the public proxy only. The empty module cache stops a local copy
# from hiding a version the proxy does not serve, and GOENV=off drops any
# `go env -w` overrides. Running outside the checkout ignores its go.mod.
published_go() {
    (
        cd "$TMP_DIR" || exit 1
        env \
            GOENV=off \
            GOFLAGS=-modcacherw \
            GOMODCACHE="$TMP_DIR/modcache" \
            GOBIN="$TMP_DIR/bin" \
            GOPROXY=https://proxy.golang.org \
            GOSUMDB=sum.golang.org \
            GOPRIVATE='' GONOPROXY='' GONOSUMDB='' \
            go "$@"
    )
}

# Retry because the proxy can lag a tag that was pushed moments ago.
request_from_proxy() {
    local module=$1 tag=$2 attempt output
    for ((attempt = 1; attempt <= PROXY_ATTEMPTS; attempt++)); do
        log "requesting $module@$tag from proxy.golang.org (attempt $attempt/$PROXY_ATTEMPTS)"
        if output=$(published_go list -m "$module@$tag" 2>&1); then
            ok "proxy.golang.org serves $module@$tag"
            return 0
        fi
        if ((attempt < PROXY_ATTEMPTS)); then
            sleep "$PROXY_DELAY_SECONDS"
        fi
    done
    log "$output"
    fail "proxy.golang.org does not serve $module@$tag"
}

verify_install() {
    local module=$1 tag=$2 expected output
    published_go install "$module/cmd/gruff-go@$tag" || fail "go install failed for $module/cmd/gruff-go@$tag"

    expected="gruff-go ${tag#v}"
    output=$("$TMP_DIR/bin/gruff-go" --version 2>&1) || fail "installed binary failed: $output"
    if [[ "$output" != "$expected" ]]; then
        fail "installed binary printed '$output', expected '$expected'"
    fi
    ok "go install $module/cmd/gruff-go@$tag reports $output"
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac
(($# <= 1)) || fail "expected at most one version argument"
command -v go >/dev/null 2>&1 || fail "go toolchain not found on PATH"

version="${1:-$(sed -nE 's/^const toolVersion = "([^"]+)"$/\1/p' "$REPO_ROOT/internal/cli/cli.go")}"
version="${version#v}"
# Only exact releases: the proxy also resolves names such as "main" or "latest".
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    fail "'$version' is not a release version (want X.Y.Z or X.Y.Z-rc.1)"
fi

module=$(awk '$1 == "module" { print $2; exit }' "$REPO_ROOT/go.mod")
[[ -n "$module" ]] || fail "could not read the module path from go.mod"

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/gruff-go-verify.XXXXXX")
request_from_proxy "$module" "v$version"
verify_install "$module" "v$version"
