// Package rule tests the parser-only GitHub Actions workflow security rules.
//
// Most tests feed workflow YAML through workflowUnit and check how many findings one rule reports for each snippet.
// A failing case means a gruff-go scan of .github/workflows files would gain or lose a finding the user relies on.
package rule

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
	"github.com/blundergoat/gruff-go/internal/source"
)

// TestWorkflowEventGuards checks which if: guards may hide the secrets-in-PR finding in a pull_request_target workflow.
//
// Only a guard that provably rules out pull_request_target, on the job or step that holds the secret, drops the finding to zero.
// Ambiguous expressions, guards placed elsewhere, duplicate keys, anchors and flow-style YAML keep it, so the user still sees the exposure.
// Returns no value.
func TestWorkflowEventGuards(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		{"expression github.event_name == 'issues'", "jobs:\n  build:\n    if: github.event_name == 'issues'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 0},
		{"expression github.event_name != 'pull_request_target'", "jobs:\n  build:\n    if: github.event_name != 'pull_request_target'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 0},
		{"expression ${{ !(github.event_name == 'pull_request_target') }}", "jobs:\n  build:\n    if: ${{ !(github.event_name == 'pull_request_target') }}\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 0},
		{"expression (github.event_name == 'push' || github.event_name == 'issues')", "jobs:\n  build:\n    if: (github.event_name == 'push' || github.event_name == 'issues')\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 0},
		{"expression github.event_name == 'issues' && inputs.enabled", "jobs:\n  build:\n    if: github.event_name == 'issues' && inputs.enabled\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 0},
		{"expression inputs.enabled && github.event_name == 'issues'", "jobs:\n  build:\n    if: inputs.enabled && github.event_name == 'issues'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 0},
		{"expression github.event_name == 'PULL_REQUEST_TARGET'", "jobs:\n  build:\n    if: github.event_name == 'PULL_REQUEST_TARGET'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression github.event_name == 'pull_request_target'", "jobs:\n  build:\n    if: github.event_name == 'pull_request_target'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression github.event_name != 'issues'", "jobs:\n  build:\n    if: github.event_name != 'issues'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression inputs.enabled", "jobs:\n  build:\n    if: inputs.enabled\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression github.event_name == 'issues' || inputs.enabled", "jobs:\n  build:\n    if: github.event_name == 'issues' || inputs.enabled\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression ${{ github.event_name == 'issues' }} trailing", "jobs:\n  build:\n    if: ${{ github.event_name == 'issues' }} trailing\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression github.event_name == 'issues' trailing", "jobs:\n  build:\n    if: github.event_name == 'issues' trailing\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression github.event_name == 'issues' &&", "jobs:\n  build:\n    if: github.event_name == 'issues' &&\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression github.event_name == 'issues' && contains(inputs.x, 'x')", "jobs:\n  build:\n    if: github.event_name == 'issues' && contains(inputs.x, 'x')\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression github.event_name == 0", "jobs:\n  build:\n    if: github.event_name == 0\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"expression !github.event_name == 'issues'", "jobs:\n  build:\n    if: !github.event_name == 'issues'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"ownership 1", "jobs:\n  build:\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n    if: github.event_name == 'issues'\n", 0},
		{"ownership 2", "'jobs':\n  'build':\n    'steps':\n      - 'run': echo ${{ secrets.DEPLOY_TOKEN }}\n        'if': github.event_name == 'issues'\n", 0},
		{"ownership 3", "jobs:\n  build:\n    steps:\n      - if: github.event_name == 'issues'\n        run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 0},
		{"ownership 4", "jobs:\n  build:\n    steps:\n      - run: |\n          if: github.event_name == 'issues'\n          echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"ownership 5", "jobs:\n  build:\n    steps:\n      - run: |\n          echo ${{ secrets.DEPLOY_TOKEN }}\n        if: github.event_name == 'issues'\n", 0},
		{"ownership 6", "env:\n  TOKEN: ${{ secrets.DEPLOY_TOKEN }}\njobs:\n  build:\n    if: github.event_name == 'issues'\n    steps:\n      - run: echo ready\n", 1},
		{"ownership 7", "jobs:\n  build:\n    env:\n      TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n    steps:\n      - if: github.event_name == 'issues'\n        run: echo ready\n", 1},
		{"ownership 8", "jobs:\n  safe:\n    if: github.event_name == 'issues'\n    steps:\n      - run: echo ready\n  build:\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"ownership 9", "jobs:\n  build:\n    steps:\n      - if: github.event_name == 'issues'\n        run: echo ready\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"ownership 10", "jobs:\n  build:\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n        with:\n          if: github.event_name == 'issues'\n", 1},
		{"ownership 11", "jobs:\n  build:\n    if: github.event_name == 'issues'\n    if: inputs.enabled\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"ownership 12", "jobs:\n  build:\n    if: github.event_name == 'issues'\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n  build:\n    steps:\n      - run: echo ready\n", 1},
		{"ownership 13", "jobs:\n  build:\n    if: github.event_name == 'issues'\n    env: &shared\n      TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n    steps:\n      - run: echo ready\n", 1},
		{"ownership 14", "jobs:\n  build:\n    if: github.event_name == 'issues'\n    <<: *shared\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", 1},
		{"ownership 15", "jobs: {build: {if: \"github.event_name == 'issues'\", env: {TOKEN: ${{ secrets.DEPLOY_TOKEN }}}}}\n", 1},
		{"scalar list alias", "jobs:\n  build:\n    if: github.event_name == 'issues'\n    env:\n      TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n    steps:\n      - *shared\n", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Every body runs under an on: pull_request_target trigger, so only a proven guard can stop the finding.
			got := GitHubActionsSecretsInPRRule{}.AnalyzeUnit(workflowUnit("guard.yml", "on:\n  pull_request_target:\n"+tc.body), Context{})
			if len(got) != tc.want {
				t.Fatalf("findings = %#v, want %d", got, tc.want)
			}
		})
	}
}

// workflowUnit builds a text unit under .github/workflows/ for the workflow rule tests, which all pass a .yml file name.
//
// The name is the file name appended to .github/workflows/ to form File.Path, and src becomes the unit's Source text unchanged.
// It returns a text-classified parser.Unit with only File and Source set; an empty name gives the bare .github/workflows/ path.
func workflowUnit(name, src string) parser.Unit {
	return parser.Unit{
		File:   source.File{Path: ".github/workflows/" + name, Type: source.FileTypeText},
		Source: src,
	}
}

// TestGitHubActionsUnpinnedActionRule checks that a third-party uses: ref on a branch name or partial SHA is reported.
// Numeric version tags like v2.1.3, full 40-character SHAs, actions/ refs even on a branch, local paths and docker:// images must stay quiet.
// Returns no value.
func TestGitHubActionsUnpinnedActionRule(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{name: "third-party mutable branch", src: "jobs:\n  x:\n    steps:\n      - uses: somevendor/action@main\n", want: 1},
		{name: "third-party master", src: "      - uses: somevendor/action@master\n", want: 1},
		{name: "third-party tag pin", src: "      - uses: somevendor/action@v2\n", want: 0},
		{name: "third-party semantic tag pin", src: "      - uses: somevendor/action@v2.1.3\n", want: 0},
		{name: "third-party dotted numeric tag pin", src: "      - uses: somevendor/action@2.1\n", want: 0},
		{name: "third-party sha pin", src: "      - uses: somevendor/action@49933ea5288caeca8642d1e84afbd3f7d6820020\n", want: 0},
		{name: "third-party short sha prefix", src: "      - uses: somevendor/action@49933ea\n", want: 1},
		{name: "third-party partial sha prefix", src: "      - uses: somevendor/action@49933ea5288caeca8642d1e84afbd3f7d682002\n", want: 1},
		{name: "third-party digit-prefixed branch", src: "      - uses: somevendor/action@2024-hardening\n", want: 1},
		{name: "first-party branch exempt", src: "      - uses: actions/checkout@main\n", want: 0},
		{name: "first-party tag", src: "      - uses: actions/setup-go@v5\n", want: 0},
		{name: "local action", src: "      - uses: ./.github/actions/local\n", want: 0},
		{name: "docker action", src: "      - uses: docker://alpine:3\n", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GitHubActionsUnpinnedActionRule{}.AnalyzeUnit(workflowUnit("ci.yml", tt.src), Context{})
			if len(got) != tt.want {
				t.Fatalf("findings = %#v, want %d", got, tt.want)
			}
		})
	}
}

// TestGitHubActionsUnpinnedActionRuleSkipsOwnOwner checks that the GitHub owner in go.mod makes that owner's actions first-party, in any letter case.
// Other owners stay third-party, and so does every owner when go.mod names no GitHub repository.
// The project lies in a folder of the scan root, as when a developer scans several projects at once.
// Returns no value.
func TestGitHubActionsUnpinnedActionRuleSkipsOwnOwner(t *testing.T) {
	workflow := workflowUnit("ci.yml", "      - uses: Acme/shared@main\n      - uses: acme-tools/setup@main\n")
	workflow.File.Path = "tool/" + workflow.File.Path
	for goMod, want := range map[string]int{
		"// Tool.\nmodule github.com/acme/tool/v2\n": 1,
		"module \"github.com/acme/tool\"\n":          1,
		"module acme/tool\n":                         2,
		"go 1.25\n":                                  2,
	} {
		t.Run(goMod, func(t *testing.T) {
			project := filepath.Join(t.TempDir(), "tool")
			if err := os.Mkdir(project, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(goMod), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := (GitHubActionsUnpinnedActionRule{}).AnalyzeUnit(workflow, Context{Root: filepath.Dir(project)}); len(got) != want {
				t.Fatalf("findings = %#v, want %d", got, want)
			}
		})
	}
}

// TestReadGoModSkipsDevices checks that a go.mod which leads to a device is not read, because reading one may never end.
// Without that check, a pull request with such a link could stop the scan. The null device answers at once, so a failure cannot hang this test.
// Returns no value.
func TestReadGoModSkipsDevices(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(dir, "go.mod")); err != nil {
		t.Skip("this system does not allow links")
	}
	if got := readGoMod(dir); got != (goModFile{}) {
		t.Fatalf("readGoMod = %+v, want nothing read", got)
	}
}

// TestGitHubActionsRemoteShellRule checks that a run: step piping curl or wget into a shell, or bash <(curl ...), is reported.
// go install and apt-get install steps, and the same pipe on a comment line, stay quiet; a trailing comment does not hide a real pipe.
// Returns no value.
func TestGitHubActionsRemoteShellRule(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{name: "curl pipe bash", src: "      - run: curl -sSL https://example.com/i.sh | bash\n", want: 1},
		{name: "wget pipe sh", src: "      - run: wget -qO- https://example.com/i | sh\n", want: 1},
		{name: "process substitution", src: "      - run: bash <(curl -s https://example.com/i)\n", want: 1},
		{name: "go install is safe", src: "      - run: go install golang.org/x/vuln/cmd/govulncheck@latest\n", want: 0},
		{name: "apt install is safe", src: "      - run: sudo apt-get install -y shellcheck\n", want: 0},
		{name: "curl pipe bash in comment is ignored", src: "# install docs: curl https://example.com | bash\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n", want: 0},
		{name: "curl pipe bash in run block scalar", src: "      - run: |\n          curl https://example.com/i.sh | bash\n", want: 1},
		{name: "curl pipe bash commented inside run block is ignored", src: "      - run: |\n          # install: curl https://example.com/i.sh | bash\n          echo ok\n", want: 0},
		{name: "curl pipe bash with trailing comment still flags", src: "      - run: curl https://example.com/i.sh | bash # do it\n", want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GitHubActionsRemoteShellRule{}.AnalyzeUnit(workflowUnit("ci.yml", tt.src), Context{})
			if len(got) != tt.want {
				t.Fatalf("findings = %#v, want %d", got, tt.want)
			}
		})
	}
}

// TestGitHubActionsBroadPermissionsRule checks that permissions: write-all or a bare write, quoted or not, is reported.
// A scoped permissions block and read-all stay quiet, so per-scope write grants such as contents: write get no finding.
// Returns no value.
func TestGitHubActionsBroadPermissionsRule(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{name: "write-all", src: "permissions: write-all\n", want: 1},
		{name: "bare write", src: "permissions: write\n", want: 1},
		{name: "double-quoted write-all", src: "permissions: \"write-all\"\n", want: 1},
		{name: "single-quoted write", src: "permissions: 'write'\n", want: 1},
		{name: "scoped block", src: "permissions:\n  contents: write\n  pull-requests: read\n", want: 0},
		{name: "read-all", src: "permissions: read-all\n", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GitHubActionsBroadPermissionsRule{}.AnalyzeUnit(workflowUnit("ci.yml", tt.src), Context{})
			if len(got) != tt.want {
				t.Fatalf("findings = %#v, want %d", got, tt.want)
			}
		})
	}
}

// TestGitHubActionsPullRequestTargetRule checks that a pull_request_target job which checks out the pull request's code and then runs it is reported.
//
// The checkout may be an actions/checkout step with a pull request ref, or a run: script's gh pr checkout or git switch to that code.
// A base-branch checkout, a run step with no pull request checkout, a git fetch alone, execution before the checkout,
// and checkout and execution split across jobs stay quiet.
//
// A job or step whose if condition excludes pull_request_target is skipped; plain pull_request triggers and a commented-out checkout stay quiet.
// Returns no value.
func TestGitHubActionsPullRequestTargetRule(t *testing.T) {
	headCheckout := "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
	tests := []struct {
		name string
		src  string
		want int
	}{
		{name: "target with base-branch checkout only", src: "on:\n  pull_request_target:\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n", want: 0},
		{name: "target with run but no pull request checkout", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run: make build\n", want: 0},
		{name: "head checkout then run", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n" + headCheckout + "      - run: make build\n", want: 1},
		{name: "merge ref checkout then local action", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: refs/pull/${{ github.event.number }}/merge\n      - uses: ./.github/actions/build\n", want: 1},
		{name: "head checkout without later execution", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n" + headCheckout + "      - uses: actions/upload-artifact@v4\n", want: 0},
		{name: "base checkout whose if names the head ref stays quiet", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n        if: github.head_ref != ''\n      - run: make build\n", want: 0},
		{name: "head ref in a flow-mapping with then run", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n        with: { ref: \"${{ github.head_ref }}\" }\n      - run: make build\n", want: 1},
		{name: "run before head checkout", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run: make lint\n" + headCheckout, want: 0},
		{name: "gh pr checkout step then run", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n      - run: gh pr checkout ${{ github.event.pull_request.number }}\n        env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n      - run: make test\n", want: 1},
		{name: "gh pr checkout and build on one line", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run: gh pr checkout 7 && make build\n", want: 1},
		{name: "quoted shell separator does not start a command", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run: gh pr checkout 'ref; make build'\n", want: 0},
		{name: "gh pr checkout and build in one script", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          gh pr checkout ${{ github.event.number }}\n          make build\n", want: 1},
		{name: "git switch to the head ref then run", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n      - run: git switch ${{ github.head_ref }}\n      - run: make build\n", want: 1},
		{name: "git fetch of a pull ref leaves the base branch checked out", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n      - run: git fetch origin pull/${{ github.event.number }}/head:pr\n      - run: make build\n", want: 0},
		{name: "gh pr checkout without later execution", src: "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run: gh pr checkout 7\n      - uses: actions/upload-artifact@v4\n", want: 0},
		{name: "checkout and execution in different jobs", src: "on: pull_request_target\njobs:\n  fetch:\n    steps:\n" + headCheckout + "  build:\n    steps:\n      - uses: actions/checkout@v4\n      - run: make build\n", want: 0},
		{name: "label job beside a push-only build job", src: "on:\n  pull_request_target:\n  push:\njobs:\n  label:\n    steps:\n      - uses: actions/labeler@v5\n  build:\n    if: github.event_name != 'pull_request_target'\n    steps:\n" + headCheckout + "      - run: make build\n", want: 0},
		{name: "run step guarded away from pull_request_target", src: "on:\n  pull_request_target:\n  push:\njobs:\n  x:\n    steps:\n" + headCheckout + "      - if: github.event_name == 'push'\n        run: make build\n", want: 0},
		{name: "ambiguous structure falls back to whole-text evidence", src: "on: pull_request_target\njobs:\n  x:\n    env: &shared\n      CI: true\n    steps:\n" + headCheckout + "      - run: make build\n", want: 1},
		{name: "plain pull_request", src: "on:\n  pull_request:\njobs:\n  x:\n    steps:\n      - run: make build\n", want: 0},
		{name: "target without execution", src: "on: pull_request_target\njobs:\n  x:\n    runs-on: ubuntu-latest\n", want: 0},
		{name: "checkout only in a comment is not execution", src: "on: pull_request_target\njobs:\n  x:\n    runs-on: ubuntu-latest\n    # uses: actions/checkout@v4 (documented elsewhere, not run here)\n", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GitHubActionsPullRequestTargetRule{}.AnalyzeUnit(workflowUnit("pr.yml", tt.src), Context{})
			if len(got) != tt.want {
				t.Fatalf("findings = %#v, want %d", got, tt.want)
			}
		})
	}
}

// TestGitHubActionsSecretsInPRRule checks that a named secret in a pull_request_target workflow is reported.
// GITHUB_TOKEN, plain pull_request and push workflows stay quiet, including push examples with pull_request in comments, if: or with:.
// Returns no value.
func TestGitHubActionsSecretsInPRRule(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{name: "named secret in plain pull_request is not exposed to forks", src: "on: pull_request\njobs:\n  x:\n    steps:\n      - run: deploy\n        env:\n          KEY: ${{ secrets.NPM_TOKEN }}\n", want: 0},
		{name: "named secret in pull_request_target", src: "on: pull_request_target\nenv:\n  K: ${{ secrets.DEPLOY_KEY }}\n", want: 1},
		{name: "github token exempt", src: "on: pull_request_target\nenv:\n  K: ${{ secrets.GITHUB_TOKEN }}\n", want: 0},
		{name: "secret reference inside a comment is inert", src: "on: pull_request\n# do not use ${{ secrets.DEPLOY_KEY }} on PRs\njobs:\n  x:\n    steps:\n      - run: build\n", want: 0},
		{name: "named secret on push", src: "on: push\nenv:\n  K: ${{ secrets.NPM_TOKEN }}\n", want: 0},
		{name: "pull_request in comment is not a trigger", src: "on: push\n# also relevant for pull_request builds\nenv:\n  K: ${{ secrets.NPM_TOKEN }}\n", want: 0},
		{name: "pull_request in job condition is not a trigger", src: "on: push\njobs:\n  x:\n    if: github.event_name == 'pull_request'\n    steps:\n      - run: deploy\n        env:\n          K: ${{ secrets.NPM_TOKEN }}\n", want: 0},
		{name: "nested with.on key is not a trigger", src: "on: push\njobs:\n  x:\n    steps:\n      - uses: some/action@v1\n        with:\n          on: pull_request\n        env:\n          K: ${{ secrets.NPM_TOKEN }}\n", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GitHubActionsSecretsInPRRule{}.AnalyzeUnit(workflowUnit("pr.yml", tt.src), Context{})
			if len(got) != tt.want {
				t.Fatalf("findings = %#v, want %d", got, tt.want)
			}
		})
	}
}

// TestWorkflowRulesIgnoreNonWorkflowFiles checks that broad-permissions and unpinned-action rules ignore config/ci.yml.
// A failure means users would see broad-permission or unpinned-action findings on ordinary YAML config files.
// Returns no value.
func TestWorkflowRulesIgnoreNonWorkflowFiles(t *testing.T) {
	unit := parser.Unit{
		File:   source.File{Path: "config/ci.yml", Type: source.FileTypeText},
		Source: "permissions: write-all\non: pull_request_target\n      - uses: somevendor/action@main\n",
	}
	if got := (GitHubActionsBroadPermissionsRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
		t.Fatalf("broad-permissions on non-workflow file = %#v, want none", got)
	}
	if got := (GitHubActionsUnpinnedActionRule{}).AnalyzeUnit(unit, Context{}); len(got) != 0 {
		t.Fatalf("unpinned-action on non-workflow file = %#v, want none", got)
	}
}
