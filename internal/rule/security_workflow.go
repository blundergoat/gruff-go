// Package rule defines gruff-go's rule registry and analysers.
//
// This file implements the GitHub Actions workflow security checks that gruff-go runs on .github/workflows YAML files.
// They read the YAML as plain text, with no YAML library and no execution, so nesting is judged by indentation alone.
package rule

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// Workflow-scanning patterns. Each is a line- or source-level text match because
// the dependency-free scanner does not parse YAML structurally.
var (
	workflowUsesPattern        = regexp.MustCompile(`^\s*-?\s*uses:\s*["']?([^"'\s#]+)`)
	workflowRemoteShellPattern = regexp.MustCompile(`(?i)(?:curl|wget|invoke-webrequest|iwr)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|fish|iex|invoke-expression)\b`)
	workflowProcessSubPattern  = regexp.MustCompile(`(?i)\b(?:bash|sh|zsh)\b\s+<\(\s*(?:curl|wget)\b`)
	workflowBroadPermsPattern  = regexp.MustCompile(`(?i)^\s*permissions:\s*['"]?(write-all|write)['"]?\s*(?:#.*)?$`)
	workflowSecretPattern      = regexp.MustCompile(`\$\{\{\s*secrets\.([A-Za-z0-9_]+)`)
	workflowRunKeyPattern      = regexp.MustCompile(`^\s*-?\s*run:`)
	workflowLocalActionPattern = regexp.MustCompile(`^\s*-?\s*uses:\s*["']?\./`)
	// workflowOnKeyPattern matches only a top-level, column-0 on: key, quoted or not.
	//
	// Allowing indentation would let a nested key, such as on: inside a step's with: map, be misread as a workflow trigger.
	// The anchor therefore forbids leading whitespace.
	workflowOnKeyPattern    = regexp.MustCompile(`^['"]?on['"]?\s*:`)
	actionShaRefPattern     = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	actionVersionTagPattern = regexp.MustCompile(`^(?:v\d+(?:\.\d+){0,2}|\d+\.\d+(?:\.\d+)?)$`)
)

// isWorkflowFile reports whether path is treated as a GitHub Actions workflow file; false makes every workflow rule skip it.
//
// Absolute paths outside the project root need an unanchored match, or every workflow rule would skip those files.
// Nested docs/.github/workflows/ and not.github/workflows/ copies also match; that false positive is preferred to missing a workflow.
// It reports true when path, with backslashes as slashes, contains .github/workflows/ and ends in .yml or .yaml in any letter case.
func isWorkflowFile(path string) bool {
	clean := strings.ReplaceAll(path, "\\", "/")
	if !strings.Contains(clean, ".github/workflows/") {
		return false
	}
	lower := strings.ToLower(clean)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

// GitHubActionsUnpinnedActionRule is security.github-actions-unpinned-action, run on workflow files.
//
// It flags a third-party uses: ref that is neither a full commit SHA nor version-shaped, since its owner can repoint it to malicious code.
// Actions of the project's own GitHub owner are not third-party.
type GitHubActionsUnpinnedActionRule struct{}

// Definition declares the security.github-actions-unpinned-action rule for mutable-ref third-party actions.
// It returns fixed rule metadata, warning severity and high confidence, enabled by default with no thresholds.
func (GitHubActionsUnpinnedActionRule) Definition() Definition {
	return Definition{
		ID:             "security.github-actions-unpinned-action",
		Title:          "Unpinned GitHub Actions action",
		Description:    "Flags third-party GitHub Actions referenced by a mutable branch ref (for example @main or @master), which can be repointed to new code without review. Version-shaped tags (@v4, @v4.1.0) and full 40-character commit-SHA pins pass, and first-party actions are exempt: actions/*, github/* and those of the GitHub owner in go.mod.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityWarning,
		Confidence:     finding.ConfidenceHigh,
		DefaultEnabled: true,
		Tags:           []string{"ci", "github-actions", "security"},
		Remediation:    "Pin third-party actions to a release tag or a full commit SHA instead of a branch ref so the referenced code cannot change underneath you.",
	}
}

// AnalyzeUnit emits findings for third-party actions pinned to a mutable ref.
//
// The unit must be a workflow YAML file; local, docker:// and ref-less uses: values are skipped, as are first-party owners.
// ctx supplies the scan root and the shared go.mod facts, which name the project's own owner.
// Any other ref is reported unless it is a 40-character hex SHA or matches actionVersionTagPattern, so a prerelease tag is reported.
// It returns nil for any other unit, else one finding per such line, or an empty slice when none qualifies.
func (GitHubActionsUnpinnedActionRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if !isWorkflowFile(unit.File.Path) {
		return nil
	}
	findings := []finding.Finding{}
	for lineNumber, line := range strings.Split(unit.Source, "\n") {
		match := workflowUsesPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		action, ref, ok := splitActionRef(match[1])
		if !ok || !isMutableActionRef(ref) || isFirstPartyActionOwner(action, repositoryOwner(unit, ctx)) {
			continue
		}
		findings = append(findings, finding.Finding{
			Message:  "third-party action is pinned to a mutable ref; pin to a tag or commit SHA",
			File:     unit.File.Path,
			Location: &finding.Location{Line: lineNumber + 1},
			Metadata: map[string]any{"action": action, "ref": ref},
		})
	}
	return findings
}

// GitHubActionsRemoteShellRule is security.github-actions-remote-shell, run on workflow files.
//
// It flags a run: line that pipes curl, wget or Invoke-WebRequest output into a shell, or runs bash <(curl ...), running remote code unreviewed.
type GitHubActionsRemoteShellRule struct{}

// Definition declares the security.github-actions-remote-shell rule for download-pipe-to-shell run steps.
// It returns fixed rule metadata, warning severity and high confidence, enabled by default with no thresholds.
func (GitHubActionsRemoteShellRule) Definition() Definition {
	return Definition{
		ID:             "security.github-actions-remote-shell",
		Title:          "Remote script piped to shell in workflow",
		Description:    "Flags workflow run steps that download a remote script with curl/wget/Invoke-WebRequest and pipe it into a shell (for example `curl … | bash`), which executes unreviewed remote code in CI.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityWarning,
		Confidence:     finding.ConfidenceHigh,
		DefaultEnabled: true,
		Tags:           []string{"ci", "github-actions", "security"},
		Remediation:    "Download the script to a file, verify its checksum, and review it before executing rather than piping a remote download directly into a shell.",
	}
}

// AnalyzeUnit emits findings for remote-download-to-shell pipelines.
//
// The unit must be a workflow YAML file; matching run: lines and their indented continuations are scanned after comment stripping.
// A run: line nested in another YAML scalar, such as a multi-line name: value, also matches, since only text and indentation are read.
// It returns nil for any other unit, else one finding per matching line, or an empty slice when none matches.
func (GitHubActionsRemoteShellRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if !isWorkflowFile(unit.File.Path) {
		return nil
	}
	findings := []finding.Finding{}
	runLines := executableRunLines(unit.Source)
	for lineNumber, line := range strings.Split(unit.Source, "\n") {
		if !runLines[lineNumber] {
			continue
		}
		// Strip comments before matching, so a documented # curl URL | bash inside a run: block is not reported.
		//
		// stripYAMLComment cuts at a # at line start or after whitespace and keeps an in-token #, such as a URL fragment.
		// It does not track quotes, so a # after a space inside a quoted shell string cuts the line there and a pipeline after it is missed.
		code := stripYAMLComment(line)
		if workflowRemoteShellPattern.MatchString(code) || workflowProcessSubPattern.MatchString(code) {
			findings = append(findings, finding.Finding{
				Message:  "workflow step pipes a remote download into a shell",
				File:     unit.File.Path,
				Location: &finding.Location{Line: lineNumber + 1},
				Metadata: map[string]any{"sink": "remote-shell"},
			})
		}
	}
	return findings
}

// GitHubActionsBroadPermissionsRule is security.github-actions-broad-permissions, run on workflow files.
//
// It flags a permissions: line set to write-all or a bare write, the blanket GITHUB_TOKEN grants; scoped permission maps do not match.
// The match is text only, so such a line inside another YAML value, such as a multi-line name:, is flagged too.
type GitHubActionsBroadPermissionsRule struct{}

// Definition declares the security.github-actions-broad-permissions rule for blanket write permission grants.
// It returns fixed rule metadata, warning severity and high confidence, enabled by default with no thresholds.
func (GitHubActionsBroadPermissionsRule) Definition() Definition {
	return Definition{
		ID:             "security.github-actions-broad-permissions",
		Title:          "Broad workflow permissions",
		Description:    "Flags workflows that grant blanket write access with `permissions: write-all` or a bare `permissions: write`. Scoped grants such as `permissions:` with `contents: write` underneath are not flagged.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityWarning,
		Confidence:     finding.ConfidenceHigh,
		DefaultEnabled: true,
		Tags:           []string{"ci", "github-actions", "security"},
		Remediation:    "Grant the least-privilege permission scopes the workflow needs (for example `contents: read`) instead of blanket write access.",
	}
}

// AnalyzeUnit emits findings for blanket write permission lines.
//
// The unit must be a workflow YAML file; a permissions: line set to write-all or write, quoted or not and in any case, gives one finding.
// It returns nil for any other unit, else one finding per such line, or an empty slice when none matches.
func (GitHubActionsBroadPermissionsRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if !isWorkflowFile(unit.File.Path) {
		return nil
	}
	findings := []finding.Finding{}
	for lineNumber, line := range strings.Split(unit.Source, "\n") {
		match := workflowBroadPermsPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		findings = append(findings, finding.Finding{
			Message:  "workflow grants blanket write permissions",
			File:     unit.File.Path,
			Location: &finding.Location{Line: lineNumber + 1},
			Metadata: map[string]any{"permission": strings.ToLower(match[1])},
		})
	}
	return findings
}

// GitHubActionsPullRequestTargetRule is security.github-actions-pull-request-target, aimed at the classic fork-PR escalation footgun.
//
// It flags a pull_request_target workflow with a job that checks out the pull request's own code and then runs a command or local action.
// A job or step whose if condition is proven false for pull_request_target is skipped, and so is a checkout of the base branch.
type GitHubActionsPullRequestTargetRule struct{}

// pullRequestCodeRefPattern matches a ref or repository expression that names the pull request's own code rather than the base branch.
var pullRequestCodeRefPattern = regexp.MustCompile(`github\.event\.pull_request\.head\.|github\.event\.pull_request\.merge_commit_sha|github\.head_ref|refs/pull/`)

// pullRequestShellCheckoutPattern matches a shell command that switches the working tree to the pull request's code:
// gh pr checkout, or a git checkout or git switch line that names a pull request ref. A git fetch alone leaves the base branch checked out.
var pullRequestShellCheckoutPattern = regexp.MustCompile(`\bgh\s+pr\s+checkout\b|\bgit\s+(?:checkout|switch)\b.*(?:` + pullRequestCodeRefPattern.String() + `|\bpull/)`)

// Definition declares the security.github-actions-pull-request-target rule.
// It returns fixed rule metadata, advisory severity and medium confidence, enabled by default with no thresholds.
func (GitHubActionsPullRequestTargetRule) Definition() Definition {
	return Definition{
		ID:             "security.github-actions-pull-request-target",
		Title:          "Risky pull_request_target workflow",
		Description:    "Flags pull_request_target workflows with a job that checks out the pull request's head or merge ref and then runs a command or local action. pull_request_target runs with repository secrets and a write token, so executing PR-controlled code can leak them. Jobs and steps whose if condition excludes pull_request_target are skipped. Candidate wording.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"ci", "github-actions", "security"},
		Remediation:    "Use pull_request for untrusted contributions, or keep pull_request_target jobs free of fork-controlled checkout and execution.",
	}
}

// AnalyzeUnit emits a finding when a pull_request_target workflow runs the pull request's own code.
//
// The unit must be a workflow YAML file whose on: section triggers pull_request_target.
// One job must check out the pull request's code and run a command or local action in a later step; workflowRunsPullRequestCode decides that.
// It returns a single finding on the line that triggers pull_request_target, and nil otherwise.
func (GitHubActionsPullRequestTargetRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	// Only files under .github/workflows run as GitHub Actions workflows.
	if !isWorkflowFile(unit.File.Path) {
		return nil
	}
	triggerLine := pullRequestTargetTriggerLine(unit.Source)
	// pull_request_target is risky only when a job runs the pull request's code with the repository's secrets.
	if triggerLine == 0 || !workflowRunsPullRequestCode(unit.Source) {
		return nil
	}
	return []finding.Finding{{
		Message:  "pull_request_target workflow checks out or runs code with secret access",
		File:     unit.File.Path,
		Location: &finding.Location{Line: triggerLine},
		Metadata: map[string]any{"trigger": "pull_request_target"},
	}}
}

// GitHubActionsSecretsInPRRule flags pull_request_target workflows that reference named secrets.
//
// That trigger gives the base-branch workflow the repository's secrets, while a plain pull_request run from a fork receives none.
// The trigger check is a text search of the on: section, so a nested filter value naming pull_request_target also counts.
type GitHubActionsSecretsInPRRule struct{}

// Definition declares the security.github-actions-secrets-in-pr rule.
// It returns fixed rule metadata, advisory severity and medium confidence, enabled by default with no thresholds.
func (GitHubActionsSecretsInPRRule) Definition() Definition {
	return Definition{
		ID:             "security.github-actions-secrets-in-pr",
		Title:          "Secrets in pull-request workflow",
		Description:    "Flags workflows triggered by pull_request_target that reference a named secret other than the auto-provided GITHUB_TOKEN, exposing it to fork-controlled runs. A plain pull_request run from a fork receives no secrets.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"ci", "github-actions", "security"},
		Remediation:    "Keep named secrets out of pull-request-triggered workflows. Run secret-using jobs only on trusted events such as push, and when a workflow_run job follows a pull-request workflow, check the triggering repository and branch before it uses secrets.",
	}
}

// AnalyzeUnit emits findings for named secrets referenced in PR workflows.
//
// For a workflow unit with pull_request_target in its on: text, each ${{ secrets.NAME other than GITHUB_TOKEN gives one finding.
// The reference must open the expression, so a nested one such as ${{ toJSON(secrets.DEPLOY_KEY) }} is missed.
// Comments are stripped first, and lines that workflowUnreachableSecretLines marks are skipped.
//
// It returns nil for any other unit, else one finding per reference, or an empty slice when none qualifies.
func (GitHubActionsSecretsInPRRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if !isWorkflowFile(unit.File.Path) || !isPullRequestTargetTriggered(unit.Source) {
		return nil
	}
	findings := []finding.Finding{}
	unreachable := workflowUnreachableSecretLines(unit.Source)
	for lineNumber, line := range strings.Split(unit.Source, "\n") {
		// Strip YAML comments first, as the remote-shell and broad-permissions rules also ignore comments.
		// A documentation line such as # do not use ${{ secrets.DEPLOY_KEY }} on PRs is then not reported as a secret reference.
		code := stripYAMLComment(line)
		for _, match := range workflowSecretPattern.FindAllStringSubmatch(code, -1) {
			if match[1] == "GITHUB_TOKEN" || unreachable[lineNumber+1] {
				continue
			}
			findings = append(findings, finding.Finding{
				Message:  "pull_request_target workflow references a named secret",
				File:     unit.File.Path,
				Location: &finding.Location{Line: lineNumber + 1},
				Metadata: map[string]any{"secret": match[1]},
			})
		}
	}
	return findings
}

// splitActionRef returns the action path, including any subdirectory, and the ref from uses, split at its last @, with true.
// It returns empty strings and false for a local ./ or ../ action, a docker:// container, and a value with no @ or nothing before or after it.
func splitActionRef(uses string) (string, string, bool) {
	if strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "../") || strings.HasPrefix(uses, "docker://") {
		return "", "", false
	}
	at := strings.LastIndex(uses, "@")
	if at <= 0 || at == len(uses)-1 {
		return "", "", false
	}
	return uses[:at], uses[at+1:], true
}

// isFirstPartyActionOwner reports whether action belongs to the actions or github owner or to projectOwner, which the pin check exempts.
//
// projectOwner is the project's own GitHub owner, or "" when it is not known. GitHub ignores letter case in owner names, and so does this check.
// A false result means the action is third-party, so its mutable ref is reported.
func isFirstPartyActionOwner(action string, projectOwner string) bool {
	owner, _, _ := strings.Cut(action, "/")
	return owner == "actions" || owner == "github" || projectOwner != "" && strings.EqualFold(owner, projectOwner)
}

// repositoryOwner returns the GitHub owner that the go.mod beside the workflow's .github folder names, or "" when it names none.
// unit is a workflow file, and ctx supplies the scan root that its path is relative to.
func repositoryOwner(unit parser.Unit, ctx Context) string {
	folder, _, _ := strings.Cut(unit.File.Path, ".github/workflows/")
	return ctx.goModIn(filepath.Join(ctx.Root, folder)).githubOwner
}

// parseGithubModuleOwner returns the owner in a module path on GitHub, such as acme for github.com/acme/tool.
// data is the go.mod content. It returns "" without a module line and for a path on any other host, such as go.uber.org/fx.
func parseGithubModuleOwner(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "module" {
			continue
		}
		path, isOnGithub := strings.CutPrefix(unquoteGoModField(fields[1]), "github.com/")
		if !isOnGithub {
			return ""
		}
		owner, _, _ := strings.Cut(path, "/")
		return owner
	}
	return ""
}

// isMutableActionRef reports whether ref matches neither a full 40-character hexadecimal SHA nor a supported numeric-version shape.
// It reads spelling only, so a branch named v1 passes like a tag, while a prerelease tag such as v1.0.0-beta reports true as mutable.
func isMutableActionRef(ref string) bool {
	if actionShaRefPattern.MatchString(ref) || actionVersionTagPattern.MatchString(ref) {
		return false
	}
	return true
}

// workflowRunsPullRequestCode reports whether one job in the workflow text source checks out the pull request's code
// and then runs a command or local action.
//
// A job or step whose own if condition is proven false for pull_request_target is skipped, so an unrelated push-only job proves nothing.
// When the workflow's structure is too ambiguous to tell which job owns a line, workflowTextRunsPullRequestCode decides from the whole text.
func workflowRunsPullRequestCode(source string) bool {
	root := workflowGuardOwnership(source)
	if root == nil {
		return workflowTextRunsPullRequestCode(source)
	}
	jobs := workflowGuardChild(root, "jobs")
	// A workflow without a top-level jobs block, or with jobs written inline as a flow mapping, has no job to inspect.
	if jobs == nil || jobs.content != "" {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	for _, job := range jobs.children {
		if job.isItem || job.content != "" || workflowGuardRejects(job) {
			continue
		}
		if workflowJobRunsPullRequestCode(job, lines) {
			return true
		}
	}
	return false
}

// workflowJobRunsPullRequestCode reports whether a step of job checks out the pull request's code and a later step executes.
// lines are the workflow's source lines, which the checkout step's span is read from.
//
// The checkout is an actions/checkout step with a pull request ref, or a run: script such as gh pr checkout, which also
// executes when the same script runs another command after it.
// Execution before that checkout runs only base-branch code, so step order matters; a step proven unreachable is skipped.
func workflowJobRunsPullRequestCode(job *workflowGuardNode, lines []string) bool {
	steps := workflowGuardChild(job, "steps")
	if steps == nil || steps.content != "" {
		return false
	}
	checkedOut := false
	for _, step := range steps.children {
		if !step.isItem || workflowGuardRejects(step) {
			continue
		}
		if checkedOut && workflowStepExecutes(step) {
			return true
		}
		if workflowStepChecksOutPullRequest(step, lines) {
			checkedOut = true
		}
		// A later command in the same script can execute the checked-out code before the next workflow step.
		if switched, runsAfter := workflowRunChecksOutPullRequest(step, lines); switched {
			if runsAfter {
				return true
			}
			checkedOut = true
		}
	}
	return false
}

// workflowRunChecksOutPullRequest reports whether step's run: script switches the working tree to the pull request's code,
// and whether the same script runs another command after that switch.
// lines are the workflow's source lines; the run: key's span covers its block scalar, and comments and blank lines are not commands.
func workflowRunChecksOutPullRequest(step *workflowGuardNode, lines []string) (switched bool, runsAfter bool) {
	run := workflowGuardChild(step, "run")
	if run == nil {
		return false, false
	}
	for line := run.start; line <= run.end && line <= len(lines); line++ {
		code := strings.TrimSpace(stripYAMLComment(lines[line-1]))
		if line == run.start {
			// A block scalar header such as run: | is YAML syntax. Its script starts on the next line.
			if workflowGuardScalar.MatchString(run.content) {
				continue
			}
			code = trimWorkflowYAMLQuotes(run.content)
		}
		for code != "" {
			end, separatorWidth := workflowShellBoundary(code)
			command := strings.TrimSpace(code[:end])
			if switched && command != "" {
				return true, true
			}
			switched = switched || pullRequestShellCheckoutPattern.MatchString(command)
			code = strings.TrimSpace(code[end+separatorWidth:])
		}
	}
	return switched, false
}

// workflowShellBoundary finds the next unquoted ; or && in a shell line.
// It returns the separator offset and width, or the length of line and zero when no separator is present.
// For this scan, a backslash escapes the following byte outside single quotes.
func workflowShellBoundary(line string) (int, int) {
	var quote byte
	for index := 0; index < len(line); index++ {
		ch := line[index]
		switch {
		case ch == '\\' && quote != '\'':
			index++
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == ';':
			return index, 1
		case ch == '&' && index+1 < len(line) && line[index+1] == '&':
			return index, 2
		}
	}
	return len(line), 0
}

// workflowStepChecksOutPullRequest reports whether step uses actions/checkout with a ref or repository that names the pull request's code.
// Only the step's with: input is read, so a name: or if: that mentions github.head_ref never marks a base-branch checkout.
// lines are the workflow's lines; a with: written as a flow mapping is searched across the lines it spans.
func workflowStepChecksOutPullRequest(step *workflowGuardNode, lines []string) bool {
	uses := workflowGuardChild(step, "uses")
	if uses == nil || !strings.HasPrefix(trimWorkflowYAMLQuotes(uses.content), "actions/checkout") {
		return false
	}
	with := workflowGuardChild(step, "with")
	if with == nil {
		return false
	}
	if with.content != "" {
		for line := with.start; line <= with.end && line <= len(lines); line++ {
			if pullRequestCodeRefPattern.MatchString(stripYAMLComment(lines[line-1])) {
				return true
			}
		}
		return false
	}
	for _, key := range []string{"ref", "repository"} {
		if input := workflowGuardChild(with, key); input != nil && pullRequestCodeRefPattern.MatchString(stripYAMLComment(input.content)) {
			return true
		}
	}
	return false
}

// workflowStepExecutes reports whether step runs a shell command or a local action from the checked-out tree, such as uses: ./.github/actions/build.
func workflowStepExecutes(step *workflowGuardNode) bool {
	if workflowGuardChild(step, "run") != nil {
		return true
	}
	uses := workflowGuardChild(step, "uses")
	return uses != nil && strings.HasPrefix(trimWorkflowYAMLQuotes(uses.content), "./")
}

// workflowTextRunsPullRequestCode is the whole-text fallback for a workflow source whose job structure cannot be read.
//
// It reports whether some comment-free line checks out with actions/checkout, some line names the pull request's code,
// and some line starts a run: key or uses a local ./ action; it cannot tell whether one job holds all three.
// A shell line that switches to the pull request's code, such as gh pr checkout, counts as both the checkout and the code.
func workflowTextRunsPullRequestCode(source string) bool {
	checkout, pullRequestCode, execution := false, false, false
	for _, line := range strings.Split(source, "\n") {
		code := stripYAMLComment(line)
		shellCheckout := pullRequestShellCheckoutPattern.MatchString(code)
		checkout = checkout || shellCheckout || strings.Contains(code, "actions/checkout")
		pullRequestCode = pullRequestCode || shellCheckout || pullRequestCodeRefPattern.MatchString(code)
		execution = execution || workflowRunKeyPattern.MatchString(code) || workflowLocalActionPattern.MatchString(code)
	}
	return checkout && pullRequestCode && execution
}

// isPullRequestTargetTriggered reports whether source triggers on pull_request_target in its top-level on: block.
//
// Nested event filter values (such as a branch named pull_request_target under push:) return false.
// It returns true when pullRequestTargetTriggerLine finds a positive trigger line, and false otherwise.
func isPullRequestTargetTriggered(source string) bool {
	return pullRequestTargetTriggerLine(source) > 0
}

// leadingSpaces counts the leading space characters of a YAML line.
//
// It is a cheap indentation measure for the dependency-free block-scope heuristics below.
// It returns the number of space bytes before any other byte, so a tab stops the count and an unindented or empty line gives 0.
func leadingSpaces(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n
}

// stripYAMLComment removes a trailing comment from line.
//
// A '#' counts as a comment only at line start or after a space or tab, so a '#' inside a token, such as a URL fragment, is left intact.
// Quotes are not tracked, so a '#' after a space inside a quoted string also cuts the line; commented text cannot register as a trigger.
// It returns line cut just before the first such '#', or line unchanged when it has none.
func stripYAMLComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

// executableRunLines returns the 0-indexed lines that belong to a run: step body, each mapped to true.
//
// That is the run: line itself plus its more-indented continuation lines, even without a block-scalar header; the caller strips comments.
// A run: line nested in another YAML scalar, such as a multi-line name: value, also matches, since only text and indentation are read.
//
// The source is the whole workflow text; blank lines inside a run block count as run lines, and a source without run: keys gives an empty map.
func executableRunLines(source string) map[int]bool {
	lines := strings.Split(source, "\n")
	inRun := map[int]bool{}
	runColumn := -1
	for i, line := range lines {
		if runColumn >= 0 {
			if strings.TrimSpace(line) == "" {
				inRun[i] = true
				continue
			}
			if leadingSpaces(line) > runColumn {
				inRun[i] = true
				continue
			}
			runColumn = -1 // a dedent ends the block; re-check this line as a key
		}
		if workflowRunKeyPattern.MatchString(line) {
			inRun[i] = true
			runColumn = strings.Index(line, "run:")
		}
	}
	return inRun
}

// pullRequestTargetTriggerLine returns the 1-based line in the workflow source's on: section that triggers pull_request_target, or 0 if none does.
//
// Supported YAML trigger shapes in the on: block:
//   - Inline scalars and flow collections, including multi-line [push, ...] and {pull_request_target: {...}} forms.
//   - Block sequences (including indentless on:\n- pull_request_target) and block mappings (on:\n  pull_request_target:).
//   - Nested event filter lines (such as push:\n  branches:\n    - fix-pull_request_target-bug) sit deeper than eventIndent and return 0.
func pullRequestTargetTriggerLine(source string) int {
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	onColumn, eventIndent := -1, -1
	for index, line := range lines {
		if onColumn >= 0 {
			trimmed := strings.TrimSpace(line)
			// Blank lines and comments, even a column-0 comment, neither end the on: section nor name an event.
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			indent := leadingSpaces(line)
			// More-indented lines, and indentless "- event" items, still belong to the on: section.
			if indent > onColumn || (indent == onColumn && workflowGuardItem.MatchString(trimmed)) {
				// The first nested line fixes the event level; deeper lines configure one event, such as its branch filter.
				if eventIndent < 0 {
					eventIndent = indent
				}
				triggerLine := 0
				// Only a line at the event level can name a trigger.
				if indent == eventIndent {
					triggerLine = workflowEventEntryLine(lines, index, stripYAMLComment(line), "pull_request_target")
				}
				if triggerLine > 0 {
					return triggerLine
				}
				continue
			}
			// Any other line at or left of on: is the next top-level key, so the trigger list has ended.
			onColumn, eventIndent = -1, -1
		}
		if workflowOnKeyPattern.MatchString(line) {
			_, tail, _ := strings.Cut(stripYAMLComment(line), ":")
			// An inline value, such as on: pull_request_target or on: [push, pull_request_target], names the events on this line.
			if triggerLine := workflowInlineEventLine(lines, index, tail, "pull_request_target"); triggerLine > 0 {
				return triggerLine
			}
			onColumn = leadingSpaces(line)
			eventIndent = -1
		}
	}
	return 0
}

// workflowInlineEventLine returns the 1-based line where raw, the inline value after the on: key at lines[index], names target, or 0 if it does not.
// A scalar must equal target; a flow collection is read across continuation lines until its brackets close.
func workflowInlineEventLine(lines []string, index int, raw, target string) int {
	trimmed := strings.TrimSpace(raw)
	// A bare on: header lists its events on the following lines instead.
	if trimmed == "" {
		return 0
	}
	// A flow collection such as [push, pull_request_target] can name several events and can continue onto later lines.
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		return workflowFlowEventLine(lines, index, trimmed, target)
	}
	// A plain scalar, such as on: pull_request_target, names exactly one event.
	if trimWorkflowYAMLQuotes(trimmed) == target {
		return index + 1
	}
	return 0
}

// workflowEventEntryLine returns the 1-based line where one event-level entry inside an on: block names target, or 0 when it does not.
// line is the entry's text and index its position in lines; the entry may be a "- event" item, an "event:" key, or a [push, ...] collection.
func workflowEventEntryLine(lines []string, index int, line, target string) int {
	trimmed := strings.TrimSpace(line)
	// A flow collection nested under on: names its events directly, possibly across several lines.
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		return workflowFlowEventLine(lines, index, trimmed, target)
	}
	if workflowTriggerLineNamesEvent(line, target) {
		return index + 1
	}
	return 0
}

// workflowFlowEventLine joins a flow collection that starts on lines[index] with its continuation lines and reports where it names target.
// It returns the first line of the collection that mentions target, the collection's first line as a fallback, or 0 when target is not an event.
func workflowFlowEventLine(lines []string, index int, first, target string) int {
	flow := first
	last := index
	// An unclosed collection, such as "on: [push," continues on the next lines until its brackets balance.
	for workflowFlowDepth(flow) > 0 && last+1 < len(lines) {
		last++
		flow += " " + stripYAMLComment(lines[last])
	}
	// A collection that does not list the event at its top level, such as a branch filter that merely names it, is not a trigger.
	if !workflowFlowNamesEvent(flow, target) {
		return 0
	}
	for offset := index; offset <= last; offset++ {
		// Strip trailing comments so the finding points at the actual trigger line, not a comment mentioning pull_request_target.
		if strings.Contains(stripYAMLComment(lines[offset]), target) {
			return offset + 1
		}
	}
	return index + 1
}

// workflowFlowDepth returns how many flow brackets ("[" or "{") in text are still open; zero or less means the collection is complete.
func workflowFlowDepth(text string) int {
	depth := 0
	for _, character := range text {
		switch character {
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		}
	}
	return depth
}

// workflowFlowNamesEvent reports whether a flow collection names target as a top-level entry, such as [push, pull_request_target]
// or {pull_request_target: {types: [opened]}}; a value nested inside one event's settings, such as a branch name, never counts.
func workflowFlowNamesEvent(flow, target string) bool {
	depth := 0
	var entry strings.Builder
	for _, character := range flow {
		switch character {
		case '[', '{':
			depth++
			entry.Reset()
		case ']', '}', ',', ':':
			// Only depth-1 entries are events; deeper text belongs to one event's own settings.
			if depth == 1 && trimWorkflowYAMLQuotes(entry.String()) == target {
				return true
			}
			// Closing a bracket leaves that event's settings and returns to the level above.
			if character == ']' || character == '}' {
				depth--
			}
			entry.Reset()
		default:
			entry.WriteRune(character)
		}
	}
	return false
}

// workflowTriggerLineNamesEvent reports whether a direct child line inside an `on:` block names target as a list item or mapping key.
func workflowTriggerLineNamesEvent(line, target string) bool {
	trimmed := strings.TrimSpace(line)
	// A list item such as "- pull_request_target" names one event.
	if prefix := workflowGuardItem.FindString(trimmed); prefix != "" {
		return trimWorkflowYAMLQuotes(trimmed[len(prefix):]) == target
	}
	// A mapping key such as "pull_request_target:" names one event, whatever settings follow.
	if key, _, hasColon := strings.Cut(trimmed, ":"); hasColon {
		return trimWorkflowYAMLQuotes(key) == target
	}
	return false
}

// trimWorkflowYAMLQuotes trims whitespace and one matching pair of single or double quotes from raw and returns the unquoted string.
func trimWorkflowYAMLQuotes(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && ((trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') || (trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'')) {
		return trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}
