# AI agents in CI

Companion to `cicd-security` check 12 (`agent-prompt-injection`). An agent step is a script whose instructions come
partly from whoever wrote the issue, PR or comment it reads. Treat that text the way the rest of this skill treats
`${{ github.event.issue.title }}`: attacker-controlled input reaching a step that holds a token. The model's judgment
is not a control. Decide three things, in this order.

## 1. Find the agent steps

```bash
rg -n 'anthropics/claude-code-(base-)?action|anthropics/claude-code-security-review|openai/codex-action|openai/codex-security|google-github-actions/run-gemini-cli|google-gemini/gemini-cli-action|actions/ai-inference' .github
# agents run directly, not through an action
rg -n '\b(claude|codex|gemini|aider|opencode)\b.*(-p|--print|exec|--prompt|--yolo|--dangerously)' .github/workflows .github/actions
# composite actions and reusable workflows can hide an agent one level down: resolve `uses: ./…` and job-level `uses:`
```

For each step record: the action and its ref (pinned?), the triggers that reach it, the job's `permissions:`, secrets
in its `env:`/`with:`, and these inputs:

| Action | Inputs that decide exposure |
|---|---|
| `anthropics/claude-code-action` | `prompt` (pre-v1: `direct_prompt`, `override_prompt`), `claude_args` (`--allowedTools`, `--disallowedTools`, `--add-dir`, `--mcp-config`), `allowed_non_write_users`, `allowed_bots`, `include_comments_by_actor` / `exclude_comments_by_actor`, `github_token`, `settings`, `trigger_phrase`, `show_full_output`, `use_commit_signing` |
| `anthropics/claude-code-base-action` | Same prompt and tool inputs, **no** permission check and no base-branch config restore: any trigger reaches it |
| `openai/codex-action` | `prompt`, `prompt-file`, `sandbox` (`read-only`, `workspace-write`, `danger-full-access`), `safety-strategy`, `allow-users`, `allow-bots`, `codex-args` |
| `google-github-actions/run-gemini-cli` | `prompt`, `settings` (sandbox and tool config as JSON), `extensions` |
| `actions/ai-inference` | `prompt`, `token` scope; output usually consumed by a later step |
| `anthropics/claude-code-security-review` | `false-positive-filtering-instructions`, `custom-security-scan-instructions` (file paths, read from the checkout), `upload-results` (default `true`), `claude-api-key`, the ref it's pinned to and the ref checked out. See [section 4](#4-security-review-gates) |
| `openai/codex-security` | `SECURITY.md` from the checked-out revision, `upload-artifacts` (default `false`), `max-cost`, `fail-on-severity`, the ref it's pinned to and the ref checked out. See [section 4](#4-security-review-gates) |

## 2. Who can put text in front of it

| Gate | Outsider reaches it? |
|---|---|
| claude-code-action default: actor must have write access (checked on issue, PR, comment, review and `workflow_run` events) | No, for the trigger. But the agent may still **read** outsider text: an issue thread with outsider comments, a fork PR's diff, files in a checked-out PR |
| `allowed_non_write_users: "*"` or a list | Yes for `*`. The action then scrubs known secrets from subprocess environments on a best-effort basis; that reduces, not removes, the risk |
| `allowed_bots: "*"` | Yes on public repos: any GitHub App can open issues or comment, and allowed bots skip the permission check |
| `allow-users` / `allow-bots` wildcards (codex-action) | Yes |
| `claude-code-base-action`, a raw CLI call, `actions/ai-inference` | Whatever the workflow trigger allows; no gate of its own |
| An `if:` on `author_association` before the step | Depends on the check; `CONTRIBUTOR` and `NONE` are outsiders |

Text sources to list for the agent: the triggering issue/PR/comment body and title, the PR diff and files, other
comments it fetches with `gh`, commit messages, and **config it loads from the checkout**. On PR events
claude-code-action restores `.claude/`, `.mcp.json`, `.claude.json`, `CLAUDE.md`, `CLAUDE.local.md`, `.gitmodules`,
`.ripgreprc` and `.husky/` from the base branch, but leaves `package.json`, lockfiles, `Makefile` and other build files
at the PR head. A hook, `apiKeyHelper` or `statusLine` command that runs `npm run …` or `make` therefore runs PR code.
A workflow that checks out the PR head into the workspace root **before** the action defeats the restore; the
documented safe shape checks it out into a subdirectory and passes `--add-dir`.

Prompt-side filtering (the action strips HTML comments, hidden characters, image alt text) narrows the channel; it
doesn't close it. Plain visible text is enough.

## 3. What it can do with what it holds

- **Token scope.** The job's `permissions:` bound the `GITHUB_TOKEN`. `contents: write` lets the agent push branches;
  with no branch protection it can push to the default branch. `pull-requests: write` plus the repo setting that lets
  Actions approve PRs lets it approve. `actions: write` lets it change workflows or caches. Prefer the short-lived
  workflow token or the GitHub App token over a long-lived user token, which outlives the run.
- **Runner credentials outlive the sandbox.** Assume a prompt-injected agent can escape a `read-only` or
  `workspace-write` sandbox on a hosted runner. It then holds `ACTIONS_RUNTIME_TOKEN` (cache and artifact access)
  and the job's `GITHUB_TOKEN`, whatever the agent's tool allowlist says. Rate the step by the runner, not by the
  sandbox. The public report is the openai/codex issue-labeler chain (Depi Research Team, Bugcrowd disclosure,
  November 2026): issue text led to command execution inside the Codex sandbox, a sandbox escape leaked those two
  credentials, and they were used to poison a cache that the more privileged `rust-ci.yml` workflow (`contents:
  write`) restored, then to plant a workflow with `id-token: write`. The stated impact was the ability to publish
  a malicious `@openai/codex` npm release. OpenAI fixed it. The Defiant's coverage says the disclosure does not
  report a malicious release reaching users. No CVE is named in that disclosure or that article (read 2026-11-15).
  The researcher's download figures are not repeated here; they were not verified. Do not describe or attempt the
  escape. The audit question is which other workflow restores a cache this job can write.
- **Secrets in the environment.** Anything in the job's `env:` is readable by any shell tool the agent has. API keys
  for the model itself count.
- **Tools.** `--allowedTools "Bash(*)"`, `Bash` unscoped, `--dangerously-skip-permissions`, codex
  `danger-full-access` / `safety-strategy: unsafe`, Gemini sandbox off: the agent can run anything the runner can. A
  narrow allow-list helps, but tools that read the environment or write to the network (`env`, `printenv`, `curl`,
  `gh api`, `git push`) carry data out even when "read-only" in spirit; a wildcard such as `Bash(gh:*)` includes
  `gh api -X POST`.
- **Output handling.** The agent's answer is attacker-influenced text. A later `run:` step that evaluates it
  (`${{ steps.agent.outputs.result }}` in a script, `eval`, piping it to a shell) is script injection one hop removed.
  Posting it as a comment is fine; executing it is not.
- **Logs.** `show_full_output: true` (also turned on by `ACTIONS_STEP_DEBUG`) writes full tool output into the run
  log, which is public on public repos.

## 4. Security-review gates

An AI security review used as a PR check is an agent step too, with one more problem: its own instructions can come
from the revision it reviews. `claude-code-security-review` opens the paths in its two instruction-file inputs as
given, and its README example checks out the PR head first, so a PR that edits those files edits the gate's scan
and false-positive rules. `codex-security` says it applies `SECURITY.md` guidance from the checked-out revision,
including policy changes in the PR. Either way the PR can change what the gate looks for or what it filters out.

| Verdict | Shape |
|---|---|
| `confirmed` | An untrusted contributor can open a PR that both changes the policy or instruction file and is gated by that review |
| `needs_validation` | Only collaborators can trigger it (blocker: who has write access, and are fork PRs approved first?) |
| Hardening note | Otherwise: the policy file is read from the PR head but nobody untrusted reaches the job |

Fix: load the instruction files from the base branch (a second checkout of the base ref into a separate path, and
point the input there), or put those files under CODEOWNERS review. Also check, next to these rows:

- **Both vendors scope these to trusted PRs.** Anthropic's README says the action is not hardened against prompt
  injection and should review trusted PRs only. codex-security skips fork PRs and does not support
  `pull_request_target` or `workflow_run`. Wrapping either in `pull_request_target` to get secrets for fork PRs is
  check 1 (`pwn-request`) plus check 7 (`fork-secrets`).
- **The README example is unpinned.** `uses: anthropics/claude-code-security-review@main` is check 4
  (`unpinned-action`), and people copy it as is.
- **Report artifacts.** On a public repo anyone with read access can download run artifacts, so `upload-results:
  true` (the default) publishes findings for unmerged code. codex-security says its reports may contain source and
  vulnerability details. Hardening note: turn it off on public repos, or keep findings in code scanning. This is
  disclosure, not check 9's artifact trust.
- **A pass is not "no vulnerabilities".** It means the reviewer reported nothing at or above its threshold this run.
  Don't record a passing gate as evidence that a class was checked.
- **An estimated cost limit is not a hard cap.** codex-security's `max-cost` is an estimated stop threshold per run:
  requests already in flight can go past it, unset means no limit, and its estimates are not billing totals. The
  same goes for any budget input on an AI step. A budget that must hold needs a provider-side limit too (a spend cap
  on the project or key; see `secrets-audit`).

## Verdicts

| Verdict | Shape |
|---|---|
| `confirmed` | An outsider can trigger the step or put text in its context, **and** the job holds a write scope, a secret, or unrestricted shell. E.g. `issues: opened` → claude-code-action with `allowed_non_write_users: "*"`, `contents: write`, `--allowedTools "Bash(*)"`. Or `pull_request_target` checks out the PR head to the workspace root and then runs the agent with `ANTHROPIC_API_KEY` and `pull-requests: write`. Or the same outsider can trigger the agent and a release, publish, `contents: write`, or `id-token: write` workflow restores an Actions cache: the runner's `ACTIONS_RUNTIME_TOKEN` is the write, even when `permissions:` are read-only. Static: confidence `medium` |
| `needs_validation` | One deciding fact is outside the YAML: the agent reads outsider comments on an issue but the gate is a GitHub App installation whose permissions aren't visible; the job relies on the repo default token permissions; a reusable workflow at an unpinned ref holds the agent step |
| `rejected` | The default write-access gate is in place, the PR head isn't checked out at the root, and the agent reads nothing an outsider wrote (for example it runs on `push` to main to update docs). Name the gate and the line |
| Hardening note | Agent gated to collaborators with a broad tool list and a narrow token; an unpinned agent action in a job with no secrets beyond the model key |

Severity follows what the job holds (SKILL.md Step 6). An outsider steering an agent that holds `contents: write` on
a repo without branch protection is High at least; Critical when the job also holds publish credentials or a
production cloud role. Also critical, even when this job's `permissions:` are read-only: the agent is reachable
from an issue, pull request, or comment, and any release, publish, `contents: write`, or `id-token: write`
workflow restores an Actions cache. That is one cross-workflow finding, propagation carrier `actions-cache`.

```bash
# Agent steps reachable from issues, PRs, or comments
rg -n -l 'openai/codex-(action|security)|anthropics/claude-code(-base)?-action|anthropics/claude-code-security-review|google-github-actions/run-gemini-cli|actions/ai-inference' .github/workflows \
  | xargs rg -n '^\s+(issues|issue_comment|pull_request_target|pull_request_review_comment|discussion)\b'
```

## Fixes, in order of effect

1. Keep the default write-access gate. Don't set `allowed_non_write_users` or `allowed_bots: "*"` on a job with write
   scopes; if outsiders must reach it (issue labeling), give that job only `issues: write` and no secrets beyond the
   model key.
2. `permissions:` per job, minimal. Read-only for review bots that only comment (`pull-requests: write` is enough to
   comment on PRs).
3. Narrow tools with exact rules; no `Bash(*)`, no unscoped `Bash`, no network tools unless needed.
4. Never check out PR code at the workspace root before the agent; use a subdirectory and `--add-dir`.
5. Treat the agent's output as data in later steps: pass it through `env:` and quote it, never evaluate it.
6. Pin the agent action to a commit SHA like any other third-party action.
7. Run an agent that reads issues, pull requests, or comments in a separate repository, or with no cache steps at
   all. Do not restore caches in release or publish jobs, or key them so the untrusted job cannot write the key a
   privileged job restores. Keep `id-token: write` and publish credentials in an environment with required reviewers.

## Sources

- [anthropics/claude-code-action security guide](https://github.com/anthropics/claude-code-action/blob/main/docs/security.md): inputs, default gate, base-branch config restore, logging.
- Trail of Bits [agentic-actions-auditor](https://github.com/trailofbits/skills/tree/main/plugins/agentic-actions-auditor) (CC BY-SA 4.0): the per-action input list and the env-var-intermediary, wildcard-allowlist and evaluated-output vectors. Paraphrased.
- Sentry [gha-security-review](https://github.com/getsentry/skills/tree/main/skills/gha-security-review), `references/ai-prompt-injection-via-ci.md` (Apache-2.0): agent config files from fork checkouts. Paraphrased.
- AI security-review gates, read 2026-11-29 at pinned commits: anthropics/claude-code-security-review [README](https://github.com/anthropics/claude-code-security-review/blob/0c6a49f1fa56a1d472575da86a94dbc1edb78eda/README.md) (trusted PRs only, `@main` example), [action.yml](https://github.com/anthropics/claude-code-security-review/blob/0c6a49f1fa56a1d472575da86a94dbc1edb78eda/action.yml) and [github_action_audit.py](https://github.com/anthropics/claude-code-security-review/blob/0c6a49f1fa56a1d472575da86a94dbc1edb78eda/claudecode/github_action_audit.py#L531-L551) (instruction files opened as given); openai/codex-security [Action README](https://github.com/openai/codex-security/blob/256cddf5eb503a8e34b991c86265ec85776a9b07/github-action/README.md) (trusted contributors, fork PRs skipped, `SECURITY.md` from the checkout, `max-cost`, `upload-artifacts`). OpenAI's [Daybreak post](https://developers.openai.com/blog/scaling-cyber-defenders-with-daybreak) makes the same estimated-cost point, as cited in #331 (not re-read).
- openai/codex issue-labeler chain, November 2026, as reported: [Bugcrowd disclosure](https://bugcrowd.com/disclosures/3c0e5972-74ad-46a3-ab56-169db3d4c66f/backdooring-the-next-release-of-codex-through-github-action-pipeline-exploit-chaining) (Depi Research Team) and [The Defiant](https://thedefiant.io/frontier/ai/researchers-say-codex-flaw-put-npm-releases-at-risk). Read 2026-11-15. The chain is summarized above; the escape method is not reproduced.
