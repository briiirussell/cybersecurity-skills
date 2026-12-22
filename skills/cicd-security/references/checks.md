# CI/CD check catalog

Companion to `cicd-security` Step 4. For each class: what to grep, when it's a finding, the shapes that are safe, and
the fix. Greps assume GitHub Actions and the repo root as the working directory. `rg` first, then a portable
`grep -E` (macOS grep has no `-P`). In the markdown tables, `\|` is escaping; type a plain `|` in the shell.

```bash
WF=.github/workflows
```

A grep hit is a candidate. Close it with the trace in SKILL.md Step 6: who triggers it, what carries the input, what
the sink holds.

## Contents

- [Attacker-controlled contexts](#attacker-controlled-contexts)
- [1. pwn-request](#1-pwn-request) · [2. script-injection](#2-script-injection) · [3. excessive-permissions](#3-excessive-permissions)
- [4. unpinned-action](#4-unpinned-action) ([own-namespace actions](#own-namespace-actions)) · [5. oidc-trust](#5-oidc-trust) · [6. self-hosted-runner](#6-self-hosted-runner) ([runner reach](#runner-reach), [one-off environments](#one-off-environments), [agent sandboxes](#agent-sandboxes-probe-from-inside-then-recheck))
- [7. fork-secrets](#7-fork-secrets) · [8. cache-poisoning](#8-cache-poisoning) · [9. artifact-trust](#9-artifact-trust)
- [10. comment-command](#10-comment-command) · [11. unprotected-publish](#11-unprotected-publish) ([releases on tag push](#releases-on-tag-push)) · [13. compromised-writer](#13-compromised-writer)
- [zizmor audit map](#zizmor-audit-map) · [Platform facts](#platform-facts) · [Safe shapes](#safe-shapes-do-not-raise)

## Attacker-controlled contexts

Text an outsider can set, on the triggers they can reach. Expanding any of these with `${{ }}` into a script is
injection.

| Context | Set by |
|---|---|
| `github.event.issue.title`, `.issue.body` | Anyone who opens an issue |
| `github.event.pull_request.title`, `.body`, `.head.ref`, `.head.label`, `.head.repo.default_branch` | Fork PR author |
| `github.head_ref` | Fork PR author (branch names can hold `$(…)`, backticks and `;`) |
| `github.event.comment.body`, `.review.body`, `.review_comment.body` | Anyone who can comment |
| `github.event.discussion.title`, `.body` | Anyone who can open a discussion |
| `github.event.head_commit.message`, `.author.name`, `.author.email`; `github.event.commits.*.message`, `.author.*` | Commit author (fork, or anyone whose commit gets pushed) |
| `github.event.pages.*.page_name` | Wiki editors |
| `github.event.workflow_run.head_branch`, `.head_commit.message`, `.head_commit.author.*`, `.display_title` | Whoever triggered the upstream run |
| `steps.*.outputs.*`, `needs.*.outputs.*`, `env.*` | Whatever filled them: trace back |
| `inputs.*` on `workflow_dispatch` | Users with write access: usually not an outsider path |

Not attacker text: `github.event.pull_request.number`, `.id`, SHAs, `github.repository`, `github.repository_owner`,
`secrets.*`, `github.run_id`.

## 1. pwn-request

`pull_request_target` and `workflow_run` run in the base repository with secrets and the base token. The problem is
what they then run.

```bash
rg -l 'pull_request_target|workflow_run' $WF | xargs rg -n -A4 'actions/checkout'
rg -n 'ref:\s*\$\{\{\s*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(sha|branch))|refs/pull/' $WF
# portable
grep -lE 'pull_request_target|workflow_run' $WF/*.y*ml | xargs grep -nE -A4 'actions/checkout'
grep -rnE 'ref:[[:space:]]*\$\{\{[[:space:]]*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(sha|branch))|refs/pull/' $WF
```

Also catch checkouts done by hand: `git fetch origin pull/…/head`, `gh pr checkout`, `git checkout ${{ … }}`.

**Finding when** code from the checked-out PR runs in a job that holds a write scope, a secret, OIDC, or a persistent
runner. Execution includes: build and test commands, package installs (`npm install`/`ci`, `pip install .`, `bundle
install` with a PR Gemfile), `make`, scripts in the tree, `uses: ./…` local actions, pre-commit hooks, linters that
load PR config files that run code (`eslint.config.js`, `conftest.py`), and an AI agent that loads PR-controlled
`CLAUDE.md`/settings (see `ai-agents-in-ci.md`).

**Not a finding:** a checkout into a subdirectory that nothing executes (read as data, e.g. diffed or linted with
pinned tools and config from the base branch); `pull_request_target` used only for labeling or commenting with
nothing from the PR evaluated.

**Fix:** move the untrusted work to `pull_request` (read-only, no secrets); if privileged follow-up is needed, a
separate `workflow_run` workflow that treats the first run's output as data (section 9). Label gating ("safe to
test") is a stopgap: a new push after the label lands runs unreviewed code; gate on the reviewed SHA if it must stay.

Note the 2025-12-08 change: `pull_request_target` now always runs the default branch's workflow file. A vulnerable
workflow left on a release branch no longer runs; one on the default branch still does.

## 2. script-injection

```bash
rg -n '\$\{\{\s*(github\.head_ref|github\.event\.(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages|workflow_run)\b[^}]*)\}\}' $WF .github/actions
# portable
grep -rnE '\$\{\{[[:space:]]*(github\.head_ref|github\.event\.(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages|workflow_run)[.[])' $WF .github/actions
```

Then read each hit's context. It's a sink when the expression sits in:

- a `run:` block (any shell, including `pwsh` and `python` via `shell:`);
- `actions/github-script`'s `script:` input (evaluated as JavaScript);
- a composite action's `run:` that receives it as an input (`${{ inputs.title }}`): trace the caller;
- a line that writes to `$GITHUB_ENV`, `$GITHUB_PATH` or `$GITHUB_OUTPUT`, which lets the value set `LD_PRELOAD`,
  `NODE_OPTIONS`, `BASH_ENV` or `PATH` for every later step (zizmor `github-env`).

Not a sink: `if:` conditions, most `with:` inputs (passed as strings, unless the action itself evals them), job-level
`env:` values that are then used quoted.

**Finding when** the trigger is reachable by an outsider (section "Attacker-controlled contexts") and the job holds
anything. `workflow_dispatch` inputs and `push`-only workflows on protected branches need write access: hardening note.

**Fix:**

```yaml
- env:
    TITLE: ${{ github.event.issue.title }}
  run: echo "Title: $TITLE"     # quoted variable, no ${{ }} in the script
```

## 3. excessive-permissions

```bash
for f in $WF/*.y*ml; do grep -qE '^permissions:' "$f" || echo "no top-level permissions: $f"; done
rg -n 'permissions:\s*write-all|^\s+(contents|packages|actions|id-token|pull-requests|issues|deployments|attestations|security-events|statuses|checks):\s*write' $WF
rg -n -B2 -A3 'actions/checkout' $WF | rg -n 'persist-credentials'
# portable
grep -nE 'permissions:[[:space:]]*write-all|^[[:space:]]+(contents|packages|actions|id-token|pull-requests|issues|deployments|attestations|security-events|statuses|checks):[[:space:]]*write' $WF/*.y*ml
```

A job's effective scopes: its own `permissions:`, else the workflow's, else the repo/org default
(`default_workflow_permissions`, a platform fact). Write scopes that matter most: `contents` (push code, create
releases, move tags), `actions` (edit or re-run workflows, caches), `packages`, `id-token`, `pull-requests` with
`can_approve_pull_request_reviews` on (the token can approve PRs).

**Finding when** a lower-trust actor reaches a step that can use the scope (sections 1, 2, 10, 12). Missing least
privilege without that path is a hardening note: recommend `permissions: {}` or `contents: read` at the top and
per-job grants.

`actions/checkout` stores the token in `.git/config` unless `persist-credentials: false`. That matters when a later
step uploads the workspace as an artifact (zizmor `artipacked`) or runs PR code. Newer major versions of the action
keep the token in a separate file on the runner; code in the same job can still use it.

**Test jobs that keep the token and can write contents.** Find the jobs that run branch or PR code, then the workflows
that never turn credential storage off, then the scope:

```bash
rg -n 'go test|pytest|npm test|npm run test|make test' $WF
rg --files-without-match 'persist-credentials: false' $WF
rg -n 'contents: write|write-all' $WF
# portable
grep -rnE 'go test|pytest|npm test|npm run test|make test' $WF
grep -rL 'persist-credentials: false' $WF
grep -rnE 'contents: write|write-all' $WF
# platform read, which prompts: the scope a job gets when no permissions: block applies
gh api repos/OWNER/REPO/actions/permissions/workflow --jq '.default_workflow_permissions'
```

The second command works per file. A workflow with two checkouts can set the option on one and miss the other, so read
each checkout in a test workflow. A job with all three (branch or PR code, stored token, `contents: write`) gives a
stolen writer a way to push data out through the repo. With secrets in the job, record it once, as
[compromised-writer](#13-compromised-writer), Critical. With no secrets, it is a hardening note. If the default
permission hasn't been read, it is `needs_validation`. Fork PRs get a read-only token by default, so this path needs
write access to the repo.

## 4. unpinned-action

```bash
rg -n 'uses:\s*[^.\s#][^@\s]*@' $WF .github/actions | rg -v '@[0-9a-f]{40}(\s|$)'
rg -n 'uses:\s*docker://' $WF .github/actions | rg -v '@sha256:'
# portable
grep -rnE 'uses:[[:space:]]*[^.[:space:]#][^@[:space:]]*@' $WF .github/actions | grep -vE '@[0-9a-f]{40}([[:space:]]|$)'
# only this path counts. A different name, a copy, or a symlink is not a lockfile.
test -f .github/workflows/actions.lock && test ! -L .github/workflows/actions.lock && echo "lockfile present"
```

Separate first-party (`actions/*`, `github/*`), the org's own actions, and third-party. The org's own actions are not
trusted by name: see [Own-namespace actions](#own-namespace-actions). Then subtract only the
step-level `uses:` a valid lockfile actually pins. Do not run bare `gh actions-lock` during an audit: it writes
`.github/workflows/actions.lock` and can rewrite `uses:` lines. When `gh` and the `gh-actions-lock` extension are
available, `gh actions-lock --verify` checks the file without modifying it (it still prompts, because the same
extension writes). Use `--verify-local` only when `gh actions-lock --help` lists it.

**Target shape**, either one:

- a 40-hex SHA in `uses:` with a version comment (`@<sha> # v4.2.2`), or
- a tag or branch in `uses:` plus a valid lockfile entry for that onboarded workflow.

Dependabot keeps SHA comments updated, and for an onboarded workflow it regenerates the matching lockfile entry in
the same pull request (GitHub Changelog, 2026-10-28). Renovate does this only when the repo's Renovate config says
so; confirm, don't assume. Do not edit `actions.lock` by hand. Review a lockfile diff the way you review any
dependency bump: a changed `commit` is the code that will run, and a changed `owner_id` or `repo_id` means the
repository behind that name is not the one that was locked.

**What a valid lockfile covers.** Workflow dependency lockfiles went generally available on 2026-10-28 (GitHub
Enterprise Cloud, including data residency, Team, and Free). The file is machine-generated. `workflows:` lists the
onboarded workflow files and the action refs each one uses. `dependencies:` records, for each ref, `ref`, `commit`,
`owner_id`, and `repo_id`. After onboarding, GitHub Actions runs that commit, and the commit must be reachable from
the recorded branch or tag in the action's own repository. A commit that exists only in a fork, or that is no longer
reachable from that ref, is rejected at run time.

Subtract a step-level `uses:` from the unpinned count only when all of these hold:

- `.github/workflows/actions.lock` is a readable regular file at that exact path;
- the workflow path is a key under `workflows:`;
- that workflow's list includes the same action ref;
- `dependencies` has an entry for it whose `commit` is 40 hex digits.

Credit nothing for a missing, unreadable, renamed, symlinked, or malformed file, or for an entry with no commit.
Official tooling treats a broken lockfile as no coverage.

Still uncovered when the lockfile is well formed:

- **Reusable workflow calls** (`jobs.<job_id>.uses`). The caller's lockfile does not pin them. Pin the call with a
  full commit SHA. A reusable workflow's own action dependencies are covered by the lockfile in the repository where
  it is defined, not by the caller's. zizmor's `unpinned-uses` audit still flags these.
- **Mutable tools in a `run:` step.** `gh extension install …` on a tag, or any other CLI fetched at a moving
  version, is outside `actions.lock`. That includes the `gh-actions-lock` extension a verify job installs: pin that
  fetch to a commit or an immutable release asset, not a floating tag.
- **`docker://` images by tag.** Lockfiles cover actions, not container tags. Pin by digest. zizmor `unpinned-images`
  still flags these.
- **`uses: ./…`.** The extension does not follow a local path; it runs whatever the checkout contains. `uses: $/…`
  runs this repository's action at the workflow's own commit and needs no lockfile entry. Composite `action.yml`
  definitions are not locked on their own; zizmor still wants those third-party `uses:` lines hash-pinned.
- **Anything that is not action code.** The lockfile does not control inputs, secrets, or the runner image, and it
  does not say the locked dependency is safe. Review the locked commit the same way as a SHA pin before treating the
  ref as acceptable.

Record `zizmor --version`. v1.32.0 (2026-11-02) is the first release that reads workflow lockfiles, and that support
is experimental (zizmor release notes and usage docs). An older zizmor run still flags locked tag refs as
`unpinned-uses`. Do not raise `unpinned-action` from that hit alone when the entry above is valid. A SHA that exists
only in a fork network (`impostor-commit`) is still not a pin; say so when the online run shows it, and leave
reachability as `needs_validation` when you cannot check.

**Finding when** an uncovered third-party tag or branch, an uncovered reusable-workflow call, or an unpinned
`run:`-step tool runs in a job that holds secrets, a write scope, OIDC, or publish rights. Rate likelihood on the
upstream: a single-maintainer action with broad adoption is a known target (tj-actions/changed-files,
CVE-2025-30066, March 2025). In a read-only job with no secrets it is a hardening note.

Also check, with the online zizmor run: `impostor-commit`, `ref-confusion` (a tag and branch share a name),
`known-vulnerable-actions`, `archived-uses`.

### Own-namespace actions

Reviewers skip over `uses: <our-org>/…`. AI Hulud (AIR Research Lab, 2026-12-10) relies on that. With a stolen token it
creates a public repo in the victim's namespace holding a 424-byte composite action, then adds
`- uses: <victim>/deploy-pipeline-action@v1` to every workflow the token can push to. Its `env:` block guesses secret
names. Check every action whose owner is this repo's user or org, or one of its members:

```bash
OWNER=acme    # repeat for each member whose namespace appears in a uses: line
# Every own-namespace action. A SHA ref counts too: the attacker can pin to their own commit
rg -n -i "uses:\s*['\"]?$OWNER/[^@\s]+@" $WF .github/actions
# Secret names by number of uses, rarest first, then where env: passes them
rg -oIN 'secrets\.[A-Za-z0-9_]+' $WF | sort | uniq -c | sort -n
rg -n '^\s+[A-Za-z0-9_]+:\s*\$\{\{\s*secrets\.' $WF
# portable
grep -rniE "uses:[[:space:]]*['\"]?$OWNER/[^@[:space:]]+@" $WF .github/actions
grep -rhoE 'secrets\.[A-Za-z0-9_]+' $WF | sort | uniq -c | sort -n
grep -rnE '^[[:space:]]+[A-Za-z0-9_]+:[[:space:]]*\$\{\{[[:space:]]*secrets\.' $WF
# Platform reads, which prompt. Newest repos in the namespace first
gh repo list "$OWNER" -L 1000 --json createdAt,visibility,name,description \
  --jq 'sort_by(.createdAt) | reverse | .[:30][] | [.createdAt, .visibility, .name, .description] | @tsv'
# One action repo: created when, and which pushes built it (commit dates can be forged; these can't)
gh api repos/OWNER/ACTION --jq '{created_at, pushed_at, visibility, fork}'
gh api "repos/OWNER/ACTION/activity?per_page=50" --jq '.[] | [.timestamp, .activity_type, .actor.login, .ref] | @tsv'
# Secret names that really exist, to compare with the names workflows pass (names only)
gh secret list -R OWNER/REPO
gh api --paginate repos/OWNER/REPO/actions/organization-secrets --jq '.secrets[].name'
```

Environment secrets are listed separately (`gh secret list -R OWNER/REPO --env NAME`, once per environment). Before
calling a name a guess, check complete lists at all three levels: repository, organization, and environment. GitHub's
API returns 30 secrets per page by default, so any direct `gh api` call to a repository or environment secrets endpoint
needs `--paginate` too. A failed or permission-denied listing doesn't show that a name is missing. A low use count is only a lead: a worm that edits every workflow repeats its names, so also look for one
identical step that appeared across many workflows. Read the action's `action.yml` on GitHub; don't run it.

| Result | Verdict |
|---|---|
| The action repo is newly created, has no prior history, or is not on the team's allowlist | `needs_validation`. Blocker: who created it, and why? Ask the owner of that namespace |
| Nobody made it | Live incident. Stop and go to `incident-triage`; check the machines before the token is revoked. Record the reach as `compromised-writer` |
| A known own-namespace action on a tag or branch, in a job holding secrets, a write scope, OIDC, or publish rights | `unpinned-action`. Whoever can push to that repo can move `@v1`. In a job that holds nothing, a hardening note |
| `env:` passes a secret the workflow uses nowhere else, or a name that doesn't exist (`OPS_GITHUB_TOKEN`, `DEPLOY_PAT`) | `needs_validation`: a real deploy action often uses a dedicated secret once. With an unexplained action or suspicious workflow changes, treat it as planted |
| A known repo, pinned to a reviewed SHA, passing secrets the action documents | `rejected` |

**Fix:** pin own-namespace actions to a SHA, or keep them in the same repo (`uses: ./…`). Keep an allowlist of internal
action repos and check it in CI. Then, in Settings → Actions → General:

- Choose the "select actions" option (`allowed_actions: selected`) and list exact repos, not `OWNER/*`. This stops
  org workflows from running an action in a member's personal namespace by default. Read the option's label first:
  "Allow OWNER, and select non-OWNER, actions" still allows everything in the repo's own user or org, including a repo
  the attacker just made there.
- Require actions to be pinned to a full-length SHA (`sha_pinning_required`). An injected `@v1` then fails at run time.
- Limit who can create repos in the org, public ones above all, and give automation tokens no `workflow` scope unless
  they need it.

```bash
gh api repos/OWNER/REPO/actions/permissions --jq '{allowed_actions, sha_pinning_required}'
gh api repos/OWNER/REPO/actions/permissions/selected-actions    # patterns_allowed; only when allowed_actions is "selected"
```

**Two policies, not one.** `sha_pinning_required` (allowed-actions policy, since August 2025) and **Require
lockfile** (repository, organization, or enterprise) are independent. A lockfile satisfies the SHA-pinning policy
for workflows onboarded to it, so tags may remain in the workflow file. Record which policy is on. Neither one is a
judgment that the locked code is safe.

**When the repo keeps a lockfile:** make `gh actions-lock --verify` a required check, and put
`.github/workflows/actions.lock` in CODEOWNERS so a changed `commit`, `owner_id`, or `repo_id` gets a review. Pin
the extension install itself. Review dependencies before locking them.

**Committed agent config gets the same treatment.** `.claude/`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md` and the other
agent config paths run on every developer who opens the repo in an agent. GTIG (2026-11-16) reports an intruder who
edited `.claude/settings.json` in internal repos so Claude Code startup fetched a backdoor. Put those paths in
CODEOWNERS with required review, and, if wanted, a required check on `pull_request` that flags changed hook keys.
The checks and severities are `agent-supply-chain-audit` CC1–CC3 (its `references/change-control.md`). Review that
check's workflow here like any other.

## 5. oidc-trust

```bash
rg -n 'id-token:\s*write|configure-aws-credentials|role-to-assume|google-github-actions/auth|workload_identity_provider|azure/login' $WF
rg -n 'token\.actions\.githubusercontent\.com(:sub|/sub)?|attribute_condition|assertion\.(sub|repository|repository_owner|ref)|federated_identity_credential|subject\s*=' \
  -g '*.tf' -g '*.json' -g '*.y*ml' -g '*.ts' -g '*.py' . | rg -v node_modules
rg -n 'repo:[^"'"'"'\s]*\*' -g '*.tf' -g '*.json' -g '*.y*ml' .
# portable
grep -rnE 'token\.actions\.githubusercontent\.com|attribute_condition|federated_identity_credential' --include='*.tf' --include='*.json' --include='*.y*ml' . | grep -v node_modules
```

| Cloud | Look at | Too broad | Good |
|---|---|---|---|
| AWS | `Condition` on `token.actions.githubusercontent.com:sub` (and `:aud` = `sts.amazonaws.com`) | `StringLike` `repo:org/*`, `repo:org/repo:*`, `repo:*`; only `aud` checked (older roles; AWS now refuses new ones without `sub`) | `StringEquals` `repo:org/repo:environment:prod` or `repo:org/repo:ref:refs/heads/main` |
| GCP | Provider `attribute_condition` and the `principalSet` bound on the service account | Only `assertion.repository_owner == 'org'`; binding the whole pool | Condition on `assertion.repository` plus `assertion.ref` or environment; bind `principalSet://…/attribute.repository/org/repo` |
| Azure | Federated credential `subject` (or a claims-matching expression) | `repo:org/repo:pull_request`; wildcard expressions | `repo:org/repo:environment:prod` |

If the repo or org customizes the subject claim (`actions/oidc/customization/sub`), the subject the cloud sees
differs from the default `repo:…:ref:…` shape. Read the template before judging a policy.

**Finding when** a workflow a lower-trust actor can run (any branch, `pull_request`, another repo in the org) can
satisfy the condition and the role can do something that matters. Hand the role's permissions to `iam-audit`. Trust
policies that live only in the cloud account are `needs_validation` with the read command (see Platform facts).

## 6. self-hosted-runner

```bash
rg -n 'runs-on:' $WF | rg -v 'ubuntu-|windows-|macos-'
```

Custom labels (`[self-hosted, linux]`, `gpu`, `build-xl`) are usually self-hosted, but larger GitHub-hosted runners
also have custom names: confirm with the runners API.

**Finding when** the repo is public (or fork PRs run on private), a job reachable from fork PRs, comments or
`pull_request_target` runs on it, and the runner isn't ephemeral. The next job on that machine inherits what the
previous one left: files, credentials in the home directory, Docker images, background processes. On public repos
GitHub's guidance is not to use self-hosted runners at all, unless they're ephemeral and isolated.

### Runner reach

The checks above ask who can get a job onto the runner. This one asks what the runner can reach once they do. For
each self-hosted or larger runner, write one row: the networks it joins (tailnet, VPC, peering, VPN), the secrets,
cloud roles and tokens it holds outside any one job, and what its jobs actually use.

| Runner | Networks | Standing secrets / roles | Used by its jobs | Extra reach |
|---|---|---|---|---|

**Finding when** the runner can reach production data stores or admin planes (database ports, Kubernetes API,
cloud consoles, the tailnet admin) that none of its jobs use. Severity follows what the extra reach holds; combine it
with the trigger checks above, since a runner fork PRs can reach makes every row on it outsider-reachable. Tailnet
and VPC ACLs are the same question as `cloud-audit` DB7 ([Databases](../../cloud-audit/SKILL.md#databases)): read
the policy for the runner's tag or subnet, not just the database's. Policies that live only in an admin console are
`needs_validation` with the read command.

### One-off environments

List the dev environments, preview stacks and trial setups that someone made to test a tool and left running:
Coder workspaces, Codespaces, preview deploys, a vendor trial wired to the org. They are rarely in IaC, so ask, and
check the tailnet device list and the org's installed apps and tokens.

**Finding when** one still holds production credentials, an org-wide token, or tailnet membership that reaches
production. The fix is usually to delete it, or to scope it to a sandbox account. Cross-check the network side with
`cloud-audit` DB7, as above.

Detail's own write-up (Dan Robinson, 2026-11-19) of a two-day white-box test against themselves found its biggest
risks here, not in app code: a one-off Coder environment with too much access, and CI runners with tailnet access
they did not need. Per that report, the fixes were easy once found and some paths were not exploitable. It is one
company's report, not data.

### Agent sandboxes: probe from inside, then recheck

A sandbox that runs agent or repo code (Vercel Sandbox, E2B, Docker or Firecracker runners, Codex or Claude Code
sandbox modes) is the same question as a runner: what can it reach, and is that still true today? Reading the
config answers what it should do. A probe from inside answers what it does. Run only harmless probes, inside a
sandbox the user owns:

```bash
# a host outside the allow-list must fail to resolve or connect
curl -sS -m 5 -o /dev/null -w '%{http_code}\n' https://example.com
# a host on the allow-list must answer
curl -sS -m 5 -o /dev/null -w '%{http_code}\n' https://<allowed-host>
# environment variable names only, never values
env | cut -d= -f1 | sort
```

**Finding when** the config says deny and the probe gets out, or a name in the env list is a credential the
sandbox's work does not need. Rerun the same probes daily, or after each change to the sandbox image or policy,
diff against the last result and alert on any change. A sandbox checked once is `needs_validation`, not clean.

Cognition's SWE-2.1 post (2026-11-24, "Securing training infrastructure") says that after red-teaming its training
sandboxes, the model still found new holes in them four times during training, each caught by a standing canary.
The setting is model training; the point holds for any sandbox that runs untrusted code.

## 7. fork-secrets

```bash
rg -n 'secrets:\s*inherit|toJSON\(secrets\)|\$\{\{\s*secrets\.' $WF
```

- `pull_request` from a fork gets no secrets and a read-only token on public repos. On private and internal repos the
  "Send write tokens / Send secrets to workflows from fork pull requests" settings change that: a platform fact.
- Dependabot-triggered runs get Dependabot secrets, not Actions secrets.
- `secrets: inherit` hands every secret to the called workflow; with a reusable workflow that runs PR code, that's the
  path. `toJSON(secrets)` puts every secret into one value (zizmor `overprovisioned-secrets`).
- Secrets used outside an `environment:` can't be gated by reviewers (zizmor `secrets-outside-env`, auditor persona).

**Finding when** a secret is in scope of a step that runs untrusted code or text (sections 1, 2, 12). A secret that
already appeared in a log or artifact goes to `secrets-audit` for rotation.

## 8. cache-poisoning

```bash
rg -n 'actions/cache(/save|/restore)?@|restore-keys:|cache:\s*['"'"'"]?(npm|yarn|pnpm|pip|poetry|gradle|maven|go)|key:.*(head_ref|github\.event\.pull_request)' $WF
# portable
grep -nE 'actions/cache(/save|/restore)?@|restore-keys:|cache:[[:space:]]*.?(npm|yarn|pnpm|pip|poetry|gradle|maven|go)' $WF/*.y*ml
```

Caches are scoped by branch, and a run can read caches from its own branch and the default branch. A
`pull_request_target` run executes in the default branch's scope, so a cache it writes is visible to later default
branch runs, including releases. Shapes that matter: cache writes in `pull_request_target`/`issue_comment` jobs that
also run untrusted code; an AI agent job triggered by issues, pull requests, or comments (it is an untrusted writer
even when its `permissions:` are read-only, because the runner's `ACTIONS_RUNTIME_TOKEN` can reach the cache);
broad `restore-keys:` prefixes; keys derived from attacker text; a release job that restores
anything. Ultralytics (December 2024) was a `pull_request_target` injection that poisoned a cache a later release
restored before publishing to PyPI. The openai/codex issue-labeler chain (November 2026) is the same class across
workflows: see [ai-agents-in-ci.md](ai-agents-in-ci.md) and [worked-examples.md](worked-examples.md).

```bash
# Privileged workflows that restore caches
rg -n -l 'contents:\s*write|id-token:\s*write|npm publish|cargo publish|twine upload' $WF \
  | xargs rg -n 'actions/cache|cache:\s*(npm|pnpm|yarn|pip|cargo)|restore-keys'
```

**Fix:** release and publish jobs build without restoring caches (`setup-*` without `cache:`, no `actions/cache`), or
from keys no untrusted run can write. An agent job that issues, pull requests, or comments can trigger is one of
those writers: give it no cache steps, or run it in a separate repository. Keep `id-token: write` and publish
credentials behind an environment with required reviewers.

## 9. artifact-trust

```bash
rg -l 'workflow_run' $WF | xargs rg -n 'download-artifact|action-download-artifact|gh run download|run-id:|unzip|tar x'
```

**Finding when** the downloaded content (from a run a fork can trigger) is executed, extracted into the workspace
where later steps run things, deployed, published, or used unquoted in a shell (a "PR number" file containing
`1; …`). Treat it as data: extract to `${{ runner.temp }}`, validate the shape (`^[0-9]+$` for a PR number), never
run it. Release jobs that download artifacts by name from another workflow should check the run's `head_sha` and
`event` before using them; artifact identity across releases is `dependency-audit` territory (digests, attestations).

## 10. comment-command

```bash
rg -l 'issue_comment|pull_request_review_comment' $WF | xargs rg -n "author_association|contains\(.*comment\.body|startsWith\(.*comment\.body|github\.actor|getCollaboratorPermissionLevel"
rg -n "github\.actor\s*==|github\.triggering_actor|user\.login\s*==\s*'.*\[bot\]'" $WF
```

- A `/deploy` or `/test` command must check the commenter (`author_association` in `OWNER`/`MEMBER`/`COLLABORATOR`,
  or a permission API call) **before** any privileged step, and then check out the reviewed SHA, not the branch head.
- `github.actor` is whoever caused the latest event, which can differ from the PR author: a bot check on it can be
  satisfied by triggering a re-run (zizmor `bot-conditions`). Compare `github.event.pull_request.user.login` instead.
- Comment-triggered runs on PRs execute the default branch's workflow; any PR checkout inside is section 1.

## 11. unprotected-publish

```bash
rg -n 'npm publish|pnpm publish|yarn npm publish|twine upload|uv publish|poetry publish|cargo publish|gem push|docker push|gh release create|goreleaser' $WF
rg -n 'NPM_TOKEN|NODE_AUTH_TOKEN|PYPI_(API_)?TOKEN|CARGO_REGISTRY_TOKEN|GEM_HOST_API_KEY|environment:' $WF
```

Check: which refs reach the publish job (tag pushes from anyone with write, any branch), whether an `environment:`
with required reviewers or a deployment-branch rule sits in front, and whether a long-lived token is used where
trusted publishing (OIDC to npm, PyPI, RubyGems, crates.io) is available (zizmor `use-trusted-publishing`). Who can
push tags is a ruleset fact.

### Releases on tag push

Trusted publishing removes the long-lived token. It does not decide who may release. If any tag push publishes, any
account that can push a tag can ship a release, and the registry gives it valid provenance.

zotero-mcp-server 0.18.1 is the precedent. On 2026-12-10 a hijacked maintainer account pushed tag `v0.18.1`, pointing at
two unsigned commits that were not on `main`. The project's own unmodified `release.yml` published it to PyPI, the
MCP Registry and GHCR within about half an hour.

```bash
# Workflows a tag can start. on: push with no branches: or tags: filter also runs on tags
rg -n '^\s+tags:|^\s+release:|refs/tags/|github\.ref_type' $WF
# Publish steps, including actions the grep above misses
rg -n 'gh-action-pypi-publish|mcp-publisher|docker/build-push-action|push:\s*true|ghcr\.io|npm publish|uv publish|twine upload' $WF
# The three controls. A or C can also live in repo settings or a called script
rg -n 'environment:|is-ancestor|fetch-depth:' $WF
# portable
grep -rnE '^[[:space:]]+(tags|release):|refs/tags/|github\.ref_type' $WF
grep -rnE 'gh-action-pypi-publish|mcp-publisher|docker/build-push-action|push:[[:space:]]*true|ghcr\.io|npm publish|uv publish|twine upload' $WF
grep -rnE 'environment:|is-ancestor|fetch-depth:' $WF
# platform reads, which prompt: tag rulesets, then one ruleset's rules and bypass list, then environments
gh api repos/OWNER/REPO/rulesets --jq '.[] | select(.target == "tag") | {id, name, enforcement}'
gh api repos/OWNER/REPO/rulesets/ID --jq '{enforcement, conditions, rules: [.rules[].type], bypass_actors}'
gh api repos/OWNER/REPO/environments --jq '.environments[] | {name, can_admins_bypass, deployment_branch_policy, protection_rules}'
# secret names only: a publish secret should appear in the environment list and not in the repo list
gh api repos/OWNER/REPO/environments/ENV/secrets --jq '.secrets[].name'
gh api repos/OWNER/REPO/actions/secrets --jq '.secrets[].name'
gh api repos/OWNER/REPO/actions/organization-secrets --jq '.secrets[].name'
```

| Control | Counts when | Doesn't count when |
|---|---|---|
| (a) Tag ruleset | Active, matches the release tag pattern, restricts creation, update and deletion, and the bypass list is short | In `evaluate` mode, or every maintainer and bot can bypass it |
| (b) Environment approval | The publish job names an environment with required reviewers, `prevent_self_review` is on, admins can't bypass it, **and the registry side is bound to that environment** (below) | The person who pushed the tag can approve it, the environment has no reviewers, or the registry would accept a publish from a job outside the environment |
| (c) Ancestor check | A job the publish job `needs:` fails when the commit is not on the default branch | It only warns, runs after publish, or the checkout is shallow |

**(c) does not stand alone.** A tag pointing to an unreviewed commit runs that commit's workflow definition, which may
omit an inline branch check. (c) stops only a release whose workflow is unchanged, as in this case. It also assumes the
default branch requires reviewed pull requests. (a) is enforced outside the commit.

**(b) needs a binding outside the commit too.** The same unreviewed definition may omit the `environment:` key, and the
job then publishes lacking environment reviewer protection. Count (b) as met only when one of these holds for every channel:

- **OIDC:** the registry accepts only tokens minted for the protected environment. On PyPI and npm, the trusted
  publisher entry names the environment. A blank environment field accepts any job in that workflow file. Check for a
  second, looser publisher entry and for old long-lived tokens that still work.
- **Secret:** the publish credential exists only as a secret of that environment, with no repo-level or org-level copy.
- **GHCR:** a job's own `GITHUB_TOKEN` with `packages: write` isn't tied to an environment. (b) is met only if the
  repo's Actions access to the package is read-only and the push uses a credential held only in the environment.
- **Any other registry, the MCP Registry included:** if nobody can show an environment restriction, (b) isn't met for
  that channel. Rely on (a) there and say so.

Registry settings aren't in the repo. Ask the owner for the trusted publisher entry or a screenshot of it.

A project with one maintainer can't get a real second approval. Say so, and recommend a passkey or hardware key on the
account, a tag ruleset, and an environment wait timer that leaves time to notice a release nobody started.

```yaml
on:
  push:
    tags: ["v*"]
permissions: {}
jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<full commit SHA>
        with:
          fetch-depth: 0              # full history, or the ancestor check can't work
          persist-credentials: false
      - env:
          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
        run: |
          if ! git merge-base --is-ancestor "$GITHUB_SHA" "origin/$DEFAULT_BRANCH"; then
            echo "::error::Tagged commit is not on $DEFAULT_BRANCH. Refusing to publish."
            exit 1
          fi
  publish:
    needs: verify
    runs-on: ubuntu-latest
    environment: release              # required reviewers, no self-review; name it at the registry too
    permissions:
      contents: read
      id-token: write
    steps: []                         # build and publish here
```

Every publish job needs both `needs: verify` and the environment. In this case PyPI, the MCP Registry and GHCR were
three channels, and gating only PyPI leaves the other two open. A project that releases from maintenance branches
should check against that list of protected branches instead.

**Past tags and committed binaries.** Run both in a full clone. They only read.

```bash
B=main   # the default branch
# Release tags whose commit is not on the default branch
git for-each-ref --format='%(refname:short)' refs/tags | while IFS= read -r t; do
  git merge-base --is-ancestor "$t^{commit}" "origin/$B" 2>/dev/null || echo "not on $B: $t"
done
# Files git treats as binary, in the whole tree (the hash is git's empty tree, SHA-1 repos)
git diff --numstat --no-renames 4b825dc642cb6eb9a060e54bf8d69288fbee4904 "origin/$B" | awk -F '\t' '$1 == "-" {print $3}'
# Binaries one release added or changed
git diff --numstat --no-renames OLD_TAG NEW_TAG | awk -F '\t' '$1 == "-" {print $3}'
# Executables and archives by name, in case .gitattributes marks them as text
git ls-files | grep -Ei '\.(exe|dll|so|dylib|node|pyc|jar|zip|tgz|gz|dmg|pkg|msi|bin)$'
```

Images and fonts are normal. An executable, archive or bytecode file needs an owner who can say where it came from and
why it isn't built in CI. Until then it is `needs_validation`. Don't run it to find out; `malware-triage` can read it.

| What you found | Verdict |
|---|---|
| A tag push reaches publish, and the settings show (b) isn't met: the job is lacking a required reviewer gate that a second person must clear, or the registry side doesn't enforce that gate | `confirmed`, Critical, class `compromised-writer`. One record per publish job, naming which of (a), (b) and (c) are missing. Don't add an `unprotected-publish` record for the same job |
| Same workflow, but the tag ruleset, environment settings or registry binding haven't been read | `needs_validation`. Blockers: the `gh api` reads above and the registry's publisher settings |
| (b) is met, registry binding included, on every channel; (a) or (c) is missing | Hardening note |
| An existing release tag is off the default branch | `needs_validation`: who pushed it, and is there a release branch? If nobody made it, it is a live incident: `incident-triage` |

## 13. compromised-writer

The actor is not an outsider. A stolen maintainer or bot credential (a PAT, or a GitHub App token
that acts as that user) opens a pull request and pushes the way a maintainer would. A stolen write SSH deploy key can
push too, but not open pull requests. wfx, from about 12:45 UTC on
2026-11-10, is the precedent: Aikido and StepSecurity describe valid write tokens, not a GitHub Actions bug, and no
CVE. How the tokens were obtained is unknown. None of checks 1–12 fire until the workflow file changes, and two of
the placements never touch a workflow file.

```bash
rg -n '^\s+push:|branches:' $WF
rg -n 'npm ci|npm install|pnpm install|yarn install' $WF
rg -n 'ignore-scripts' $WF package.json
rg -n '"postinstall"|"preinstall"' package.json
rg -n '\.sh\b' $WF
# platform reads, which prompt:
gh api repos/OWNER/REPO/rulesets --jq '.[] | {id, name, enforcement}'
gh api repos/OWNER/REPO/rulesets/ID --jq '{name, enforcement, bypass_actors}'
gh api --paginate repos/OWNER/REPO/actions/secrets --jq '.secrets[].name'   # repo-level: reachable from any branch
gh api --paginate repos/OWNER/REPO/environments --jq '.environments[] | {name, protection_rules, deployment_branch_policy}'
gh api --paginate repos/OWNER/REPO/environments/ENV/secrets --jq '.secrets[].name'
gh api --paginate repos/OWNER/REPO/keys --jq '.[] | {id, title, read_only, added_by, created_at, last_used}'
```

Rate one push to the default branch, and one push to a branch the token can create:

- Every repo or org secret, and `id-token: write`, not behind an environment with required reviewers **and** a
  deployment-branch policy (`protected_branches` or a named list). A `branches:` filter on an existing workflow does not
  limit this: the writer can add a workflow of their own on a new branch.
- Release-signing or publish credentials in the same repo-level pool as test jobs. Critical when present.
- A `workflow_dispatch` workflow whose inputs a writer sets and which runs a script from the branch the dispatcher picks.
- A bot or automation account in `bypass_actors`, or otherwise allowed to bypass branch protection or rulesets.
  In this campaign the drunomics and WebdriverIO pushes were made as the projects' own bot accounts (StepSecurity,
  2026-11-12).
- `npm install` / `npm ci` (or pnpm/yarn) without `--ignore-scripts`. A `postinstall` hook added in `package.json`
  then runs in CI. One of the four placements was that hook plus a hidden `.ci-<6 alphanumerics>.sh`.
- A shell script the workflow already runs (`update.sh`, `tests/*.sh`). An edit there is invisible to a review that
  only diffs `.github/workflows/`.
- A write SSH deploy key (`read_only: false`). It is a write credential, often older than the PATs, with no owner
  watching it, and stored in some other system's CI secrets.

**Bring your own workflow.** Some write credentials can push a **new branch with its own workflow file**. Which ones
depends on the credential:

| Credential | Can add or change workflow files? |
|---|---|
| Write SSH deploy key (`read_only: false`) | Yes, by pushing directly to a branch. It has no separate workflow permission. This is the Julia case |
| Classic PAT | Only with the `workflow` scope. `repo` alone is not enough |
| Fine-grained PAT or GitHub App token | Only with **Workflows: write**. Contents write alone is not enough |

In every case Actions must be enabled on the repo, and no ruleset may block the push (restricted branch creation, or
restricted `.github/workflows/**` paths). If you can't see a token's scopes, record that as `needs_validation`. A token
without the workflow permission can still edit a script or `package.json` hook that an existing workflow runs.

A workflow pushed this way runs on the push and can read any repo or org secret the repo has, even when every
existing workflow is well locked down. Only secrets held in an environment whose rules exclude that branch, or that
needs a reviewer, stay out of reach. Require both: a stolen account that is itself a reviewer can approve its own run
unless self-review is blocked. In December 2026 an attacker used a stolen write deploy key to push workflow
branches to Julia's `SciMLBenchmarksOutput` and took its Codecov upload token. So list the repo's secret names, not only
the ones existing workflows reference. A write key on a repo whose reachable secrets are low value is a hardening note.

GitHub attributes a deploy-key push to the person who created the key, so the activity log can point at the wrong
person. Before blaming an account, use `incident-triage` ("Deploy-key attribution").

**The repo as the way out.** Stolen data doesn't need an outside server. On 2026-12-08/09 three accounts with write access
pushed six payloads to `fivetran/terraform-provider-fivetran` and `fivetran/go-fivetran`. Nothing was merged. Four ran in
the existing `go test` workflow; two workflow-file attempts failed with zero jobs.

- **Commit-back.** Two payloads encrypted their dump and pushed it to the repo as a commit, using the job's own
  `GITHUB_TOKEN` that `actions/checkout` had left in `.git/config`. Find these jobs with the section 3 commands.
- **Encrypted log dumps.** Two more printed theirs to public job logs. Log masking looks for the secret's known text, so
  it misses encrypted output.
- **Egress controls see nothing.** An allowlist such as Harden-Runner's has to permit GitHub, and that is where the
  data went.
- **Init-time code.** One payload was an `init()` in a non-test package. Go runs `init()` in the package under test and in
  everything it imports, before the first test. Python `conftest.py` and import-time code, and JS test setup files
  (Jest `setupFiles`, Vitest `setupFiles`), behave the same way. A review that only reads `_test.go` files misses it.
- **Review bots were too late.** They flagged three of four PRs within 90 seconds, after the data had left. A bot that
  starts with CI is detection. Prevention is a job with nothing to steal.

```bash
rg -n '^func init\(\)' -g '*.go'
rg --files -g 'conftest.py' -g 'jest.config.*' -g 'vitest.config.*' -g '*setup*.ts' -g '*setup*.js'
```

An `init()` is normal Go. In a PR or branch diff, look for a new one that reads the environment, runs a command, or
opens a network connection.

**HashiCorp bot accounts (2026-12-05).** `hc-github-team-secure-vault-core` and `hashibot-web` pushed branches to 12
`hashicorp` repos, and credentials left the CI of at least six. No malicious code was found on a default branch, a
release branch or in a release. Each path is one to rate:

| Path | What happened | Check |
|---|---|---|
| New workflow | `probe-6404-*` branches carried a workflow whose `push` trigger named that same branch | Which secrets have no environment with reviewers and a branch policy? |
| Same-repo PR | Two separate PRs ran planted tests in the normal test jobs: `zz_probe_6404_test.go` on `azurerm`, and `zz_probe_6582_test.go` on `hcp`. The `hcp` PR was closed within two seconds of opening | What do the test jobs hold? |
| `workflow_dispatch` | `hashibot-web` replaced `scripts/add-preview-url-to-cloud-idp.ts` and ran `register-preview-url.yml` with `preview_url` set to a `webhook[.]site` address. `VERCEL_API_TOKEN`, `VERCEL_TEAM_ID` and a CloudIDP private key were sent | Can the dispatcher pick the branch, and does an input decide where data goes? |
| Preview build | An edited `next.config.ts` on `ci/envprobe-2f9c1` ran inside Vercel's build | `cloud-audit`, PaaS check 5 |
| Encoded logs | An Azure certificate and password were printed as base64, Packer's AWS keys as hex. GitHub masks the raw value only | Never credit log masking |

Aikido reported that the stolen set appeared to include `HC_RELEASES_KEY_PROD` and Signore client credentials. HashiCorp's
Dec 8 update (HCSEC-2026-64) found no evidence that the Signore signing key was exfiltrated. The design lesson holds
either way. Rate the two exposure paths separately:

- **Existing test jobs** receive only the secrets the workflow explicitly passes to them. Planted test code gets those and
  no others.
- **A writer who can add or edit workflows** can reference any repo-level secret, or any secret in an unprotected
  environment. A release credential kept there is exposed even if no test job receives it.

**What the token settings stop.** `contents: read` and `persist-credentials: false` stop commit-back through the job's
token. They do not stop log exfiltration: planted code can still print an encrypted dump of any secret the job can read
to the job log. A writer can also edit the workflow on their own branch, `permissions:` included: one payload changed
`testing.yml` to pass `GPG_PRIVATE_KEY` and `PASSPHRASE` to the test step. So also keep secrets out of test jobs, or put
them in an environment with required reviewers. Keep signing keys there too, and out of repo-level secrets.

**Critical** when that single token can reach publish credentials, cloud OIDC, or org secrets with no human gate, or
when a job that holds secrets also has the commit-back path. Otherwise a hardening note: there is no traced path until the token is actually stolen. Do not open a pull request
or push a commit to prove it.

**Fix:** secrets and `id-token: write` behind environments with required reviewers and a deployment-branch policy;
release-signing and publish credentials in a release-only environment; a ruleset that requires pull requests for
`.github/workflows/**` and the CI scripts the workflows run; no bypass for bots; `--ignore-scripts` on CI installs; fine-grained, short-lived tokens for bots. Give test jobs `permissions: contents: read` and
`persist-credentials: false`, and keep secrets out of them or behind required reviewers. Make deploy keys read-only by default, remove write keys nobody
uses, and limit who can create branches where a write key has to stay. Searching for the campaign's pull requests, commit
messages, and missing run numbers is `incident-triage` (see `incident-triage/references/dev-tool-compromise.md`).

GitLab: a Developer can push an unprotected branch, and variables that are not **Protected** are exposed to it.
CircleCI: a context with no security-group restriction is available on any branch a member's token can push.

## zizmor audit map

zizmor result → class here. Every result still needs the trace.

| zizmor audit | Class |
|---|---|
| `dangerous-triggers` | `pwn-request` candidate (the trigger alone is not a finding) |
| `template-injection` | `script-injection` (or `agent-prompt-injection` when the sink is an agent's `prompt`) |
| `github-env` | `script-injection` |
| `excessive-permissions`, `undocumented-permissions` | `excessive-permissions` (the second is hardening) |
| `artipacked` | `excessive-permissions` (token on disk) or `artifact-trust` |
| `unpinned-uses`, `unpinned-images`, `impostor-commit`, `ref-confusion`, `stale-action-refs`, `known-vulnerable-actions`, `archived-uses`, `typosquat-uses`, `ref-version-mismatch` | `unpinned-action`. From zizmor 1.32.0 a valid `actions.lock` entry can clear `unpinned-uses` for that step; reusable-workflow calls, composite `action.yml` definitions, and `docker://` tags stay flagged. Older zizmor ignores the lockfile |
| `self-hosted-runner` (pedantic) | `self-hosted-runner` |
| `secrets-inherit`, `overprovisioned-secrets`, `secrets-outside-env`, `unredacted-secrets` | `fork-secrets` |
| `cache-poisoning` | `cache-poisoning` |
| `bot-conditions`, `unsound-condition`, `unsound-contains` | `comment-command` |
| `use-trusted-publishing` | `unprotected-publish` |
| `insecure-commands`, `hardcoded-container-credentials`, `obfuscation`, `adhoc-packages`, `unpinned-tools`, `dependabot-execution` | Read and classify; often hardening |
| `anonymous-definition`, `concurrency-limits`, `misfeature`, `superfluous-actions`, `dependabot-cooldown` | Hardening notes |

## Platform facts

Reads that prompt (`gh api` can write with other flags, so it isn't pre-approved). Record the command and its output,
redacted, under `<audit dir>/evidence/` and point `evidence[]` at it.

```bash
gh api repos/OWNER/REPO --jq '{visibility, default_branch, fork}'
gh api repos/OWNER/REPO/actions/permissions/workflow
gh api repos/OWNER/REPO/actions/permissions
gh api repos/OWNER/REPO/actions/permissions/fork-pr-contributor-approval    # public repos: approval policy for fork runs
gh api repos/OWNER/REPO/actions/runners
gh api orgs/ORG/actions/runner-groups --jq '.runner_groups[] | {name, visibility, allows_public_repositories}'
gh api repos/OWNER/REPO/actions/oidc/customization/sub
gh api repos/OWNER/REPO/environments
gh api repos/OWNER/REPO/rulesets --jq '.[] | {id, name, enforcement}'
gh api repos/OWNER/REPO/rulesets/ID --jq '{name, enforcement, bypass_actors}'   # bots allowed to skip the ruleset
# cloud side
aws iam get-role --role-name ROLE --query Role.AssumeRolePolicyDocument
gcloud iam workload-identity-pools providers describe PROVIDER --workload-identity-pool=POOL --location=global --format='value(attributeCondition)'
az ad app federated-credential list --id APP_ID --query '[].{name:name, subject:subject}'
```

If an endpoint returns 404 on the user's plan or GitHub version, use the Settings → Actions page instead and say so
in the evidence description.

## Safe shapes (do not raise)

| Shape | Why |
|---|---|
| `pull_request_target` with no checkout of PR code and no PR text in scripts | Runs only base-branch code |
| `${{ github.event.pull_request.number }}`, SHAs, `github.repository` in `run:` | Not free text |
| `${{ }}` in `if:` or passed via `env:` and used as `"$VAR"` | Not pasted into the script |
| `${{ secrets.X }}` in `with:` | Not an injection; still count it in "secrets in scope" |
| Third-party action pinned to a full SHA that exists in the upstream repo | Immutable |
| Step-level `uses:` on a tag or branch, with that workflow onboarded in a valid `.github/workflows/actions.lock` entry that records a commit for the same ref | The lockfile is the pin. Still review the commit; still flag `impostor-commit`, reusable-workflow calls, `docker://` tags, and mutable `run:`-step installs |
| `pull_request` (not `_target`) from forks on a public repo | No secrets, read-only token |
| Agent action with the default write-access gate and no PR checkout at the root | Outsiders can't trigger it |

## Sources

GitHub Security Lab "Keeping your GitHub Actions and workflows secure" parts 1 and 2; GitHub Docs security hardening;
zizmor audit documentation (MIT); Sentry `gha-security-review` (Apache-2.0) for the outsider threat model and
safe-shape list. All paraphrased; greps written for this repo.

Workflow lockfiles, read 2026-11-15: GitHub Changelog, [generally available 2026-10-28](https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/); GitHub Docs, [Workflow dependency lockfiles](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles), [Locking action dependencies](https://docs.github.com/en/actions/how-tos/secure-your-work/lock-workflow-dependencies), [Enforcing lockfiles](https://docs.github.com/en/actions/how-tos/administer/enforce-workflow-lockfiles) (Require lockfile is separate from SHA pinning; `gh actions-lock --verify` is the non-modifying check; CODEOWNERS on the lockfile). zizmor [v1.32.0](https://github.com/zizmorcore/zizmor/releases/tag/v1.32.0) (2026-11-02) and [usage: workflow lockfiles](https://docs.zizmor.sh/usage/) for the experimental support and the reusable-workflow, composite-action, and Docker-image gaps. Hugo van Kemenade, ["Lock your GitHub Actions"](https://hugovk.dev/blog/2026/lock-github-actions/) (2026-11-11), is a practical walkthrough of the same official feature, including the note that zizmor before v1.32.0 still says to hash-pin. No third-party scanner is treated as proof of coverage.

Own-namespace actions: AIR Research Lab, ["AI Hulud"](https://www.air.security/blog-posts/ai-hulud) (2026-12-10). Vendor research, as supplied with issue #390, not re-verified. The verdicts are this repo's.

Releases on tag push: [54yyyu/zotero-mcp#955](https://github.com/54yyyu/zotero-mcp/issues/955), with SafeDep and StepSecurity analyses (2026-12). As supplied with issue #386, not re-read. The controls table and verdicts are this repo's.

Write deploy keys: [Julia CI secrets advisory](https://discourse.julialang.org/t/security-advisory-no-user-action-required-wide-scale-compromise-of-ci-secrets/143871) (2026-12-16), [SciMLBenchmarksOutput activity](https://github.com/SciML/SciMLBenchmarksOutput/activity), and GitHub Docs, [deploy keys API](https://docs.github.com/en/rest/deploy-keys/deploy-keys). As supplied with issue #393 (checked 2026-12-17), not re-read. The rating is this repo's.

Commit-back and init-time payloads: [fivetran/terraform-provider-fivetran#705](https://github.com/fivetran/terraform-provider-fivetran/issues/705), [SafeDep](https://safedep.io/blog/fivetran-ci-secret-theft) (2026-12-09) and [StepSecurity](https://www.stepsecurity.io/blog/fivetran-ci-secret-theft-timeline) (2026-12-10). The ratings are this repo's.

HashiCorp bot accounts: [Aikido Security](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk) (2026-12-07), [The Register](https://www.theregister.com/security/2026/12/07/hashicorps-keys-to-the-kingdom-allegedly-nicked-in-github-raid/5314969) (2026-12-07), and [HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-9-2026/78844). Log masking: GitHub Docs, [using secrets](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets). The ratings are this repo's.

Runner reach and sandboxes, read 2026-11-29: Dan Robinson (Detail), [post of 2026-11-19](https://x.com/danlovesproofs/status/2123534956588892560) (as summarized in issue #319; not re-read); Cognition, [Introducing SWE-2.1](https://cognition.com/blog/swe-2-1) (2026-11-24), section "Securing training infrastructure". Both are companies' own reports.
