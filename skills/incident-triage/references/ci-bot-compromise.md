# CI bot account compromise IOCs

Companion to [dev-tool-compromise.md](dev-tool-compromise.md), which has the general playbook: scope, contain, evidence
sweep and recovery.

## IOCs: HashiCorp bot accounts, Dec 2026

Sources: [Aikido Security](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk) (2026-12-07) and
[The Register](https://www.theregister.com/security/2026/12/07/hashicorps-keys-to-the-kingdom-allegedly-nicked-in-github-raid/5314969)
(2026-12-07). HashiCorp's own updates are in
[HCSEC-2026-64](https://discuss.hashicorp.com/t/78844).

**What and when.** On 2026-12-05 two bot accounts, `hc-github-team-secure-vault-core` and `hashibot-web`, pushed branches
to 12 `hashicorp` repos. Credentials left the CI of at least six: `vault`, `packer`, `dev-portal`, and the AWS, Google and
Azure providers. The HCP provider is very likely another. No malicious code was found on a default branch, a release
branch, in a release, or in a production deploy of the developer site.

**What was taken.** Aikido reported that the set appeared to include `HC_RELEASES_KEY_PROD`, Signore client credentials, an
Artifactory token, a Terraform Registry sync token, GitHub tokens and a Vercel API token. HashiCorp's Dec 8 update
reported no evidence that the Signore signing key was exfiltrated, and no unauthorized successful release-signing activity
Dec 4–8. If you are a HashiCorp customer, the Dec 9 HCP Terraform follow-up is in
[vendor-breach-notice.md](vendor-breach-notice.md#hosted-iac-platform-breached).

| Kind | Indicator |
|---|---|
| Accounts | `hc-github-team-secure-vault-core`, `hashibot-web`. These are the victim's own bots |
| Commit author | `Vault Automation <github-team-secure-vault-core@ibm.com>`. Match it together with a branch or file below |
| Branches | Regex: `^probe-[0-9]{4}-.*$`. Globs: `ci/preview-env-*`, `ci/envprobe-*`, `ci/awsex-*` |
| Files | Globs: `.github/workflows/zz-probe-*.yml`, `zz_probe_*_test.go`, `ci-exfil-*.yml` |
| Workflow names | `probe6404`; `docs-check` and `docs-link-check`, which are common names, so read the file before calling it a hit |
| Job logs | `PROBE6404B`; long base64 or hex strings |
| Network | `32.197.127[.]15` (ports 8443 and 18739), `82.47.0[.]124`, `*.app.lhr[.]life` tunnels, `webhook[.]site` URLs. The full list is in the Aikido post |

**Trace.** Look for PRs a bot account opened and closed within seconds: the normal test jobs still ran the planted tests.
Use the branch, run and commit reads in the
[Fivetran section](dev-tool-compromise.md#iocs-fivetran-terraform-provider-ci-dec-2026) for deleted branches. Check
artifacts as well as logs, because one dump was an artifact with one-day retention. These only read:

```bash
# PRs closed within 60 seconds of opening
gh pr list -R OWNER/REPO --state closed -L 500 --json number,author,headRefName,createdAt,closedAt --jq '.[] | select((.closedAt | fromdate) - (.createdAt | fromdate) < 60)'
# Artifacts, with expiry
gh api --paginate repos/OWNER/REPO/actions/artifacts --jq '.artifacts[] | {name, created_at, expires_at, expired, run: .workflow_run.id}'
```

**Encoded secrets in logs.** GitHub masks a secret's raw value, not a base64, hex, split or encrypted copy. If a suspect
run printed long base64 or hex strings, treat **every secret the job held** as public, even with no network egress seen.
Inspect any encoded strings offline, and never paste recovered values into a ticket.

**Contain.** Name each change and get the incident lead's go-ahead.

1. Save the run logs, artifacts, commit SHAs and activity list as evidence. Short-retention artifacts go first.
2. Disable the bot accounts' push permission and invalidate their credentials. If a developer machine may be the source,
   do [Check before you revoke](dev-tool-compromise.md#check-before-you-revoke) first.
3. Rotate every secret the affected jobs held, plus every repo-level and org-level secret a new workflow on a new branch
   could read. Include Preview-scope env vars on the hosting platform if a suspect branch was built there.
4. Remove the affected workflow runs. A 404 on the run's web page does not mean the log is gone: it may still be served by
   the GitHub API. The incident lead decides, then the owner uses GitHub's "Delete a workflow run"
   REST endpoint (`/repos/{owner}/{repo}/actions/runs/{run_id}`, `DELETE` method) and confirms the API no longer returns the log. Removal doesn't
   undo the exposure, so rotate either way.

Audit what a bot token can reach with `cicd-security` (`compromised-writer`).
