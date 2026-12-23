# Beyond the Repo

Companion to `secrets-audit` Part 1. For small teams and vibe-coded apps, the repo is often not where the key leaked.
It leaked in an issue ("here's my .env, why doesn't Stripe work?"), a CI log (`echo $SECRET`, a debug dump), a gist, a
release asset, an image layer, or an agent transcript. Betterleaks v2 has a source for each. The safety rules in
[betterleaks.md](betterleaks.md#safety-rules) apply to all of them: detection only, `--redact`, report to a file, ask
before `-v` / `-a`, never `revoke`.

These sources need v2 (`betterleaks version`). Every remote source makes network requests even in detection-only mode,
and each needs a token for an account the user owns. None is pre-approved, so each command prompts and the user sees
the target.

Checked against Betterleaks' scanning guide on 2026-10-30.

## Scope first

Remote sources only for orgs, users, projects and buckets the user owns or administers, **named explicitly** in this
conversation. Not "every org this token can see." A bucket scan uses the owner's credentials and a prefix they name.

## 1. GitHub, outside git history

Needs `GITHUB_TOKEN` in the environment. `--include` / `--exclude` take `repos` (the default), `forks`, `prs`,
`pr-comments` (included with `prs`), `issues`, `issue-comments`, `actions`, `action-artifacts`, `discussions`,
`releases`, `release-assets` and `gists`.

```bash
F="--validate=false --analyze=false --redact --silent"
# Issue and PR text, with comments (org-wide, or one repo)
betterleaks github --include=issues,issue-comments,prs,discussions --exclude=repos $F -o .security/out/gh-text.json https://github.com/<org-or-repo>
# Actions run logs and artifacts (the "echo $SECRET" / debug-dump class)
betterleaks github --include=actions,action-artifacts --exclude=repos $F -o .security/out/gh-actions.json https://github.com/<org>/<repo>
# Releases, their assets, and gists
betterleaks github --include=releases,release-assets,gists --exclude=repos $F -o .security/out/gh-releases-gists.json https://github.com/<org-or-user>
```

- `prs` scans PR **text** (title, description, comments), not the PR's commits. For the commits:
  `betterleaks git https://github.com/<org>/<repo> --clone-ref=refs/pull/<n>/head --revision=main..refs/pull/<n>/head $F -o …`.
- `--since` / `--until` on `github` filter API items, not commits. "Since we went public" is a good window, and it
  feeds triage step 3 (exposure window).
- `--include=forks` adds forks to the repository list. A key in a public fork stays exposed after you clean the main
  repo, which is one more reason to rotate first.
- `--exclude-repo '<org>/*-archive'` skips repos by glob.

## 2. GitLab

```bash
betterleaks gitlab --include=issues,mrs,releases,ci-jobs $F -o .security/out/gl.json https://gitlab.com/<group>/<project>
```

## 3. Container images

```bash
# By digest, so the finding points at one exact artifact
betterleaks container $F -o .security/out/image.json <registry>/<image>@sha256:<digest>
betterleaks container --archive image.tar $F -o .security/out/image.json
```

It scans every platform and every historical layer, including files a later layer deleted or replaced. Each finding
says whether its file is `visible`, `overwritten`, `deleted` or `unknown`, and names the layer that hid it.
Copying a dotenv file in one layer and deleting it in the next leaves the key in the lower layer, and this is how it shows up. Anyone who can pull the
image can extract a deleted layer, so a `deleted` finding is as exposed as a `visible` one. Without v2, use
`trivy image --scanners secret` and `docker history --no-trunc`. `container-audit` sends layer secrets here.

## 4. Agent transcripts and local agent state

The `rg -c` sweep in SKILL.md is a fast count, but it knows about ten key prefixes. Run a second pass for generic
secrets, database URLs with passwords and JWT signing keys:

```bash
for d in ~/.claude/projects ~/.claude/paste-cache ~/.claude/file-history ~/.codex/sessions ~/.gemini/tmp; do
  [ -d "$d" ] && betterleaks fs "$d" $F -o ".security/out/transcripts-$(basename "$d").json"
done
```

Transcripts are mostly natural language, which is where entropy-only scanners drown in false positives; Betterleaks'
filtering is what makes this pass usable. **Read only counts and locations from the reports.** Summarize by rule id
and file. Never `cat` a report or open a matching line in this session, because that copies it into this session's
transcript. Then follow SKILL.md: rotate first, scrub the session file, shorten `cleanupPeriodDays`.

Two Claude Code folders are easy to miss, and both are plaintext:

- `~/.claude/paste-cache/` holds the contents of large pastes, such as a whole `.env` or log pasted into the prompt.
- `~/.claude/file-history/` holds pre-edit snapshots of files Claude changed. If it edited `.env`, the old values are
  here even after the project file is fixed.

Claude Code deletes files in both once they are older than `cleanupPeriodDays` (default 30). Until then, each is another
copy of the secret, so include them when you scrub.

### Shell, REPL and database-client histories

Shells, REPLs (`irb`, Python, Node) and database clients (`psql`, `mysql`, `redis-cli`) each keep a plaintext history
file, and a custom `HISTFILE` moves the shell's one somewhere a default list misses. A database password there usually
sits inside a URL (`://user:pass@`), which prefix patterns don't match. The file list and the count-only commands are in
[personal-opsec local checks](../../personal-opsec/references/local-checks.md#history-files-c1). Counts only, as above.

Never erase a secret from a history file for the user. Rotate it first, then the owner scrubs the file. Deleting the
line first leaves a live key and removes the record of where it was exposed.

### Keep values off the command line

A secret passed as a command argument lands in shell history, in the agent transcript if an agent ran the command, and
is visible to other processes in `ps` while it runs. Read it into an environment variable or stdin instead:

```bash
# The env file holds op:// references, not values. Only the child process gets the secrets
op run --env-file=op-refs.tpl -- npm run migrate
# Pipe straight into a command that reads stdin
op read "op://<vault>/<item>/password" | docker login -u <user> --password-stdin <registry>
security find-generic-password -s <service> -w | docker login -u <user> --password-stdin <registry>
# Storing one: put -w last with no value, and it prompts
security add-generic-password -a <account> -s <service> -w
# Prompts for the keys, then stores them encrypted
aws-vault add <profile>
```

`op read` and `security find-generic-password -w` print the secret to stdout. In an agent session, never run either on
its own: the output goes into the transcript. Setting the variable inline (`TOKEN=<value> cmd`) also puts the value in
history.

## 5. Hugging Face and object storage

```bash
# Models, datasets, Spaces, and their discussions / PRs (HF_TOKEN or HUGGINGFACE_TOKEN for private ones)
betterleaks hf --include=repos,discussions,prs $F -o .security/out/hf.json https://huggingface.co/<org>
# A bucket prefix the owner named, with their credentials from AWS_* env vars (it never reads the shared AWS credentials file)
betterleaks s3 $F -o .security/out/bucket.json s3://<bucket>/<prefix>/
```

Datasets and Spaces often hold a `.env`, notebooks with keys in cell output, or a `config.json` with provider tokens.
For R2, MinIO and other S3-compatible stores, pass the endpoint URL and `--region`.

## 6. Generated-output repos

Benchmark results, docs builds, CI artifact and site repos are ordinary git repos, but a job writes to them and nobody
reads the diff. A debug dump or an environment listing lands there as a commit. Julia's December 2026 advisory says its
reused CI sealing key had leaked in the output of the SciML benchmarks repository.

An org-wide scan needs the org owner's authorization. List candidates first, and have the owner confirm which to scan:

```bash
gh repo list "$ORG" --limit 1000 --json name --jq '.[].name | select(test("output|bench|docs|site|pages|artifact|results"; "i"))'
```

Names miss some. Also look in CI for jobs that push to another repo, and for `gh-pages` branches in source repos. Then,
for each confirmed repo, scan a mirror clone so every branch is covered:

```bash
: "${SCAN_DIR:?}"
: "${ORG:?}"
: "${REPO:?}"
mkdir -p .security/out
git clone --mirror "https://github.com/$ORG/$REPO.git" "$SCAN_DIR/$REPO.git"
betterleaks git "$SCAN_DIR/$REPO.git" --validate=false --analyze=false --redact --silent -o ".security/out/$REPO.json"
# or, where the team already uses gitleaks:
gitleaks git "$SCAN_DIR/$REPO.git" --redact --report-path ".security/out/$REPO.json"
```

Keep `$SCAN_DIR` outside any repo and delete it afterwards. Scanners miss custom unseal keys, so run the history search
in SKILL.md ("Unseal keys") on the mirror too. Record these as `git-history` or `repo-head`. When you find a key, fix the
job that printed it as well, or the next run commits the replacement.

## Cleaning up surfaces that aren't git

The key is exposed from the moment it was posted, so rotate first everywhere. Then:

| Surface | Clean up | Can it be fully purged? |
|---|---|---|
| Issue or PR comment | Edit the comment, then delete the old revision from its edit history (GitHub lets people with write access remove revisions), or delete the comment | Only from GitHub itself. Notification emails, API caches and anyone who already read it keep a copy |
| Actions run log | Delete the run's logs, or the run (`gh run delete <id>`) | Only from GitHub. A fork's runs and downloaded logs are separate |
| Actions artifact | Delete it through the artifacts API or the run page | Only from GitHub; anyone who downloaded it keeps it |
| Release asset | Replace the asset, or delete the release | Mirrors and package registries that copied it keep it |
| Gist | Delete it. A secret gist is unlisted, not private: anyone with the URL can read it | Forks of the gist keep it |
| Image layer | Rebuild without the file (BuildKit `--mount=type=secret`), push, and delete the old tag and digest from the registry | Any pull of the old digest keeps it |
| Transcript | Scrub or delete the session file | Backups and synced copies keep it |
| Hugging Face repo | Remove the file and rewrite the repo's history, or delete and recreate the repo | Downloads and duplicates keep it |
| Bucket object | Delete the object and its old versions if versioning is on | Access logs show whether it was read |

Every cleanup here deletes or edits something the owner controls. Each is the owner's call and prompts.

## Recording the surface

Add `ext.surface` to each finding. Who could read it, and whether it can be purged at all, depends on the surface, so
it feeds triage steps 3 (exposure window) and 7 (clean):

`repo-head`, `git-history`, `issue`, `pr`, `discussion`, `actions-log`, `artifact`, `release-asset`, `gist`,
`image-layer`, `transcript`, `hf`, `bucket`.

## Sources

- Betterleaks [scanning guide](https://github.com/betterleaks/betterleaks/blob/main/docs/scanning.md) (sources and
  flags)
- GitHub docs: managing a comment's edit history, deleting workflow run logs, and the Actions artifacts REST API
- [Julia CI secrets advisory](https://discourse.julialang.org/t/security-advisory-no-user-action-required-wide-scale-compromise-of-ci-secrets/143871)
  (2026-12-16), for generated-output repos. As supplied with issue #393, not re-read
- Anthropic, [the `.claude` directory](https://code.claude.com/docs/en/claude-directory): `paste-cache`, `file-history`,
  `cleanupPeriodDays` and plaintext storage. Checked 2026-12-22
- Noon, [secret scanning paths](https://help.noon.security/protect/device-protection/secret-scanning) and
  [store secrets safely](https://help.noon.security/protect/device-protection/guides-and-best-practices/store-secrets-safely)
  (read 2026-12-01), for the history files and the command-line advice. As supplied with issue #372, not re-read
- Proposed by @coreyhaines31 in issue #215
