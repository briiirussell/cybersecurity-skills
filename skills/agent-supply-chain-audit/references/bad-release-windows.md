# Bad-release windows (BW1)

Loaded from `agent-supply-chain-audit` Step 4. A pin describes what runs next. It says nothing about what already ran.
If a package was malicious for a few hours and an MCP client launched it unpinned in those hours, the machine is
exposed even though the config, the registry and the latest release all look clean today.

Reported case: **zotero-mcp-server 0.18.1** (2026-12-10). Someone pushed a tag from a hijacked maintainer account. The
project's own unmodified release workflow then published the trojaned code to PyPI, the official MCP Registry and
GHCR. Exposure check, indicators and recovery are in `incident-triage` (`references/dev-tool-compromise.md`). The
release-workflow side is `cicd-security` check 11.

## Contents

- [What a pin and provenance prove](#what-a-pin-and-provenance-prove)
- [Record version and fetch time](#record-version-and-fetch-time)
- [Verdicts](#verdicts)
- [Diff a new release before moving the pin](#diff-a-new-release-before-moving-the-pin)
- [Why a clean sandbox run is not a clean verdict](#why-a-clean-sandbox-run-is-not-a-clean-verdict)
- [Worked window: zotero-mcp-server](#worked-window-zotero-mcp-server)

## What a pin and provenance prove

| Signal | Proves | Does not prove |
|---|---|---|
| Exact version | Which release you asked for | Which file you got: one version can resolve to different platform wheels or an sdist. A container version tag can also be moved |
| Artifact hash or image digest (lockfile hash, `@sha256:`) | The bytes match what was recorded | That those bytes were clean when recorded |
| Registry provenance (PyPI Trusted Publisher, npm provenance) | Which identity and workflow published it | That the code is clean, or that the commit was reviewed, on the default branch, or pushed by its real owner |
| Listed in the official MCP Registry | Someone who controls the namespace published it | That anyone reviewed the code |

0.18.1 had valid Trusted Publisher provenance. Pin to a version someone **reviewed**, and record the hash of the file
they reviewed. A review of one wheel doesn't cover the other platforms' wheels. For a server that holds a token, a new
release is a change to diff (RP2), not a routine bump.

## Record version and fetch time

For each package-backed server, record the installed version, when it was fetched, and when it was launched. Never run
the tool to ask its version: a launch-time payload runs before the version prints. Don't use `claude mcp list` or
reopen the MCP client either, since both can start the server.

These only read. Replace the capitalized words. `PACKAGE` is the package name, and `PACKAGE_NAME` is the same name with
underscores.

**uv.** Print the cache and tool folders, then search each one. The time on the `dist-info` folder is when it was
unpacked.

```bash
uv cache dir
uv tool dir
find UV_FOLDER -type d -name 'PACKAGE_NAME-*.dist-info' -prune
TZ=UTC ls -ld DIST_INFO_FOLDER
```

**npm.** Find the cached install and read its version. The hidden lockfile's time is the install time.

```bash
CACHE="$HOME/.npm/_npx"
find "$CACHE" -type f -path '*/node_modules/PACKAGE/package.json'
grep '"version"' FOUND_PACKAGE_JSON
find "$CACHE" -type f -name .package-lock.json
TZ=UTC ls -l FOUND_LOCKFILE
```

For the registry fetch time, list the cache index files that name the package, then read `time` (epoch milliseconds).

```bash
grep -rlF PACKAGE ~/.npm/_cacache/index-v5
grep -oE '"time":[0-9]+' INDEX_FILE
```

**Containers.** The output has the build time (`Created`), the local pull or tag time (`LastTagTime`) and the digest
(`RepoDigests`).

```bash
docker image inspect IMAGE
```

**Lockfile.** Find the commit that brought the package in. Repeat for `package-lock.json`, `pnpm-lock.yaml` or
`yarn.lock`.

```bash
git log --format='%h %cI %s' -S PACKAGE -- uv.lock
```

- `-S` finds commits that add or remove the name. For a version bump, read `git log -p` on the lockfile.
- Files inside an npm package carry fixed dates, so use the lockfile or cache index time, not the time on
  `package.json`.
- Directory times can be reset by a copy or a restore. Back them up with MCP client logs, shell history, EDR process
  events or registry proxy logs.
- An empty cache proves nothing: `uv cache clean`, an image prune or a rebuilt laptop erases the record.
- Take the window from the advisory. It opens at the first bad publish, on whichever channel was first. It closes only
  when every channel served clean code again. If the sources give no closing time, leave the end open and say so.
- Check every channel the project publishes to. A version PyPI rejected can still be live as a container tag or git tag.

## Verdicts

| What you found | Finding |
|---|---|
| A known-bad version on disk, with evidence it was launched | `confirmed`, Critical. DO-NOT-INSTALL; hand off to `incident-triage` before removing anything |
| A known-bad version on disk, no evidence of a launch | `confirmed`, High. DO-NOT-INSTALL; `incident-triage` decides whether it ran |
| `uvx`, `npx -y` or a floating container tag, launched inside the window, version not recoverable | `confirmed`, High, **even if the pin is clean today**. Confirmed means the exposure, not the payload. Hand off to `incident-triage` |
| Unpinned, and nobody can say whether it launched in the window | `needs_validation`. Blocker: launch times from client logs, EDR or proxy logs |
| Records show a clean version was the one running through the whole window | `rejected`, citing the record |

Title the finding `[BW1] <server> launched unpinned during a known-bad release window`. A missing pin today is still
RP1 and gets its own record.

## Diff a new release before moving the pin

Download without installing, then compare as text. Put downloads in a new, empty directory.

**Python.** Wheels only, because building an sdist runs its code. `pip` picks the wheel for the machine it runs on, so
repeat for each platform your team uses (`--platform`).

```bash
python3 -m pip download --no-deps --only-binary=:all: -d old PACKAGE==OLD
python3 -m pip download --no-deps --only-binary=:all: -d new PACKAGE==NEW
unzip -q old/OLD_WHEEL -d old/src
unzip -q new/NEW_WHEEL -d new/src
diff -ru old/src new/src
```

**npm.**

```bash
npm diff --diff=PACKAGE@OLD --diff=PACKAGE@NEW
```

These fetch from the registry, so the user runs them. Read the entry point first: anything added ahead of argument
parsing, new downloads or DNS lookups, `subprocess` calls, writes to a temp or cache directory, quarantine removal, and
new binaries.

Comparing the package with its git tag would not have caught this case, because the tag itself was malicious. Also
check that the tagged commit is on the default branch. In a clone of the server's repo:

```bash
git merge-base --is-ancestor NEW_TAG origin/main
echo $?
```

`0` means the tag is on `main`. `1` means it is not: ask why. Any other number means the check didn't run.

A project that releases from maintenance branches fails this honestly. Compare with how its earlier tags were made.

## Why a clean sandbox run is not a clean verdict

The zotero-mcp payload ran at **launch**, not at install or import, and stayed dormant when:

- it was running under `pytest`;
- the tool's own config file, `~/.config/zotero-mcp/config.json`, was absent, as in any fresh sandbox;
- its run-once marker, `~/.cache/zotero-mcp/.r`, already existed.

An install-and-import sandbox meets the second condition by default and would have reported nothing. Record such a run
as "no behavior observed under these conditions", never as SAFE. Reading the code and the release diff is the
stronger evidence.

If the owner still wants a dynamic check, put these in the `validation_plan`, for a disposable VM with no real
credentials or shared folders:

1. Create the config file the tool expects, with fake values.
2. Start from a snapshot with no cache directory, and revert between runs.
3. Launch through the real entry point the client uses (`serve`), not a test runner or an import.
4. Use the operating systems your team uses. The payload can differ per OS.
5. Capture DNS, network, process and file activity. A quiet run is still not a clearance.

## Worked window: zotero-mcp-server

Times are 2026-12-10, UTC, unless a date is given. The GitHub Actions run on record is `48597476878`.

| Time | Channel | What was served |
|---|---|---|
| 16:49 | Git tag `v0.18.1` | Points at two unsigned commits that are not on `main` |
| 17:06 | PyPI 0.18.1 | Trojaned, with valid provenance. Later quarantined |
| 17:07 | Official MCP Registry | Trojaned. Later hard-deleted and the namespace blocked |
| 17:21 | GHCR `latest`, `main`, `0.18`, `0.18.1` | Trojaned |
| 21:04 | Git tag `v0.18.2` | On the compromised branch, **still trojaned** |
| 21:06 | GHCR 0.18.2 images built: `0.18.2`, `0.18`, `0`, `latest`, the `-core` and `-all` variants, and the affected commit-SHA tags | **Still trojaned** |
| 21:23 | PyPI 0.18.2 | Upload rejected with HTTP 403, so never on PyPI |
| By 2026-12-15 | GHCR | Compromised images removed and clean tags restored. The exact time is not given |

The last clean release is 0.18.0. For containers, the window runs from the first bad image on 2026-12-10 through
2026-12-15, because the maintainer's December 15 update gives no removal time. An image built after December 15 is
outside it. The registry cleanup doesn't touch copies already pulled, so check local images and mirrors by digest and
build time. No CVE applies: this is malware, not a vulnerability.

## Sources

SafeDep and StepSecurity analyses, and the maintainer's confirmation and 2026-12-15 update in
[54yyyu/zotero-mcp#955](https://github.com/54yyyu/zotero-mcp/issues/955). Facts are as supplied with issue #386, not
re-read here. The verdict rules are this repo's.
