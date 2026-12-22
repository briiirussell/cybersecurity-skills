# MCP Reference Servers (MS1, MS2)

Companion to `agent-supply-chain-audit` Step 4. The MCP project's reference servers
(`modelcontextprotocol/servers`) have shipped security releases about once a week: v2.4.0 on 2026-11-11, v2.5.0 on
2026-11-18, v2.6.0 on 2026-11-27. The thresholds below are from v2.6.0. **Before you rate a finding, open the
[latest release](https://github.com/modelcontextprotocol/servers/releases/latest) and use its "Affected / Fixed in"
table if it's newer than this file.** No CVE ids, and none reported exploited in the wild at source, as of
2026-11-27.

## MS1 thresholds (as of v2.6.0)

| Package | Rate it | When |
|---|---|---|
| `mcp-server-git` (PyPI) | **high** | below 2026.11.27 |
| `@modelcontextprotocol/server-filesystem` (npm) | **medium** | any date version (2025.1.14 through 2026.8.31) or semver below 2.4.0; on Windows, below 2.4.1 |
| `@modelcontextprotocol/server-memory` (npm) | **low** | 1.0.0 through 2.2.1 |
| `mcp-server-fetch` (PyPI) | **low** | below 2026.11.27 |
| any of these via unpinned `npx -y` / `uvx` | **needs_validation** | see the semver trap below |

### `mcp-server-git`: the repository is the payload

The pattern repeats across all three releases: a repository the agent was only asked to read names programs in its
own Git config, and the server runs them with its own privileges.

- v2.4.0 (2026.11.11): `core.fsmonitor`, `diff.external`, hooks, filter and merge drivers, signing, run from the
  read-only `git_status` ([GHSA-6hqx-gqrx-c5r2](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6hqx-gqrx-c5r2),
  CVSS 3.1 7.8). Also a `--repository` confinement bypass via alternates, linked worktrees and symlinks
  ([GHSA-q74p-4wrc-q7w6](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-q74p-4wrc-q7w6)).
- v2.5.0 (2026.11.18): automatic maintenance after `git_merge` ran the repo's `gc.recentObjectsHook`
  ([GHSA-h2g3-rwxm-xfm3](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-h2g3-rwxm-xfm3));
  a promisor remote's fetch program started on a lazy fetch
  ([GHSA-87qg-cmw8-jc5m](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-87qg-cmw8-jc5m));
  a filter or merge driver with an empty name was missed
  ([GHSA-pm7p-vphh-2cg7](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-pm7p-vphh-2cg7));
  a submodule's own diff and textconv drivers ran
  ([GHSA-8wv7-r664-7594](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-8wv7-r664-7594)).
- v2.6.0 (2026.11.27): Git LFS read program keys from the repo's `.git/config` (`lfs.extension.*`,
  `lfs.customtransfer.*`, `lfs.standalonetransferagent`) and ran them from `git_status` and other tools
  ([GHSA-6663-fm5v-gqm5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5)).
  This one matters more than it looks: the official Docker image installs Git LFS system-wide.

Two v2.6.0 fixes leak data instead of running code. Name them in the finding when the server sees credentials or
secrets:

- `git_remote` could return a credential from the user's `url.<base>.insteadOf` through a crafted remote name or
  URL ([GHSA-wvv2-676g-r57j](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wvv2-676g-r57j)).
- `repo_path` was expanded like a shell string, and the error message for a missing path showed the result, so a
  tool call could read the server's environment variables
  ([GHSA-f33v-89w7-f9vc](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f33v-89w7-f9vc)).

### The other servers

- `server-filesystem`: symlink swaps after validation let reads leave the allowed directories, and a swapped
  `move_file` source brings an outside file in (fixed 2.3.0:
  [GHSA-p9cv-8g75-4xcg](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-p9cv-8g75-4xcg),
  [GHSA-7m4x-rv66-mxhh](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-7m4x-rv66-mxhh)).
  2.4.0 adds a listing swap, where a directory replaced by a symlink between check and listing returned outside
  names ([GHSA-rq2p-q7c4-6g27](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-rq2p-q7c4-6g27)).
  2.4.1 narrows that on Windows; per the release notes Windows is still only narrowed, not closed.
- `server-memory`: on save, a symlink swapped in for the temporary file could change the mode of a file outside the
  memory path ([GHSA-48j5-hj63-c82c](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-48j5-hj63-c82c)).
  Fixed in 2.2.2.
- `mcp-server-fetch`: `fec0::/10` treated as public and a robots.txt `//private` form
  ([GHSA-3rxj-6jhw-qfv7](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3rxj-6jhw-qfv7),
  [GHSA-f9hh-cmx9-2f23](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f9hh-cmx9-2f23),
  fixed 2026.11.11), then robots.txt rules missed backslash and `;` path-parameter spellings
  ([GHSA-g7v6-hfx3-8rv6](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-g7v6-hfx3-8rv6),
  fixed 2026.11.27).

### The semver trap

The TypeScript servers moved from date versions (2025.x / 2026.x) to semver. Package managers rank the fixed semver
releases below every date version, so they won't offer the fix, and an unpinned `npx -y` launch of `server-filesystem`
can still resolve to a vulnerable date version. Pin explicitly: `server-filesystem@2.4.1`, `server-memory@2.2.2`.
Say so in the finding.

## MS2: agent tools that wrap `git`

Any agent tool (MCP server, skill or script) that shells out to `git` on a repository it did not set up has to
neutralize repo-defined config the way the reference server now does. Check for all of these:

- `GIT_CONFIG_COUNT` overrides for `core.fsmonitor`, `core.hooksPath`, signing and pager; `--no-ext-diff
  --no-textconv`; refuse Git older than 2.31 (v2.4.0).
- `maintenance.auto=false` and `gc.auto=0`; `GIT_NO_LAZY_FETCH=1`; `diff.submodule=short` (v2.5.0).
- The LFS program keys emptied at repository scope, and `GIT_LFS_SKIP_SMUDGE=1` (v2.6.0).
- A merge tool checks incoming paths against ignored files first. Git only honors `--no-overwrite-ignore` on a
  fast-forward, so merging diverged branches can silently replace an ignored `.env`
  ([GHSA-qf89-h82f-h5r5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-qf89-h82f-h5r5)).

Running `git status` on a freshly cloned untrusted repo is not a read.

## Sources

- Releases: [v2.6.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.6.0) (2026-11-27),
  [v2.5.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.5.0) (2026-11-18),
  [v2.4.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.4.0) (2026-11-11). v2.5.0 and v2.6.0
  tables checked against the release notes on 2026-11-29.
- [Security advisories](https://github.com/modelcontextprotocol/servers/security/advisories)
- Proposed by @coreyhaines31 in #269 and #339
