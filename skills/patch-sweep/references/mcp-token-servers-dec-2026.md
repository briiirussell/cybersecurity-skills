# CircleCI MCP server and mcp-atlassian — fleet sweep (December 2026)

npm and PyPI rows for Step 4. Advisory details are from issue #387. KEV and EPSS: not checked.

| Package | Id | Vulnerable | Fixed |
|---|---|---|---|
| `@circleci/mcp-server-circleci` (npm) | CVE-2026-95856 / [GHSA-m9x7-h9px-p447](https://github.com/advisories/GHSA-m9x7-h9px-p447) (critical, CVSS 4.0 9.5, 2026-07-22) | < 0.16.1 | 0.16.1 |
| `@circleci/mcp-server-circleci` (npm) | CVE-2026-95855 / [GHSA-jwj7-74jh-p5c4](https://github.com/advisories/GHSA-jwj7-74jh-p5c4) (Critical (CVSS 4.0 9.0; repo advisory badge High), 2026-07-22) | < 0.17.0 | 0.17.0 |
| `@circleci/mcp-server-circleci` (npm) | CVE-2026-95858 / [GHSA-xv5j-cwgj-22r4](https://github.com/advisories/GHSA-xv5j-cwgj-22r4) (critical, CVSS 4.0 9.0, 2026-08-10) | >= 0.16.1, <= 0.19.1 | **0.19.2** |
| `mcp-atlassian` (PyPI) | CVE-2026-152979 / [GHSA-5j8j-256g-vvp5](https://github.com/advisories/GHSA-5j8j-256g-vvp5) (critical, 2026-08-19) | <= 0.23.0 | **0.23.1** |

NVD published the three CircleCI CVEs on 2026-12-09, months after the advisories, so an install patched in July to 0.16.1 or 0.17.0
is not done. **Sweep to 0.19.2.**

- **CVE-2026-95856:** a file name passed to `run_evaluation_tests` reached shell commands in a generated CircleCI config unquoted. In
  shared-token remote mode, no login was needed to send it.
- **CVE-2026-95855:** the local HTTP transport didn't check `Host` or `Origin`, so a web page could use DNS rebinding to run
  pipelines, rerun workflows or roll back with the server's CircleCI token.
- **CVE-2026-95858:** the 0.17.0 check only stops browsers. With `REQUIRE_REQUEST_TOKEN=false` and the default `0.0.0.0` bind, a
  caller on the same network could run pipelines with the server's org token. 0.19.2 refuses to start that way by default, but
  `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` overrides the refusal.
- **CVE-2026-152979:** with `--transport sse`, the auth check matched only `/mcp`, so `/sse` and `/messages/` skipped it.
  With `ALLOW_GLOBAL_CRED_FALLBACK=true`, anyone who could reach the server had every Jira and Confluence tool under the operator's login.

## Per install

These run as servers for an AI client, so they are often missing from app lockfiles. Look at MCP client configs on developer machines,
compose files, Helm values, systemd units and VPSes too. Read the version from the running environment: `npm ls @circleci/mcp-server-circleci`
(add `-g` for a global install), `pip show mcp-atlassian`, `uv tool list`, or the package metadata inside the container. An unpinned
`npx` or `uvx` line, or a `latest` tag, doesn't tell you the version.

Then establish the transport, the bind address and the token settings of the **running** process. Don't print its full arguments
or environment, which can hold tokens. This prints only the settings, from the config files you name:

```bash
grep -HnoE '"?(REQUIRE_REQUEST_TOKEN|MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS|ALLOW_GLOBAL_CRED_FALLBACK)"?[[:space:]]*[:=][[:space:]]*"?[A-Za-z0-9]+' <config files>
```

No hit doesn't prove a setting is off, since it can come from the shell. The other per-machine commands are in
`agent-supply-chain-audit` MC4.

**`@circleci/mcp-server-circleci`**

| Version | Mode | Verdict |
|---|---|---|
| < 0.16.1 | any | `affected` (CVE-2026-95856). Goes first if it is remote with a shared token |
| 0.16.1 to 0.19.1 | HTTP, `REQUIRE_REQUEST_TOKEN=false`, non-loopback bind | `affected` (CVE-2026-95858), goes first |
| 0.16.1 to < 0.17.0 | HTTP, any other setup | `affected` (CVE-2026-95855): loopback doesn't protect it from a web page |
| 0.17.0 to 0.19.1 | HTTP, per-request token required, or loopback only | `not affected (mode not in use)`. Bump at normal cadence |
| 0.16.1 to 0.19.1 | stdio | `not affected (no HTTP listener)`. Bump at normal cadence |
| 0.16.1 to 0.19.1 | can't be read | `unknown (transport and token mode needed)`, with an owner action |
| >= 0.19.2 | `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` on a non-loopback bind | `affected`, **high**: still vulnerable (CVE-2026-95858), goes first. The owner removes the override |
| >= 0.19.2 | override or bind can't be read | `unknown (network override and bind needed)`, with an owner action |
| >= 0.19.2 | override not set, loopback only, or stdio | `Fixed`, once the checks under Closing the row pass |

**`mcp-atlassian` 0.23.0 or earlier**

| Transport | `ALLOW_GLOBAL_CRED_FALLBACK` | Verdict |
|---|---|---|
| `sse` | `true` | `affected`, goes first |
| `sse` | `false` or unset | `affected`: auth is still skipped and users' own `Authorization` headers are dropped, but there is no fallback to the operator's login. Bump the same week |
| streamable HTTP or stdio | any | `not affected (SSE not in use)` for this CVE. Bump at normal cadence |
| can't be read | any | `unknown (transport needed)`, with an owner action |

With the fallback on, streamable HTTP isn't this CVE, but a caller with no token may still get the operator's login by design. Give it its
own owner action; the bump doesn't settle it.

Internet-reachable installs go first, then shared networks.

## While the fix waits

These follow from the root causes in issue #387; they aren't quoted from the vendors. Restart, then check each one.

- **Take it off the network.** Switch to stdio, or bind to loopback with no tunnel or proxy in front. In a container, publish the port as
  `127.0.0.1:<port>:<port>`. Verify from another host that the port refuses connections. For the CircleCI server below 0.17.0, loopback still
  leaves the DNS rebinding route open, so use stdio or stop it.
- **CircleCI:** require a token per request (don't set `REQUIRE_REQUEST_TOKEN=false`). This covers CVE-2026-95858 only.
- **CVE-2026-95856 (CircleCI below 0.16.1):** upgrade to 0.16.1 or later, or disable `run_evaluation_tests`. Nothing else here fixes
  it: on stdio or with auth on, an authenticated caller or a prompt-injected agent can still pass a crafted file name to the tool.
- **mcp-atlassian:** set `ALLOW_GLOBAL_CRED_FALLBACK=false`, or move clients to streamable HTTP with per-user tokens.
- **A Host/Origin allowlist alone isn't enough.** It stops browsers, not other callers.

Give the verdict per CVE, not per install:

- **CVE-2026-95856 stays open** (`affected`) until the running version is 0.16.1 or later, or `run_evaluation_tests` is disabled and
  confirmed missing from the server's tool list after a restart. A transport, bind or auth change never makes it
  `Mitigated (platform/config)`, even when it mitigates the install's other CVEs.
- **The other three** are `Mitigated (platform/config)`, not `Fixed`, once a step above that covers that CVE is read back.

## Closing the row

- The running version is 0.19.2 or later (CircleCI) or 0.23.1 or later (mcp-atlassian) in every affected environment, any pin was moved, and
  the process was restarted.
- A request with no credentials is rejected on the transport clients actually use. For SSE:
  `curl -q -sS -o /dev/null -w "%{http_code} %{content_type}\n" -m 3 http://127.0.0.1:<port>/sse` must not print
  `200 text/event-stream`. A 401 on `/mcp` doesn't count.
- For CircleCI, `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` isn't set on a non-loopback bind. If it is, 0.19.2 or later is still
  `affected`, **high**.
- By default, 0.19.2 won't start with a shared token on a non-loopback bind. If the server fails to start after the bump, fix the
  token mode or the bind. Don't pin back to an older version, and don't set the override to get past it.
- If the install was in a "goes first" row and reachable, the owner rotates the CircleCI token or the Atlassian credentials, then
  reviews pipeline runs, reruns and rollbacks, or Jira and Confluence activity, for that account. For CircleCI, treat the secrets those
  pipelines can read as exposed if an unexplained run turns up. A clean log doesn't prove it wasn't used. Suspected use goes to `incident-triage`.
