# MCP servers that listen (MC4)

Loaded from `agent-supply-chain-audit` Step 4. Read-only. A stdio server has no port, so only the tool-argument and
version checks apply to it. A server on HTTP or SSE that holds a token (CircleCI, Jira, GitHub, a cloud account) lends
that token to whoever can reach the port, unless it checks each caller.

Look only at servers the user owns that are **already running**. Never start one to test it, and never call a tool.

## 1. Listen address

```bash
lsof -nP -iTCP -sTCP:LISTEN     # macOS, and Linux where lsof is installed
ss -ltnp                        # Linux
ps -o pid=,comm= -p <pid>       # process name only
```

Without root, both listings can hide processes that belong to other users. Never print a process's full arguments or
environment: they can hold tokens. The name only says `node` or `python`, so identify the server by matching its port and
transport to an entry in the MCP configs from Step 1, a compose file or a service unit. The grep in section 3 prints only
the listed settings and the transport, host and port flags. A listener with no matching entry goes in the inventory as `unknown`.

- **Loopback:** `127.0.0.1:<port>` or `[::1]:<port>`. This is what a token-holding server should use.
- **Wildcard:** `*:<port>`, `0.0.0.0:<port>` or `[::]:<port>`. Every network the machine joins can reach it, subject to
  its firewall. A specific LAN or VPN address counts as non-loopback too.
- **Containers:** the process inside normally binds to `0.0.0.0`, so judge the published port. `-p 8000:8000` publishes on every
  interface; `-p 127.0.0.1:8000:8000` doesn't. `docker ps --format '{{.Names}} {{.Ports}}'` shows which.
- **Loopback with a tunnel or reverse proxy in front** is not loopback-only. Rate it by what the tunnel exposes.

## 2. Host and Origin checks

A local HTTP transport needs an allowlist for both `Host` and `Origin`. Without one, a web page can use DNS rebinding to
reach a loopback server through the user's own browser (CVE-2026-95855).

**This is browser protection, not authentication.** A caller that isn't a browser sets any `Host` and `Origin` it likes, or
sends no `Origin`, which many servers allow. CircleCI's 0.17.0 added this check, and CVE-2026-95858 was still open behind
it until 0.19.2. Never record "validates Origin" as the control for a non-loopback bind.

## 3. Shared tokens and global fallback

Some modes let the server use its own token for a caller that presented none. That makes it an unauthenticated proxy for the
operator's account. Known settings:

- `REQUIRE_REQUEST_TOKEN=false` (`@circleci/mcp-server-circleci`): shared-token mode
- `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` (`@circleci/mcp-server-circleci` 0.19.2 and later): turns off the startup
  refusal, so shared-token mode runs on a non-loopback bind again (GHSA-xv5j-cwgj-22r4)
- `ALLOW_GLOBAL_CRED_FALLBACK=true` (`mcp-atlassian`): requests without a user token use the operator's

```bash
# -o prints only the listed settings and flags, so a token on the same line stays out of the output
grep -HnoE \
  -e '"?(REQUIRE_REQUEST_TOKEN|MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS|ALLOW_GLOBAL_CRED_FALLBACK)"?[[:space:]]*[:=][[:space:]]*"?[A-Za-z0-9]+' \
  -e '--(transport|host|port)("[[:space:]]*,[[:space:]]*"|[= ])[A-Za-z0-9.:_-]+' \
  .mcp.json .cursor/mcp.json .vscode/mcp.json "$HOME/.claude.json" "$HOME/.cursor/mcp.json" 2>/dev/null
```

Add the other configs from Step 1, plus compose files and service units. No hit doesn't mean the mode is off: the
setting can come from the shell, defaults differ by server and version, and a JSON `args` list split over several lines
hides a flag's value. Ask the owner rather than dumping the process environment. For any other server, look in its docs for
the same idea. Prefer per-user tokens. If a shared token has to stay, the bind must be loopback only.

## 4. Auth on the transport in use

A server can offer stdio, SSE and streamable HTTP, and check credentials on only one of them. In `mcp-atlassian` up to 0.23.0 the
auth middleware matched `/mcp` only, so `/sse` and `/messages/` skipped it and real clients' `Authorization` headers were dropped
(CVE-2026-152979). A 401 on `/mcp` proves nothing about `/sse`.

Read the transport from the launch arguments (`--transport sse`) or the client's `url`, then test that path with no credentials:

```bash
curl -q -sS -o /dev/null -w "%{http_code} %{content_type}\n" -m 3 http://127.0.0.1:<port>/sse
```

`-q` must come first. It skips the user's `.curlrc`, which could add credentials. Only the status and content type are
printed, because response headers and the stream body can carry session IDs.

| Result | Reading |
|---|---|
| 401 or 403 | This path rejects anonymous callers. A 403 can come from the Host/Origin check alone, so confirm the cause |
| `200 text/event-stream`, then curl times out after 3 seconds | An anonymous session opened. The timeout is normal for a stream |
| 400, 404, 405, 406, or `000` (no HTTP response, such as connection refused) | Decides nothing: wrong path, method, headers or port |

SSE clients send their messages to a second path (`/messages/`), so confirm in the server's source or docs that it is covered too.
For streamable HTTP, a plain GET is often refused before auth runs, so do the same there. Where the answer
stays unclear, use `needs_validation`.

## 5. Tool arguments

File names, paths and prompts passed to a tool come from the model, and the model reads untrusted text. They must never land
unquoted in a shell command or in generated CI YAML. In CVE-2026-95856, `run_evaluation_tests` put `promptFiles[].fileName`
unquoted into shell commands inside a generated CircleCI config.

With source available, find where the handlers build commands (`child_process`, `subprocess`, `shell=True`) or template
YAML, and trace each parameter to it. Accept:

- an argument array with no shell, and a guard against values that start with `-`
- for generated CI config: a strict allowlist on the value (such as `^[A-Za-z0-9._-]+$`), a YAML serializer rather than string
  building, and the value handed to the script as a quoted environment variable

Adding quotes around a templated value isn't enough, because the value can contain a quote.

## 6. Version

Record the installed version of every MCP server that has a vendor advisory. Read it from the running environment or image, not
from an unpinned config line.

| Server | Floor | Why |
|---|---|---|
| `@circleci/mcp-server-circleci` (npm) | **0.19.2** | 0.16.1 fixed CVE-2026-95856 and 0.17.0 fixed CVE-2026-95855, but shared-token mode stayed open (CVE-2026-95858, 0.16.1 to 0.19.1). By default, 0.19.2 refuses to start in shared-token mode on a non-loopback bind; `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` overrides that |
| `mcp-atlassian` (PyPI) | **0.23.1** when run with `--transport sse` | CVE-2026-152979, 0.23.0 and earlier |

The version doesn't replace checks 1 to 4: a fixed server can still be configured to lend its token. Fleet response is `patch-sweep`.

## Verdicts

For a server that holds a token:

| What you found | Verdict |
|---|---|
| Non-loopback bind or a tunnel, and no credential required per request (shared token, global fallback, or an anonymous session that can use the token) | `confirmed`, **high** |
| Non-loopback bind, and Host/Origin validation is the only control | `confirmed`, **high** |
| `@circleci/mcp-server-circleci` 0.16.1 to 0.19.1 in shared-token mode on a non-loopback bind, or `mcp-atlassian` 0.23.0 or earlier on SSE with the global fallback on and a non-loopback bind | `confirmed`, **high**. Cite the CVE |
| `@circleci/mcp-server-circleci` 0.19.2 or later with `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` on a non-loopback bind | `confirmed`, **high**. Still vulnerable: the version doesn't clear it. Cite CVE-2026-95858 |
| A tool argument reaches a shell or CI YAML unquoted | `confirmed`, **high** |
| Loopback only, no per-request credential, and no Host/Origin check | `confirmed`, **medium**: a web page or any local process can use the token |
| Loopback only, shared token, Host/Origin checked | Hardening note: any local process can still use it |
| Non-loopback bind, and auth on the transport in use not established | `needs_validation` |
| Below a floor above, with the affected mode not in use | `needs_validation` until the mode is confirmed off, then a hardening note to upgrade |

Fix, in order: use stdio if one client on one machine is all that's needed; otherwise bind to loopback, require a token per
request, add the Host/Origin allowlist, and give the server's token the narrowest scope that works. If an open server was
reachable, the owner rotates its token (`secrets-audit`) and reviews what it did. Signs of use go to `incident-triage`.

## Sources

- CircleCI MCP server: [GHSA-jwj7-74jh-p5c4](https://github.com/advisories/GHSA-jwj7-74jh-p5c4) (CVE-2026-95855, 2026-07-22),
  [GHSA-m9x7-h9px-p447](https://github.com/advisories/GHSA-m9x7-h9px-p447) (CVE-2026-95856, 2026-07-22),
  [GHSA-xv5j-cwgj-22r4](https://github.com/advisories/GHSA-xv5j-cwgj-22r4) (CVE-2026-95858, 2026-08-10). NVD published all three on 2026-12-09.
- mcp-atlassian: [GHSA-5j8j-256g-vvp5](https://github.com/advisories/GHSA-5j8j-256g-vvp5) (CVE-2026-152979, 2026-08-19)
- Advisory details are as supplied with issue #387. The verdict rules are this repo's.
