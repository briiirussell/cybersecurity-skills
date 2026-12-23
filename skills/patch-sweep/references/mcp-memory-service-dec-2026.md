# mcp-memory-service — fleet sweep (December 2026)

Python row for Step 4. Advisory details are from issue #405, 2026-12-22:
[GHSA-5p27-64mv-pr73](https://github.com/doobidoo/mcp-memory-service/security/advisories/GHSA-5p27-64mv-pr73) and
[CVE-2026-157275](https://cve.now/CVE-2026-157275) (published 2026-12-22). KEV and EPSS: not checked.

| Package | Id | Vulnerable | Fixed |
|---|---|---|---|
| `mcp-memory-service` (PyPI, `doobidoo/mcp-memory-service`) | CVE-2026-157275 / GHSA-5p27-64mv-pr73 (critical, CVSS 3.1 9.1, CVSS 4.0 9.3) | >= 10.20.0, < 11.8.2 | **11.8.2** |

A client could register itself as public, receive a `client_secret` anyway, and use it for the `client_credentials` grant it never
registered for. The result is a token the owner never approved.

7.0.0 to 10.19.x is outside the affected range (`>= 10.20.0, < 11.8.2`): mark it `not affected (version)` for this CVE. The token
behavior dates back to 7.0.0, but the owner API-key gate it bypasses didn't exist before 10.20.0 (GHSA-5p27-64mv-pr73). Separately,
recommend upgrading those installs to 11.8.2 as general hardening. That upgrade doesn't hold this row open.

## Per install

It usually runs as a server someone set up for an AI client, not as a line in an app's lockfile. Look at compose files, Helm
values, systemd units, VPSes and developer machines as well as lockfiles. Read the version with `pip show mcp-memory-service`
in the running environment, or from the image tag.

Then read two settings in the **running** process's config. Record set or unset, never the key itself.

| `MCP_OAUTH_ENABLED` | `MCP_DCR_REGISTRATION_KEY` | Verdict on an affected version |
|---|---|---|
| `true` | unset (the default) | `affected`, goes first. Remote access for clients such as claude.ai is the documented reason to turn OAuth on, so assume it is reachable until shown otherwise |
| `true` | set | New registrations need the key. Clients registered before it was set may remain: review them, then bump |
| `false` or unset (the default) | any | `not affected (OAuth off)` for this CVE. Bump at normal cadence |
| can't be read | any | `unknown (OAuth settings needed)`, with an owner action |

Internet-reachable servers go first. A server on loopback with no tunnel or proxy in front is lower priority, still a bump.

## While the fix waits

Either one works. Restart the service, then read the setting back:

- Set `MCP_DCR_REGISTRATION_KEY` to a strong random value. Unauthenticated registration then returns 401. This doesn't stop clients
  that registered earlier.
- Set `MCP_OAUTH_ENABLED=false` and use API-key authentication. Remote clients that sign in through OAuth stop working, so tell the owner.

The row is `Mitigated (platform/config)`, not `Fixed`.

## Closing the row

- The running version is 11.8.2 or later in every affected environment, and the process was restarted.
- `MCP_DCR_REGISTRATION_KEY` is set wherever OAuth stays on, or the owner recorded why registration is open.
- If the server was in the first row of the table and reachable, the owner reviewed the registered clients: remove unknown ones and any
  public client (`token_endpoint_auth_method` of `none`) that holds a secret. A stored hash of `sha256$e3b0c442...` is the hash of an
  empty string, not a real secret.
- Same servers: check access logs for `/oauth/register` followed by a `client_credentials` request to the token endpoint. No hits
  doesn't prove it wasn't used. Suspected use goes to `incident-triage`, with stored memories treated as read and possibly altered.

In-house OAuth servers can have the same bug with no CVE. The code check is `owasp-audit` A07 "OAuth client registration and
grants"; the identity review is `iam-audit`'s `references/oauth-client-registration.md`.
