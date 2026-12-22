# tedious, node-wkhtmltopdf, Fastify — fleet sweep (December 2026)

Node library rows for Step 4. Fastify checked 2026-12-21 against
[GHSA-xf8g-mcp2-r5vm](https://github.com/fastify/fastify/security/advisories/GHSA-xf8g-mcp2-r5vm) (published 2026-12-11).
tedious and node-wkhtmltopdf details are from issue #388, checked there on 2026-12-11. That issue found none of the three on
CISA KEV and no reported exploitation; KEV and EPSS were not checked on 2026-12-21.

| Package | Id | Vulnerable | Fixed |
|---|---|---|---|
| `tedious` | CVE-2026-150443 (NVD 9.8) | >= 1.3.0, < 20.4.2 | **20.4.2** |
| `node-wkhtmltopdf` | CVE-2026-18407 (CVSS 4.0 9.3) | 0.3.0 to 0.4.0 | **None.** Remove, or allowlist option names and avoid the shell path |
| `fastify` | CVE-2026-133326 / GHSA-xf8g-mcp2-r5vm (high, 7.5) | >= 5.0.0, < 5.12.9 | **5.12.9** |
| `fastify` 4.x | same | affected | **None** (end of life): major upgrade |

The Fastify advisory also lists the 6.0.0 pre-releases as affected.

## Per app

Read the production lockfile, then `npm ls --all | grep -E 'tedious|wkhtmltopdf|fastify'` (or `pnpm why` / `yarn why`).

- **tedious** is the SQL Server driver under `mssql`, so it can be there without being a direct dependency. Read the
  resolved `tedious` version, not the `mssql` one. If a parent's range excludes 20.4.2, upgrade the parent or use a tested
  override. Whether 19.x or older gets a backport is not confirmed by the vendor; don't wait for one.

| Package | Goes first | Lower priority |
|---|---|---|
| `tedious` | Bulk-load column names come from input (CSV headers, JSON keys): `addColumn(` | Column names are constants, or are escaped or validated before the call: still bump, normal cadence |
| `node-wkhtmltopdf` | Request JSON is forwarded into the options object, on macOS or Linux | Options are built in code: no route to this bug, but plan the removal; no patch is available |
| `fastify` | Async auth hook, a later async hook doing I/O while it holds the reply, and a handler with side effects | One of those is missing: still bump, normal cadence |

The greps are in `owasp-audit`'s `references/checklist-details.md` (A05 "Names, not values", A01 "Hook-only authorization").

## While the fix waits

- **tedious:** map each accepted column to a constant name and reject the rest.
- **node-wkhtmltopdf:** build the options object in code from an allowlist; never spread request JSON into it. Allowlisting
  leaves the vulnerable package in place, so the row is `Mitigated (platform/config)`, not `Fixed`.
- **fastify:** the advisory's workaround is to avoid async `onSend` / `preSerialization` hooks and other I/O that hold the
  response on routes guarded by an async auth hook, or to re-check the decision inside the handler.

## Closing the row

- No resolved copy below the floor, in production, with the process restarted.
- `node-wkhtmltopdf` closes as `Fixed` only when the package is gone from the lockfile.
- **Fastify leaves little to see.** The attacker gets no response, so look for side effects with no matching authorized
  request, not for error responses. Suspected use goes to `incident-triage`.
