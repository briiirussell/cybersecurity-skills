# Multi-mode authentication and SSO-only deployments

For any app that supports more than one way to sign in: a static or Basic login, SSO, OIDC, JWT, or a trusted proxy. The risky
moment is the end of an SSO migration. The team removes the old shared password, as it should, and an app that decides
"is auth on?" from that password alone stops asking anyone to sign in. The IdP looks healthy the whole time.

Self-hosted admin tools are the usual place to find this: database and cache browsers, queue dashboards, internal consoles.

## Checks

| # | Check | Fails when |
|---|---|---|
| 1 | The app's "auth is off" decision looks at every mode it supports | It is computed only from the static or Basic credentials, so SSO-only counts as no auth |
| 2 | The SSO or JWT exchange always verifies signature, issuer and claims | It returns a session early when the global flag says auth is off |
| 3 | The local login refuses everyone when no local credential is configured | An empty submission matches an empty setting |
| 4 | Running without auth needs its own explicit setting | Missing settings are enough to turn it on |
| 5 | A mode that is on but incomplete stops startup | The app logs a warning, or falls back to another mode or to none |

Checks 1 and 3 go together. Fixing 1 alone can leave the empty local login as the way in.

## Evidence

- Inventory: each app behind SSO, the modes it supports, and which ones are on. Record each enablement flag
  (`SSO_ENABLED`, `sso.enabled`) as `true`, `false` or unset. Record only credential values (usernames, passwords, password
  hashes, signing keys and secrets) as nonempty, empty or unset, never the value.
- Source: the line that computes the flag, each place that reads it, the exchange handler and the local credential check. Greps are
  in `owasp-audit`'s `references/checklist-details.md` (A07 "Multi-mode auth that fails open").
- Status: if the app has a read-only auth status endpoint, save its response from the owner's own instance. SSO on together with
  "sign-in not required" is the contradiction to look for.
- IdP sign-in logs can't clear an app. Requests that never reach the IdP don't appear there.

Don't submit logins or tokens to test this during the audit. Give the owner the test for staging.

## Verdicts

- **`confirmed`:** the deployed settings are SSO-only, and the code or an affected version shows that auth is off, that the
  exchange skips verification, or that the empty local login works. One is enough. Name what the app reaches (production Redis, a job queue) and rate it by that.
- **`needs_validation`:** the code or version is affected, but the deployed settings or the network path can't be read. The plan is
  for the owner to report each enablement flag as `true`, `false` or unset and each credential as nonempty, empty or unset,
  without the value, or to save the status response. Also use this when any invariant below lacks evidence.
- **`rejected`:** only with separate evidence, by named line, for **all three** independent invariants:
  - (a) **Global gate (check 1):** it stays enabled whenever any auth mode (SSO, OIDC, JWT, proxy) is on.
  - (b) **Token exchange (check 2):** every SSO/JWT exchange endpoint always verifies signature, issuer and claims.
  - (c) **Local login (check 3):** the credential check explicitly rejects login when the configured local credentials are empty or
    unset.

  A correct flag or startup validation alone never rejects the finding. If the exchange or the local login doesn't exist or isn't
  mounted, cite the line that shows it. A sign-in proxy as the only network route doesn't reject it either: record it as a mitigation
  and rate the remaining exposure.
- **Hardening note:** unauthenticated mode is the documented default, and the app is reachable only from loopback.

Use the class `auth-mode-fail-open` for checks 1, 2, 4 and 5, and `empty-local-credential` for check 3.

## During an SSO migration

Before removing the old credential from an app, on staging first:

1. Turn SSO on, remove the local credential, and restart.
2. Request a protected page or API with no session. Expect a 401 or a redirect to the IdP.
3. Submit the local login with empty fields, and with none. Expect a refusal.
4. Send the exchange endpoint a token signed by a test key the app doesn't trust. Expect a refusal.
5. In production, repeat step 2 after the cutover, and add it to monitoring so an upgrade or config change can't undo it quietly.

If any step fails, keep the app off the network or behind a proxy that requires sign-in until it is fixed. Prefer apps that need an
explicit setting to run without auth and refuse to start when an enabled mode is incomplete. Ask vendors for both.

## Worked example

`redis-commander` (npm), [CVE-2026-157031](https://cve.now/CVE-2026-157031) /
[GHSA-ffqj-cp2f-gx9w](https://github.com/joeferner/redis-commander/security/advisories/GHSA-ffqj-cp2f-gx9w) /
GHSA-59pm-w6r9-r9qm (CVSS 3.1 8.1 high in the repository advisory, CVSS 4.0 9.3 critical in the CVE record). Affected >= 0.7.0,
< 1.0.2; fixed in 1.0.2.

With `SSO_ENABLED=true` and no `HTTP_USER`, `HTTP_PASSWORD` or `HTTP_PASSWORD_HASH`, it failed check 1: auth was off for the API and
the legacy routes, so anyone who could reach it could use the Redis connections behind it. It failed check 2, because the SSO
exchange issued session tokens for a JWT it never verified. It also failed check 3, which matters to anyone who patched only the flag.

Fleet response: `patch-sweep`'s `references/redis-commander-dec-2026.md`.

## Sources

- Advisory details as recorded in issue #406
