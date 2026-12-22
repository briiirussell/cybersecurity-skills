# redis-commander — fleet sweep (December 2026)

npm row for Step 4. Advisory details are from issue #406, 2026-12-22:
[GHSA-ffqj-cp2f-gx9w](https://github.com/joeferner/redis-commander/security/advisories/GHSA-ffqj-cp2f-gx9w) (repository advisory,
published 2026-12-21) and [CVE-2026-157031](https://cve.now/CVE-2026-157031) / GHSA-59pm-w6r9-r9qm (published 2026-12-22). KEV and
EPSS: not checked.

| Package | Id | Vulnerable | Fixed |
|---|---|---|---|
| `redis-commander` (npm, `joeferner/redis-commander`) | CVE-2026-157031 / GHSA-ffqj-cp2f-gx9w / GHSA-59pm-w6r9-r9qm (CVSS 3.1 8.1 high, CVSS 4.0 9.3 critical) | >= 0.7.0, < 1.0.2 | **1.0.2** |

The app decided whether auth was on from the HTTP Basic settings alone. Set up with SSO and no Basic credentials, it asks nobody to
sign in: anyone who can reach it can read, change and delete keys in the Redis instances it connects to, through API v3 and the legacy
routes. The SSO exchange also issues session tokens for a JWT it never verified. `READ_ONLY` limits this to reads; the data is still exposed.

## Per install

It is an admin tool, so it is often missing from app lockfiles. Look at compose files, Helm values, Kubernetes manifests, global npm
installs, VPSes and developer machines too. Read the version from `npm ls redis-commander --all` (add `-g` for a global install) or from
the `package.json` inside the running container. A `latest` tag doesn't tell you the version.

Then read the effective settings of the **running** process, wherever they are set. Record the `SSO_ENABLED` flag as `true`, `false`
or unset. Record only the credentials (`HTTP_USER`, `HTTP_PASSWORD`, `HTTP_PASSWORD_HASH`) as nonempty, empty or unset, never the
value. "Basic complete" means a **nonempty** effective username (`HTTP_USER`) and either a **nonempty** password (`HTTP_PASSWORD`) or a
**nonempty** password hash (`HTTP_PASSWORD_HASH`). A variable that is present but empty (`HTTP_USER=`) counts as missing: it is falsy
in `httpAuthDisabled`, so auth stays off.

| `SSO_ENABLED` | Basic complete | Verdict on an affected version |
|---|---|---|
| `true` | no | `affected`, goes first |
| `true` | yes | `not affected (Basic auth also set)` for this CVE. Confirm with the status check, bump at normal cadence |
| `false` or unset | yes | `not affected (SSO off)` for this CVE. Bump at normal cadence |
| `false` or unset | no | Not this CVE, but the app runs with no login at all. Give it its own owner action; the bump doesn't settle it |
| can't be read | any | `unknown (auth settings needed)`, with an owner action |

Internet-reachable installs go first, then shared networks. Loopback with no tunnel or proxy in front is lower priority, still a bump.

## Status check

One read-only request, only to instances the user controls. It signs in to nothing and changes nothing:

```bash
curl -s https://<your-redis-commander>/api/v3/auth/status
```

- `ssoEnabled: true` with `signInRequired: false`: the app itself asks nobody to sign in. Mark it `affected`. Network isolation or a
  proxy in front doesn't change this answer.
- `ssoEnabled: true` with `signInRequired: true`: the auth-off condition isn't active. Still bump an affected version.
- A 404, or a response from a proxy in front, decides nothing. Use the version and the settings.

Don't test by listing keys, posting to the sign-in routes or requesting a token.

## While the fix waits

The first two follow from the root cause in issue #406; they aren't quoted from the vendor. Each has its own check.

- **Take it off the network.** Stop it, bind it to loopback, or put it behind a VPN or a proxy that requires sign-in and is the only route in.
  None of these change the app's `signInRequired` flag, so don't expect it to turn `true`. Verify that unauthenticated direct access is
  blocked: from a host outside the allowed path, a request to the app's own address and port must fail to connect. With a proxy, a
  request through it with no session must also get a 401 or a redirect to sign-in.
- **Set Basic credentials as well.** `HTTP_USER` plus a strong random `HTTP_PASSWORD` or `HTTP_PASSWORD_HASH` makes the app treat auth as on,
  and leaves no empty credential to match. It also adds a shared login next to SSO, so remove it after the bump. Restart; the status
  check must then show `signInRequired: true`.
- **`READ_ONLY` alone isn't enough.** It stops writes, not reads.
- **Turning SSO off does not mitigate the exposure.** With no Basic credentials the app then has no login by design.
- **Don't patch only the flag.** A local fix that adds the SSO setting to `httpAuthDisabled` still lets an empty username and password sign in.

Once read back, the row is `Mitigated (platform/config)`, not `Fixed`.

## Closing the row

- The running version is 1.0.2 or later in every affected environment, the image was rebuilt or re-pulled, and the process was restarted.
- SSO-only installs show `signInRequired: true` in the status check.
- Any temporary Basic login was removed, and the status check still shows `signInRequired: true` afterward.
- If the install was in the first row of the table and reachable, session tokens issued before the fix may still be accepted until they
  expire. The owner replaces the app's token-signing secret if one is configured, so old sessions end.
- Same installs: treat the data in every connected Redis as read and, without `READ_ONLY`, possibly altered. That includes sessions, queues
  and cached credentials. The owner rotates what was stored there and checks access logs for `/api/v3/` and `/apiv2/` requests from unknown
  addresses. No hits doesn't prove it wasn't used. Suspected use goes to `incident-triage`.

In-house apps can have the same bug with no CVE. The code check is `owasp-audit` A07 "Multi-mode auth that fails open"; the identity
review is `iam-audit`'s `references/multi-mode-auth.md`.
