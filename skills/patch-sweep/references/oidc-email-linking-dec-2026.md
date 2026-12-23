# Hanko and PiGallery2 OIDC account matching — fleet sweep (December 2026)

Two rows for Step 4, one flaw class: an external login is matched to an existing local account by an email or username nobody verified.
Advisory details are from issue #410 and the linked pages, checked 2026-12-22. Both were published 2026-12-22. KEV: not checked.
EPSS: not checked.

| Product | Id | Vulnerable | Fixed |
|---|---|---|---|
| Hanko backend (Go `github.com/teamhanko/hanko/backend/v3`, or a self-hosted server) | [CVE-2026-157933](https://cve.now/CVE-2026-157933) (CVSS 4.0 9.3 critical per the CNA; [VulnCheck](https://www.vulncheck.com/advisories/hanko-before-3.1.0-account-takeover-via-unverified-third-party-email-linking), [fix](https://github.com/teamhanko/hanko/commit/0dfee492696c49e80e37b708c82cf705208dd9a5)) | < 3.1.0 | **3.1.0** |
| PiGallery2 (`bpatrik/pigallery2`, npm or Docker) | [CVE-2026-157907](https://cve.now/CVE-2026-157907) / [GHSA-9h9r-9997-89pw](https://github.com/bpatrik/pigallery2/security/advisories/GHSA-9h9r-9997-89pw) (CVSS 4.0 9.2 per the CNA, VulnCheck; the maintainer rates it Moderate; [fix](https://github.com/bpatrik/pigallery2/commit/566024d2ef7315f4fb10df00767a2956719a6d80)) | >= 3.5.2, < 4.0.0 | **4.0.0**, then turn on strict security and set allowed domains |

- **Hanko:** third-party logins through the Flow API skipped the email verification check. Someone with an unverified address at a
  configured provider could be linked to the existing account that had that address, and signed in to it.
- **PiGallery2:** the default OIDC mode matched local accounts by username or by the part of the email before the `@`, with no check
  that the email was verified.

## Find the installs

Both usually run as a server, so a lockfile scan alone misses them. Look at compose files, Helm values, Kubernetes manifests, systemd
units, VPSes and home or office servers too.

```bash
# images and source references in compose files, charts, manifests and Dockerfiles
rg -n -i -e 'teamhanko/hanko' -e 'bpatrik/pigallery2' -g '*.y*ml' -g '*Dockerfile*' -g '*.tf' .
# Hanko embedded as a Go module, any major version path
rg -n 'github.com/teamhanko/hanko/backend' -g 'go.mod' -g 'go.sum' .
# PiGallery2 from npm or a source checkout
rg -n '"(node_modules/)?pigallery2"' -g 'package.json' -g 'package-lock.json' .
```

Read the version from the **running** container or binary. A `latest` tag doesn't tell you the version. A frontend that only uses Hanko's
web components has no backend to patch: find the Hanko server it talks to. If that is Hanko's hosted service, the row is
`unknown (vendor confirmation needed)` until Hanko says it is fixed.

## Verdict per install

Read the effective settings of the running process. Record flags as `true`, `false` or unset, and never copy a client secret.

**Hanko < 3.1.0**

| Third-party OAuth/OIDC login | Verdict |
|---|---|
| On, and any provider can return an unverified email, or you can't show that none does | `affected`, goes first |
| On, and every provider is shown to return only verified emails | `affected`, lower priority. The check is still missing, so the bump still ships |
| Off, no provider configured | `not affected (no third-party login)`. Bump at normal cadence |
| Can't be read | `unknown (provider settings needed)`, with an owner action |

Don't clear a row because the app "doesn't use the Flow API" unless the config or code shows it.

**PiGallery2 >= 3.5.2, < 4.0.0**

| OIDC | `strictSecurity` | Verdict |
|---|---|---|
| On | `false` or unset (the default) | `affected`, goes first. Top of the list if `autoCreateUser=true` with `autoCreateUserRole=Admin` |
| On | `true` | `affected (version), strict mode on: lower priority`. The version is in the affected range, so the upgrade to 4.0.0 still ships. The demonstrated non-strict matching is off in strict mode, and the maintainer's advisory (GHSA-9h9r-9997-89pw) reports that the demonstrated login was denied with `strictSecurity=true`. Don't record it as confirmed reachable exposure, and don't treat strict mode as a complete fix |
| Off | any | `not affected (OIDC off)`. Bump at normal cadence |
| Can't be read | any | `unknown (OIDC settings needed)`, with an owner action |

Below 3.5.2 is `not affected (version)` for this CVE. **4.0.0 or later with OIDC on and strict security off is not finished:** the email
local-part then counts only when allowed domains are set, but the username is still trusted. Keep the row open as
`patched, config pending`.

For both, internet-reachable installs and providers where anyone can register go first.

## While the fix waits

These follow from the root cause in issue #410; they aren't quoted from the vendors.

- **Turn off third-party login (Hanko) or OIDC (PiGallery2).** This is the only one that removes the path. Before you do, confirm that
  people have another way to sign in, and that it doesn't leave the app open.
- **Hanko, if it must stay on:** keep only providers the owner trusts to verify email, and remove the rest. This narrows the exposure; the
  missing check is still missing.
- **PiGallery2, if it must stay on:** upgrade. Turning on `strictSecurity` on a version below 4.0.0 may reduce the exposure: the
  maintainer's advisory reports the demonstrated login was denied with it on. It is not a substitute for the upgrade, and the row stays
  `affected (version), strict mode on: lower priority`. Setting `allowedDomains` on those versions isn't confirmed as a workaround, so
  don't count it as a mitigation. Limiting who can reach the server and who can sign in at the provider narrows the exposure. Set
  `autoCreateUser=false`, or a non-admin role, now.

Restart, then read the setting back. Turning the login path off makes the row `Mitigated (platform/config)`, not `Fixed`. If you only
narrowed it, the row stays `affected`.

## Closing the row

- The running version is 3.1.0 or later (Hanko) or 4.0.0 or later (PiGallery2) in every affected environment. Images were rebuilt or
  re-pulled, and the process was restarted. An app that embeds the Hanko module was rebuilt and redeployed.
- PiGallery2 with OIDC on: strict security is on, allowed domains are set explicitly, and auto-created users don't get the admin role.
- The owner reviewed what happened on every install that was exposed at any time **during the vulnerable period**: an affected version,
  reachable, with settings that matched the first row of its table. Go by the settings at the time, not today's. Include installs whose
  settings changed since (strict mode or verified-only providers turned on later, or the login turned off), and installs where the past
  settings can't be established. Upgrading or turning the login off doesn't remove unauthorized links or users, and doesn't end existing
  sessions. Review:
  - Hanko: third-party identities linked to accounts that already existed. Confirm unexpected ones with the account owner, remove the
    wrong ones and end those users' sessions, including in the apps that rely on Hanko.
  - PiGallery2: users created through OIDC, admins first, and OIDC sign-ins to local accounts with a privileged or guessable name.
    Remove unknown users and end existing sessions.
- Record the date range you reviewed. If logs don't cover it, say so. No hits doesn't prove it wasn't used. Suspected use goes to
  `incident-triage`.

In-house login code can have the same bug with no CVE. The code check is `owasp-audit` A07 "OAuth/OIDC account linking and identity
binding"; the identity review is `iam-audit`'s `references/oidc-account-linking.md`.
