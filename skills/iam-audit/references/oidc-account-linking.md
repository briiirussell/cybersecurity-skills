# OIDC login callbacks and account linking

For any app that accepts sign-in from an external provider (OAuth 2.0 or OIDC) and maps the result to a local account. The provider
can be working perfectly and the app still signs the wrong person in, because it chose the local account from a claim that isn't an
identity. An email address can be unverified, changed or reassigned. A username can often be edited by its owner.

OpenID Connect Core says only `iss` and `sub` together identify an end user, and that other claims, `email` and
`preferred_username` included, must not be used as unique identifiers.

## Checks

| # | Check | Fails when |
|---|---|---|
| 1 | A returning user is found by the stored (`iss`, `sub`) pair | The local account is looked up only by `email`, `preferred_username` or the part of the email before the `@` |
| 2 | `email_verified` is `true` before the email is used for any lookup or link, on **every** flow | One flow checks it and another doesn't, or a missing claim counts as verified |
| 3 | The issuer is trusted to vouch for that email domain | `email_verified` is accepted from any configured provider, including ones with self-registration or tenants the app doesn't control |
| 4 | Linking a new provider to an existing account needs proof of ownership | A matching email is enough to link and sign in |
| 5 | Strict matching is the default, and an empty domain list means nobody | A non-strict or fallback mode is on by default, or an empty `allowedDomains` allows every domain |
| 6 | Auto-created users get the lowest role | Auto-create is on with an admin default role |

**Check 1.** Store `sub` with its issuer: `sub` alone is unique only within one issuer. For a plain OAuth provider with no ID token,
the equivalent is the provider name plus its stable numeric or opaque user id, never the login name. Matching on the email local-part
(`email.split("@")[0]`) is the worst form, because the same local-part exists at every domain.

**Check 2.** List every route that ends in a session, then check each one: the web callback, Flow APIs, mobile and native callbacks,
headless OAuth endpoints, token exchange, one-tap sign-in and account-settings linking. The usual bug is a second flow added later that
calls the shared link function without the check. Prefer the check inside that function, so a caller can't skip it. An absent claim is
not verified. Some providers send the string `"true"`: normalize it for that provider by name, not with a truthiness test, since
`"false"` is truthy.

**Check 3.** `email_verified` is only as good as the issuer that sets it. Tie each issuer to the domains it may vouch for. For a
multi-tenant provider, that means the specific tenants.

**Check 4.** Either the user signs in to the existing account first and confirms the link, or starts the link from settings while
signed in (with a recent re-authentication). A verified email narrows the risk but doesn't replace this: addresses get reassigned. It
also works in the other direction. Someone can register a local account with an address they don't own and wait for the real owner to
arrive through SSO (pre-account takeover), so check whether the **local** email was verified too.

**Check 5.** Read the default, not only the deployed value. Look for privileged local accounts with guessable names, such as `admin`,
that a username or local-part match could reach.

## Where to look

```bash
# callbacks, link functions and find-or-create helpers
rg -n -i -g '!node_modules' -e 'link_?(account|identity|user)' -e 'find_?or_?create' -e '(find|get)_?(user_?)?by_?(email|user_?name)' .
# every use of the verified flag; compare this list with the flows above
rg -n -i -g '!node_modules' 'email_?verified' .
# mutable claims used as identity, and local-part matching
rg -n -i -g '!node_modules' -e 'preferred_?username' -e 'email.*split\(.@' .
# is an issuer and subject pair stored at all?
rg -n -i -g '!node_modules' -e 'provider_?(account|user)_?id' -e '(issuer|iss)\b.*\b(subject|sub)\b' .
# permissive modes, domain lists, auto-create and default roles
rg -n -i -g '!node_modules' -e 'strict_?security' -e 'allowed_?domains' -e 'auto_?create_?user' -e 'default_?role' -e 'allow.*email.*link' .
```

The greps find code to read. A hit on `email_verified` in one handler says nothing about the others.

## Evidence

- Source: for each flow, the line that picks the local user and the line that checks `email_verified`, or its absence.
- Schema: the table or collection that holds external identities, and whether (`iss`, `sub`) has a unique constraint.
- Settings: enabled providers, strict mode, allowed domains, auto-create and its role. Record each as set, empty or unset. Never
  record a client secret.
- Provider: whether people can self-register there, and whether a user can change their own email or username.

Prove it from code and settings. Don't sign in as, or link to, an account that isn't yours. A live test belongs on the owner's
staging copy, with two test accounts they created.

## Verdicts

| Verdict | When |
|---|---|
| `confirmed` | The code or an affected version shows a flow that picks or links an existing local account from an unverified or mutable claim, and the deployed settings enable that flow with a provider where the claim can be unverified, or set or changed by the user. One flow is enough |
| `needs_validation` | The code or version is affected, but which providers are on, whether they verify email, or the deployed strict mode and domain list can't be read. The blocker is that fact; the plan is for the owner to report the setting |
| Not affected (`rejected`) | Every flow finds users by (`iss`, `sub`), and linking to an existing account needs proof of ownership. Cite the line for each flow. No external login configured also rules it out |
| Hardening note | Auto-linking by email from one organization-controlled issuer that verifies email, limited to that organization's domains. Or a permissive default the deployment overrides |

A fixed web callback doesn't clear the other flows. Rate a confirmed finding by the most privileged account the match can reach.

Classes: `mutable-claim-binding` (check 1), `unverified-email-link` (checks 2 to 4), `permissive-oidc-matching` (checks 5 and 6).

## Remediation

1. Add an external-identity table with a unique (`iss`, `sub`) constraint, and find returning users only through it.
2. Move the `email_verified` and trusted-issuer checks into the one function that links accounts, and route every flow through it.
3. When the email matches an existing account, stop and ask for sign-in to that account before linking. Notify the account owner of
   each new link, and let them remove it.
4. Default to strict matching, refuse to start with OIDC on and no domain or issuer restriction where matching depends on email, and
   create new users with the lowest role.
5. Backfill carefully. Don't fill in (`iss`, `sub`) from the next email match, which repeats the bug. Have users confirm the link while
   signed in, or import the subject ids from the provider's directory.
6. Review links and accounts created before the fix. Remove the ones the owner doesn't recognize and end their sessions.

Test per flow, both ways:

- **Must fail:** a new (`iss`, `sub`) that isn't bound to any account tries to match an existing one. An unverified email, a missing
  `email_verified`, a known email from a different issuer, and a username changed to match must each fail to reach the existing account.
- **Must work:** a returning user already bound by (`iss`, `sub`) still signs in to their own account, even if their username or email
  changed or `email_verified` is missing or `false`. The binding is the (`iss`, `sub`) pair, not those claims. The exception is a
  separate access policy that independently blocks them, such as a domain allow-list or account status check. In every case, the
  mutable claims must not send them to a different account.

## Worked examples

**Hanko < 3.1.0**, CVE-2026-157933 (CVSS 4.0 9.3 critical per the CNA), fixed in 3.1.0. It failed check 2 on one flow. `LinkAccount()` in
`backend/thirdparty/linking.go`, called from the Flow API action in `backend/flow_api/flow/shared/action_thirdparty_oauth.go`, skipped the
email verification check. An unverified address at a configured provider was enough to be linked to the existing account that had that
address, and signed in to it.

**PiGallery2 >= 3.5.2, < 4.0.0**, CVE-2026-157907 / GHSA-9h9r-9997-89pw (CVSS 4.0 9.2 per the CNA, VulnCheck; the GitHub advisory shows the
maintainer's rating, Moderate), fixed in 4.0.0. The default non-strict mode in `src/backend/middlewares/user/OIDCAuthService.ts` failed
checks 1, 2 and 5: it matched local accounts by username or email local-part, stored no (`iss`, `sub`) pair, never read `email_verified`,
and shipped with `strictSecurity=false` and `allowedDomains=[]`. `autoCreateUser=true` with `autoCreateUserRole=Admin` adds check 6. The
upgrade alone isn't the end state: in 4.0.0 the local-part counts only when allowed domains are set, but the username is still trusted
unless strict security is on.

Fleet response: `patch-sweep`'s `references/oidc-email-linking-dec-2026.md`. Code review: `owasp-audit` A07.

## Sources

Advisory details are from issue #410 and the linked pages, checked 2026-12-22.

- Hanko: [CVE-2026-157933](https://cve.now/CVE-2026-157933),
  [VulnCheck advisory](https://www.vulncheck.com/advisories/hanko-before-3.1.0-account-takeover-via-unverified-third-party-email-linking),
  [fix commit](https://github.com/teamhanko/hanko/commit/0dfee492696c49e80e37b708c82cf705208dd9a5)
- PiGallery2: [CVE-2026-157907](https://cve.now/CVE-2026-157907),
  [GHSA-9h9r-9997-89pw](https://github.com/bpatrik/pigallery2/security/advisories/GHSA-9h9r-9997-89pw),
  [fix commit](https://github.com/bpatrik/pigallery2/commit/566024d2ef7315f4fb10df00767a2956719a6d80)
- [OpenID Connect Core 1.0, section 5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) (claim stability and uniqueness)
