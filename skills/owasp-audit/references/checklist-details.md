# OWASP Audit — Checklist Details

Long tables, payload sets, and code idioms moved out of `owasp-audit` SKILL.md to keep it under the line cap. Each
section is linked from the checklist item it supports.

## A05: Rails JSON-LD idiom

Inside `<script type="application/ld+json">`, do NOT use `j` / `escape_javascript` for field values. `j` emits `\'`
and `\$`, which are valid JS but invalid JSON, so `JSON.parse` fails on any field containing an apostrophe or `$`. Use
this instead:

```erb
<% schema = { "@context" => "https://schema.org",
              "@type" => "Article",
              "headline" => @post.title } %>
<script type="application/ld+json">
<%= json_escape(schema.to_json).html_safe %>
</script>
```

`to_json` handles JSON escaping; `json_escape` covers `<>&  ` against `</script>` breakout. Verify with a
round-trip: `JSON.parse(json_escape(article.to_json))` equals the source hash.

## A05: Names, not values

The attacker controls a column name, an object key or a flag, and the code only guarded values. Find candidates:

```bash
# SQL identifiers built from input
rg -n -g '!node_modules' -e 'addColumn\(' \
  -e 'Object\.(keys|entries)\((req|request|ctx|body|input|params|query)\b' -e '(?i)order by[^;]*(\$\{|["\x27]\s*\+)' .
# CLI wrappers and shell calls that may take an options object from JSON
rg -n -g '!node_modules' -e "(require\(|from )['\"]((node-)?wkhtmltopdf|gm|imagemagick|fluent-ffmpeg)['\"]" \
  -e 'shell:\s*true' -e '\bexec(Sync)?\(' .
npm ls --all | grep -E 'tedious|wkhtmltopdf'
```

- **SQL identifiers.** A placeholder can't bind a column, table or sort direction, so these get concatenated. `tedious`
  >= 1.3.0 < 20.4.2 (CVE-2026-150443, NVD 9.8) wraps bulk-load column names in `[ ]` without escaping `]`, so a name from
  input can end the identifier and run T-SQL with the app's database rights. `tedious` is the SQL Server driver under
  `mssql`, so check for it there too. Before confirming, check whether the app or a library in between escapes or
  validates the name.
- **Flag names.** `node-wkhtmltopdf` 0.3.0 to 0.4.0 (CVE-2026-18407, CVSS 4.0 9.3, no patch) takes option names straight
  from object keys and joins them into a shell command on macOS and Linux. Values are partly quoted, names are not.
  Avoiding the shell stops command injection in a wrapper, but a user-chosen flag can still be dangerous.

**Verify:** `confirmed` needs a trace from a request field, CSV header or JSON key to the name position. `rejected` needs an
effective guard on the *name* on that path, cited by line: a fixed allowlist, identifier escaping that is correct for the
dialect (for T-SQL brackets, every `]` doubled), or validation that rejects any character able to end the identifier or
flag. Check that the guard runs on every path to the sink. Quoting or parameterizing the *values* doesn't rule it out.
For flags, escaping or character validation only stops shell injection; the user can still pick a dangerous flag, so
rejecting that needs an allowlist. A vulnerable version with constant names is an A03 upgrade, not an injection finding.

**Fix:** prefer mapping the choice to a constant and rejecting anything else:

```js
const SORT = new Map([['newest', 'created_at DESC'], ['name', 'name ASC']]);
const orderBy = SORT.get(req.query.sort);
if (!orderBy) return res.status(400).end();
// wrappers: build the options yourself, never `{ ...req.body.options }`
const options = { pageSize: req.body.size === 'letter' ? 'Letter' : 'A4' };
```

## A05: Mapping args in Python logging

The attacker controls the *keys* of a dict that gets logged. If the logging integration merges those keys into the
attributes it uses internally, one of them can replace the message template. Find the integration, then the calls:

```bash
# Logfire integrations, including logging configs outside Python files
rg -n -g '*.{py,ini,cfg,conf,toml,yaml,yml,json}' 'LogfireLoggingHandler|loguru_handler|StructlogProcessor|LogfireProcessor' .
# Loguru is affected only with this
rg -n -g '*.py' 'enqueue\s*=\s*True' .
# %(key)s messages, messages with no placeholder plus an argument, and **kwargs (-U: calls can span lines)
rg -nU -g '*.py' \
  -e '(?i)log\w*(\(\w*\))?\.(debug|info|warn(ing)?|error|exception|critical|log)\([^)]*%\(' \
  -e '(?i)log\w*(\(\w*\))?\.(debug|info|warn(ing)?|error|exception|critical|log)\(\s*([\w.]+,\s*)?f?["\x27][^"\x27%]*["\x27],\s*[^"\x27=]+?\)' \
  -e '(?i)log\w*(\(\w*\))?\.(debug|info|warn(ing)?|error|exception|critical|log|bind)\([^)]*\*\*\w' .
# resolved version
rg -n -A2 -e '^name = "logfire"' -e '^logfire(\[.*\])?==' -g '*.lock' -g '*requirements*.txt' .
```

The greps find calls to read; they don't show who controls the keys. CVE-2026-156488
([GHSA-jr2p-9px8-3rhq](https://github.com/pydantic/logfire/security/advisories/GHSA-jr2p-9px8-3rhq), critical, CVSS 4.0
9.2, CWE-134) affects `logfire` >= 0.27.0, < 6.0.1:

| Integration | Affected call, when the keys are user-controlled | Not affected |
|---|---|---|
| `LogfireLoggingHandler` (stdlib `logging`) | `logger.info('signup from %(username)s', body)`, `logger.info('webhook received', body)` | `logger.info('form: %s', body)`, `extra=` |
| Loguru handler, only with `enqueue=True` | `logger.info('webhook', **body)` | `enqueue` off |
| structlog processor | `logger.info('webhook', **body)` | Fixed keyword names |

The handler sets its own attributes, merges the mapping over them, then reads the template back and, under some
conditions, formats it. Templates follow `str.format()` syntax, so a field can look up attributes and items and set a
format spec.

- **`confirmed`:** affected version, the integration attached to that logger, and a trace from request data to a mapping
  whose keys the caller picks (parsed JSON body, webhook payload).
- **`needs_validation`:** the resolved version, the handler setup or the source of the keys can't be read from the repo.
- **`rejected`:** the keys are fixed in code (`{'username': body['username']}`) or the call is in the "Not affected"
  column. On an affected version that is still an A03 upgrade.
- **Another handler or in-house processor:** the same bug only if it merges caller keys over its own attributes *and* later
  formats or evaluates one of them. Read its code and cite both lines. Plain stdlib handlers don't do this.

Prove it from code. Don't send template strings to a running app.

**Fix:** upgrade `logfire` to 6.0.1 or later, preferably 6.1.0, which restricts template formatting further. Until then,
and as a habit after, keep caller-chosen keys out of the logging call:

```python
logger.info('webhook: %s', payload)            # stdlib: one positional argument
logger.info('webhook received', body=payload)  # Loguru, structlog: one fixed keyword, not **payload
# stopgap if the call must stay as it is
safe = {k: v for k, v in payload.items() if not k.startswith('logfire.')}
```

## A05: Runtime remote vendor content

Spans A05 (the sink) and A08 (the trust in the feed). A product fetches vendor content at runtime (announcements, "what's
new" banners, promo notices, changelog popups, remote config) and renders it inside an authenticated or admin UI. That
content never passes through code review, a lockfile, package signing or file-integrity monitoring. Rendering it does not
by itself run script. Script runs when the content reaches an unsafe sink (unescaped HTML) or passes through a sanitizer
whose allowlist is too permissive. Where that happens, whoever controls the feed can run script in every customer's admin
session without changing a file. The class applies to WordPress plugins, SaaS admin panels, Electron apps, browser
extensions and self-hosted dashboards alike.

Two cases reported by Wordfence, no CVE assigned as of 2026-12-14:

| Case | How the feed became script | Fix |
|---|---|---|
| [ExtendThemes](https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/) (2026-12-06): Kubio AI Page Builder and 7 sibling plugins, ~225k active installs | No escaping: `echo wpautop( $params['message'] );`. Four legacy plugins also fetched the feed over plain HTTP | Kubio 2.9.5.1 escapes the message |
| [Popup Maker](https://www.wordfence.com/blog/2026/12/popup-maker-supply-chain-compromise/) (2026-12-13): Core 1.17.1 to 1.24.0, 600k+ active installs | Sanitized with `wp_kses()`, but the custom allowlist permitted `<script>` | Core 1.25.0 removes the remote notice request |

Find candidates. For WordPress, run these over the installed plugins and themes too, not only your own code:

```bash
# 1. remote fetches; follow each result to where it is rendered
rg -n -g '*.{php,js,jsx,ts,tsx,vue,svelte}' -g '!node_modules' \
  -e 'wp_(safe_)?remote_(get|post|request)\s*\(' -e 'file_get_contents\s*\(' \
  -e '\bfetch\s*\(' -e 'axios\.get\s*\(' .
# 2. HTML sinks
rg -n -g '*.{php,js,jsx,ts,tsx,vue,svelte,html}' -g '!node_modules' \
  -e 'dangerouslySetInnerHTML|innerHTML|v-html|\{@html' -e 'echo\s+wpautop\s*\(' -e 'echo\s+\$[a-z_]+\[["\x27]message' .
# 3. custom sanitizer allowlists, then entries that permit script, iframe or event handlers (keys quoted or not)
rg -n -g '*.{php,js,jsx,ts,tsx,vue,svelte}' -g '!node_modules' \
  -e 'wp_kses(_allowed_html)?\b' -e '\b(ADD_TAGS|ADD_ATTR|allowedTags|allowedAttributes)\b' .
rg -n -g '*.{php,js,jsx,ts,tsx,vue,svelte}' -g '!node_modules' \
  -e '["\x27](script|iframe|on[a-z]+)["\x27]\s*(=>|,|\]|:)' -e '\b(script|iframe)\s*:' .
# 4. plain-HTTP feed endpoints
rg -n -g '!node_modules' -e 'http://[^"\x27\s]+/(wp-json|api|feed|notifications?)([/?#\s"\x27\x60]|$)' .
```

The greps find lines to read. A finding needs a trace from the fetch, through any cache (transient, option, `localStorage`),
to the sink. A sanitizer call on that path doesn't clear it until you have read the allowlist it was given.

1. **Treat any remote feed as untrusted input,** even when the vendor is your own company or parent company. Escape it as
   plain text, or sanitize with a strict allowlist: no `<script>`, no `<iframe>`, no event handlers, no `javascript:` URLs.
2. **Fetch over HTTPS only.** Reject plain HTTP: anyone on the network path can replace the content. HTTPS doesn't help
   when the feed itself is poisoned, so rule 1 still applies.
3. **In privileged UIs (admin, billing, settings), prefer a static structured shape** (title, URL, date) over HTML. Flag
   fetched content that references hosts other than the vendor's own domain, especially look-alikes such as
   `wpopupmakerr[.]com` for `wppopupmaker.com`.
4. **Rate by what the rendering session can do.** Stored XSS running in an admin session is a takeover path, not Medium.
   See the anchors in [severity-calibration.md](severity-calibration.md#severity-anchors).

Judge the code path, not today's feed: clean content now doesn't make an unescaped sink safe. If the feed is already serving
script, stop and switch to `incident-triage`.

## A06: Configured-but-not-loaded check

Before declaring a security middleware (rate-limit, auth, CSRF, throttle) "already configured," verify the package is
actually installed, not just that the initializer exists. Initializers wrapped in `if defined? Foo` /
`if PACKAGE in sys.modules` silently no-op when the package isn't bundled.

| Stack | Check |
|---|---|
| Ruby/Rails | `grep -E "^    GEM_NAME " Gemfile.lock` (4-space indent = top-level gems) |
| Node | `grep "\"PACKAGE_NAME\":" package-lock.json` or `node -e "require('PACKAGE_NAME')"` |
| Python | `pip show PACKAGE_NAME` |
| Go | `grep PACKAGE_PATH go.sum` |

For Rails, also verify the middleware is in the runtime stack: `bundle exec rails middleware | grep -i FOO`.

## A07: OAuth client registration and grants

Applies when the app is itself an OAuth authorization server. Find the registration handler, the client store and the token
handler, then read all three:

```bash
# registration and token handlers, and the fields they should check
rg -n -g '!node_modules' -e 'registration_endpoint' -e '/register\b' -e 'client_credentials' \
  -e 'token_endpoint_auth_method|tokenEndpointAuthMethod' -e 'grant_?types|grantTypes' .
# where a client secret is generated: is the auth method read first?
rg -n -i -g '!node_modules' 'client_?secret["\x27]?\s*[:=].*(token_urlsafe|token_hex|randomBytes|randomUUID|uuid4|nanoid|generate)' .
# an empty secret that gets hashed, and the SHA-256 of "" in code, seeds or fixtures
rg -n -i -g '!node_modules' -e 'client_?secret\s*(or|\|\||\?\?)\s*(""|\x27\x27)' -e 'e3b0c442' .
# resolved version of the known-affected package
rg -n -A2 -e '^name = "mcp-memory-service"' -e '^mcp-memory-service(\[.*\])?==' -g '*.lock' -g '*requirements*.txt' .
```

The greps find code to read. A hit on `grant_types` in the registration handler doesn't show that the token handler enforces it.
Answer these from the code:

1. Does registration skip the secret entirely (not generated, stored or returned) when the method is `none`?
2. Is a missing secret stored as null rather than as the hash of `""`?
3. Does the `client_credentials` branch check the **stored** `grant_types`?
4. Does it also reject a stored method of `none`, and authenticate every other client with its registered method? Secret-based
   methods (`client_secret_basic`, `client_secret_post`, `client_secret_jwt`) need a non-empty provisioned secret.
   `private_key_jwt`, `tls_client_auth` and `self_signed_tls_client_auth` clients have none, and that isn't a finding.
5. Can an unauthenticated caller register a confidential `client_credentials` client? If so, 1 to 4 don't help.

CVE-2026-157275 ([GHSA-5p27-64mv-pr73](https://github.com/doobidoo/mcp-memory-service/security/advisories/GHSA-5p27-64mv-pr73),
critical, CVSS 3.1 9.1) is a "no" to 1 to 4 in `mcp-memory-service` >= 10.20.0, < 11.8.2. It needs `MCP_OAUTH_ENABLED=true` and
`MCP_DCR_REGISTRATION_KEY` unset.

- **`confirmed`:** a trace from an unauthenticated registration request to an issued token, plus an endpoint that accepts that
  token. For the package: affected version, with both settings shown in the deployed config.
- **`needs_validation`:** the code or version is affected, but whether OAuth is on, registration is open or the port is reachable
  isn't in the repo. The blocker is that setting; the plan is for the owner to report it as set or unset, without the value.
- **`rejected`:** registration requires a key or admin approval on every path, or the token handler enforces 3 and 4 and
  self-registration can't request the grant. OAuth switched off also rules it out. An affected package version is still an A03 upgrade.
- **Hardening note:** a public client gets a secret, but no grant accepts it.

Prove it from code. Registering a client writes to the server, so a live test belongs on the owner's staging copy.

**Fix:** upgrade `mcp-memory-service` to 11.8.2 or later. In your own token handler, fail closed on the stored record.
This branch is for `client_secret_basic` and `client_secret_post`. Send other confidential methods to their own verifier (signed
assertion or client certificate), then apply the same `grant_types` check:

```python
# public client, no provisioned secret, or empty input (a stored hash of "" is truthy)
if client.token_endpoint_auth_method == "none" or not client.secret_hash or not submitted_secret:
    raise OAuthError("invalid_client")
if not verify_secret(submitted_secret, client.secret_hash):   # constant-time
    raise OAuthError("invalid_client")
if "client_credentials" not in (client.grant_types or []):
    raise OAuthError("unauthorized_client")
```

Test that a `none` client gets no secret at registration, and that the grant is refused for a public client, for an
`authorization_code`-only client and for an empty secret. The identity-side review is `iam-audit`'s
`references/oauth-client-registration.md`.

## A07: Multi-mode auth that fails open

Applies when an app supports more than one way to sign in (static or Basic credentials, SSO, OIDC, JWT, a trusted proxy) and
has one flag that turns auth off. The flag is often older than the newer modes and only knows about the first one. Find the
flag, everything that reads it, and the local login:

```bash
# the global switch: read what it is computed from, then follow every use
rg -n -i -g '!node_modules' -e 'auth_?disabled' -e '(auth|sign_?in|login)_?required' -e 'allow_?(anonymous|unauthenticated)' .
# the modes it should know about, and the token-exchange routes
rg -n -i -g '!node_modules' -e '(sso|oidc|saml|jwt|proxy_?auth)[._]?enabled' -e 'auth/(sso|callback)' .
# local login: what happens when nothing is configured?
rg -n -i -g '!node_modules' -e '(check|verify|validate)_?credentials' -e '(compare|verify|check)_?passwords?' .
# resolved version of the known-affected package
npm ls redis-commander --all
```

The greps find code to read. Answer these from the code:

1. Does the flag account for **every** mode the app supports? `!username || !password` alone turns auth off in an SSO-only
   deployment.
2. Does the SSO or JWT exchange always verify signature, issuer and claims, whatever the flag says? An early return on
   `authDisabled` hands a session to anyone who calls it.
3. Does the local login refuse when local credentials aren't configured? Comparing an empty submission with an empty setting
   (`"" === ""`) succeeds, and so does a constant-time compare of two empty strings.
4. Is running without auth something the operator asks for by name, or just what happens when settings are missing?

Check 3 even when 1 is correct. Once the flag is fixed, the local login becomes the way in.

CVE-2026-157031 ([GHSA-ffqj-cp2f-gx9w](https://github.com/joeferner/redis-commander/security/advisories/GHSA-ffqj-cp2f-gx9w),
GHSA-59pm-w6r9-r9qm; CVSS 3.1 8.1, CVSS 4.0 9.3) fails all four in `redis-commander` >= 0.7.0, < 1.0.2. With
`SSO_ENABLED=true` and no nonempty `HTTP_USER` plus nonempty `HTTP_PASSWORD` or `HTTP_PASSWORD_HASH`, `httpAuthDisabled` is true.
Callers with no login can then read, change and delete Redis keys (`READ_ONLY` limits this to reads), and `POST /api/v3/auth/sso`
issues session tokens for a JWT it never verified. Correcting only the flag leaves `checkCredentials()` accepting an empty
username and password.

- **`confirmed`:** a trace from the flag's computation to a protected handler, or from the token exchange or the local login to a
  wrongly issued session, in a setup the app supports. One broken invariant is enough. Cite the deployed config. For a
  product that others deploy, cite the docs or config schema that allow SSO-only and record it as a condition.
- **`needs_validation`:** the code fails open, but which modes are on in production isn't in the repo. The plan is for the owner to
  report each enablement flag (`SSO_ENABLED`, `sso.enabled`) as `true`, `false` or unset, and each credential (username, password,
  password hash, signing key or secret) as nonempty, empty or unset, without the value. Also use this when any invariant below
  lacks evidence.
- **`rejected`:** only with separate evidence, cited by line, for **all three** independent invariants:
  - (a) **Global gate:** it stays enabled whenever any auth mode (SSO, OIDC, JWT, proxy) is on.
  - (b) **Token exchange:** every SSO/JWT exchange endpoint always verifies signature, issuer and claims (audience, expiry),
    whatever the flag says.
  - (c) **Local login:** the credential check explicitly rejects login when the configured local credentials are empty or unset. A
    password-hash verifier that returns false for an empty stored hash counts.

  A correct flag or startup validation alone never rejects the finding: neither shows what the exchange or the local check does. If
  the exchange or the local login doesn't exist or isn't mounted, cite the line that shows it.
- **Hardening note:** no login by default when no mode is configured, if the docs say so and nothing shows it exposed.

An affected package version whose settings rule the bug out is still an A03 upgrade.

**Fix:** upgrade `redis-commander` to 1.0.2 or later. In your own code, work out the modes once, stop at startup when one is
incomplete, and make unauthenticated mode an explicit choice:

```js
const basicOn = Boolean(cfg.basicUser || cfg.basicPasswordHash);
const basicReady = Boolean(cfg.basicUser && cfg.basicPasswordHash);
const ssoReady = Boolean(cfg.ssoEnabled && cfg.ssoIssuer && cfg.ssoVerifyKey);
if (basicOn && !basicReady) throw new Error('Basic auth is only partly configured');
if (cfg.ssoEnabled && !ssoReady) throw new Error('SSO is on but only partly configured');
// a parsed boolean, not a raw env string: "false" is truthy
if (!basicReady && !ssoReady && cfg.allowUnauthenticated !== true) throw new Error('No auth mode configured');
const authDisabled = !basicReady && !ssoReady;

// first line of the local credential check
if (!basicReady || !submitted.username || !submitted.password) return false;
```

Add a test per mode, SSO-only included: a request with no session gets 401, the exchange refuses a JWT with a bad signature or
the wrong issuer, and the local login refuses empty and missing fields. The identity-side review is `iam-audit`'s
`references/multi-mode-auth.md`.

## A07: OAuth/OIDC account linking and identity binding

Applies when the app signs users in through an external provider. Find every flow that ends in a session, the function that links an
external login to a local user, and the lookup that picks that user:

```bash
# callbacks, link functions and find-or-create helpers
rg -n -i -g '!node_modules' -e 'link_?(account|identity|user)' -e 'find_?or_?create' -e '(find|get)_?(user_?)?by_?(email|user_?name)' .
# where the verified flag is read; compare with the list of flows
rg -n -i -g '!node_modules' 'email_?verified' .
# mutable claims used as identity, and local-part matching
rg -n -i -g '!node_modules' -e 'preferred_?username' -e 'email.*split\(.@' .
# permissive modes, domain lists and auto-create
rg -n -i -g '!node_modules' -e 'strict_?security' -e 'allowed_?domains' -e 'auto_?create_?user' .
# known-affected products
rg -n -i -e 'teamhanko/hanko' -e 'pigallery2' -g 'go.mod' -g 'package*.json' -g '*.y*ml' -g '*Dockerfile*' .
```

The greps find code to read. Answer these from the code, once per flow:

1. Is a returning user found by a stored (`iss`, `sub`) pair, or for plain OAuth by provider plus its stable user id? `email`,
   `preferred_username` and `email.split("@")[0]` are not identities.
2. Is `email_verified` required to be `true` before the email is used to look up or link? A missing claim must fail. Check Flow API,
   mobile and headless endpoints separately from the web callback.
3. Is the issuer trusted for that email domain? A provider with open registration can't vouch for someone else's domain.
4. Does linking to an **existing** account require signing in to it first, or an explicit action while signed in?
5. Do the defaults hold? Look for a non-strict mode that is on by default, an empty domain list that allows everyone, and auto-create
   with an admin role.

CVE-2026-157933 ([VulnCheck](https://www.vulncheck.com/advisories/hanko-before-3.1.0-account-takeover-via-unverified-third-party-email-linking),
CVSS 4.0 9.3) is a "no" to 2 in Hanko < 3.1.0: `LinkAccount()` skipped the check for Flow API logins. CVE-2026-157907
([GHSA-9h9r-9997-89pw](https://github.com/bpatrik/pigallery2/security/advisories/GHSA-9h9r-9997-89pw), CVSS 4.0 9.2 per the CNA, Moderate
per the maintainer) is a "no" to 1, 2 and 5 in PiGallery2 >= 3.5.2, < 4.0.0: its default mode matched by username or email local-part.
Details are from issue #410.

- **`confirmed`:** a trace from a callback to a session for an existing account, chosen by an unverified or user-changeable claim, with
  the flow enabled. One flow is enough. For a product that others deploy, cite the default or the docs that allow it and record it as
  a condition.
- **`needs_validation`:** the code or version is affected, but which providers are on, whether they verify email, or the strict-mode and
  domain settings aren't in the repo. The plan is for the owner to report those settings, without any client secret.
- **`rejected`:** every flow finds users by (`iss`, `sub`), and linking to an existing account needs proof of ownership. Cite the line for
  each flow; a correct web callback doesn't clear the others. No external login configured also rules it out. An affected package
  version is still an A03 upgrade.
- **Hardening note:** email auto-linking from a single organization-controlled issuer that verifies email, limited to its own domains.

Prove it from code. Signing in or linking changes accounts, so a live test belongs on the owner's staging copy with test accounts.

**Fix:** upgrade Hanko to 3.1.0 or later. Upgrade PiGallery2 to 4.0.0 or later, then turn on strict security and set allowed domains:
with strict security off, 4.0.0 still trusts the username. In your own code, put the decision in one function that every flow calls:

```js
// claims come from an ID token whose signature, issuer, audience, expiry and nonce were already checked
const { iss, sub, email, email_verified } = claims;
const known = await identities.findByIssuerAndSubject(iss, sub);   // unique (iss, sub)
if (known) return startSession(known.userId);

// strict comparison: a missing claim and the string "false" both fail
if (email_verified !== true || !issuerMayVouchFor(iss, email)) return refuseSignIn();
// existing account: sign in to it first, then link. Never link on the match alone
if (await users.findByEmail(email)) return requireSignInThenLink({ iss, sub });
return createUserWithIdentity({ iss, sub, email, role: 'user' });
```

Test each flow with a new (`iss`, `sub`) that isn't bound to any account and tries to match an existing one: an unverified email, a missing
`email_verified`, a known email from another issuer and a username changed to match. None may reach the existing account. Also test that
a returning user already bound by (`iss`, `sub`) still signs in to their own account, even if their username or email changed or
`email_verified` is missing or `false`, since the binding is by (`iss`, `sub`). The exception is a separate access policy that
independently blocks them, such as a domain allow-list or account status check. In every case, the mutable claims must not send them to
a different account. The identity-side review is `iam-audit`'s `references/oidc-account-linking.md`.

## A02: Security header baseline (for fixes and hardening notes)

Missing headers are **hardening notes** unless you trace an impact (see SKILL.md A02). When recommending values,
start here and tune:

| Header | Value |
|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload`. Preload requires verifying every `*.example.com` serves HTTPS first |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` (defence-in-depth alongside CSP `frame-ancestors`) |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), browsing-topics=()`. `interest-cohort` is the legacy FLoC name (Chrome ≤ 100); current Chrome uses `browsing-topics` |
| `Content-Security-Policy` | Start with `frame-ancestors 'self'`. A full CSP needs a per-site script audit (inline `<style>`, JSON-LD, analytics) |

HSTS preload submission is sticky; removal takes months. Verify before submitting.

Where security headers live, by framework:
- Next.js: `next.config.{js,ts}` `headers()` block; `vercel.json` `headers`
- Rails: `config/initializers/secure_headers.rb`, `config/application.rb`
- Express: `app.use(helmet())`
- Django: `SECURE_*` settings in `settings.py`

Config only tells you what the app intends to send. Proxies, CDNs, and platform defaults add, strip, and merge
headers. The deployed header set is a `needs_validation` item with an owner-run `curl -sI https://<origin>/<path>`
check unless you actually ran it against an origin you're authorized to probe.

## A02: Rails admin-engine mounts

```bash
grep -E "mount .+::(Engine|Web|UI)|mount .+::App" config/routes.rb
grep -rn "Rails.env.production?" config/initializers/ | \
  grep -B1 -A5 "Auth::Basic\|authenticate\|secure_compare"
```

The README examples for PgHero, Sidekiq::Web, Flipper, and Mission Control all wrap auth in `if Rails.env.production?`,
which leaves staging, review apps, and preview deploys serving the admin UI anonymously. Fix: switch the guard to
`unless Rails.env.local?` (Rails 7.1+ helper for `development || test`), and add a fail-closed check that refuses
access when the auth env vars are unset.

## A03: Exposed dev server

Decide whether the dev server is reachable before filing its advisories under "build-time only":

```bash
# bind address in scripts and configs
rg -n --hidden -g '!node_modules' -g 'package.json' -g 'vite.config.*' -g 'webpack.config.*' \
  -e '--host' -e '\bhost:' -e 'next dev.* -H' .
# published ports (5173 is Vite's default; add the project's own)
rg -n --hidden -g '!node_modules' -g 'devcontainer.json' -g '*compose*.y*ml' -g 'Dockerfile*' \
  -e '5173' -e '--host' -e 'forwardPorts|appPort' .
# resolved versions, including copies a framework brings in
npm ls vite vite-plus --all
```

Read each hit. These greps show the *configured binding*, which is not the same as *verified reachability*:

- `true`, `0.0.0.0`, a bare `--host` or a LAN address listens beyond loopback. A firewall, NAT or an unpublished container
  port may still block it.
- `localhost` and `127.0.0.1` listen on loopback only. A tunnel (ngrok, cloudflared, `ssh -R`, a cloud IDE's port
  forwarding) or a reverse proxy on the same machine can still expose it, so look for those too.

Then pick the verdict for a vulnerable version:

- **`confirmed`:** the path from a network to the server is shown, by the repo (a wide bind plus a port published beyond
  loopback, or a tunnel or proxy config that targets the port) or by the owner.
- **`needs_validation`:** exposure is uncertain, such as a wide bind with no evidence of what can reach it, or loopback
  with signs of a tunnel or proxy. The blocker is "can another host reach the dev server port?". The plan is for the
  owner to list listeners (`ss -ltnp`, or `lsof -nP -iTCP -sTCP:LISTEN` on macOS), published ports and tunnels, then
  request the port from a second machine they own. `patch-sweep` records the same case as `unknown`. Recommend the bump
  and a loopback bind now; neither has to wait for the answer.
- **Normal-cadence bump, no exposure finding:** loopback, with no tunnel, proxy or published port in the repo. Note that
  `--host` or a tunnel can be started by hand and the repo won't show it.

For CVE-2026-140097, `vite-plus` is fixed in 1.5.1.

## A01: Hook-only authorization

A hook that rejects is only a control if the handler then doesn't run. Find guarded routes whose handler has no check of
its own:

```bash
rg -n -g '!node_modules' -e "addHook\(\s*['\"](onRequest|preParsing|preValidation|preHandler)['\"]" \
  -e '\b(onRequest|preValidation|preHandler)\s*:' .
# async hooks that can hold the reply
rg -n -g '!node_modules' -e "addHook\(\s*['\"](onSend|preSerialization)['\"]" -e '\b(onSend|preSerialization)\s*:' .
npm ls fastify --all
```

CVE-2026-133326 (GHSA-xf8g-mcp2-r5vm, CVSS 7.5) needs all of these: `fastify` >= 5.0.0 < 5.12.9 (4.x is affected too, end
of life, no fix), an async auth hook that rejects with `return reply.code(401).send(...)`, and a later async hook doing
I/O while it holds the reply (`onSend`, `preSerialization`, a session store). If the client disconnects in that window,
the protected handler runs. The attacker sees no response, so the impact is the handler's side effects, not a data read.

- **`confirmed`:** affected version, both hooks traced, and a handler with a side effect and no check of its own.
- **`needs_validation`:** the version or a plugin's hook can't be read from the repo. The plan is the staging test in
  `api-audit` ("Verify Fixes at Runtime").
- **Hardening note:** hook-only authorization on a version or framework with no known way past the hook. Read-only routes
  go here too. Exception: Next.js `middleware` / `proxy`, which follows check 2 in
  [frameworks/nextjs.md](frameworks/nextjs.md).

Fix: upgrade to 5.12.9 or later. Until then, re-check the decision in the handler, and keep async `onSend` /
`preSerialization` I/O off routes guarded by an async auth hook.

## A01: Presigned upload URLs that can copy

PickBucket (Act Security, 2026-12-14). A presigned PUT URL usually signs only `host`. On an affected S3-compatible server, an
extra unsigned `x-amz-copy-source: /<bucket>/<key>` header turns the upload into CopyObject, run as the key that signed the
URL, across buckets if that key reaches them. Find the signing code and the backend it targets:

```bash
# who signs
rg -n -g '!node_modules' -i -e 'presign' -e 'getSignedUrl' -e 'createSignedUploadUrl' .
# which backend: a custom endpoint or path-style addressing usually means it isn't AWS S3
rg -n -g '!node_modules' -i -e 'force_?path_?style' -e 'endpoint(_?url)?["\x27]?\s*[:=]' -e 'storage/v1/s3' \
  -e 'image:.*(minio|storage-api|ceph|rustfs)' .
```

Affected: `@supabase/storage-api` <= 1.89.9 (GHSA-3m3f-pjv4-x2fp, fixed in 1.89.10, hosted already fixed), open-source MinIO
(CVE-2026-97731, no upstream fix), Chainguard's MinIO fork before RELEASE.2026-09-22T19-25-18Z (CVE-2026-122267). Full
table: `patch-sweep`'s `references/pickbucket-dec-2026.md`. The Supabase advisory covers SigV4 presigned PUT URLs from the S3
endpoint; it doesn't describe supabase-js `createSignedUploadUrl`, so don't confirm on that call alone.

- **`confirmed`:** the URL reaches an untrusted client, the backend is an affected version, and the signer can read objects
  that client shouldn't (MinIO root, a Supabase S3 access key, any bucket-wide key).
- **`needs_validation`:** the server version or the key's policy isn't in the repo. The plan is reading both, or the test below.
- **`rejected`:** the backend is AWS S3 or a fixed version, or the signer's policy, cited by line, reads nothing beyond that
  user's prefix. A broad signer on a fixed backend is a hardening note.

**Safe test** (authorized targets, your own objects, a throwaway upload key, because it overwrites the destination):

```bash
# source: an object you own that the signing key can read
curl -sS -X PUT -H 'x-amz-copy-source: /<bucket>/<object-you-own>' "$PRESIGNED_PUT_URL" -w '\nHTTP %{http_code}\n'
```

Then read the uploaded object back. It is vulnerable when the source's content is there. A 200 alone isn't proof, since a
server may ignore the header and store the empty body. A 403 is inconclusive, even when the signer can read the source:
other authorization or signature failures return the same response. Keep the verdict at `needs_validation` until something
independent clears the backend: its running version checked against the advisory, or server logs or docs confirming that it
rejects the copy header itself.

Fix: upgrade the storage server, and sign uploads with a key scoped to that user's prefix with no read access beyond it.

## A01: SSRF allow-list bypass set

A real allow-list must reject **all** of these:

- Wrong scheme: `http://allowed.com/` (when only `https:` is expected)
- Embedded credentials: `https://user:pass@allowed.com/`
- `@`-host trick: `https://allowed.com@evil.com/` (hostname resolves to `evil.com`)
- Non-default ports: `https://allowed.com:8443/`
- Punycode/IDN spoof: `https://аllowed.com/` (Cyrillic а) or `xn--llowed-pdc.com`
- Trailing dot: `https://allowed.com./` (DNS-equivalent, often missed by string compare)
- Subdomain confusion: `https://allowed.com.evil.com/`
- Bracketed IPv6 literal: `https://[::1]/`
- Bare IPv4: `https://127.0.0.1/`
- Decimal-integer IPv4: `http://2130706433/` → 127.0.0.1
- Hex IPv4: `http://0x7f000001/`
- Octal IPv4: `http://0177.0.0.1/`; zero-padded `0010.0.0.1/` → 8.0.0.1 (octal!)
- IPv4-mapped IPv6: `http://[::ffff:127.0.0.1]/`. Block the whole `::ffff:*` range
- Trailing-dot hostname: `http://localhost./`, `http://metadata.google.internal./`
- Cloud metadata endpoints: AWS `169.254.169.254`, GCP `metadata.google.internal`, ECS `169.254.170.2`
- CGNAT range: `100.64.0.0` – `100.127.255.255`
- Link-local IPv6: `fe80::/10`; unique-local IPv6: `fc00::/7`

## Fix verification: XSS / sanitizer payload set

Run each through the configured sanitizer policy and confirm it's neutralized:

```
<img src=x onerror=alert(1)>
<a href="javascript:alert(1)">x</a>
<a href="data:text/html,<svg onload=alert(1)>">x</a>
<img srcset="javascript:alert(1) 1x,https://ok.com/a.png 2x">
<svg><script>alert(1)</script></svg>
<math><mtext></style><img src=x onerror=alert(1)></math>
<a href="//evil.com">protocol-relative</a>
<svg></svg><img/onerror=alert(1) src=x>
```
