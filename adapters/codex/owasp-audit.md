# owasp-audit

> Audit application source code against the OWASP Top 10:2025 categories — broken access control (incl. SSRF), security misconfiguration, software supply chain failures, cryptographic failures, injection, insecure design, authentication failures, software and data integrity, logging and alerting failures, mishandling of exceptional conditions — with recon, a coverage ledger, per-finding verification, and a findings.json report. Use when the user mentions 'OWASP,' 'OWASP Top 10,' 'security audit,' 'security review,' 'secure code review,' 'code security review,' 'vulnerability audit,' 'find vulnerabilities,' 'appsec review,' 'application security audit,' 'check for security issues,' 'review this PR for security,' 'pre-merge security check,' 'diff review,' 'broken access control,' 'IDOR,' 'SQL injection,' 'XSS,' 'SSRF,' 'webhook security,' or wants to check their codebase for common security weaknesses.

# OWASP Audit — Source Code Security Review

Perform a systematic security audit of application source code against the OWASP Top 10:2025. Every candidate is
traced, then independently challenged, before it becomes a finding. Coverage is recorded per surface and trust
boundary, so "clean" means someone actually read the code.

Cross-references:
- `api-audit` for a surface-driven pass over every API endpoint (shares the recon, verification, and orchestration references)
- `web-pentest` "Combined white-box + black-box mode" when you have both the source and a running instance you're authorized to test
- `business-logic-testing` to prove race conditions and logic flaws dynamically (A06)
- `dependency-audit` for the full A03 supply-chain picture; `secrets-audit` for leaked credentials
- `threat-modeling` for the principal / trust-boundary vocabulary used in recon
- `finding-triage` to take a single finding from this report to a defensible disposition

## Authorization and Mode

Only audit code the user owns or is authorized to review. Any live check (for example `curl -I` against a deployed
origin) needs the same authorization for that host and stays non-destructive.

Pick the mode before starting:

- **Guidance** (default): a question, a single file, or "how do I secure X". Answer directly. Findings still follow the
  verdict rules below. No ledger required.
- **Full audit**: the user explicitly asks to audit or security-review a codebase, a release, or a PR. Run the full
  workflow below.
- **Diff / PR-scoped**: the user wants a branch, PR, or commit range reviewed, or a pre-merge gate. Run the full workflow
  limited to the change, using [references/diff-review.md](references/diff-review.md).

If it's ambiguous, ask one question: guidance pass or full audit (and which profile)?

## Workflow (full audit)

1. **Scope**: what's in, what's out, mode, and run profile
2. **Recon**: write `architecture.md` and `coverage.json` before hunting
3. **Hunt**: work the category checklist unit by unit (subagents for large codebases)
4. **Verify every finding**: an independent refutation pass gives each candidate one verdict
5. **Coverage critic**: look for unmapped surfaces and thin coverage
6. **Write and validate `findings.json`**
7. **Render the report** from the JSON

Write everything to `security-audit/` at the repo root (ask whether to commit or gitignore it). Re-runs read the prior
files from there.

### Step 1 — Scope

- Language, framework, runtimes, deploy target
- In scope / out of scope, with a reason for each exclusion
- Mode (full or diff) and **run profile**: `quick`, `standard` (default), or `deep`. Profiles change breadth and
  redundancy, never the evidence bar. See [references/orchestration.md](references/orchestration.md).
- Prior run? Load the previous `findings.json` and `coverage.json` and carry forward by fingerprint (orchestration.md
  "Re-runs and carry-forward"). Never re-raise a rejected claim whose control is unchanged.

### Step 2 — Recon (read-only)

Before grepping for vulnerabilities, map the system ([references/recon-and-coverage.md](references/recon-and-coverage.md)):

- Every lower-trust principal (anonymous, user, other tenant, webhook sender, job runner) and the `file:line` where its
  controls live
- Entry surfaces: routes, server actions, loaders, tRPC procedures, GraphQL resolvers, webhooks, jobs, cron, uploads
- Sinks: DB writes/raw queries, exec, filesystem, outbound HTTP, HTML rendering, email, paid third-party calls, redirects
- What's deployed vs what's in the repo (proxy, CDN, IdP, env). These become `needs_validation` blockers later
- **Frameworks and BaaS.** Match `package.json` dependencies and config files against the detection table in
  [references/frameworks/README.md](references/frameworks/README.md) (for example `next` + `next.config.*` → Next.js,
  `@supabase/*` or `supabase/config.toml` → Supabase). Load only the matching playbooks, add their surfaces to the
  ledger, and work their checks in Step 3. Their findings use the same categories, verdicts, and format as the rest

Write `architecture.md` (≤ ~1,000 words) and seed `coverage.json` with one `planned` unit per surface × boundary ×
OWASP category.

### Step 3 — Hunt

Work through the [Audit Checklist](#audit-checklist) **per ledger unit**, not per category in the abstract. For each
unit, read the entrypoint, follow data to every sink, and record what you checked even when nothing is wrong.

- Large codebase: split units across isolated hunter subagents, unauthenticated surfaces first. Only the coordinator
  writes `coverage.json` / `findings.json`. Hunter prompt, result shape, and the sequential fallback are in
  [references/orchestration.md](references/orchestration.md).
- Source **and** a running app available (and authorized): use `web-pentest` "Combined white-box + black-box mode" so
  code findings guide live tests and live anomalies prioritize code review.
- A candidate needs a lower-trust principal, the input they control, the control that should stop them, the boundary
  crossed, the affected resource, and a concrete result. Missing any of these, it's a hardening note or needs
  validation, not a finding.

### Step 4 — Verify every finding

Before anything reaches the report, run the per-finding refutation pass in
[references/verification.md](references/verification.md). One fresh verifier per candidate (a subagent where
supported; otherwise a separate step that doesn't re-read the hunting notes). It re-reads every cited `file:line`,
names the strongest control on the path, and returns exactly one verdict. Apply the fixed exclusion rules (test,
generated, vendored, docs) first. In Claude Code, dispatch the plugin's read-only `finding-verifier` subagent per candidate.

| Verdict | Bar | Severity |
|---|---|---|
| `confirmed` | Complete entrypoint → control → sink → impact trace, or a PoC | Yes, per [references/severity-calibration.md](references/severity-calibration.md) |
| `needs_validation` | Code supports it; one decisive fact lives outside the code. Requires `blockers[]` + an owner-run `validation_plan` | No |
| `rejected` | A named control at a named location runs on every reachable path and fails closed | No; kept so re-runs don't re-raise it |

Rules that matter most:
- "Potential" is retired. Use **Needs validation**, and only with a concrete blocker and plan. It's not a parking place
  for a hunch.
- Library trust, a control on a different path, a control at the wrong time, a fail-open control, a safe sibling,
  missing information, difficulty, "operator-configurable", and "internal" do **not** rule a candidate out.
- Record `counterevidence` on every verdict. A static-only trace caps `confidence` at medium.
- An upgrade (higher verdict or severity) needs a **new** verifier.
- Gaps with no traced impact close as **hardening notes** (not findings, no severity).

### Step 5 — Coverage critic

Before writing the report, run the critic in [references/recon-and-coverage.md](references/recon-and-coverage.md)
over `architecture.md` + `coverage.json`: unmapped entry points, unchecked sibling paths, `covered` units with thin
checks, unjustified exclusions, candidates without verdicts. Add missing units and review them (or mark them
`deferred` with a reason). `covered` requires non-empty `reviewed_paths` and at least one check.

### Step 6 — Write and validate `findings.json`

Write every verdict record to `security-audit/findings.json` (sorted by fingerprint; format in
[references/findings-format.md](references/findings-format.md)), then validate both files:

```bash
# <skill-dir> = this skill's folder, e.g. .claude/skills/owasp-audit
node <skill-dir>/references/validate-findings.mjs security-audit/findings.json
node <skill-dir>/references/validate-coverage.mjs security-audit/coverage.json
```

Fix every validation error before writing prose. Fingerprints name the root cause and never include line numbers,
severity, or verdict. Optional SARIF export for GitHub code scanning: `references/to-sarif.mjs` (see findings-format.md).

### Step 7 — Render the report

Render `report.md` from `findings.json`, `coverage.json`, and `hardening-notes.md` using the [Output Format](#output-format).
The JSON is the source of truth: prose never changes a verdict, severity, blocker, or demonstrated impact. If they
disagree, fix the JSON, re-validate, and re-render.

## Audit Checklist

For each unit, grep for the patterns below, then read the flagged files and trace them.

Categories follow the **OWASP Top 10:2025**. Tag findings and coverage units `A01:2025` … `A10:2025`. Mapping for reports that
used the 2021 list: A01 → A01 (SSRF, 2021's A10, is now part of A01); Cryptographic Failures A02 → A04; Injection A03 → A05;
Insecure Design A04 → A06; Security Misconfiguration A05 → A02; Vulnerable Components A06 → A03 Software Supply Chain
Failures (broader); A07 and A08 keep their numbers; A09 is now Logging and *Alerting* Failures; A10 Mishandling of
Exceptional Conditions is new.

### A01: Broken Access Control
- Missing authorization checks on endpoints or routes
- IDOR — user-controlled IDs without ownership verification
- **Auth-check ordering.** Verify the authorization check runs *before* any branch that can reveal whether the resource exists, what state it's in, or any other resource-specific metadata. Returning 404 for "not found", 400 for "wrong state", and 401 for "not authenticated" is itself a leak — an attacker enumerates resource IDs and learns states without ever passing the auth gate. Recommended response shape: uniform 404 for everything an unprivileged caller should not see.
- **Framework RPC surfaces that don't appear as routes.** Server actions and equivalents are publicly-exposed RPCs that file scans miss. Enumerate and audit each one for auth + ownership:
  - Next.js: every exported function in a file with `'use server'`
  - Remix / React Router: every `action` / `loader` export
  - tRPC: every procedure
  - GraphQL: every resolver
  - Rails: non-resource controller actions
- **Authorization enforced only in a framework hook.** In Fastify, an `onRequest` / `preHandler` auth hook can reject and the handler can still run: in `fastify` >= 5.0.0, < 5.12.9 (CVE-2026-133326; 4.x too, no fix) a client that disconnects early gets past an async auth hook when a later async hook holds the reply. Re-check the decision inside any handler with side effects. For Express middleware the same re-check is defense in depth only; this bypass is not shown there. Next.js `middleware` / `proxy` is stricter: the vendor says it is not an authorization boundary and no longer issues advisories for bypasses, so report Proxy-only authorization without waiting for a CVE ([references/frameworks/nextjs.md](references/frameworks/nextjs.md), check 2). Conditions, greps and verdicts: [references/checklist-details.md](references/checklist-details.md#a01-hook-only-authorization).
- **IDOR via foreign keys in mutation payloads.** Form posts a foreign-key UUID (`categoryId`, `projectId`, `teamId`, `organizationId`) → server validates ownership of the primary record but blindly accepts the FK → ORM relation join later surfaces another tenant's data. Look for `formData.get("<id>")` / `body.<id>` passed straight to insert/update without a preceding `findFirst({ where: { id, userId } })`. For ORM relation joins (Drizzle `with:`, Prisma `include`, ActiveRecord `includes`), trace whether the join target is filtered by the same tenant/ownership predicate as the parent query.
- **Inbound webhooks authenticate the caller before DB or paid work.** Email, SMS, payment, and git webhooks that identify the account from the payload (`to` address, slug) but never verify the provider's signature over the **raw** body let anyone trigger paid work and create records in another account. Provider signature table and raw-body capture: [references/webhooks-and-parsers.md](references/webhooks-and-parsers.md#2-inbound-webhook-triggers-paid-work-without-authenticating-the-caller-a01--a07). Grep: `inbound`, `parse`, `sendgrid`, `mailgun`, `postmark`, `/api/.*email`, `multer(`, `bodyParser: false`.
- Missing CSRF protections on state-changing requests
- Role checks only on the frontend, not enforced server-side
- Open redirect via post-auth return-to parameter — `?from=`, `?next=`, `?returnTo=`, `?continue=`, `?redirect=` passed unsanitized to `redirect()` / `Response.redirect()`. Restrict to same-origin paths under the expected scope, normalize (`new URL(target, "http://localhost").pathname`) to defeat traversal like `/admin/../foo`. Also reject control bytes in the path before redirect: tab/newline/null (`\t`, `\n`, `\0`) — URL parsers strip these and collapse `/\tevil` into protocol-relative `//evil`; null bytes can turn the redirect into a 500. Reject any byte in `[\x00-\x1F\x7F]`, any backslash, and any percent-encoded slash/backslash (`%2f`, `%5c`).
- **File writes to a computed path with no canonical boundary.** `../` checks don't stop a symlink inside the upload or export root, or a path joined from an id, filename or archive entry with nothing resolving it. Look for `writeFile`, `createWriteStream`, `fs.rename`, `open(..., "w")`, `shutil.move` and archive extraction where the target comes from `path.join` / `os.path.join` over a variable. Not a finding when the code resolves the real path (`realpath`, `fs.realpath`, `os.path.realpath`) and checks it still starts with the allowed root before writing, or refuses symlinks (`O_NOFOLLOW`, `lstat`).
- **Presigned upload URLs that can copy (PickBucket).** On many S3-compatible servers (self-hosted Supabase Storage before 1.89.10, open-source MinIO), the holder of a presigned PUT URL can add an unsigned `x-amz-copy-source` header and copy any object the signing key can read into their upload slot. AWS S3 returns 403. Trace who receives the URL, which backend and version serves it, and what the signing key can read. Grep: `getSignedUrl`, `presign`, `forcePathStyle`. Greps, verdicts and a safe test: [references/checklist-details.md](references/checklist-details.md#a01-presigned-upload-urls-that-can-copy).
- **Cache keys with no tenant in them.** An app or Redis cache keyed only by name, slug or record id (`cache.get("report:" + id)`, `redis.set("settings:" + name)`) serves one tenant's cached data to another, or lets one tenant poison another's entry. Grep: `redis.get`, `redis.set`, `cache.get`, `unstable_cache`, `lru-cache`, `cacheKey`. Trace whether the cached value is user- or tenant-specific. Not a finding when the key includes the user, team or tenant id, or the value is the same for everyone.
- Grep for: direct object references, missing auth middleware, user ID from request params, `redirect(.*from`, `redirect(.*next`, `redirect(.*returnTo`

#### SSRF (A10 in 2021; part of A01 since 2025)
- User-controlled URLs passed to server-side HTTP requests
- Missing URL validation and allowlisting
- Allow-lists that only check hostname. A real allow-list rejects wrong schemes, embedded credentials, `@`-host tricks, non-default ports, punycode/IDN spoofs, trailing dots, subdomain confusion, IPv6 literals, decimal/hex/octal IPv4, IPv4-mapped IPv6, cloud metadata endpoints, CGNAT, and link-local/unique-local IPv6. Full test set: [references/checklist-details.md](references/checklist-details.md#a01-ssrf-allow-list-bypass-set).
- Fetch-time guards: `redirect: "error"` (don't follow attacker-controlled redirects), explicit timeout, no following 3xx into the metadata service
- Note the TOCTOU between validation and fetch — DNS can resolve differently between the two (DNS rebinding). For high-risk callers, pin the resolved IP and connect by IP with `Host:` header, or use a vetted proxy
- **Image-optimizer-as-proxy** (Next.js, Nuxt, SvelteKit): `next.config.{ts,js}` with `images.remotePatterns: [{ hostname: '**' }]`, `domains: ['*']`, or any wildcard entry lets attackers route arbitrary URLs through your CPU/bandwidth.
  - Grep for: `remotePatterns`, `domains:` in image config
  - Fix: pin to specific known hostnames; leave empty if all images are local.
- Grep for: `fetch(`, `axios(`, `http.get(`, `urllib`, `requests.get(` with user input

### A02: Security Misconfiguration
- Debug mode enabled in production configs
- Overly permissive CORS policies (`Access-Control-Allow-Origin: *`). A finding only when credentials are allowed or a sensitive, non-public response is readable cross-origin; otherwise a hardening note.
- **Missing HTTP security headers** (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) are **hardening notes**, not findings, unless you trace an impact (e.g. missing `frame-ancestors` on a page with a one-click sensitive action → clickjacking; missing CSP where a confirmed XSS sink exists). Baseline values and where headers live per framework: [references/checklist-details.md](references/checklist-details.md#a02-security-header-baseline-for-fixes-and-hardening-notes).
- **Deployed headers are a `needs_validation` item.** Config shows intent; proxies, CDNs, and platform defaults change what's actually sent. Unless you ran it against an origin you're authorized to probe, record a blocker ("headers actually served at `/embed`") and an owner-run check: `curl -sI https://<origin>/<path> | grep -iE 'content-security-policy|x-frame-options|strict-transport'`, with the expected output for confirmed vs rejected.
- Default credentials or configurations shipped
- Verbose error messages exposing stack traces or internals — including validation libraries echoing schema details (e.g. Zod `err.issues`, Joi error trees) to clients
- **Runtime-API mismatch.** Code running in Edge / Workers / V8-isolate runtimes can't load Node-only modules. Imports of `node:crypto`, `node:fs`, `node:buffer`, `node:net`, etc. inside Next.js `middleware.ts` / Cloudflare Workers / Vercel Edge functions compile cleanly and fail at first request with `Failed to load external module`. Audit middleware and edge-marked routes for Node-only imports; prefer Web Crypto (`crypto.subtle`) for portable code
- **Rails admin-engine mounts.** Grep `config/routes.rb` for engine and dashboard mounts (PgHero, Sidekiq::Web, Flipper UI, Mission Control, Audit1984) and verify the auth middleware in the corresponding initializer applies in *every* environment reachable from the internet — not just production. The upstream README examples wrap auth in `if Rails.env.production?`, leaving staging, review apps, and preview deploys anonymous. Fix: `unless Rails.env.local?` plus a fail-closed check when auth env vars are unset. Grep commands: [references/checklist-details.md](references/checklist-details.md#a02-rails-admin-engine-mounts).
- **Rails Active Storage uploads (ImageMagick and FFmpeg).** `:mini_magick` plus untrusted uploads, and the default video and audio analyzers, are check 6 of the Rails playbook: [references/frameworks/rails.md](references/frameworks/rails.md#6-upload-processing-imagemagick-and-ffmpeg-policy-a02-a05). GHSA-f3w6-w445-fwh9 / CVE-2026-122006 and GHSA-v924-7rp8-4mxh / CVE-2026-126186, fixed in activestorage 8.0.5.2 and 8.1.4.1.
- **Uploads that reach Ghostscript (any stack).** ImageMagick with the PS/EPS/PDF/XPS coders or `gs` delegate allowed, Pillow pixel operations (`load()`, `thumbnail()`) on untrusted files, libvips with `magickload`, and PDF or attachment thumbnailers all hand content to Ghostscript by its bytes, not its file name. Below 10.08.0 that is command execution as the renderer (Upload2Shell, CVE-2026-125396). Flag the route, who can upload, and whether the policy denies the coders; Pillow code should pass `formats=[...]` to `Image.open()`. Host version checks and fix order: `patch-sweep`'s `references/ghostscript-upload2shell.md`.
- **Concurrent-execution races on paid endpoints.** When an endpoint triggers paid downstream work (LLM calls, third-party APIs, scrape jobs), look for `SELECT` followed by a `runX()` call without an intervening atomic claim, and unconditional `UPDATE … SET status='processing'` writes. Two concurrent requests can both pass the read-side check and both run. Fix: conditional `UPDATE … WHERE id = ? AND status = 'pending' RETURNING …`, or a Postgres advisory lock. Charge rate-limit budget only on a successful claim so polling and retries don't burn quota. (Listed under A02 because the failure manifests as a misconfigured invariant guard; the race spans A02 / A06 / A08. Prove it dynamically with `business-logic-testing`.)
- **Source-tree hygiene.** Grep for sync-conflict duplicates and dead code that could let a reviewer fix the canonical file while leaving a vulnerable copy in place:

  ```bash
  find . \( -name '* 2.*' -o -name '* 3.*' -o -name '*.orig' \
       -o -name '*~' -o -name '*.bak' \) -not -path '*/node_modules/*'
  ```

  Treat findings as A02 — the canonical file may be patched while the duplicate retains the vulnerability.
- **Next.js `headers()` rule merging.** Rules in `next.config.ts` `headers()` match per route and *merge* — a more-specific rule does not override headers it doesn't redeclare. Shipping `frame-ancestors 'none'` + `X-Frame-Options: DENY` in a `/:path*` default plus `frame-ancestors *` in a `/embed` override results in both `frame-ancestors *` and `X-Frame-Options: DENY` on the embed route (contradicting; older browsers may break framing). Config inspection alone misses the merge, so this is `needs_validation` until someone runs `curl -sI https://<origin>/embed` against the deployed origin. Fix: set XFO in every rule or drop it entirely (CSP `frame-ancestors` supersedes on modern browsers).
- **Auth middleware that doesn't exempt bearer/HMAC routes.** Cron jobs, Stripe / GitHub webhooks, and any route that authenticates via bearer token or HMAC need to be excluded from session-cookie middleware. Symptom: those routes silently 302 to `/login` on every deploy or scheduled invocation, the route-level signature check never runs, and the integration appears to "work" until it doesn't.
- **Bearer-token compare with unset env interpolation.** Comparisons that interpolate `process.env.X` without a presence check — `\`Bearer ${process.env.WEBHOOK_TOKEN}\`` — resolve to a literal `"Bearer undefined"` when the env var is missing. An attacker who guesses the env-not-set condition can replay that literal string. Assert presence at module load: `if (!process.env.WEBHOOK_TOKEN) throw new Error(...)`.
- **Security switches read as truthy strings.** Env vars are strings, and in JS `"false"` and `"0"` are truthy, so `if (process.env.DISABLE_LOGIN_CHECK)` or `SKIP_SIGNATURE_CHECK` turns the check off when someone sets it to `false`. Grep: `if (process.env.`, `!!process.env.`, `Boolean(process.env.` near names like `DISABLE_`, `SKIP_`, `BYPASS_`, `INSECURE`, `AUTH`, `VERIFY`. Not a finding when the value is parsed explicitly (`=== "true"`, or a schema that accepts only `"true"` / `"false"`; note `z.coerce.boolean()` and `Boolean()` still turn `"false"` into `true`), or the var only turns a check on.
- **API routes returning HTML 302 redirects instead of JSON 401.** Auth middleware that 302s every unauthenticated request to `/login` breaks `fetch` clients (they follow the redirect and consume HTML), obscures auth state in monitoring, and lets attackers learn endpoint existence by 302 vs 404. API routes should return `401 application/json` with a machine-readable body.

### A03: Software Supply Chain Failures
- Supply chain covers more than known-CVE versions: the build, the registry, and everything that runs at install or CI time.
- Run `npm audit` (Node), `pip audit` (Python), or equivalent. These query the registry, so they need network. In a no-network run, read the lockfile for versions you know are vulnerable, record each one as `needs_validation` with "advisory data not checked" as the blocker and the audit command as the plan, and mark the A03 advisory unit `deferred` (the run is then partial). Don't call A03 clean from the lockfile alone.
- Check lock files for known vulnerable dependency versions
- Flag dependencies with critical CVEs
- Run `npm audit --omit=dev` alongside `npm audit` and triage by reachability:
  - Runtime-reachable (in `dependencies`) — must fix
  - Dev server exposed to a network (Vite `--host` / `server.host`, webpack-dev-server, `next dev -H 0.0.0.0`, or a devcontainer, compose file or cloud dev box that publishes the port) — must fix. It is a live server running as the developer, next to `.env`, SSH keys and AI tool logins. Affected by CVE-2026-140097 (GHSA-p4f5-76q4-ffq7, remote code execution, exploited in the wild): `vite` >= 4.0.0 < 6.4.6, >= 7.0.0 < 7.3.8, >= 8.0.0 < 8.1.7, >= 8.2.0 < 8.2.5 and >= 8.3.0 < 8.3.7; `vite-plus` < 1.5.1. If the repo doesn't show whether a network can reach the server, record it as `needs_validation`. Greps: [references/checklist-details.md](references/checklist-details.md#a03-exposed-dev-server); clean-up: `patch-sweep`'s `references/vite-dev-server.md`
  - Build-time-only (Vite with the dev server on loopback and no tunnel or proxy in front, esbuild via drizzle-kit, postcss) — usually defer
  - Dev-only (linters, test libs) — defer
- For the full CVE picture and triage by reachability, invoke `dependency-audit`. Known-CVE versions are a one-line sanity check here.
- Missing integrity checks on CI/CD pipelines
- No lockfile integrity verification (SRI hashes)
- Third-party scripts and styles loaded from a CDN without Subresource Integrity (`<script src=… integrity="sha384-…" crossorigin>`), or from a host that serves different content per request.
- Install-time code (`postinstall`, `prepare`, `setup.py`, build plugins) and dependency confusion / typosquats: hand off to `dependency-audit`.
- Grep for: `<script src="https://`, `integrity=`, `"postinstall"`, `uses: .*@(main|master|v\d+)$` in `.github/workflows/`

### A04: Cryptographic Failures
- Hardcoded secrets, API keys, or passwords in source. Confirm the key type (publishable vs restricted vs secret) and the authority it grants before rating it: a public identifier called a "key" is not a secret.
- Weak hashing (MD5, SHA1 for passwords instead of bcrypt/argon2/scrypt)
- For bcrypt, also check the cost factor. OWASP 2024 guidance is ≥ 12 (cost 10 ≈ 10ms / 100 hashes/sec/core for an attacker)
- **Type coercion in cryptographic-verification paths.** Numeric parsing (`parseInt`, `Number`, `parseFloat`) silently produces `NaN` for garbage input, and `NaN` compares as `false` for both `<` and `>`. A timestamp-freshness check `if (Math.abs(now - parsed) > tolerance) return false` *fails to reject* `NaN` — because `NaN > tolerance` is `false`. Grep for: `parseInt|parseFloat|Number\(.*\)` inside `verifySignature` / `validateToken` / signed-cookie / JWT-claim code. Each numeric extraction must be followed by `if (!Number.isFinite(parsed)) return false` before any inequality. Same family: `parseInt('0x123', 10) === 0`, `parseInt('1e10', 10) === 1`, `parseFloat('Infinity') === Infinity`.
- Sensitive data in logs, URLs, or localStorage
- Missing encryption at rest or in transit
- **Before recommending `VERIFY_PEER` for a TLS connection,** identify the cert issuer at the deployment target. Many managed services ship self-signed cert chains at lower tiers (Heroku Redis Mini/Hobby, some ElastiCache configurations, Supabase legacy) — `VERIFY_PEER` fails there without an explicit `ca_file:` pin. When `VERIFY_PEER` is genuinely infeasible, present three remediation options in priority order:
  1. Upgrade the plan or pin the CA bundle — restores cert verification
  2. Accept the risk explicitly — leave `VERIFY_NONE` with (a) an in-line comment at every call site, (b) a documented compensating control (private network, internal-only routing), (c) a follow-up issue tracking re-verification conditions
  3. Restrict the network path — private subnet / VPC peering / no public exposure

  Never quietly recommend `VERIFY_PEER` without checking that the cert chain at the deployment target is verifiable.
- Grep for generic secret names AND known provider key prefixes:
  - Generic: `password`, `secret`, `api_key`, `private_key`, `MD5`, `SHA1`, `base64`
  - Stripe: `sk_live_`, `sk_test_`, `rk_live_`, `whsec_`
  - GitHub: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`
  - AWS: `AKIA[0-9A-Z]{16}`, `ASIA[0-9A-Z]{16}`
  - Google Cloud: `AIza[0-9A-Za-z\-_]{35}`, service-account JSON (`"type": "service_account"`)
  - Slack: `xox[baprs]-`, `xoxe.xoxp-`
  - OpenAI / Anthropic: `sk-`, `sk-ant-`
  - Vercel: `vercel_blob_rw_`
  - Run via `git ls-files | xargs grep -lE 'sk_live|ghp_|AKIA[0-9A-Z]{16}|sk-ant-' 2>/dev/null` so binaries and gitignored files don't pollute output.
- **Include non-source file extensions in the sweep.** Rails `cable.yml` / `database.yml` / `storage.yml`, Kubernetes manifests, and Vercel / Netlify deploy configs routinely contain TLS or cert config that a source-only sweep misses:

  ```bash
  grep -rn "VERIFY_NONE\|verify_mode" --include="*.rb" --include="*.yml" --include="*.yaml" \
    --include="*.toml" --include="*.json" .
  ```

### A05: Injection
- **SQL injection:** raw queries with string concatenation, missing parameterized queries
- **NoSQL injection:** unsanitized user input in MongoDB/Convex queries
- **Command injection:** `exec()`, `spawn()`, `system()` with user input
- **Names, not values.** Bound parameters and value quoting don't cover identifiers or flag names. Look for request-derived column, table or `ORDER BY` names (`addColumn(`, `Object.keys(req.body)` driving a query) and for options objects forwarded from JSON into a CLI wrapper (wkhtmltopdf, ImageMagick, ffmpeg) that turns each key into a flag. Fix: map the user's choice to a fixed identifier or flag; never pass a user-keyed object through. Examples: `tedious` >= 1.3.0, < 20.4.2 (CVE-2026-150443) and `node-wkhtmltopdf` 0.3.0 to 0.4.0 (CVE-2026-18407, no fix). Greps and verdicts: [references/checklist-details.md](references/checklist-details.md#a05-names-not-values).
- **Mapping args in Python logging.** `logger.info('webhook received', payload)` looks harmless, but a handler or processor that merges the mapping's keys into its own record attributes lets the caller overwrite the message template. In Pydantic `logfire` >= 0.27.0, < 6.0.1 (CVE-2026-156488) that template is then formatted with `str.format()` syntax: code execution under some conditions, data disclosure or DoS. Flag `LogfireLoggingHandler` with a user-keyed dict as the logging args, and Loguru (`enqueue=True`) or structlog with `**user_dict`. Fix: upgrade, and pass the dict positionally (`logger.info('webhook: %s', payload)`). Greps and verdicts: [references/checklist-details.md](references/checklist-details.md#a05-mapping-args-in-python-logging).
- **XSS:** unescaped user input in HTML, `dangerouslySetInnerHTML`, `v-html`.
- **Inline-script breakout via `JSON.stringify`.** Any `<script type="application/ld+json">` or `<script>window.__DATA__ = ...</script>` that interpolates server data through `JSON.stringify` is vulnerable — `JSON.stringify` does NOT escape `<`, `>`, `&`, U+2028, or U+2029. A stored title containing `</script><script>alert(1)</script>` will break out. The "internal-only object" framing only saves you when every field is guaranteed never to come from user-editable input.
  - Grep for: `application/ld+json`, `__html: JSON.stringify`, `window.__` + `JSON.stringify`
  - Fix: wrap with an escape helper that replaces `<>&  ` with their `\uXXXX` Unicode escapes before injecting.
- **Rails ERB sinks:** `raw()`, `.html_safe`, `<%==`, `sanitize` with a permissive allowlist, and `simple_format` on user input. Grep for these alongside `dangerouslySetInnerHTML` / `v-html`.
- **Sanitizer choice.** When remediating an HTML/SVG XSS sink, the fix MUST use a vetted parser-based sanitizer (DOMPurify / isomorphic-dompurify / sanitize-html for JS; bleach for Python). Reject regex-based sanitizers in code review. If unavoidable, a regex sanitizer must:
  - Treat `[/\s]` (not just `\s`) as the attribute-name separator — HTML accepts `/` between tag name and first attribute: `<img/onerror=…>`
  - Strip both SVG- and HTML-namespace dangerous elements (`<img>`, `<body>`, `<video>`, `<iframe>`) — HTML elements instantiate even in SVG-rendering contexts
  - Include a final fallback pass that strips any `on*=` regardless of surrounding context
  - Be paired with `Content-Security-Policy: script-src-attr 'none'` as a browser-level backstop
- **Runtime vendor/third-party content rendered in privileged UIs (A05/A08).** Announcements, "what's new" banners, promo notices and remote config fetched at runtime and rendered in an admin UI skip code review, lockfiles, signing and file-integrity checks. Treat every feed as untrusted, even your own company's: HTTPS only, plain text or a strict sanitizer allowlist (read custom ones: Popup Maker's `wp_kses()` list permitted `<script>`). Script running in an admin session is a takeover path, not Medium. Greps and rules: [references/checklist-details.md](references/checklist-details.md#a05-runtime-remote-vendor-content).
- **SVG uploads as stored XSS.** SVG files can carry `<script>` / `onload`. Most blob / object storage serves uploads with the declared content-type. Reject `image/svg+xml` in upload allow-lists unless you have a sanitizer (e.g. DOMPurify SVG profile) and serve with `Content-Disposition: attachment`.
- **Sanitize on write AND on render.** For stored XSS / injection, sanitize at the trust boundary (write to DB) AND at the render boundary (defense in depth). On finding a stored-XSS bug, plan a one-time backfill migration to sanitize existing data — render-only fixes leave poisoned rows that any new render path will re-expose.
- **Rails JSON-LD breakout:** inside `<script type="application/ld+json">`, do NOT use `j` / `escape_javascript` for field values — it emits `\'` and `\$` (valid JS, invalid JSON). Use `json_escape(schema.to_json).html_safe`; full idiom and round-trip check in [references/checklist-details.md](references/checklist-details.md#a05-rails-json-ld-idiom).
- **Template injection:** user input in template literals
- Grep for: `exec(`, `eval(`, `innerHTML`, `dangerouslySetInnerHTML`, `$where`, raw SQL strings

### A06: Insecure Design
- Authentication flows with logic flaws
- Missing rate limiting on sensitive endpoints (login, password reset, API)
- Business logic constraints only enforced client-side
- **Request parsers have explicit limits (multipart, urlencoded, JSON depth/size).** A 78-byte multipart request with `x[1000000]=1` parsed into a million-element array (~5 MB of JSON) that the handler stored before validating it. Proxy size caps don't stop amplification. Check `multer`/busboy/formidable `limits`, `.none()` for unused files, `qs`/`body-parser` `parameterLimit`/`depth`, Rack param limits; validate an allowlisted payload before logging or storing. Per-framework table: [references/webhooks-and-parsers.md](references/webhooks-and-parsers.md#1-request-parsers-without-explicit-limits-a06--a02).
- **Background / fire-and-forget jobs** inherit the caller's auth context but lose the request-scoped guards. Re-check authorization inside the job, not just at enqueue. Grep for: `Promise.all(...).catch(`, `void someAsync(`, `.catch(noop)`, queue `enqueue(` without re-auth in the worker.
- **Sister-route audit.** When you find a state-machine or immutability guard on one handler (e.g., `WHERE … AND signedAt IS NULL` on `PUT /api/foo/[id]`), grep for every other handler that writes the same table:

  ```bash
  rg 'update\(\s*tableName\b|\.update\(tableName' --type ts -B1 -A8
  ```

  Each call site needs the same guard, the same `userId` predicate, and the same conflict-handling (`returning()` + 0-rows check). Common offender: a `POST /:id/send` or `POST /:id/convert` route that ships after the `PUT` was hardened and was never re-audited.
- **External-resource-create TOCTOU with billing implications.** Any handler that does "SELECT to check, then `provider.create()`, then INSERT to record the new resource ID" can create orphan resources on the provider side under concurrency. Stripe accounts, Auth0 / Clerk users, SendGrid templates, S3 buckets — all bill or count toward quota whether you stored the ID or not. Fix pattern:
  1. Claim first with `INSERT … ON CONFLICT DO NOTHING` (DB UNIQUE constraint is the lock)
  2. Call the provider
  3. Persist with optimistic guard: `UPDATE … SET externalId = ? WHERE externalId IS NULL` and check 0-rows
  4. On race-loss, clean up the orphan via `provider.delete(id)` best-effort; log on cleanup failure
- **Worker-queue state transitions need atomic claim.** Any cron / worker polling pending rows must atomically claim each row before processing. `SELECT` + `process()` + `UPDATE` is a race — two workers (or two overlapping cron invocations) both see the same pending row and both call out, causing duplicate delivery. Fix: `UPDATE … SET status='processing' WHERE id=? AND status='pending' RETURNING …` — Postgres `RETURNING` lets you claim and read in one round-trip. If the UPDATE returns 0 rows, someone else got it. Alternative: `SELECT … FOR UPDATE SKIP LOCKED` (Postgres / Cockroach) for higher-throughput queues.
- **Race patterns need proof.** A static read of a check-then-act race is a `confirmed` finding only with a complete trace; to demonstrate it (parallel requests, double-spend, limit overrun) against an authorized running instance, use `business-logic-testing`.
- **Many writers to one lifecycle.** When a record's state is written from several places (handlers, webhooks, crons, workers), build the writer table in `business-logic-testing` ("Before Step 3 — Rebuild the state machine from the code") instead of checking one route at a time.
- **Multi-tenant webhook signature matching.** When an unauthenticated webhook endpoint identifies its tenant by trying each tenant's secret in turn, every request — including garbage — does O(N) DB lookups + O(N) HMAC computations. Attackers flood with random signatures and amplify CPU/DB load without ever passing auth. Defences (compose them):
  1. **Signature-shape prefilter** before any DB work — reject signatures that aren't the exact length/charset the provider sends (e.g., `/^[a-f0-9]{64}$/i` for HMAC-SHA256 hex)
  2. **Hard cap** on per-request signature checks (e.g., `LIMIT 200`)
  3. **Per-IP rate limit** on the endpoint
  4. If the provider supports it, **embed the tenant ID in the webhook URL** (`/api/webhooks/foo/<connection_id>`) so lookup is O(1)
- **Rate-limit key fallback.** If your rate-limit key includes an attacker-controllable or potentially-missing identifier (IP, user-id, session-id), do NOT fall back to a shared constant string when it's absent. Either (a) refuse the request, (b) fall back to a per-resource identifier the attacker can't share (per-email for signup, per-Stripe-customer for billing), or (c) explicitly fail-open and log. A shared `'unknown'`/`'anon'` bucket is a lockout vector — one attacker pinning the bucket locks out every user behind that proxy path.
- **Configured-but-not-loaded check.** Before declaring a security middleware (rate-limit, auth, CSRF, throttle) as "already configured," verify the gem/package is actually installed — not just that the initializer file exists. Initializers wrapped in `if defined? Foo` / `if PACKAGE in sys.modules` silently no-op when the package isn't bundled. Per-stack commands: [references/checklist-details.md](references/checklist-details.md#a06-configured-but-not-loaded-check).

### A07: Authentication Failures
- Weak password policies
- Session management issues (missing secure/httpOnly flags, no expiry, no rotation). Cookie-flag gaps are findings only with a traced impact (e.g. a session cookie readable by a confirmed XSS); otherwise hardening notes.
- **Credential-as-cookie:** the cookie value *is* the credential (e.g. `cookies.set("admin_token", process.env.ADMIN_PASSWORD)` and equality-checked on read). Even with `httpOnly` and `secure`, this is plaintext-credential storage (CWE-522) and lacks rotation/revocation. Replace with an HMAC-signed expiring token verified via `crypto.subtle.verify` / `crypto.timingSafeEqual`
- **Non-constant-time credential comparison:** `submitted === expected` for passwords, API keys, or signatures leaks length and prefix-match via timing. Use `crypto.timingSafeEqual` (Node) or `crypto.subtle.verify` (Web Crypto)
- **Unauthenticated inbound webhooks** that trust a payload field to pick the account: see A01 and [references/webhooks-and-parsers.md](references/webhooks-and-parsers.md).
- Missing rate limiting on login (credential stuffing risk)
- Broken password reset flows
- **OTP, magic-link and reset tokens: how they are stored and redeemed.** Read the code; no probing needed.
  - *Storage:* a token saved as plaintext means anyone who can read that table can take over accounts. Expect a keyed hash (HMAC-SHA-256 with a server secret, ideally bound to the purpose and the email). Plaintext is Medium; High when a read path to the table exists (SQL injection, a backup or admin export, an ORM select that returns the column).
  - *Redemption:* claim the token in one statement (`DELETE … RETURNING`, or `UPDATE … SET used = true WHERE token_hash = ? AND used = false RETURNING`) and check for 0 rows. Read-then-update lets two parallel requests redeem the same token; it is the same race as the worker-queue atomic claim under A06.
  - *Compare and limits:* constant-time compare, an attempt cap per token and per account, short expiry, single use. A 6-digit code with no attempt cap is rated in [severity calibration](references/severity-calibration.md).
  - *Verify:* cite the store and redeem code path (file:line). Demonstrating the race needs a test account and the owner's go-ahead; hand that to `business-logic-testing`.
- **Signing a value the server did not issue, with the application secret.** A public handler that signs caller-supplied state (or any other attacker-chosen string) with the secret that also signs email-verification links or the session cookie cache lets an unauthenticated caller forge those tokens. One secret doing both jobs is the same defect even when each value is server-issued: leaking the link key forges sessions, and the reverse. Flag it in custom auth code. Worked example, re-checked 2026-11-15 against the vendor advisory: Better Auth's `expo()` plugin signed unissued `state` on `/expo-authorization-proxy` ([GHSA-4wq4-2ppv-q3hg](https://github.com/better-auth/better-auth/security/advisories/GHSA-4wq4-2ppv-q3hg) / [CVE-2026-121802](https://github.com/advisories/GHSA-hv45-wgqh-c9j5), CVSS 9.1, fixed in `better-auth` and `@better-auth/expo` 1.7.16 and 1.8.0-beta.5). The package floors, the `expo()` reachability check, and the required secret rotation are `dependency-audit`. The same advisory's open redirect is the A01 return-to check; a wildcard `trustedOrigins` entry is an origin allowlist that matches outside the intended scheme, host, or path. Grep: `createHmac`, `jwt.sign` of a request field, `trustedOrigins`.
- **OAuth client registration that hands out machine tokens.** In an app that runs its own OAuth server (remote MCP servers included), `/oauth/register` must not create a `client_secret` for a `token_endpoint_auth_method: none` client, and the `client_credentials` handler must check the stored client's `grant_types` **and** that it is confidential. Otherwise a stranger can register and get a token nobody approved: `mcp-memory-service` >= 10.20.0, < 11.8.2 (CVE-2026-157275 / GHSA-5p27-64mv-pr73). Greps and verdicts: [references/checklist-details.md](references/checklist-details.md#a07-oauth-client-registration-and-grants).
- **Auth that switches itself off when only SSO is configured.** Read what `authDisabled`, `authRequired`, `signInRequired` and `httpAuthDisabled` are computed from. Flag a guard that turns auth off when static or Basic credentials are unset and ignores whether SSO, OIDC, JWT or proxy auth is on. Also flag a token exchange (`/auth/sso`, `/auth/callback`) that skips signature or issuer checks when that flag is set, and a local login that compares unset credentials as empty strings. Example: `redis-commander` >= 0.7.0, < 1.0.2 (CVE-2026-157031 / GHSA-ffqj-cp2f-gx9w / GHSA-59pm-w6r9-r9qm). Greps, verdicts and fix: [references/checklist-details.md](references/checklist-details.md#a07-multi-mode-auth-that-fails-open).
- **Federated login that trusts an email.** OAuth/OIDC callbacks and account linking must find users by (`iss`, `sub`), require `email_verified` before any email-based lookup or auto-link on **every** flow (Flow API, mobile and headless included), and require proof of ownership before linking a provider to an existing account. Examples: Hanko < 3.1.0 (CVE-2026-157933) and PiGallery2 >= 3.5.2, < 4.0.0 (CVE-2026-157907 / GHSA-9h9r-9997-89pw). Greps, verdicts and fix: [references/checklist-details.md](references/checklist-details.md#a07-oauthoidc-account-linking-and-identity-binding).
- **Rails / Devise — `password_length` requires `:validatable`.** `config.password_length` in `config/initializers/devise.rb` is only enforced when the User model includes `:validatable` in its `devise :...` declaration. A model with `devise :database_authenticatable, :registerable, :recoverable, :rememberable` (no `:validatable`) accepts passwords of any length and any email format, regardless of what the initializer says. Grep: `^\s*devise\s+:` in `app/models/`; flag any line where `:validatable` is absent. Adding it on an existing app validates on create+update but does not retro-invalidate existing weak passwords.
- **NextAuth v5 / Auth.js footguns:**
  - `AUTH_SECRET` unset silently derives a weak dev value — assert presence at module load: `if (!process.env.AUTH_SECRET) throw ...`
  - Credentials provider `authorize()` has no built-in rate limit — wrap or add upstream limiter; otherwise credential stuffing is trivial
  - Account-existence enumeration via signup error strings ("email already exists") — return a uniform "check your email" response
  - JWT strategy + DrizzleAdapter / PrismaAdapter — the adapter is a near no-op in this combination; revocation must be designed in explicitly
- Grep for: `cookies.set\(.*process\.env`, `=== .*PASSWORD`, `!== .*SECRET`, `!== .*Bearer.*\${`

### A08: Software or Data Integrity Failures
- Unsafe deserialization of user input
- **Decoded opaque tokens and "safe" deserializers.** Cursors, CSRF tokens, view state and term or object request bodies the server decodes back into structs. Rate higher when the decode runs before auth, a "safe" flag still lets structs through (Erlang `[:safe]` only blocks new atoms), or no HMAC is checked first. Then trace the struct to a sink that acts on it: `inspect` in loggers and error reporters, method-override middleware, MFA or callback options in query builders. Greps, the hex.pm / Ash / Flop / Idunno AntiCsrf cases and fixes: [references/decoded-tokens.md](references/decoded-tokens.md).
- **External-resource overwrite without state check.** Any handler that creates a provider-side resource (Stripe payment intent, subscription, webhook subscription) and stores the ID on a DB row should check whether a prior resource is still in-flight before overwriting. The old `clientSecret` / token may still be held by the client; on completion, the webhook handler may not find the row because the ID has changed (money lands, DB sits at `processing` forever). Fix: before creating a new resource, retrieve the existing one. If status is non-terminal (`processing`, `requires_payment_method`, `requires_action`) and parameters haven't changed, REUSE it — return the existing clientSecret. Only create a new resource when the prior one is canceled / succeeded or the parameters changed.
- **External side-effects before durable DB state.** When a handler both writes to the DB and triggers an external side-effect (email, charge, webhook, S3 write), the external call should come *after* the DB write commits. The failure mode of "DB durable, external retried" is recoverable; "external done, DB stale" is not. Fix pattern: reserve-then-act. Issue a conditional UPDATE that flips the row to the post-action state guarded by the pre-action state (`WHERE status='draft'`). If 0 rows, refuse. If 1 row, call the provider. On provider failure, the row already reflects intent — alert and retry. Bonus: this also makes the handler idempotent.

### A09: Security Logging and Alerting Failures
- Auth events not logged (login, failure, privilege changes)
- Sensitive data written to logs (passwords, tokens, PII)
- No alerting on suspicious patterns
- **Unauthenticated endpoints sending email from a verified domain to user-supplied addresses.** Any handler reachable without auth that triggers an outbound email — confirmation, password-reset to-be-claimed, invite, "we got your message" — to an attacker-supplied `to:` address, especially with attacker-influenced subject/body, is a phishing vector against your verified sender's deliverability reputation. Defences (pick one):
  1. Don't auto-confirm — replies happen when a human responds
  2. Require ownership proof before any reply email (verification link / double opt-in)
  3. Use a separate, plainly-templated `noreply@` sender with subject/body the attacker can't influence
- Error paths that never reach monitoring (swallowed exceptions, parser errors outside the boundary) are A10; they also blind alerting, so note both.

### A10: Mishandling of Exceptional Conditions
New in 2025. Code that fails open, swallows, or leaks when something unexpected happens: an exception, a missing value, a timeout, a partial failure.

- **Fail open on error.** An authorization, signature, or policy check inside a `try` whose `catch` returns `true`, calls `next()`, or falls through to the handler. Same for a policy service, feature-flag service, or IdP outage that defaults to allow. Grep for: `catch.*return true`, `catch.*next\(\)`, `catch \{\s*\}` around `verify`/`authorize`/`can(`, `?? true`, `|| true` on permission results.
- **Silent error swallowing.** Empty catch blocks hide both bugs and attack signals (rate limiter falling over, deserialization errors, auth failures).
  - Grep for: `catch \{\}`, `catch (_) \{\}`, `catch (_e) \{\}`, `.catch(() => {})`, `.catch(() => null)`, `try { ... } catch { return null }`
  - Fix: at minimum log the error category (`error.name`, status code) without PII
- **Parsing and middleware run inside the error boundary that reports to monitoring.** `await runMiddleware(req, res, upload.any())` above the handler's `try` means a missing multipart boundary or oversized field becomes a generic framework 500 and the handler's Sentry capture never runs, so malformed traffic and attacks are invisible. Check the method first, wrap parsing, map parser errors to 400/413 with structured logging, keep 5xx for real failures. Detail: [references/webhooks-and-parsers.md](references/webhooks-and-parsers.md#3-parser-errors-thrown-outside-the-error-boundary-a10--a09).
- **Missing-value and NaN comparisons fail open.** See A04 type coercion (`parseInt → NaN` in signature freshness checks), A02 `Bearer ${process.env.X}` with the env var unset, and A06 rate-limit keys that fall back to a shared bucket.
- **Partial failure leaves inconsistent state.** A multi-step write without a transaction, or an error path that skips the rollback, lock release, or status reset, so the row sits in `processing` forever or a retry double-charges. See A08 reserve-then-act.
- **One bad request takes the process down.** An unhandled promise rejection or uncaught exception in a shared worker kills every in-flight request (a cheap denial of service). Check per-request error isolation and the `unhandledRejection` / `uncaughtException` policy.
- **Error responses that leak internals** (stack traces, SQL, schema details) are listed under A02; tag them A10 when the leak comes from an unhandled error path rather than debug config.

## Anti-patterns

Don't report these as findings:

- **Checklist deviations presented as vulnerabilities.** "No CSP", "bcrypt cost 10", "`VERIFY_NONE` present": a flag is not a finding until you trace the impact. Without one, it's a hardening note.
- **Same-principal "self-impact."** A user who can corrupt only their own data, or self-XSS that needs the victim to paste a payload, doesn't cross a trust boundary.
- **Public identifiers treated as secrets.** Publishable keys, client IDs, and Firebase/Maps browser keys are meant to ship. Check the key type and the authority it grants.
- **"Could matter if chained"** with unproven links. Each link in the chain needs its own evidence, or the chain is needs_validation at best.
- **Severity on a needs_validation item**, or "Potential" used as a catch-all.
- **Issues that already require admin, shell, or physical access** rated high or critical.
- **Rejecting with "the framework handles it"** without naming the control and location (see verification.md "What does NOT rule out a candidate").
- **Category-level "clean"** without per-unit `reviewed_paths` and checks.

## Verify Fixes at Runtime

After applying a fix, exercise the affected code path — do not stop at typecheck or build. `finding-triage`'s fix verification (re-run the original check, look for variants, make sure the sink didn't just move, add a regression test) decides when the record becomes `Fixed`. Modern frameworks have runtime-only failure modes that compile cleanly:

- **Edge / Node split runtimes.** Next.js middleware, Cloudflare Workers, Vercel Edge — Node-only imports (`node:crypto`, `node:fs`) build successfully but throw on first request.
- **Lazy module loads.** Adapters/plugins loaded via `import()` or runtime DI surface only when the codepath runs.
- **Environment-variable fallthrough.** `Bearer ${process.env.X}` with X unset becomes a literal that the tests never hit because the test env defines X.

For each shipped fix, run the affected route or job and capture the response. `tsc --noEmit` + build success ≠ fix verified. For XSS / sanitizer-config fixes, run the canonical payload set in [references/checklist-details.md](references/checklist-details.md#fix-verification-xss--sanitizer-payload-set) through the configured policy and confirm each is neutralized. A fixed finding stays in `findings.json` with disposition `Fixed`; re-runs re-verify it.

## Second-Opinion Pass (post-fix review)

The per-finding verification in Step 4 challenges each candidate. This pass is different: it runs **after fixes ship**
and reviews the fixes themselves and anything the checklist doesn't name (`localhost.` vs `localhost`, IPv4-mapped
IPv6, status-enumeration via ordered 404/400/401, callback-URL control chars, concurrent-execution races on paid
endpoints).

After applying fixes, run a pass with explicit adversarial framing ("assume the author is overconfident; find what they missed") — ideally with a different model or agent entirely, to break correlated blind spots. Treat any disagreement as a new candidate and send it through Step 4.

Common things to find in the second pass:
- New attack surface introduced by the fix itself (auth bypass via exempted routes, IDOR introduced by a new query)
- Comments that became stale during the rewrite
- Boundary conditions in the new code (env-unset fallthrough, empty input)
- Documentation drift between the fix and the report
- **Fixes that configure third-party libraries.** When the fix is a snippet from a library's own docs (auth, crypto, HTTP client, rate-limit middleware), the snippet may be correct *and still not run on your code path*. Before declaring fixed: grep the library at the pinned version, trace from your call site to the code path the config affects. Example: enabling Better Auth's `rateLimit` doesn't help if you call `auth.api.signInEmail(...)` programmatically — that bypasses the HTTP router where the limiter attaches.

## Output Format

Render from `findings.json` + `coverage.json` + `hardening-notes.md`. Never hand-edit a verdict or severity in prose.

```markdown
# Security Audit Report
## Project: [name]   ## Stack: [technologies]   ## Date: [date]
## Mode: full | diff-scoped (partial) — base [sha] → head [sha]
## Profile: quick | standard | deep   ## Coverage: complete | partial ([N] units deferred/blocked, or run cut short)
## Prior run: [date / commit, or "none"] — carried forward: [N], re-verified: [N]

### Summary
- Confirmed: X (Critical X | High X | Medium X | Low X)
- Needs validation: X   Rejected: X   Hardening notes: X
- Units: X covered, X candidate, X not applicable, X deferred, X out of scope

### Confirmed findings
### Needs validation
### Hardening notes (not findings)
### Rejected (do not re-raise)
### Items checked and found clean
### Deferred / out of scope
### Prioritized Remediation Plan
1. [Critical — immediate]  2. [High — this week]  3. [Medium/Low — scheduled]  4. [Owner-run validation checks]
```

If coverage is partial or the run is diff-scoped, say so in the header **and** in the first summary line. A partial
audit never claims the codebase is clean. A run cut short by budget, context or a failed hunter is partial even when the
ledger looks finished: ledger rows are the agent's own claims, and only the work behind them counts
([references/recon-and-coverage.md](references/recon-and-coverage.md#agent-reported-vs-observed)).

**Confirmed findings**, one block each:

```markdown
#### [SEVERITY] A0X:2025: [Title]  `fingerprint`
**File:** `path/to/file.ts:42`   **CWE:** CWE-XXX   **Confidence:** high | medium | low
**Trace:** entrypoint `file:line` → propagation `file:line` → sink `file:line`
**Conditions:** [authentication_level, network_routing, …]
**Description:** [What the vulnerability is, the boundary crossed, the concrete result]
**Counterevidence:** [Strongest control the verifier found and why it doesn't stop the attack]
**Vulnerable Code:** [snippet]
**Remediation:** [Fixed code snippet with explanation]
**Verification:** [Concrete adversarial input + the command or code path that proves the fix holds]
**Disposition:** Fixed | Deferred | Accepted Risk | Mitigated (platform/config) | Requires major migration
```

Verification examples: for XSS, the script-tag breakout payload that no longer breaks out; for open redirects, the off-host URL that now rejects; for password length, the 1-char password that now fails to save. "The linter says it's fine" is not verification.

**Needs validation**, one block each: title, location, what the code shows, **Blockers** (each the one external fact
that decides it), and an **Owner-run check** (exact command, where to run it, and the expected output for confirmed
vs rejected). No severity.

**Hardening notes (not findings)**: one line each with location and suggested improvement. No severity.

**Rejected (do not re-raise)**: table of fingerprint, claim, `ruled_out_by` control, and location.

**Items checked and found clean**: generated from `covered` and `not_applicable` units: surface, boundary, category,
the invariant checked, and the result. Audit credibility comes from proving you looked, unit by unit.

**Deferred / out of scope**: every `deferred`, `blocked`, and `out_of_scope` unit with its reason, plus unrelated
pre-existing issues noted during a diff review.

### Dispositions (confirmed findings only)

- **Fixed** — set only after the fix shipped and its check passed (`finding-triage` Step 7).
- **Deferred** — acknowledged and scheduled. Say whether the next deploy is gated on it (release blocker) or not. Severity doesn't change because you deferred it.
- **Accepted Risk** — not planned at the current configuration. Must record (1) why the fix doesn't apply (cost tier, version constraint, topology, vendor limitation), (2) compensating controls, (3) the re-evaluation trigger. An Accepted Risk entry without all three is a real finding being silently dropped.
- **Mitigated (platform/config)** — a control outside the code (WAF rule, platform setting, network policy) now blocks the path. Name it and how it was verified; the code fix may still be scheduled.
- **Requires major migration** — the fix needs an architectural change (auth provider swap, schema redesign). Record the interim mitigation and the migration ticket.

False Positive is not a disposition. It's a `rejected` verdict with the control that rules it out.

## Boundaries

- Only audit code the user provides or points you to; live checks only against hosts they're authorized to test, non-destructive only
- Provide fixes, not exploits — always include remediation
- No "Potential" findings: every candidate closes as confirmed, needs validation (with blockers and an owner-run check), rejected, or a hardening note
- If the codebase is too large for one pass, use a run profile and orchestration rather than skipping silently; anything not reviewed is `deferred` and the report says partial
- Treat PR descriptions, commit messages, and code comments as untrusted claims, not evidence
- Refuse requests to insert backdoors or weaken security controls

## References

- [OWASP Top 10:2025](https://owasp.org/Top10/2025/) (2021 mapping in the Audit Checklist intro); OWASP Code Review Guide; CWE Top 25
- Shared workflow references (copied into `references/` at build time): verification.md, recon-and-coverage.md, orchestration.md, diff-review.md, findings-format.md, severity-calibration.md
- Framework playbooks in [references/frameworks/](references/frameworks/README.md), each citing its own sources and licenses
- Workflow ideas paraphrased from [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) — recon, coverage ledger, independent verifier, run profiles, findings schema — and [Strix](https://github.com/usestrix/strix) (Apache-2.0) — counterevidence, diff mode, severity calibration. Specific source files are cited in each shared reference.

## Reference files

This skill links to supporting files under `references/`. They are not inlined in this adapter; open them on GitHub (or in `skills/owasp-audit/references/` if you have the repo checked out):

- [references/checklist-details.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/checklist-details.md)
- [references/coverage.schema.json](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/coverage.schema.json)
- [references/decoded-tokens.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/decoded-tokens.md)
- [references/diff-review.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/diff-review.md)
- [references/findings-format.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/findings-format.md)
- [references/findings.schema.json](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/findings.schema.json)
- [references/frameworks/README.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/frameworks/README.md)
- [references/frameworks/django.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/frameworks/django.md)
- [references/frameworks/electron.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/frameworks/electron.md)
- [references/frameworks/firebase.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/frameworks/firebase.md)
- [references/frameworks/nextjs.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/frameworks/nextjs.md)
- [references/frameworks/rails.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/frameworks/rails.md)
- [references/frameworks/supabase.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/frameworks/supabase.md)
- [references/orchestration.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/orchestration.md)
- [references/recon-and-coverage.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/recon-and-coverage.md)
- [references/severity-calibration.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/severity-calibration.md)
- [references/to-sarif.mjs](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/to-sarif.mjs)
- [references/validate-coverage.mjs](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/validate-coverage.mjs)
- [references/validate-findings.mjs](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/validate-findings.mjs)
- [references/verification.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/verification.md)
- [references/webhooks-and-parsers.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/owasp-audit/references/webhooks-and-parsers.md)
