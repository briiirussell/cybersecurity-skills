# patch-sweep

> Respond to a CVE wave across a whole portfolio of apps at once: inventory every repo and the platform project and domain it actually serves, find the real production branch, spot stale manual deploys, decide which apps are affected, mitigate, patch, ship, and confirm production. Use when the user mentions 'patch sweep,' 'patch all my apps,' 'fleet-wide CVE,' 'are any of my apps affected,' 'Next.js RCE across all projects,' 'Rails CVE on all our Heroku apps,' 'patch every repo,' 'CVE wave,' 'security release across the fleet,' 'which of our sites run the vulnerable version,' 'mass dependency update,' 'nginx CVE across all our servers and ingress,' or has more than a handful of apps to patch against the same advisories.

# Patch Sweep — Fleet-Wide CVE Response

`dependency-audit` patches one project. This skill runs the response when a batch of advisories lands and you have 10, 40, or 100 apps across Vercel, Heroku, Render, Netlify, Fly, or Railway, split between a personal account, an agency org, and client repos.

Most of the real work in a sweep is outside `npm audit`: knowing which repo serves which domain, which branch production actually builds from, which production deploys no merge will ever replace, and which apps aren't affected at all. Get the map right first. Patching the wrong branch of the wrong repo is the most common way a sweep "finishes" with vulnerable code still live.

Cross-references:
- `dependency-audit` — the per-project audit and fix procedure (in-range fixes, pnpm/yarn traps, duplicate singletons, engines floor, runtime pins). This skill calls it once per affected app.
- `cloud-audit` "PaaS" section — platform posture: stale manual deploys, broken git deploys, legacy projects, preview exposure, repo security defaults.
- `scanner-pipeline` — run osv-scanner / trivy once per repo instead of separate per-package-manager audits, and keep it running weekly afterward.
- `finding-triage` — rank the leftovers that can't be patched in range.
- `security-comms` — client and stakeholder notices, especially for client repos you can only PR.
- `vuln-research` — when an advisory's affected range or code path is unclear.
- `personal-opsec` C7 and `agent-supply-chain-audit` RT1 — the browsers agents download on one machine, and which extensions bring them.

## Authorization — confirm before touching anything

Ask the user, and write the answers at the top of the board:

1. **Which accounts are in scope?** List each GitHub owner/org and each platform team/account. Only repos and platform accounts the user controls are in scope for merges and deploys.
2. **Which repos belong to someone else?** Client repos, repos owned by another maintainer, and anything where the user is a collaborator rather than the owner. These get a **PR assigned to the owner, never a push or merge**, even if the user's token has write access.
3. **Who can approve an owner decision?** Stale manual deploys, legacy projects, and duplicate projects need someone to decide. Name that person per account.
4. **Is a production deploy allowed today?** Some clients have change windows or freeze periods.

Refuse to: push to or merge into a repo the user doesn't own without that owner's explicit approval in the user's own message; deploy to a platform account the user doesn't control; delete projects, domains, or deployments as part of the sweep (that's an owner decision, recorded as an action); disable deployment protection, branch protection, or CI checks to make a patch land faster.

The listed `allowed-tools` are read-only inventory commands, scoped so no grant prefix-matches a write (`heroku releases -a:*`, never `heroku releases:*`, which would also match `releases:rollback`). Every merge, `vercel deploy`, `git push`, `heroku config:set`, and `gh api -X PUT` prompts on purpose.

## Step 1 — Inventory and mapping

Build one row per **deployed app**, not per repo. A repo can feed several projects; a project can outlive its repo.

**Repos** (per owner/org; skip forks and archived repos):
```bash
gh repo list <owner> --limit 1000 --source --no-archived \
  --json nameWithOwner,defaultBranchRef,isPrivate,pushedAt,viewerPermission
```
`viewerPermission` tells you whether you're `ADMIN`, `WRITE`, or below. It does not tell you whether the repo is yours to merge into; ownership comes from the authorization step.

**Vercel** (per team; repeat with `--scope <team>`):
```bash
vercel project ls --format json --scope <team>
vercel project inspect <project> --scope <team>
vercel domains ls --scope <team>
vercel api /v9/projects/<project> --scope <team>           # link.org/repo, link.productionBranch, commandForIgnoringBuildStep
vercel api /v9/projects/<project>/domains --scope <team>   # every domain attached to the project, incl. *.vercel.app
```

**Heroku:**
```bash
heroku apps --all --json          # includes team apps
heroku domains -a <app>
heroku apps:info -a <app> --json  # stack, region, git url
```
**Self-managed Linux hosts** (VPSes, EC2, bare metal, nodes and relays, self-hosted runners, Kubernetes nodes) get their own rows when the advisory set includes a kernel CVE: running vs installed kernel, distro tracker status, mitigations, reboot. The whole track, with CVE-2026-98432 as a worked example, is in [references/linux-hosts.md](references/linux-hosts.md).

Heroku doesn't record a "source repo" unless the GitHub integration or a pipeline is set up; check `heroku pipelines:info <pipeline>` or the dashboard's Deploy tab, and ask when it isn't there.

**Render** (API; token from the dashboard):
```bash
curl -s -H "Authorization: Bearer $RENDER_API_KEY" "https://api.render.com/v1/services?limit=100"
# per service: repo, branch, autoDeployTrigger, serviceDetails.runtime
curl -s -H "Authorization: Bearer $RENDER_API_KEY" "https://api.render.com/v1/services/<id>/custom-domains"
```

**Netlify / Fly / Railway:** `netlify sites:list --json`, `fly apps list` + `fly certs list -a <app>`, `railway list` / the dashboard. Same columns.

Flag these as you go; each is a row in the board with an owner action:

| Flag | How to spot it | Why it matters |
|---|---|---|
| **Legacy project still serving** | Project's only domains are `*.vercel.app` / `*.herokuapp.com` / `*.onrender.com`, and the custom domain now lives on another project or repo | Old, unpatched code is still reachable at a public URL. Patch, protect, or delete — owner's call |
| **No custom domain** | No domain other than the platform default | May not really be live. Confirm with the owner before spending a patch cycle on it; protect or delete if it's dead |
| **Duplicate project per repo** | Two projects (often in two teams) with the same `link.repo` | Both build on every push, both hold env vars and secrets; only one serves the domain. The other is attack surface |
| **Repo with no project** | Repo appears in `gh repo list` but in no platform listing | Might deploy somewhere you didn't list (Netlify, a VPS, a client's account). Ask |

Sources: `vercel project ls` and `vercel project inspect` per the [Vercel CLI docs](https://vercel.com/docs/cli/project); `vercel api` per [vercel.com/docs/cli/api](https://vercel.com/docs/cli/api); Render services API per [api-docs.render.com](https://api-docs.render.com/reference/list-services).

## Step 2 — Find the production branch for each project

Don't assume the default branch. Read it from the platform:

- **Vercel:** `link.productionBranch` from `vercel api /v9/projects/<project>`.
- **Render:** `branch` on the service.
- **Heroku:** the branch set for automatic deploys in the GitHub integration (dashboard → Deploy), or whatever CI pushes to `heroku main`. If production moves by `git push heroku`, the source of truth is whoever last pushed — see Step 3.
- **Monorepos:** also record the project's root directory (`rootDirectory` on Vercel, `rootDir` on Render). The deployed package is what you audit, not the repo root.

Cases that come up in real sweeps:
- `main` holds only a README while the app lives on `development`.
- The production branch is set to `development` on purpose, and `main` is stale.
- A client monorepo deploys from `cf-development` or another non-obvious branch.

Then confirm production actually matches that branch: compare the production deployment's commit with the branch HEAD.
```bash
vercel ls <project> --prod --scope <team>          # latest production deployments
vercel inspect <production-url> --scope <team>     # source, target, created
git ls-remote origin refs/heads/<prod-branch>      # branch HEAD sha
```

## Step 3 — Detect stale and manual deploys

A merge only fixes production if production is built from git. Check each project:

- **Manual production deploy.** The current production deployment came from the CLI (`source: "cli"` on Vercel's deployments API: `vercel api "/v6/deployments?projectId=<id>&target=production&limit=5"`), not from git. A 96-day-old `vercel deploy --prod` from someone else's laptop will not change when you merge. On Heroku, `heroku releases -a <app>` shows who deployed and how; a release that isn't from the GitHub integration or your CI is the equivalent.
- **Git deploys that always fail.** Look at the last 10–20 git-triggered deployments. If they're all `ERROR`, production has only been moving through manual deploys. Typical causes: an Ignored Build Step that runs `git diff HEAD^ HEAD` while `.vercelignore` excludes `.git` (`.vercelignore` applies to git builds too), or a project still git-linked to the repo's old org.
- **Production commit not on the production branch.** The deployed sha isn't reachable from the branch: someone deployed a local branch.

Each of these is an **owner decision, not a merge**. Record the options in the board's owner-action column: redeploy from git after fixing the build, adopt the manual deploy's code into the branch, or retire the project. Don't run `vercel deploy --prod` over someone else's manual deploy to "fix" it — you'd be replacing code you haven't seen with code they haven't approved.

## Step 4 — Is each app affected?

An app is affected only if all three line up: **vulnerable runtime or dependency version + the vulnerable component is present + the vulnerable code path is used.** Write down which of the three rules it out when an app is not affected.

**Runtime versions — read every file that pins them.** They often disagree; the one the platform actually uses wins.

| Runtime | Pin locations |
|---|---|
| Ruby | `.ruby-version`, Gemfile `ruby` line, `Gemfile.lock` `RUBY VERSION`, Dockerfile `ARG RUBY_VERSION`, CI image, buildpack / stack |
| Node | `.nvmrc`, `.node-version`, `package.json` `engines.node`, Dockerfile `FROM node:`, CI `node-version`, platform setting (Vercel project Node.js version, Heroku `engines`) |
| Python | `.python-version`, `runtime.txt`, `pyproject.toml` `requires-python`, Dockerfile, CI |
| PHP | `composer.json` `require.php`, Dockerfile, platform runtime setting |

**Dependency versions:** read the lockfile on the production branch, not `package.json` ranges. One `osv-scanner scan source -r .` covers npm, pnpm, yarn, Bundler, pip, and Composer lockfiles in a single pass (see `scanner-pipeline`).

**Special cases:**
- **EOL lines get no fix.** Ruby 3.2, Next.js 13/14 for the 2026 RCEs, any Node major past end-of-life. These go straight to "needs a major-version upgrade" with an effort estimate; don't list them beside in-range fixes.
- **Managed runtimes that patch themselves.** Vercel applies Node patch releases to its managed runtime; Heroku and Render images get OS-level updates on rebuild. An advisory in the runtime may need only a redeploy or no action. Confirm what the platform's docs or changelog say for that release before marking it.
- **Code path not used.** A static Vite or Astro site isn't affected by Next.js server advisories. An app without libvips (no Active Storage variants, no `image_processing` with vips) isn't affected by a libvips RCE. A Next.js app with no Server Actions or middleware may sit outside a specific advisory's preconditions — read the advisory's exact conditions (`vuln-research`).
- **Active Storage ImageMagick and FFmpeg (GHSA-f3w6-w445-fwh9 / CVE-2026-122006, GHSA-v924-7rp8-4mxh / CVE-2026-126186).** Not on KEV as of 2026-11-15. Fixed `activestorage` is 8.0.5.2 and 8.1.4.1. The ImageMagick bug needs `:mini_magick` (the default before `load_defaults` 7.0), a host policy that does not deny the coders, and untrusted uploads. The bump is not done until the shipped ImageMagick policy actually loads (`mini_magick` ≥ 5.1, and the app does not replace `MiniMagick.cli_env`). Rails older than 8.0 has no gem fix. If the Disk service was reachable while vulnerable, rotate `secret_key_base` and the other secrets the app can read before closing the row, and say that the rotation logs everyone out. Table: [references/active-storage-imagemagick.md](references/active-storage-imagemagick.md).
- **undici 7.30.2 / 8.12.4 (CVE-2026-116592 and five medium advisories, 2026-11-05).** Not on KEV as of 2026-11-15. Resolve undici from the lockfile and from the Node version that serves `fetch` (Node 24.22.3 vendors 7.30.2, Node 26.13.1 vendors 8.12.4, Node 22's 6.x is outside this batch). Below the floor: bump, override, or take the runtime that vendors the fix, then confirm no duplicate copy remains. The high issue needs redirect-plus-shared-cache compose, so stock `fetch()` is lower priority for that one and still gets the bump. Normal cadence unless one cache is shared across tenants. Table: [references/undici-nov-2026.md](references/undici-nov-2026.md).
- **Node.js 22.24.0 / 24.24.0 / 26.15.1 (December 2026).** Two priorities in one row. **Node 26 below 26.15.1 is an emergency** wherever it parses attacker-supplied JSON (CVE-2026-143945, critical, CVSS 9.8: memory corruption in `JSON.parse()`, and `try/catch` does not help); 22.x and 24.x are not affected by that one. 26.15.0 is not enough. The 17 CVEs of 2026-12-09 are normal cadence, unless Node terminates HTTP/2 facing the internet or the app uses one of the TLS, crypto or permission-model patterns in the reference; grep for those and record what you ran. Older majors past EOL get no fix. Vercel defaults new projects to 26.x: confirm its rollout for both build and function runtime. Rebuild images and restart every process. Not on KEV per issue #382 (the 17 on 2026-12-09, CVE-2026-143945 on 2026-12-17); not re-checked 2026-12-21. Floors, greps and verdicts: [references/node-dec-2026.md](references/node-dec-2026.md).
- **Next.js 16.5.2 / 15.5.31 (2026-12-15).** Eight advisories (5 high, 3 medium). Not on KEV as of 2026-12-16, per issue #392; not re-checked 2026-12-21. **Vercel hosting does not cover this one:** GHSA-4f2j-f7g9-g3gf (CVE-2026-154798) leaks platform credentials, including an OIDC token, from Vercel-hosted apps through a Server Action redirect chain. It has no workaround, and the fix is in the app's `next` package, so bump and redeploy every project. Affected 13.0.0 to 15.5.29 and 16.0.0 to 16.5.1; 13 and 14 need a major upgrade. The 16.x floor also covers two `'use cache'` root-param leaks fixed in 16.4.5 (CVE-2026-119351, CVE-2026-119790). Next.js no longer issues advisories for Proxy (middleware) bypasses, so list apps that authorize only there as an owner action. Order, workarounds and close rule: [references/nextjs-dec-2026.md](references/nextjs-dec-2026.md).
- **Node libraries: tedious, node-wkhtmltopdf, Fastify (December 2026).** None on KEV as of 2026-12-11, per issue #388; not re-checked 2026-12-21. `tedious` >= 1.3.0 < 20.4.2 (CVE-2026-150443): fixed in **20.4.2**; urgent where bulk-load column names come from input, and it is the driver under `mssql`, so read the resolved version. `node-wkhtmltopdf` 0.3.0 to 0.4.0 (CVE-2026-18407): **no fix: remove, or allowlist option names and avoid the shell path**. `fastify` >= 5.0.0 < 5.12.9 (CVE-2026-133326 / GHSA-xf8g-mcp2-r5vm): fixed in **5.12.9**; 4.x is affected, end of life and gets no fix, so it goes to "needs a major-version upgrade". Table and per-app checks: [references/node-libraries-dec-2026.md](references/node-libraries-dec-2026.md).
- **Pydantic Logfire (CVE-2026-156488 / GHSA-jr2p-9px8-3rhq, critical, CVSS 9.2, 2026-12-21).** Not on KEV as of 2026-12-21, per issue #396; not re-checked. PyPI `logfire` >= 0.27.0, < 6.0.1: fixed in **6.0.1**; prefer 6.1.0 or later, which restricts templates further. Urgent where an app logs a mapping with user-controlled keys (parsed JSON, webhook payload) as the args of a stdlib `logging` call through `LogfireLoggingHandler`, or as `**kwargs` through structlog or Loguru with `enqueue=True`: code execution under some conditions. The rest get the bump at normal cadence. The advisory lists no backport, so 0.x to 5.x is a major upgrade; apply the Step 5 stopgap meanwhile. Table and close rule: [references/logfire-dec-2026.md](references/logfire-dec-2026.md).
- **mcp-memory-service (CVE-2026-157275 / GHSA-5p27-64mv-pr73, critical, CVSS 9.1, 2026-12-22).** KEV: not checked. PyPI `mcp-memory-service` >= 10.20.0, < 11.8.2: fixed in **11.8.2**. Urgent where `MCP_OAUTH_ENABLED=true` and `MCP_DCR_REGISTRATION_KEY` is unset (the default): anyone who can reach the server can register a client and get a token the owner never approved. OAuth is off by default; those installs get the bump at normal cadence. It is often a self-hosted server on a VPS or developer machine, not a lockfile entry. Verdict table and close rule: [references/mcp-memory-service-dec-2026.md](references/mcp-memory-service-dec-2026.md).
- **CircleCI MCP server and mcp-atlassian (MCP servers that hold a token).** KEV: not checked. npm `@circleci/mcp-server-circleci` (CVE-2026-95855, CVE-2026-95856, CVE-2026-95858): fixed in **0.19.2**; 0.16.1 and 0.17.0 each fixed only part of it, and `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` on a non-loopback bind leaves even 0.19.2 vulnerable. Urgent where `REQUIRE_REQUEST_TOKEN=false` on a non-loopback bind (`0.0.0.0` is the default): anyone on the network can run pipelines with the server's org token. PyPI `mcp-atlassian` <= 0.23.0 (CVE-2026-152979, critical): fixed in **0.23.1**, affected when run with `--transport sse`; urgent where `ALLOW_GLOBAL_CRED_FALLBACK=true`, which opens every Jira and Confluence tool with no login. Both usually run from an MCP client config or a container, not a lockfile. Verdict tables and close rule: [references/mcp-token-servers-dec-2026.md](references/mcp-token-servers-dec-2026.md). The per-machine check is `agent-supply-chain-audit` MC4.
- **redis-commander (CVE-2026-157031 / GHSA-ffqj-cp2f-gx9w / GHSA-59pm-w6r9-r9qm, critical, CVSS 4.0 9.3, 2026-12-22).** KEV: not checked. npm `redis-commander` >= 0.7.0, < 1.0.2: fixed in **1.0.2**. Urgent where `SSO_ENABLED=true` and there are no complete Basic credentials (nonempty `HTTP_USER` plus nonempty `HTTP_PASSWORD` or `HTTP_PASSWORD_HASH`): the app then asks nobody to sign in, and anyone who can reach it can use the Redis instances behind it. Read-only check on your own instance: `GET /api/v3/auth/status` shows `signInRequired: false` with `ssoEnabled: true`. It is usually a container or a global install, not a lockfile entry. Verdict table and close rule: [references/redis-commander-dec-2026.md](references/redis-commander-dec-2026.md).
- **Hanko and PiGallery2 OIDC account matching (CVE-2026-157933, CVSS 4.0 9.3; CVE-2026-157907 / GHSA-9h9r-9997-89pw, CVSS 4.0 9.2; 2026-12-22).** KEV: not checked. Both can sign someone in to another user's account, Hanko from an unverified email, PiGallery2 from a matching username or email local-part. Hanko backend (Go `github.com/teamhanko/hanko/backend/v3` or self-hosted) < 3.1.0: fixed in **3.1.0**; urgent where third-party login is on. PiGallery2 >= 3.5.2, < 4.0.0: fixed in **4.0.0**; urgent where OIDC is on in the default non-strict mode, most of all with auto-create as admin; strict mode on is lower priority. The PiGallery2 bump isn't enough alone: turn on strict security and set allowed domains. Look for servers and containers, not only lockfile entries. Verdict tables and close rule: [references/oidc-email-linking-dec-2026.md](references/oidc-email-linking-dec-2026.md).
- **PickBucket: S3-compatible storage (December 2026).** A presigned PUT URL plus an unsigned `x-amz-copy-source` header copies any object the signing key can read into the upload slot. AWS S3 rejects it. Supabase Storage (GHSA-3m3f-pjv4-x2fp): `@supabase/storage-api` <= 1.89.9, fixed in **1.89.10**; hosted is done, self-hosted must upgrade. Open-source MinIO (CVE-2026-97731): **no upstream fix, move to a fixed fork**; Chainguard's (CVE-2026-122267) is fixed in RELEASE.2026-09-22T19-25-18Z. Ceph, Swift, rclone, RustFS and a dozen others are in the table, some with no fix. The server is in a compose file or Helm chart, not the lockfile. Urgent where untrusted users get upload URLs signed by a service-wide key. No KEV entry for the two MinIO CVEs as of 2026-12-15, per issue #391; not re-checked 2026-12-21. Table and close rule: [references/pickbucket-dec-2026.md](references/pickbucket-dec-2026.md).
- **Ruby 4.0.10 / 3.4.13 / 3.3.14 (seven Regexp and case-conversion GHSAs, 2026-11-18).** CVE ids not assigned yet, so `kev` is `not checked`. Read the Ruby the app actually runs, then bump every pin; 3.2 and older get no fix. ruby-lang.org knows of RCE PoCs for some of them. Order by reachability: user input compiled into a regex first, untrusted strings through `upcase`/`downcase` next. Table and checks: [references/ruby-regexp-nov-2026.md](references/ruby-regexp-nov-2026.md).
- **libheif / libde265 (CVE-2026-84383, Next.js GHSA-2xp9-vwfh-vxw4, 2026-08-25).** Not on KEV as of 2026-11-27. The decoder ships inside `sharp`'s prebuilt libvips, Python wheels, base images and vendor images, and each copy is patched separately: bump the package, rebuild the image, take the vendor release. libheif floor 1.23.2; `next` floor 15.5.24 / 16.3.3. Unreadable version = `undetermined`. Table and mitigations: [references/libheif-aug-2026.md](references/libheif-aug-2026.md).
- **Better Auth Expo proxy (CVE-2026-121802 / GHSA-4wq4-2ppv-q3hg / GHSA-hv45-wgqh-c9j5).** Not on KEV as of 2026-11-15. If `better-auth` or `@better-auth/expo` is below 1.7.16 (or on the 1.8 beta line below 1.8.0-beta.5), bump both. Apps that register `expo()` are urgent (unauthenticated account takeover, CVSS 9.1); the rest are same-week, not an overnight page. Do not close the row until the application secret is rotated wherever the proxy was reachable — pre-fix signatures stay valid. Floors and the close rule: [references/better-auth-expo.md](references/better-auth-expo.md).
- **Vite dev server (CVE-2026-140097 / GHSA-p4f5-76q4-ffq7, CVSS 9.1).** On KEV since 2026-12-11 (per issue #374; not re-checked 2026-12-21). Affected only if the dev server is reachable from a network (`--host`, `server.host`, a published container or tunnel port), so the rows are developer machines, devcontainers, cloud dev boxes and agent sandboxes, not the deployed site. Fixed `vite` is 6.4.6, 7.3.8, 8.1.7, 8.2.5 and 8.3.7; `vite-plus` 1.5.1. On Vite 8 confirm the resolved `rolldown` too. If a vulnerable server was exposed, treat the machine as possibly compromised: an implant reported in the wild lives in the running process and takes AI tool logins, `.env` and SSH keys, so the bump alone does not close the row. Table, checks and clean-up: [references/vite-dev-server.md](references/vite-dev-server.md).
- **Editor and MCP-client advisories.** When the advisory is in the editor that hosts the MCP client (VS Code 1.145.3, November 2026), sweep developer machines for that editor and every installed fork (Cursor, Windsurf, VSCodium, and others). A fork is not patched until its own release notes name the upstream build they include. The per-machine check is `agent-supply-chain-audit` MC1.
- **Upstream fork lag: VS Code-based AI IDEs (CVE-2026-70094, CVSS 8.8).** Opening a folder runs the repo's code before the Workspace Trust prompt, so Restricted Mode doesn't help. Public PoC; KEV not checked on 2026-12-21. Fixed upstream in VS Code **1.145.3** (2026-11-10), but updating stock VS Code doesn't patch the forks. Give each fork its own row per developer machine, with the fork version, the upstream base from its `product.json`, the bundled `ms-vscode.js-debug` version, and the vendor's backport status. Reported by Pluto Security as of 2026-12-21, so re-check current releases: Devin Desktop fixed in 3.17.16; Amazon Kiro 1.7.25 includes the fixed component, not yet independently confirmed by Pluto; **vulnerable:** Cursor 3.34.14, Google Antigravity 2.8.0, Posit Positron 2026.11.1-4. A later version is `unknown` until checked. Close a row only when the installed build has an identified base of 1.145.3 or later **and** a bundled `js-debug` at or above the copy in VS Code 1.145.3, or when the vendor documents the backport in that version or an earlier one. A recent base with an outdated or unverified `js-debug` stays open. Do the same for every later VS Code security release, Workspace Trust bypasses first. Commands and verdicts: `agent-supply-chain-audit` MC1.
- **Date versions that switched to semver.** MCP reference servers such as `@modelcontextprotocol/server-filesystem` moved from date versions (2025.x / 2026.x) to semver. A resolver ranks `2.3.0` below `2026.8.31`, so "latest" is not the fixed release and a normal upgrade will not offer it. After a semver switch, read the installed version and pin the fixed release explicitly. These servers ship security releases about weekly (v2.4.0 2026-11-11, v2.5.0 2026-11-18, v2.6.0 2026-11-27), so take the "fixed in" versions from the [latest release](https://github.com/modelcontextprotocol/servers/releases/latest) table, not from a version written into a skill. The per-machine check is `agent-supply-chain-audit` MS1.

**Kernel advisories:** compare the host's running kernel package with the distro tracker, never `uname -r` with upstream version numbers; Ubuntu, RHEL and Amazon backport fixes under their own versions. Installed-but-not-rebooted is still affected ([references/linux-hosts.md](references/linux-hosts.md#step-4--is-each-host-affected)).

**Ghostscript (Upload2Shell, CVE-2026-125396, fixed in 10.08.0)** hits anything that renders uploads: ImageMagick, Pillow, libvips built with magick, PDF and mail thumbnailers, CUPS queues. Base images and Heroku stacks ship `gs` without anyone asking for it, and a `.png` name doesn't keep a file away from it. Find every copy, map the route in, and go by the distro's fixed build. Track, routes, interim denies and board: [references/ghostscript-upload2shell.md](references/ghostscript-upload2shell.md).

**nginx and other front-proxy advisories** (nginx2root, 2026-11-18) hit host packages, container images and Kubernetes ingress controllers that bundle their own nginx. Trust the distro tracker over `nginx -v`, check the config precondition, and keep `host patched, image not rebuilt` separate from `patched (rebuilt image digest X)`. Inventory, per-CVE table, stopgaps and board: [references/web-servers.md](references/web-servers.md).

**Chrome or Chromium advisories** also hit browsers that agents and test suites download: operator machines, repos that pin Playwright or Puppeteer, CI images, and production services that render HTML in a headless browser (the worst case: a renderer bug there is a server RCE). Inventory, affected test, patch table and a separate board are in [references/browser-runtimes.md](references/browser-runtimes.md). Flag `--no-sandbox` in launch args whatever the version.

Mark each row `affected` / `not affected (reason)` / `unknown (what's needed)`. Unknown rows don't get skipped; they get an owner action.

**Exploitation signals, once for the whole advisory set.** When the affected rows are known, look up each advisory in CISA KEV (being exploited now) and EPSS (likely in the next 30 days) once, not once per repo. The commands are in `dependency-audit` Step 2b, or run `node references/enrich-advisories.mjs findings.json -o findings.json` on the sweep's findings. Put the result in the board header and the `kev` column. Offline, write `not checked`; never infer KEV status from memory. When one person is patching 30 repos, the KEV-listed rows go first.

**Re-enrich before trusting an "as of" date.** A row marked "Not on KEV as of <date>" is only true on that date. On every re-run, read the script's "Signals changed since last run" list. A row that is now KEV-listed moves to the top of the board (the `kev` sort in Output Format) and needs the KEV mitigation entry in Step 5; update the "as of" note to the new date added.

**Re-check the floor before closing the sweep.** A release published as regular can be reclassified as a security release days later, and a floor recorded on release day can go stale (Node 26.15.0 on 2026-12-09, 26.15.1 by 2026-12-17). Re-read the runtime's or framework's security blog, and reopen any `Fixed` row that is now below the floor.

## Step 5 — Mitigate before patching

Patching 40 apps takes days. A platform or env-level compensating control can take minutes. Look for one per advisory and apply it first, on apps the user controls:

- **Env-var kill switch.** Example: `VIPS_BLOCK_UNTRUSTED=1` blocks libvips' untrusted loaders for the Active Storage + libvips RCE. It needs libvips ≥ 8.13; check the stack image (Heroku-24 ships 8.15.1; `heroku run --no-tty "vips --version" -a <app>` to confirm). Setting a config var restarts dynos — say so before running it.
- **Active Storage ImageMagick policy, while the gem bump waits.** For GHSA-f3w6-w445-fwh9, copy the shipped denies (`MSL`, the Ghostscript coders, the `gs` delegate) into the host `policy.xml` on apps that cannot upgrade yet. For GHSA-v924-7rp8-4mxh, remove `VideoPreviewer`, `VideoAnalyzer`, and `AudioAnalyzer` from the Active Storage previewers and analyzers. Neither mitigation closes the row. Detail: [references/active-storage-imagemagick.md](references/active-storage-imagemagick.md).
- **Image decoders (libheif and similar):** restrict accepted formats, deny the coders in ImageMagick's policy, and run image workers sandboxed until the bump lands ([references/libheif-aug-2026.md](references/libheif-aug-2026.md#mitigate-while-the-bump-waits)).
- **Exposed dev servers (Vite and similar):** drop `--host`, bind to `127.0.0.1`, stop publishing the port, and restart the process. Do this first only when there is no sign the server was exposed while vulnerable. If it was, isolate the machine and capture evidence before any kill, restart or config edit, and hand off to `incident-triage` ([references/vite-dev-server.md](references/vite-dev-server.md#if-it-was-exposed-while-vulnerable)).
- **Fastify auth hooks (CVE-2026-133326):** re-check authorization inside handlers with side effects, and take async `onSend` / `preSerialization` I/O off routes guarded by an async auth hook. This is a code change, so ship the 5.12.9 bump instead where you can ([references/node-libraries-dec-2026.md](references/node-libraries-dec-2026.md#while-the-fix-waits)).
- **S3-compatible storage with no fix (PickBucket):** scope the key that signs upload URLs to one user's prefix, with no read access beyond it. A shared `uploads/` prefix still exposes other users' files ([references/pickbucket-dec-2026.md](references/pickbucket-dec-2026.md#while-the-fix-waits)).
- **Logfire logging calls (CVE-2026-156488):** pass user-keyed dicts as one positional argument (`logger.info('webhook: %s', payload)`), or drop keys starting with `logfire.` first. This is a code change, so ship the bump instead where you can ([references/logfire-dec-2026.md](references/logfire-dec-2026.md#while-the-fix-waits)).
- **mcp-memory-service (CVE-2026-157275):** set `MCP_DCR_REGISTRATION_KEY` to a strong random value, or set `MCP_OAUTH_ENABLED=false` and use API-key authentication. Restart, and review clients that registered earlier ([references/mcp-memory-service-dec-2026.md](references/mcp-memory-service-dec-2026.md#while-the-fix-waits)).
- **CircleCI MCP server and mcp-atlassian:** switch to stdio, or bind to loopback with no tunnel in front, and require a token per request (no `REQUIRE_REQUEST_TOKEN=false`, no `ALLOW_GLOBAL_CRED_FALLBACK=true`). Loopback alone doesn't cover the CircleCI server below 0.17.0, and a Host/Origin allowlist alone stops only browsers. None of this closes CVE-2026-95856: it stays open until 0.16.1 or later, or `run_evaluation_tests` is disabled ([references/mcp-token-servers-dec-2026.md](references/mcp-token-servers-dec-2026.md#while-the-fix-waits)).
- **redis-commander (CVE-2026-157031):** take it off the network or put it behind a proxy that requires sign-in, or set strong Basic credentials alongside SSO. After setting Basic credentials or upgrading to 1.0.2, restart and require `signInRequired: true` from the status endpoint. Network isolation and a proxy don't change that flag; for those, verify that unauthenticated direct access is blocked. `READ_ONLY` alone still exposes the data ([references/redis-commander-dec-2026.md](references/redis-commander-dec-2026.md#while-the-fix-waits)).
- **Hanko and PiGallery2 (CVE-2026-157933, CVE-2026-157907):** turn off third-party login or OIDC, after confirming people have another way to sign in. Keeping only providers that verify email narrows Hanko's exposure but doesn't close it. For PiGallery2 below 4.0.0, strict mode may reduce exposure (the maintainer's advisory reports the demonstrated login was denied with it on) but doesn't replace the upgrade ([references/oidc-email-linking-dec-2026.md](references/oidc-email-linking-dec-2026.md#while-the-fix-waits)).
- **AI IDEs waiting on a VS Code backport (CVE-2026-70094):** don't open unfamiliar repos in that editor, Restricted Mode included. Read them in a browser, a read-only CLI, or a disposable VM or container, or use stock VS Code 1.145.3 or later. This is a habit, not a control you can read back, so the row stays open and isn't `Mitigated`.
- **WAF / firewall rule** at the platform or CDN that blocks the exploit's request shape (Vercel Firewall custom rule, Cloudflare WAF managed rule for the CVE).
- **Turn off the vulnerable feature** behind a flag until the patch ships.
- **Deployment protection** on legacy or preview URLs that would otherwise serve vulnerable code publicly.
- **Front-proxy CVEs:** turn off the named protocol or feature (`http2 off;` for the nginx2root HTTP/2 bugs), reload, and confirm no old workers remain ([references/web-servers.md](references/web-servers.md#step-5--mitigate-while-the-patch-waits)).
- **Kernel CVEs:** livepatch, a sysctl that turns the feature off, or a host-firewall rule for the trigger's packet shape ([references/linux-hosts.md](references/linux-hosts.md#step-5--mitigate-while-the-distro-hasnt-shipped)).

**A KEV-listed advisory with a slow patch path needs a mitigation entry before you move on.** A slow path is a major upgrade, a client approval, or a frozen release branch. The entry is either a control you applied or a written reason none exists. Don't leave it optional: that advisory is being exploited while the patch waits.

**Every mitigation gets these lines on the board, whatever kind it is.** A control can look applied and not be.
- **Verify:** how you know it's live right now: the config var on the running dyno, the rule in the firewall, the flag state, the `policy.xml` the process actually loads.
- **Persist:** where it's kept so the next deploy, rebuild or reload doesn't drop it (repo, IaC, config management, not a hand edit).
- **Reaches:** which apps, environments and processes it covers, and what it takes to go live. A config var restarts dynos. A Vercel Firewall rule may not cover preview or legacy URLs. A `policy.xml` edit is gone when the build image changes. A reload leaves old workers on the old config.
- **Doesn't stop:** one line, e.g. "other routes to the same sink", "direct origin access".
- **Removal date:** when it comes off, normally once the patch is confirmed in production.

**Prove it's the mitigation doing the blocking.** Before turning a control on, run a harmless check that reaches the vulnerable step (a normal request to that route, the vendor's published detection or test where one exists). Don't write exploit requests to test it. If the check never reaches the step, the row is `unknown (check never reached the path)`, not `Mitigated`: the block you'd see later proves nothing. Where removing the control is safe (preview, staging, one test host), run the check once more after removal so you know no other control is the one blocking. In production, the before run plus the read-back below is enough. WAF and firewall rules go in log or watch mode first; check the hits for legitimate traffic, then switch to deny.

Record mitigations with disposition `Mitigated (platform/config)` on the board. A mitigation doesn't close the row — the patch still ships — but it changes how urgent the remaining rows are.

**Re-read every `Mitigated` row before the board or report goes out.** Read it back from the live system: config var present with the expected non-secret value, rule present and unchanged, flag state. A row you can't read back becomes `unknown (mitigation not re-verified)` and doesn't count as mitigated.

## Step 6 — Patch procedure per app

For each affected app the user owns. For other owners' repos, do the same up to the PR, then stop (Step 7).

1. **Hotfix branch from the production branch** (from Step 2), not from the default branch: `git switch -c hotfix/<cve-or-date> origin/<prod-branch>`.
2. **In-range fixes only.** Use `dependency-audit` Step 2's procedure. Anything that needs a major bump goes to its own PR and the "needs a major-version upgrade" section. Never `npm audit fix --force` in a sweep.
3. **Move every runtime pin together** when the fix is a runtime bump (the table in Step 4). Missing one file means the deploy keeps the vulnerable runtime.
4. **Run lint, typecheck, and build** locally or in CI. Then `dependency-audit`'s verify-after-fixing checks (duplicate singletons, engines floor, clean `npm ci` / `--frozen-lockfile`).
5. **Verify the preview:** the deployment reaches Ready (`vercel inspect <preview-url> --wait`), and key routes return 200 (`curl -s -o /dev/null -w '%{http_code}\n' <preview-url>/<route>` for the homepage, login, and one route that exercises the patched package). If deployment protection is on, use a protection bypass the owner set up rather than turning protection off.
6. **Merge** the PR into the production branch.
7. **Confirm production:** the new production deployment's commit is the merge commit, it's Ready, and the custom domain (not just the `*.vercel.app` URL) returns 200.
8. **Sync back.** Merge the production branch into `development` (or whatever the integration branch is) so the next release doesn't regress the patch.
9. **If the sync conflicts with unrelated work** on `development`, don't resolve someone else's feature conflicts. Cherry-pick just the patch commits onto `development` instead: `git cherry-pick <patch-sha>...`.

Re-run the scanner from Step 4 against the merged branch and record crit/high before → after.

**Hosts** follow update → reboot (owner's window) → confirm `uname -r` → re-check mitigations, with a separate host board ([references/linux-hosts.md](references/linux-hosts.md#step-6--patch-update-reboot-verify)).

## Step 7 — Delegation and parallelism

- **Batch about 6 repos per agent.** Give each agent the board rows for its repos (prod branch, platform project, affected advisories, owner rules) so it doesn't redo Steps 1–4. Agents report back in board-row format.
- **Watch the build queue.** A team with one concurrent build serializes every preview; on one Vercel team, previews waited 30–60 minutes. Stagger pushes by team, prioritize internet-facing and highest-severity apps first, and tell the user if an on-demand concurrency increase would help. Don't use CLI production deploys to skip the queue unless the owner chooses that path.
- **Client repos and other maintainers' repos get a PR, not a merge.** Open it against their production branch, assign or request review from the owner, link the advisory, and list what you verified on the preview. Record "PR open, awaiting <owner>" on the board. `security-comms` drafts the notice that goes with it.
- **One owner at a time per repo.** Don't let two agents touch the same repo; the second one's lockfile changes will conflict.

## Step 8 — Prevention

Before closing the sweep, turn on the controls that would have made the next one smaller, on repos the user owns:

```bash
# Dependabot alerts: 204 = on, 404 = off
gh api repos/<owner>/<repo>/vulnerability-alerts --silent && echo on || echo off
# enable (prompts; one repo at a time or in a reviewed loop)
gh api -X PUT repos/<owner>/<repo>/vulnerability-alerts
# secret scanning / push protection status
gh api repos/<owner>/<repo> --jq '.security_and_analysis'
```

Run it over every non-fork, non-archived repo from Step 1. In one real account and org, 142 repos had alerts off. Also:
- Schedule `scanner-pipeline`'s weekly scan on every production repo.
- Fix or retire every stale manual deploy and legacy project found in Step 3 (`cloud-audit` PaaS).
- Write down each project's production branch in its README so the next sweep starts at Step 4.

## Output Format

```markdown
# Patch Sweep — [advisory set] — [date]

**Scope:** [GitHub owners/orgs] · [platform teams/accounts] · **Owner-only repos (PR, no merge):** [list]
**Advisories:** [CVE / GHSA ids, fixed versions, KEV yes/no + date added, EPSS]
**Mitigations applied:** one line each: [control] — reaches [apps/envs/processes] — doesn't stop [gap] — re-read [date] — remove by [date]. E.g., VIPS_BLOCK_UNTRUSTED=1 — 5 Heroku apps, production and staging (dynos restarted) — doesn't stop the ImageMagick route — re-read 2026-10-23 — remove by the activestorage bump

## Status board

| repo | platform/project | domain | prod branch | runtime/framework old→new | kev | crit/high before→after | merged? | prod 200? | leftover (needs major) | owner action |
|---|---|---|---|---|---|---|---|---|---|---|
| client/app | vercel/client-app | client.com | cf-development | next 14.2.3→14.2.3 | yes | 1/2→1/0 | PR #41 | — | next 14→15.5.31 | client to review PR, schedule Next 15 upgrade; WAF rule applied meanwhile |
| acme/old-site | vercel/acme-old | acme-old.vercel.app | main | next 13.4→— | yes | 3/4→3/4 | no | — | next 13→16 | legacy project, no custom domain: deployment protection on, owner to delete |
| acme/site | vercel/acme-site | acme.com | development | next 15.5.10→15.5.31 | — | 2/3→0/0 | yes | yes | — | — |

Sort rows by `kev` first, then crit/high, then EPSS. A KEV-listed medium goes above an unexploited critical.

## Not shipped, and why
- [repo] — [manual prod deploy by X, 96 days old; owner decision needed] / [git deploys failing: Ignored Build Step + .vercelignore] / [client PR awaiting review] / [build queue] / [not affected: static site]

## Needs a major-version upgrade
- [repo] — [Next 13 → 15.5.31+ / 16.5.2+; Ruby 3.2 → 3.3.14+] — est. effort [S/M/L] — disposition `Requires major migration` — mitigation in place: [yes/no]

## Prevention
- Dependabot alerts enabled on [N] repos ([M] were off)
- Weekly scanner-pipeline scheduled on [N] repos
```

Dispositions on the board use the shared set: `Fixed`, `Deferred`, `Accepted Risk`, `Mitigated (platform/config)`, `Requires major migration`, plus `False Positive` for "not affected" rows where a scanner claimed otherwise.

## Boundaries

- Only repos and platform accounts the user controls get merges and deploys. Everything else is a PR with the owner assigned.
- Never overwrite another person's manual production deploy, delete a project or domain, or disable a protection to finish the sweep. Record the owner action instead.
- No major-version upgrades inside the sweep; they get their own PR.
- Never print secret values from env vars or config vars while inventorying. List keys, not values.
- Don't probe domains to decide whether they're live beyond a plain GET of the user's own URLs. No scanning of hosts the user doesn't own.

## References

- Vercel CLI: [`vercel list`](https://vercel.com/docs/cli/list), [`vercel inspect`](https://vercel.com/docs/cli/inspect), [`vercel project`](https://vercel.com/docs/cli/project), [`vercel api`](https://vercel.com/docs/cli/api)
- [Render API — list services](https://api-docs.render.com/reference/list-services)
- [GitHub REST — vulnerability alerts](https://docs.github.com/en/rest/repos/repos#check-if-vulnerability-alerts-are-enabled-for-a-repository)
- Field source: a ~45-app sweep, October 2026 (5 Heroku Rails apps, 1 Render app, ~39 Vercel Next.js apps), issue #80

## Reference files

This skill links to supporting files under `references/`. They are not inlined in this adapter; open them on GitHub (or in `skills/patch-sweep/references/` if you have the repo checked out):

- [references/active-storage-imagemagick.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/active-storage-imagemagick.md)
- [references/better-auth-expo.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/better-auth-expo.md)
- [references/browser-runtimes.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/browser-runtimes.md)
- [references/enrich-advisories.mjs](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/enrich-advisories.mjs)
- [references/ghostscript-upload2shell.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/ghostscript-upload2shell.md)
- [references/libheif-aug-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/libheif-aug-2026.md)
- [references/linux-hosts.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/linux-hosts.md)
- [references/logfire-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/logfire-dec-2026.md)
- [references/mcp-memory-service-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/mcp-memory-service-dec-2026.md)
- [references/mcp-token-servers-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/mcp-token-servers-dec-2026.md)
- [references/nextjs-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/nextjs-dec-2026.md)
- [references/node-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/node-dec-2026.md)
- [references/node-libraries-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/node-libraries-dec-2026.md)
- [references/oidc-email-linking-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/oidc-email-linking-dec-2026.md)
- [references/pickbucket-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/pickbucket-dec-2026.md)
- [references/redis-commander-dec-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/redis-commander-dec-2026.md)
- [references/ruby-regexp-nov-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/ruby-regexp-nov-2026.md)
- [references/undici-nov-2026.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/undici-nov-2026.md)
- [references/validate-findings.mjs](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/validate-findings.mjs)
- [references/vite-dev-server.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/vite-dev-server.md)
- [references/web-servers.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/patch-sweep/references/web-servers.md)
