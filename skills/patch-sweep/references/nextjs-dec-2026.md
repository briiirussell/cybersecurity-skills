# Next.js December 2026: 16.5.2 / 15.5.31

Framework row for Step 4. Next.js published its
[December 2026 security release](https://nextjs.org/blog/december-2026-security-release) on 2026-12-15: 8 advisories
(5 high, 3 medium).

Checked on 2026-12-21:

- GHSA-4f2j-f7g9-g3gf: verified via `/repos/vercel/next.js/security-advisories/GHSA-4f2j-f7g9-g3gf`. The global
  `/advisories/GHSA-4f2j-f7g9-g3gf` returned 404.
- GHSA-vc7v-qv4w-wrv8 and GHSA-mfr8-8qww-v76h: verified via `/advisories/`.
- nextjs.org blog post: reachable (HTTP 200).
- KEV and EPSS: not checked.

The rest is from issue #392 (checked there on 2026-12-16), which records no known exploitation and no KEV entry on that
date.

| Line | Floor |
|---|---|
| 16.x | **16.5.2** (also covers the two 16.4.5 cache leaks below) |
| 15.x | **15.5.31** |
| 13.x, 14.x | no fix in line: "needs a major-version upgrade" to 15.5.31 or 16.5.2 |

GHSA-4f2j's affected range stops at 15.5.29 and the fix is 15.5.31. Treat 15.5.30 as below the floor.

## What goes first

| Advisory | Goes first when | Affected → fixed |
|---|---|---|
| GHSA-4f2j-f7g9-g3gf (CVE-2026-154798, high, CVSS 4.0 8.2): platform credential headers, including cache credentials and an OIDC token, leak through a Server Action redirect chain | Hosted on Vercel, and a Server Action redirects to an app route that redirects to an origin an attacker can choose | 13.0.0–15.5.29 → 15.5.31; 16.0.0–16.5.1 → 16.5.2 |
| GHSA-rq6j-fh97-5944 (high): build artifacts and the Server Action encryption key are served | Self-hosted, with a custom `distDir` inside `public/` or another served directory | → 15.5.31, 16.5.2 |
| GHSA-88fg-wmqf-r2vf (high): memory exhaustion from unauthenticated `HEAD` | A streaming `GET` Route Handler with no `HEAD` export | → 15.5.31, 16.5.2 |
| GHSA-8887-pcm3-cj28 (TIFF), GHSA-7v27-pfr2-q832 (PNG) (high): Image Optimization DoS | The optimizer accepts images an attacker can supply; for TIFF, same-origin user uploads are enough | → 15.5.31, 16.5.2 |
| GHSA-v7pf-f7p7-pj9g, GHSA-v3w4-h9c5-whmh, GHSA-ccxq-p9j9-rxm5 (medium): `Link` prefetch XSS, duplicate-query middleware bypass, Turbopack font fetching | Normal cadence, unless authorization lives only in `middleware` / `proxy` | → 15.5.31, 16.5.2 |
| GHSA-vc7v-qv4w-wrv8 (CVE-2026-119351, medium): nested `'use cache'` served across root param values | Cache Components on, and a root param scopes data by tenant | 16.2.0–16.4.4 → 16.4.5 |
| GHSA-mfr8-8qww-v76h (CVE-2026-119790, medium): the same leak through `unstable_cache()` | A `'use cache'` function that reads a root param is also called through `unstable_cache()` | 16.3.0–16.4.4 → 16.4.5 |

The conditions set the order. An app that doesn't meet them still gets the bump. `owasp-audit`'s
`references/frameworks/nextjs.md` (check 7) has candidate searches for GHSA-4f2j, GHSA-rq6j, GHSA-88fg, GHSA-vc7v and
GHSA-mfr8. They find code to read: a hit doesn't establish exposure, and no hits doesn't rule it out.

## Two ways this row gets closed wrongly

- **"Vercel manages the runtime."** Not for this one. The fix is in the app's own `next` package, so every Vercel project
  needs the bump and a new production deployment. A Node runtime rollout or a redeploy of the old lockfile changes nothing.
- **"The scanner is clean."** On 2026-12-21 GHSA-4f2j was published in the `vercel/next.js` repository, but GitHub's
  global advisory database returned 404 for it. A scanner that reads only that database stays quiet.
  Compare the resolved version with the floor.

Proxy (middleware) bypasses won't show up in a later sweep either. From this release Next.js fixes them as ordinary bugs,
with no advisory. Record every app that authorizes only in `middleware` / `proxy` as an owner action, whatever its
version, and hand it to `owasp-audit`.

## While the bump waits

- **GHSA-4f2j:** the advisory lists no workaround. Ship the bump.
- **GHSA-rq6j:** move `distDir` out of the served directory.
- **GHSA-mfr8:** don't call a `'use cache'` function from inside `unstable_cache()`. The advisory calls this a complete
  workaround.
- **GHSA-v3w4:** check authorization in the destination route. Keep that check after the upgrade.

## Closing the row

- `next` resolves to the floor or later in the lockfile on the production branch, in every workspace of a monorepo.
- The production deployment was built from that commit (Step 6), and self-hosted images were rebuilt and restarted.
- If a Vercel app had the GHSA-4f2j chain with an attacker-chosen destination, the bump doesn't undo a past leak. Hand it
  to `incident-triage` to decide which credentials were exposed.
