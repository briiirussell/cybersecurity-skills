# "Safe" deserializers that still decode structs (November 2026)

Lockfile rows for Step 3. Facts checked 2026-11-29 against the GitHub advisories (API), OSV and the CISA KEV catalog
dated 2026-11-27. The code-level check (where the decode happens, what it reaches, how to fix it) is in
`owasp-audit` `references/decoded-tokens.md`.

| Package | Advisory | Vulnerable | Fixed | KEV |
|---|---|---|---|---|
| hexpm (the hex.pm service) | CVE-2026-129514 / [GHSA-9pmm-hf4r-27pg](https://github.com/hexpm/hexpm/security/advisories/GHSA-9pmm-hf4r-27pg), critical, CVSS 4.0 10.0 | service before 2026-11-23 | patched 2026-11-23 (service; self-hosted forks take commit `379b0a29`) | not listed |
| `ash` (Hex) | CVE-2026-124283 / [GHSA-m5v6-3qwf-6w9r](https://github.com/ash-project/ash/security/advisories/GHSA-m5v6-3qwf-6w9r), high, 8.9 | `>= 3.31.3, < 3.38.0` | **3.38.0** | not listed |
| `flop` (Hex) | CVE-2026-130411 ([OSV](https://osv.dev/vulnerability/EEF-CVE-2026-130411)), 9.2 | from 0.8.0, per minor line | **0.26.7**, **0.27.3**, **0.28.1**, **0.29.2** | not listed |
| `Idunno.AntiCsrf` (CodePlex DLL, not on NuGet) | CVE-2026-131914 / [MNDT-2026-0048](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0048.md), critical, 9.3, exploited | 0.9.1 Beta, the last release (2008) | **none**: remove or replace | added 2026-11-24, due 2026-11-27 |

## Check

```bash
rg -n '"(ash|flop)"' mix.lock
rg -n 'Idunno\.AntiCsrf' -g '*.config' -g '*.csproj'
find . -iname 'Idunno.AntiCsrf.dll'
```

Compare against the fixed column. For `flop`, pick the floor on the minor line you're on (0.27.x needs 0.27.3, not
0.26.7). A plain library user of hex.pm (`mix deps.get`) needs no change for the service bug. It matters only to
anyone running their own copy of the hexpm app.

`Idunno.AntiCsrf` ships as a DLL in `bin/` registered in `Web.config`, so no lockfile or NuGet scan sees it. It has no fix
and is on KEV: report it as `confirmed` when the package is referenced and the app is
reachable, and recommend the framework's built-in antiforgery. Don't wait for a release.

A version below the floor is a dependency finding. Whether the app passes client-held cursors or tokens to the
vulnerable decode is the `owasp-audit` A08 check; hand off to it for reachability rather than downgrading on a guess.
