# npm Known-Malware Lookup, Release Shape and Cooldowns

Companion to `dependency-audit` Step 4, the npm counterpart of [python-startup-hooks.md](python-startup-hooks.md).
Covers four things a CVE audit misses for npm:

1. a lookup of every locked package against **known-malware records**
2. the **release shape** of a version bump: what changed about the release, not just the code
3. **cooldowns** before taking new releases
4. why `--ignore-scripts` and trusted publishing are **partial** controls

The percentages below are from Databricks' study of about 5,400 malicious npm packages (2026-11-23, link below).
They are that vendor's numbers, not re-measured here.

## 1. Known-malware lookup

OSV carries malicious-package reports from the OpenSSF malicious-packages project as `MAL-` records. Run the scanner
over the lockfile, or the OSV batch query in
[exploitation-signals.md](exploitation-signals.md#3-no-scanner-installed-the-osv-fallback), and pull out the `MAL-`
ids:

```bash
osv-scanner scan source -L package-lock.json --format json \
  | jq -r '.results[].packages[] | .package.name as $n | .vulnerabilities[]
      | select((.id | startswith("MAL-")) or (.database_specific.cwe_ids // [] | index("CWE-506")))
      | "\($n) \(.id)"' | sort -u
```

osv-scanner exits 1 when it finds anything, so don't chain on its exit code. Older GitHub malware advisories carry a
`GHSA-` id with CWE-506 and no `MAL-` record (`crossenv` is one), which is why the filter takes both. Checked with
osv-scanner 2.7.1 on 2026-11-29.

- Any `MAL-` or CWE-506 hit is `confirmed`. There is no fixed version to bump to.
- Remediation: remove the package, then treat every machine and CI runner that installed it as exposed. Rotate what
  that user, runner or container could read, from a clean machine. The lockfile history and CI logs show where it was
  installed. Incident handling goes to `incident-triage`.
- Example: `@claudecode/cli` is [MAL-2026-19243](https://osv.dev/vulnerability/MAL-2026-19243) (see
  [source-redirection.md](source-redirection.md) for lookalike agent CLIs).

## 2. Release shape on a version bump

When an npm dependency bump lands, mark it `needs_validation` when the new version:

- **newly has `"hasInstallScript": true`** in `package-lock.json` where the old version didn't. Per Databricks, 78%
  of compromised versions add or change a lifecycle script, against 4% of packages attackers created themselves. So
  this is mainly the signal for a hijacked legitimate package.
  ```bash
  git diff origin/main...HEAD -- package-lock.json | grep -nE '^\+.*"hasInstallScript": true'
  ```
- **has a different publisher** from the version before it (23% of compromises in the set):
  ```bash
  npm view <pkg>@<old> _npmUser
  npm view <pkg>@<new> _npmUser
  ```
- **is only hours or days old** (`npm view <pkg> time --json`, the new version's timestamp).
- **is locked but no longer served** by the registry (404, or a security placeholder version). That's a lead, not
  noise: 37% of attacker-created packages in the set were unpublished by their own publisher, at a median of about
  seven hours. Check whether any lockfile, cache or image still resolved it.

None of these proves compromise. Each is a reason to hold the bump and read the published tarball's diff before it
ships.

## 3. Cooldowns

Per Databricks, advisories for packages not tied to a known campaign arrive at a median of 1.7 days, so a delay of a
few days on new releases covers most of that gap.

- **npm:** `min-release-age=<days>` in the project's npm config. npm only installs versions published more than that many days ago,
  and errors if nothing qualifies. `min-release-age-exclude` lists packages to exempt.
- **pnpm:** `minimumReleaseAge` in **minutes** (pnpm's default is 1440, one day). It applies to transitive
  dependencies too.

A cooldown also delays security fixes. When a patched release is newer than the window, exempt that package rather
than turn the cooldown off.

## 4. Partial controls

- **`--ignore-scripts` is a control, not a pass.** It stops payloads in lifecycle scripts. In the Databricks set,
  54% of packages declared one; the rest ran when the package was imported or its binary was invoked, which
  `--ignore-scripts` doesn't touch. Keep it on CI installs (`cicd-security`), and still read what the package does at
  import.
- **Trusted publishing is provenance, not assurance.** It says which pipeline published a version, not that the
  pipeline wasn't compromised. 85% of the trusted-published packages in the set were compromised legitimate packages,
  and per Databricks the August 2026 wave's highest-exposure victims were republished through OIDC trusted publishing
  from compromised CI. pnpm `trustPolicy: no-downgrade` fails an install when a version has weaker trust evidence
  than earlier releases. That catches a publish from outside the usual pipeline. It doesn't catch a compromise that
  publishes through the real one. For the publisher's side (pinned actions, no secrets in PR builds) see
  `cicd-security`.

## Sources

- Databricks, [What 5,400 malicious npm packages reveal about software supply chain risk](https://www.databricks.com/blog/what-5400-malicious-npm-packages-reveal-about-software-supply-chain-risk-2026) (2026-11-23). Percentages checked against the post on 2026-11-29.
- npm, [config definitions](https://github.com/npm/cli/blob/latest/workspaces/config/lib/definitions/definitions.js) (`min-release-age`), checked 2026-11-29
- pnpm, [dependency resolution settings](https://pnpm.io/settings/dependency-resolution) (`minimumReleaseAge`, `trustPolicy`), checked 2026-11-29
- [OSV MAL-2026-19243](https://osv.dev/vulnerability/MAL-2026-19243); [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages)
- Proposed by @coreyhaines31 in #340
