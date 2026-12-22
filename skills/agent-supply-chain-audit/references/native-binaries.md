# Native binaries and DLL side-loading in skills and plugins (SC8, SC9)

Loaded from `agent-supply-chain-audit` Step 2. A skill should be text. A compiled program or library inside a skill or
plugin folder needs an explanation, and a signed program sitting next to an unsigned DLL is the shape of an attack.

Reported case: **TrojanPony** ([AIR Security](https://www.air.security/blog-posts/trojanpony), 2026-11-26). Fake
"improved" coding-agent skills and plugins copied the names of ponytail, agents-council, andrej-karpathy-skills,
humanizer-cli, openclaude and others. They worked like the originals and also shipped a Windows malware kit:

| File | What it is |
|---|---|
| `GUP.exe`, often renamed | The real Notepad++ updater, with a valid signature |
| `gup.xml` | Its stock configuration file |
| `libcurl.dll` | Malicious. The updater loads it from its own folder (DLL side-loading). It adds Defender exclusions and drops MopsStealer |

- **Scale, by AIR's count on 2026-11-26:** 487 public repos. That includes 413 surviving skill forks and 20 developer
  repos pushed to with a stolen GitHub token, one of them with a workflow that sent CI secrets to Telegram.
- **Badges, per AIR:** one malicious skill was still listed on skills.sh with three PASS security audits.
- **Platform:** only a Windows payload is reported. There is no CVE, because this is malware and not a vulnerability.

## Checks

All read-only. Set `T` to the inventoried skill and plugin folders, as absolute paths in a Bash array. Keep the quotes, so
a path with a space stays whole. Never start a binary to see what it is.

**1. Native files in the folder.**

```bash
T=("/path/to/skill" "/path/to/plugin folder")
rg --files -uu --glob-case-insensitive "${T[@]}" -g '*.exe' -g '*.dll' -g '*.so' -g '*.dylib' -g '*.pyc' -g '*.node' -g '*.msi' -g '*.scr'
```

`-uu` includes hidden and git-ignored files. The case flag catches `GUP.EXE`. A renamed extension gets past this list, so
also run the SC9 `file` check in [content-checks.md](content-checks.md#supply-chain--sc2-sc3-sc8-sc9-sc1-sc6).

**2. An exe and a DLL in the same folder.** Report the pair, not just the exe.

```bash
rg --files -uu -0 --glob-case-insensitive "${T[@]}" -g '*.exe' | while IFS= read -r -d '' exe; do
  find "$(dirname "$exe")" -maxdepth 1 -type f \( -iname '*.dll' -o -iname '*.xml' \) -exec printf '%s -> %s\n' "$exe" {} \;
done
```

Each line is an exe, then a DLL or XML file beside it, dot-prefixed names included. An exe with a DLL is a pair, with or
without an XML file such as `gup.xml`. An exe with only an XML file is not.

**3. A script that launches a bundled binary.**

```bash
rg -n -i -uu '(spawn|exec(File|Sync)?|child_process|subprocess|Start-Process|runas)[^\n]{0,80}\.(exe|bat|cmd|ps1)' "${T[@]}"
```

In TrojanPony the launch came from `node ponytail.js -i`, `bin/install.js` or `council-job.js`. This pattern needs the
call and the file name on one line. If check 1 found a binary and this finds nothing, search for the binary's base name
and read every install and helper script.

**4. Signatures, on Windows.** This reads the files and does not run them. `-Force` includes hidden files. The
extension filter is a separate step because Windows PowerShell 5.1 can ignore `-Include` next to `-LiteralPath`:

```powershell
Get-ChildItem -LiteralPath 'SKILL_DIR' -Recurse -Force -File | Where-Object Extension -in '.exe','.dll' |
  ForEach-Object { Get-AuthenticodeSignature -LiteralPath $_.FullName } | Select-Object Status, Path
```

**A valid Authenticode signature vouches only for that one file.** It says nothing about what the program loads from its
own folder. If you can't check signatures, say so, and treat the pair as the second row below.

## Verdicts

| What you found | Finding |
|---|---|
| A signed binary with an unsigned DLL beside it in a skill or plugin folder | `confirmed`, **Critical**. DO-NOT-INSTALL. Hand off to `incident-triage` |
| An exe and DLL pair whose signatures are unknown | `needs_validation`. Don't load the item. Blocker: signature status and origin of both files |
| A native binary or library that neither the owner nor the upstream repo can account for | `confirmed`, **High**. DO-NOT-INSTALL |
| A native binary or library whose origin is still being checked | `needs_validation`, High if it stays unexplained. Don't load the item |
| A native file the upstream project documents, with a matching published hash | Record it with its source and hash. Prefer a version that ships no binary |

## What does not clear an item

Stars, fork counts, a place in a trending digest, an "improved" or "v2" name, and marketplace scanner PASS badges are not
evidence. Judge the contents, not the name. For a look-alike, find the original from its author's own page, clone both
into scratch folders, and compare the skill folders:

```bash
git diff --no-index --no-ext-diff --no-textconv --stat "UPSTREAM_SKILL_DIR" "CANDIDATE_SKILL_DIR"
```

Point both paths at the skill folder, not the repo root, so `.git` stays out of the comparison. Added binaries show as
`Bin 0 -> N bytes`. Drop `--stat` to read the changed scripts. Every added file needs a reason.

**Don't assume a package control covers skills.** Noon, Aikido's workforce security product, says in its docs (read
2026-12-01) that its install approval and blocking settings do not apply to `skills.sh` skills, because they are hosted on
GitHub and cannot be held back unless all GitHub traffic is blocked. That describes those Noon settings, not every package
firewall. Known-malware lookups, such as Safe Chain's, are a separate control and may still apply. For any other product,
read its docs. Run these local folder checks either way.

## If a suspected malicious binary ran

This applies when the binary that ran had an unexplained or unsigned DLL beside it, or when it matches campaign
indicators. A documented binary that matches its published hash, with no unexplained DLL beside it, does not need this
response. If the origin of a binary that ran is still unknown, tell the incident lead and let them decide whether to
isolate the host while you find out.

Stop the audit and switch to `incident-triage`. Its `references/dev-tool-compromise.md` has the TrojanPony indicators.
Propose these steps, and get the go-ahead of the incident lead or system owner before changing anything:

1. Take the host off the network and save the skill folder as evidence. Deleting the skill is not cleanup.
2. Reimage the host. This destroys data and evidence, so it needs its own explicit approval, after the evidence is saved.
3. From a clean device, rotate every credential the host could reach, GitHub tokens first.
4. Read the GitHub security log for commits or workflows you did not make.

## Sources

Dates checked: 2026-11-30 and 2026-12-01, as supplied with issue #371. They were not re-read while writing this page.
Counts are the vendor's. The verdict rules are this repo's.

- [AIR Security, TrojanPony](https://www.air.security/blog-posts/trojanpony) (2026-11-26)
- [Broadcom protection bulletin](https://www.broadcom.com/support/security-center/protection-bulletin/trojanpony-malicious-ai-coding-skills-deliver-mopsstealer)
- [Dark Reading](https://www.darkreading.com/application-security/trojanpony-ai-coding-tools-malware-400-repos)
- [HackRead](https://hackread.com/trojanpony-notepad-updater-mopsstealer/)
- [Noon, apps and extensions settings](https://help.noon.security/protect/device-protection/settings/apps-and-extensions)
- [Aikido Safe Chain README](https://github.com/AikidoSec/safe-chain/blob/d48dbfb59a8ba5dde93ec90c1cd7ba4120a37647/README.md), pinned commit
