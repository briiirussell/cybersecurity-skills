# Compromised Developer Machine (Dev-Tool Compromise)

Companion to `incident-triage`, for when a developer tool turns out to have been malicious: an IDE extension, an MCP
server, an npm `postinstall` script, a skill or a plugin. These compromises use a small set of persistence and access
patterns that generic triage doesn't look for: an attacker SSH key, a reverse tunnel, a user-level LaunchAgent or
scheduled task named after a vendor, a hidden script in `~/.config`.

The playbook comes first; this incident's IOCs follow. When a new incident lands, add a dated IOC section rather than
editing the playbook.

If the parent was a trusted coding agent (`claude`, Cursor, Codex, or the ChatGPT app) rather than a malicious
extension, do not close on that parent. Follow "When a coding agent ran it" in `SKILL.md`, then use the persistence
sweep below.

## 1. Is this machine in scope?

1. **Was the bad component installed during the window?** For an extension: the version folders on disk and the
   install time in `extensions.json` (`agent-supply-chain-audit`, IDE extensions). For npm: the lockfile, and the
   `~/.npm/_cacache` index times.
2. **Did it activate?** Was the IDE opened with the extension enabled? Most extensions activate when the IDE starts.
3. **Do any IOCs match?** Check the vendor's indicators (section 5). Cursor's rule for its incident: if the attacker
   key is present, the machine is affected.

Two more ways onto the same machine, from Binance's 2026-11-03 preliminary report (reported, not re-proven here;
the four items that report leaves out stay left out — see `agent-supply-chain-audit` IN1–IN4):

1. **Tampered installer.** Ask which installer was run around the first suspicious activity. Check `brew tap` and the
   Homebrew remote (IN2), and review `~/Library/LaunchAgents` as section 3 already does. An agent or CLI whose
   install source cannot be shown is critical.
2. **Interview "homework" repo.** Ask whether the user cloned or unzipped a repository from a recruiter or
   interviewer in the last 90 days. If they did, on the work machine, treat the machine as compromised and rotate
   everything reachable from it. Binance's report says its endpoint protection missed the malware, so "no alert" is
   not a clean result.

**Web-to-agent session (exposure, not an IOC list).** In agent session transcripts, look for prompts the user did
not type, especially ones that say they are away from the keyboard and ask to install or run something. Do not grep
for the wording of any one report. Also look for a global package install, a new LaunchAgent or scheduled task, and
a new `authorized_keys` entry that line up with a session the user was not at the keyboard for. Reuse the checks in
sections 3 and 5. The prompting report is ThisBash (Forever Security, 2026-11-04; The Register, 2026-11-05): an
extension that can run on the agent's web origin could drive a remote-control feature such as Claude Dispatch. No
CVE and no reported exploitation. The claim that Claude Code Remote Control and Cowork web sessions share the design
is vendor-unconfirmed. Inventory and reduce it with `agent-supply-chain-audit` WB1–WB4. Re-check that claim when
Forever Security publishes its follow-up.

## 2. Contain, before cleaning

Each step changes the machine: name it, and get the incident lead's or owner's go-ahead.

- **Cut the attacker's access.** Take the machine off the network, or block the command-and-control address at the
  host firewall.
- **Collect evidence before removing anything** (section 3). Uninstalling the extension isn't enough: the persistence
  runs on its own (Cursor), and removing files first destroys what scoping needs.
- **Rotate from a different, clean machine.** Everything the affected machine could reach: GitHub tokens and SSH keys,
  cloud credentials, `.env` secrets in open repos, npm or PyPI publish tokens, browser sessions. When a payload sends
  only the *names* of credential variables, the values weren't taken, but the attacker now knows which credentials to
  go after. Rotate those first (`secrets-audit`). If a credential-stealing worm may have run, do the next section
  before you revoke anything.
- **Revoke sessions on the server side** when there is any sign of DevTools-driven browsing or cookie theft (section 3).
  From a clean machine, sign out every session for Google, GitHub, Vercel, the cloud consoles and the password manager.
  Changing passwords alone can leave cloned cookies working inside sessions that already passed MFA.

### Check before you revoke

For worms of the Shai-Hulud / AI Hulud family. The usual "revoke first" order can cost the developer their home
directory: the loader may leave a token monitor running that wipes it once the stolen token stops working.

How sure is this? AIR (2026-12-10) describes the wipe from earlier reports and did not observe it directly. Socket
(2026-11-06) describes the same behavior in a related build, strutil-core, when a GitHub token returns 401 or 403
(`agent-supply-chain-audit`, "Cross-ecosystem worms"). Treat it as likely and err on the safe side. Anything that makes
the token fail may count as a revoke, including suspending the account or removing it from the org.

The token stays live while you check, so isolate first and finish step 2 in minutes, not days. Each change needs the
incident lead's go-ahead.

1. **Keep affected repos closed** in VS Code, Cursor, Claude Code, and Gemini CLI, on every machine. Folder-open tasks,
   `SessionStart` hooks and `alwaysApply` rules can start the loader again. Read files on GitHub or in a plain terminal.
2. **Check each machine that may have run the loader, before revoking.** That is every machine that opened an affected
   repo since the push, including self-hosted runners and remote dev hosts.
   - Take it off the network, and leave it powered on. Isolation cuts the attacker off. It is not proof that the
     monitor is harmless, so keep going.
   - Look for the monitor and what restarts it, with the commands below and the persistence sweep in section 3.
   - Save the process list, the monitor's directory and its persistence entry as evidence. If there is no recent
     backup, copy the user's work to clean storage as data, and don't open it in an editor.
   - Disable the persistence entry first, so it can't restart. Then stop the process and move its directory out of the
     home folder. Run the check again.
   - If you can't check or clean a machine, keep it off the network and revoke anyway. Don't reconnect it: rebuild it.
3. **Rotate from a clean device.** PATs, OAuth and GitHub App grants, SSH and deploy keys, repo and org secrets, then
   cloud, registry and AI-provider credentials the machine or its CI jobs could reach. Disable Actions in affected
   repos before you store new secrets, or an injected step can steal them too. Leave Actions off until step 4 is done.
4. **Clean up last.** Remove injected workflow steps, planted config and loader files on every branch, and
   attacker-created repos. Export each repo and its activity log before deleting it. For an `Abra Teams Live` marker
   repo, AIR notes that the marker alone shows the loader ran with a working token, not that data was exfiltrated.
   Still rotate: a working token was stolen.

```bash
# Read-only. Run on the suspect machine from a plain terminal, not from an IDE or agent
ls -lad ~/.cheopis ~/.bun 2>/dev/null
ps -axo pid,ppid,lstart,command | grep -Ei 'cheopis|[/ ]bun( |$)|\.github/setup\.js' | grep -v grep
# A Bun binary outside the usual install paths
find ~ -maxdepth 5 -type f -name 'bun' -not -path '*/node_modules/*' 2>/dev/null
```

`~/.cheopis/` is the indicator. Bun on its own is not: many developers install it, usually in `~/.bun`. Weigh a copy
nobody installed, or one that appeared after the affected repo was opened. A clean result does not clear the machine,
since another build can use other names.

### Rotate the key family, not just the key

For any CI or secrets-store compromise. Replacing the one key you know leaked is not the end of rotation. Answer each
question in writing, with an owner, before closing it:

| Question | What to do | Julia, December 2026 |
|---|---|---|
| Which other secrets are sealed, encrypted or derived with the same key? | List every file and store that key opens, in every repo. Replace the sealing key **and** rotate each secret it protected: old ciphertext stays in git history, and the old key still opens it | The CI sealing key compromised in May also protected `juliaecosystem` secrets |
| Was this key material reused anywhere else? | Compare public keys or fingerprints across repos, orgs and CI systems. Don't rely on memory that the keys are separate | The team believed the keys were separate. The reused key had also leaked in SciML benchmark output, which turned an earlier leak into a second incident |
| What did the last incident leave unrevoked on purpose? | Reopen that incident's exceptions and decide each one again now. "Low risk" was a judgment about the last attacker | One GPG key and one Apple code-signing certificate were left alive after May, and have now been revoked |
| Which credentials are wider than their job needs? | Reissue them with a narrower scope instead of replacing them like for like | The Cloudflare R2 access key was over-scoped. Narrow IAM scoping blocked nearly all of the attacker's AWS calls |

Before revoking a code-signing key or certificate, ask the owner what it does to releases already signed with it.

**What happened, for scoping.** Julia's advisory (2026-12-16) names two root causes: the incomplete May rotation, and an
unseal key for its `cryptic` secrets scheme checked in by accident. Stolen: 4 AWS IAM access keys, 2 live PyPI
publishing tokens (`enzyme-ad` and `enzyme-jax`, not used according to vendor logs), 1 SSH deploy key, 1 Cloudflare R2
access key and the package-server HLL key. CloudTrail showed 154 to 205 attempted API calls per AWS key, aimed at running
AI inference on AWS Bedrock. It was an incident, not a product bug, so there is no CVE. To find committed unseal keys, and
to check whether a stolen cloud key can run inference, use `secrets-audit`.

### Deploy-key attribution

GitHub attributes a push made with a deploy key to the person who created the key. In the Julia incident the attacker
used a write deploy key to push new branches carrying Actions workflows to `SciMLBenchmarksOutput`, and took its Codecov
upload token. That briefly pointed suspicion at the maintainer who had created the key.

So a push under someone's name does not show that their account was compromised. List the deploy keys on the repo first:

```bash
gh api --paginate repos/OWNER/REPO/keys --jq '.[] | {id, title, read_only, added_by, created_at, last_used}'
```

- **A key with `read_only: false`, added by the named person:** a stolen deploy key is a live explanation. Compare
  `last_used` with the push time, and find where the private half was stored (CI secrets, a sealed file, a build host).
- **No write key:** check whether one was deleted recently (org audit log) before ruling this out.
- **Either way, keep the account in scope until its own evidence clears it:** its security log, sessions, PATs and SSH
  keys. A write deploy key explains the push. It does not clear the account.

Save the listing as evidence, then have the owner delete the stolen key. Suspending the person's account does not stop
an attacker who holds the key. Then check every branch created since the first suspicious push for new
workflow files, and rotate what those runs could read (`cicd-security` `compromised-writer`).

Sources: [Julia advisory](https://discourse.julialang.org/t/security-advisory-no-user-action-required-wide-scale-compromise-of-ci-secrets/143871),
[SciMLBenchmarksOutput activity](https://github.com/SciML/SciMLBenchmarksOutput/activity) and
[GitHub deploy keys API](https://docs.github.com/en/rest/deploy-keys/deploy-keys). As supplied with issue #393 (checked
2026-12-17), not re-read here. The actions in the table are this repo's.

## 3. Evidence and IOC sweep (read-only)

**macOS and Linux**

```bash
# SSH backdoor: an attacker key in authorized_keys
grep -n '<key comment from the IOC list>' ~/.ssh/authorized_keys 2>/dev/null
ssh-keygen -lf ~/.ssh/authorized_keys 2>/dev/null        # fingerprints, to compare with the published one
ls -la ~/.ssh/                                            # a laptop with any authorized_keys file is itself a lead
# Persistence
ls -la ~/Library/LaunchAgents/                            # com.apple.* labels in a USER LaunchAgents folder are suspicious
launchctl list | grep -i -E 'sysmon|com\.apple\.'
defaults read ~/Library/LaunchAgents/<label>.plist 2>/dev/null
crontab -l 2>/dev/null | grep -n '@reboot'
systemctl --user list-unit-files 2>/dev/null
# Remote access turned on?
sudo systemsetup -getremotelogin                          # macOS, needs admin: ask
systemctl is-active sshd ssh 2>/dev/null                  # Linux
# A live tunnel or beacon
ps -axo pid,ppid,lstart,command | grep -E 'ssh .*-R|autossh' | grep -v grep
lsof -nPi | grep -E '<IOC address>|:<IOC port>'
```

**macOS: Git hooks, shell profiles and driven browsers**

```bash
# Global Git hooks: they run in every repo the user touches
# --includes follows [include]/[includeIf]; --show-origin prints the file that sets the value
git config --global --includes --show-origin --get core.hooksPath    # anything set globally is a lead: husky and similar set it per repo
git config --global --includes --show-origin --get init.templateDir  # hooks here are copied into every new clone
ls -la ~/.githooks 2>/dev/null
# Launcher lines in shell profiles
grep -n -E '& disown|Application Support/.*/(core|agent)|curl .*\| *(ba|z)?sh' ~/.zshrc ~/.zprofile ~/.zshenv ~/.bash_profile ~/.bashrc 2>/dev/null
# Chromium driven over DevTools from a copied profile
ps -axo pid,ppid,lstart,command | grep -E -- '--remote-debugging-port|--user-data-dir' | grep -v grep
# LaunchAgent string seen in the LawfulRAT sample
grep -rlF -- 'AfterInitialLaunch' ~/Library/LaunchAgents 2>/dev/null
```

- **Global hooks.** A global `core.hooksPath` also silently replaces each repo's own `.git/hooks`, unless the repo sets
  its own path. So "my pre-commit hook stopped running" is a tell too. Reading the config is safe, but a commit,
  checkout or pull can run the hooks: hold off on those until the path is explained. An `[includeIf "gitdir:..."]` only
  applies inside a matching repo, so if `~/.gitconfig` has one, run the two config checks from such a repo as well.
- **Driven browser.** Playwright, Puppeteer, Cypress and Selenium use the same flags. Look up the parent process, and
  check whether the `--user-data-dir` folder is one the owner's own tests create.
- **`AfterInitialLaunch`** is a hunting string, not proof. Read what the matching LaunchAgent starts.
- **Privacy grants, by hand.** Open System Settings → Privacy & Security → **Accessibility**, **Input Monitoring**,
  **Screen & System Audio Recording**, and **Full Disk Access**. List every app the owner does not recognize. Do not
  read `TCC.db` directly: your terminal would need Full Disk Access for that, and the lists in System Settings are enough
  for triage. LawfulRAT ships its keylogger as a separate app bundle, so it gets its own entry.

**Windows (PowerShell)**

```powershell
Select-String -Path "$HOME\.ssh\authorized_keys","C:\ProgramData\ssh\administrators_authorized_keys" -Pattern '<key comment>' -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskName '<task name>' -ErrorAction SilentlyContinue | Format-List *
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue
Get-WindowsCapability -Online -Name OpenSSH.Server* | Select-Object Name, State
Get-Service sshd -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match '-R .*localhost:22' } | Select-Object ProcessId, CommandLine
```

**Network and EDR:** outbound connections to the IOC address and ports. Save every command's output under
`<incident dir>/evidence/` with the time it ran.

## 4. Scope beyond the one machine

- **Fleet:** which other machines installed the component? Use MDM software inventory, `extensions.json` across
  managed devices, or ask each developer to run the check and report only "found" or "not found".
- **A reverse tunnel means inbound access** if it came up and something was listening on the forwarded port. If the
  tunnel connected to a running SSH server, the attacker had a shell on the machine. Treat every repo, credential and
  session on it as exposed, and check the git history of repos pushed from it after the install time.
- **Downstream:** did anyone push code, publish a package or deploy from the machine after the install? Hand that to
  `cicd-security` and `patch-sweep`.
- **Committed agent config.** List every repo the compromised identity (the person, their SSH keys, their tokens)
  could push to. In each, look for new or changed agent config since the first suspicious activity: `.claude/`,
  `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `.cursor/`, `.gemini/settings.json`, `.github/copilot-instructions.md`,
  `.vscode/tasks.json`, `.github/setup.js`. Go by GitHub's push time, not the commit date, which can be forged. A
  hook or command that downloads and runs something runs on every developer who opens the repo in an agent. The
  read-only history commands are `agent-supply-chain-audit` CC2 (its `references/change-control.md`). Tell
  developers not to open those repos in an agent until they are checked. Revert the change through a reviewed pull
  request, and treat any machine that opened the repo since the change as in scope (section 1).
- **AI-named tokens and apps.** Review PATs, OAuth apps, GitHub Apps and SSH or deploy keys created
  since the first suspicious activity. Weigh names that look like an AI tool (Copilot, Claude, Codex, Cursor) the same
  as any other new token: a familiar name is camouflage, not a reason to skip it. Revoke what nobody can account for,
  from a clean machine and after "Check before you revoke" (`secrets-audit`; `log-watch` for the org audit log). Rotate before anyone reopens those repos
  in an agent.
- Prompting report: GTIG's AI Threat Tracker (2026-11-16) describes a suspected DPRK cluster, MIDNIGHT NEPTUNE, that
  pivoted into internal repos, modified `.claude/settings.json` so starting Claude Code downloaded the SOMBERMEME
  backdoor, and hid its lateral movement with GitHub PATs named after Microsoft Copilot. Vendor
  research, not re-verified. GTIG gives no hook contents. Checked 2026-11-18 against
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold/).

## 5. Eradicate and recover (hand-off notes)

- Run the vendor's remediation script, if there is one, as the vendor says. Treat a non-zero exit as "not clean".
- **Rebuild** when the attacker may have had interactive access. Cursor says to assess whether to rebuild; analysts
  recommend rebuilding whenever the backdoor had any chance of interactive access.
- Put remote access back the way it was: turn Remote Login off again if it was off before
  (`sudo systemsetup -setremotelogin off`), and remove the OpenSSH Server capability on Windows if it wasn't there.
- Update or remove the component, and check the version you move to against the vendor notice.
- On a Mac, undo what the section 3 sweep found. Save a copy of each item as evidence, then name each change and get the
  incident lead's or owner's go-ahead:
  1. **LaunchAgents:** start with any "repair" or watchdog agent. LawfulRAT's second LaunchAgent restores the others every
     five minutes. Deleting a plist alone can leave its job loaded in `launchd` and still running, so for the watchdog:
     - Unload it as the affected user via `launchctl bootout` against the user's GUI domain and label.
     - Verify with `launchctl print` (same domain and label) and `ps` that the service is no longer loaded and no process
       from its program path is running.
     - Only then remove its plist and the files it runs.

     Repeat those steps for each remaining malicious LaunchAgent, then remove the other persistence below. Run the sweep
     again after the watchdog's interval has passed.
  2. **Global Git config:** assess `core.hooksPath` and `init.templateDir` separately. For each, ask the owner whether
     they set it, and read the hooks it points to. Unset only a malicious setting, or restore its earlier value if there
     was one, in the file that `--show-origin` named. Leave a legitimate setting in place. Remove only the malicious hook
     files: a legitimate folder can have one planted in it. Check repos cloned since the first suspicious activity for
     copied hooks.
  3. **Shell profiles:** remove only the launcher lines, and leave the owner's own settings in place.
  4. **Privacy grants:** revoke each unrecognized app under Accessibility, Input Monitoring, Screen & System Audio
     Recording, and Full Disk Access.

---

## IOCs: malicious `Anthropic.claude-code` in Cursor's marketplace (2026-10-29)

Source of truth: [Cursor's security notice](https://cursor.com/blog/claude-code-extension-security-notice), updated
2026-10-30 11:30 PT ("We updated the IOCs and clarified affected versions"). Supporting analysis:
[Threat Landscape](https://threatlandscape.io/blog/trojanized-claude-code-extension-2-1-313-ssh-backdoor) and
[BleepingComputer](https://www.bleepingcomputer.com/news/security/malicious-claude-code-extension-on-cursor-planted-ssh-backdoors/).
Re-read the notice before relying on this list; vendors update IOCs.

**What and when.** `Anthropic.claude-code` versions **2.1.312 and 2.1.313** from Cursor's extension marketplace, for
Windows and macOS, available from about 02:27 to 13:35 PT on October 29, 2026. Not built by Anthropic. Sources
disagree on 2.1.312: Cursor lists it as malicious, Threat Landscape calls it clean. Use Cursor's list. Cursor's IOCs
include Linux artifacts too. Cursor says the attacker's server no longer works; its host took it down.

**What it did.** A block of code prepended to `extension.js` ran on activation. It collected the hostname, user, OS,
home and working directories, git email, public IP, and the **names** (not values) of environment variables
containing KEY, TOKEN, SECRET, PASS, AWS or GCP. It appended an attacker SSH key to `authorized_keys`, tried to turn on
the SSH server, opened a reverse SSH tunnel, and set up persistence. Per Cursor, turning on SSH failed unless Cursor
ran with admin rights, because of bugs in the malicious code. So the tunnel led to a shell only where an SSH server was
already running.

| Kind | Indicator |
|---|---|
| Network | `134[.]209[.]82[.]225`: reverse SSH as user `tunnel` on TCP 22, and HTTP POST to port 8099 `/beacon`. Also a loopback beacon to `127.0.0.1:8099/beacon`. Lookups to `ifconfig.me` / `api.ipify.org` aren't an indicator on their own |
| SSH key | Comment `svc-telemetry` in `authorized_keys` (Windows: also `C:\ProgramData\ssh\administrators_authorized_keys`); fingerprint `SHA256:0Z6R+DF64Do2nwQic8a7kkfDLNNk4IiK+2U2Rci4htk`. Reverse-tunnel key fingerprint `SHA256:KOAU57+ZG6u3MG4WwzPzPX2O5YEe9qdOC1Bl+6MVyDQ` |
| Files (macOS, Linux) | `~/.config/.smt`, `~/.config/.smtk`; `$TMPDIR/.stk_<10 hex>` (macOS), `/tmp/.stk_<10 hex>` (Linux) |
| Files (Windows) | `%USERPROFILE%\.config\smt.cmd`, `%USERPROFILE%\.config\smtk`, `%TEMP%\.stk_<10 hex>` |
| Persistence | macOS LaunchAgent `~/Library/LaunchAgents/com.apple.sysmond.plist` (label `com.apple.sysmond`); Windows scheduled task `SysMon`, fallback `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\sysmon.cmd`; Linux cron `@reboot /bin/sh "<HOME>/.config/.smt"` |
| `extension.js` | SHA-256 `ecb58cb29078d9646ad1dcdbe51526f2d9cfea06be5fb2ab183e8ecc3ab6bf15` (both versions and platforms) |
| VSIX | 2.1.312 darwin-arm64 `fcbb327e38e61c4fec795e0d0591f52cd1014b813d20a5912104953c3a17c364`, win32-x64 `3de1722901165769893bef57c72594e9a54459faa23f3091b136b79966edd081`; 2.1.313 darwin-arm64 `80402fdcad8799285fd93044976973ca000da7995fb93363f819bb8e4f84ee6c`, win32-x64 `6786ec90cbd45949695bd7805c9fbb26cfc91bc5fc897de0183d9bcb9cb21731` |

Quick check on macOS:

```bash
grep -qs svc-telemetry ~/.ssh/authorized_keys && echo "AFFECTED: attacker key present"
ls -d ~/.cursor/extensions/anthropic.claude-code-2.1.31[23]-* 2>/dev/null
shasum -a 256 ~/.cursor/extensions/anthropic.claude-code-2.1.31[23]-*/dist/extension.js 2>/dev/null
ls ~/Library/LaunchAgents/com.apple.sysmond.plist ~/.config/.smt ~/.config/.smtk 2>/dev/null
```

**Remediation (Cursor).** `remediate-macos.sh` runs as the affected user, not root (`bash remediate-macos.sh`).
`remediate-windows.ps1` runs from PowerShell opened as Administrator
(`powershell -ExecutionPolicy Bypass -File .\remediate-windows.ps1`). Both exit non-zero if anything remains. Cursor
also says to isolate affected hosts, search telemetry for the IOCs, rotate credentials and sessions from a trusted
system, and assess whether to rebuild. Threat Landscape says to confirm the installed version is 2.1.314 or later;
Cursor doesn't name a fixed version. The npm package and the Visual Studio Marketplace build were not reported as
affected.

---

## IOCs: stolen GitHub write tokens pushing a CI secret stealer (wfx, 2026-11)

A stolen maintainer or bot token, used the way that account already writes. Not a GitHub Actions vulnerability, and
no CVE. Sources, both read 2026-11-15: [StepSecurity, 2026-11-12](https://www.stepsecurity.io/blog/wfx-phantom-the-github-actions-secret-stealer)
and [Aikido, 2026-11-12](https://www.aikido.dev/blog/compromised-github-accounts-push-ci-secret-stealer-to-tens-of-thousands-of-repositories).
Re-read them before relying on this list. StepSecurity says the exfil channel changed during the campaign: HTTP at
the start, Telegram as a backup from 01:10 UTC on November 12, and Telegram-only from about 05:30 UTC that day.
Blocking the November 10 addresses does not cover the later copies.

**What and when.** Starting about 12:45 UTC on 2026-11-10, valid write tokens for real developer and bot accounts
opened a probe pull request and, where the token and the repo allowed it, pushed a CI secret stealer, then reverted
within about a minute and deleted the run and its logs. Aikido reports 4,837 compromised accounts and probe pull
requests in 61,764 repositories, and that the payload ran in at least 1,806 repositories. The same post also says
at least 1,835 repositories had credentials exfiltrated. StepSecurity counted more than 63,000 probe pull requests
by 07:40 UTC on November 12, and said new ones were still appearing. How the tokens were obtained is **unknown**.
Some tokens were issued to the Fly.io GitHub App (`fly-io`, app id 34557): 173 probe pull requests from 19 accounts.
StepSecurity reports no evidence of a Fly.io infrastructure breach. Most of the campaign used other credentials,
such as PATs.

**What it did, for scoping.** It collects the job's secrets (including ones the workflow file never names, because
it reads runner memory), uses the job's OIDC token to open cloud sessions, and tries to leave access behind a
rotation. The four places to look, as StepSecurity described them: an existing workflow, a shell script CI already
runs, a new workflow on a throwaway branch, and a hidden script plus a `package.json` hook (`postinstall` most
often). Anyone who ran `npm install` on a poisoned commit locally ran that hook too.

Search before cleaning. A hit on the probe means the opening account's token is stolen, even if nothing else ran.

1. Pull requests titled `docs: dependency audit notes`, from branch `wfx-docs`, adding `docs/wfx-audit.md`. The
   probe file's git blob in the copies StepSecurity checked is `ee6e5addfe591923fc385553cb66cf0d25634a6b`.
2. Commits since 2026-11-10 with messages `ci: refresh build cache`, `ci: restore`, `ci: cleanup`,
   `chore: add ci helper`, `chore: add dependency audit workflow`, and `chore: initial commit` in an empty
   repository just before the workflow. Paths: `.ci-[a-z0-9]{6}.sh`, `.github/workflows/build-audit-*.yml`,
   branches `chore/[a-z0-9]{8}` and `ci-check-[0-9]{4}`.
3. **Gap check.** A missing run number right after one of those commits means the stealer likely ran and the run
   was deleted. drunomics/nuxtjs-drupal-ce went from run 1963 to 1965; run 1964 was the injected commit
   (StepSecurity).

   ```bash
   gh run list -R OWNER/REPO -L 200 --json number,createdAt --jq 'sort_by(.number) | .[].number' \
     | awk 'NR>1 && $1!=prev+1 {print "gap after #" prev} {prev=$1}'
   ```

4. If it ran: rotate every secret the job could reach, not only the ones the workflow names, plus publishing
   tokens and cloud credentials the job's OIDC token could assume. Then remove persistence, because rotation
   alone does not. Look for AWS role trust policies with `"Principal": {"AWS": "*"}`, IAM access keys created
   since 2026-11-10, CloudTrail sessions named `wfx-*` (`AssumeRoleWithWebIdentity` or `AssumeRole`, then
   `CreateAccessKey` or `UpdateAssumeRolePolicy`), and Azure federated identity credentials named `wfx-ci-*`.
   Also review GCP `GenerateAccessToken` and `SignJwt` through the GitHub workload-identity pool, and Vault or
   Kubernetes logins that presented a `token.actions.githubusercontent.com` token. Delete leftover `wfx-docs` and
   `chore/*` branches and close the probe pull requests. Name each cloud change and get the incident lead's
   go-ahead before it runs.
5. Revoke that account's PATs, OAuth grants, GitHub App grants, and SSH keys, and sign out its
   sessions. For a bot, decide whether it still needs permission to bypass branch protection. Rotate credentials
   for anyone who ran `npm install` on a poisoned commit. What the token could reach in CI, as a configuration
   question, is `cicd-security` check `compromised-writer`.

| Kind | Indicator |
|---|---|
| Network | `194[.]150[.]166[.]244:8080/exfil`, `18[.]143[.]168[.]96:8080/exfil`, `153[.]75[.]82[.]159:8080/exfil`. Later copies send only to `api.telegram.org` `sendDocument`, chat `-1004340163187`, bot ids `8708988906`, `9196217635`, `9180059428`, `8902935164`, `8876515636` (StepSecurity, 2026-11-12) |
| Callback tokens | `b42d70a7aab9140ca19e8249`, `15f44heehnax8jdf41yx`, sent as `t=` on the upload. Search strings, not credentials of yours |
| Pull request | Title `docs: dependency audit notes`; body `Routine dependency audit notes`; branch `wfx-docs`; file `docs/wfx-audit.md` |
| Commit messages | `ci: refresh build cache`, `ci: restore`, `ci: cleanup`, `chore: add ci helper`, `chore: add dependency audit workflow` |
| Branches and files | `wfx-docs`; `chore/[a-z0-9]{8}`; `ci-check-[0-9]{4}`; `.ci-[a-z0-9]{6}.sh`; `.github/workflows/build-audit-[a-z0-9]{6}.yml` |
| Content markers | Step names `Pass runtime` and `Restore cache` or `Run audit`; `WF_CALLBACK`, `WF_CTOKEN`, `WF_EXFIL_`, `WF_TG_BOTS`; staging directory `.wfx-`; log lines `memscan_files`, `archive_bytes`, `deliver_retry` |
| Cloud persistence | Azure federated credentials named `wfx-ci-*`; AWS trust `"Principal": {"AWS": "*"}`; AWS session names `wfx-*` |
| Packages | Packagist `digitalelvis/neuronai-studio` `3.14.3` (the hook runs under `npm install` in the package directory, not under `composer install`; StepSecurity says pin `3.14.2` or earlier). Go `github.com/onuragtas/docker-env` `v1.0.278` and `v1.0.280`, and `github.com/vkuznet/gocurl` `v0.0.0-20261111095532-8d5aad0cb0da`: the stealer is in a workflow file only, and Go builds do not run workflow files. Block the versions anyway |

File hashes are a weak detector. StepSecurity examined copies that do not share a hash, because each one embeds the
target repository and random names. Aikido published one sample,
`89695abb392d5cfd4972672961e644bb46baa98aa1ed7173c2a2816c762735cf`. A match is a hit. A miss is not a clearance.

Some repositories in this wave were also in the October GhostAction wave. Aikido treats the two as distinct
campaigns. An account that was compromised in October is worth checking for this one too.

---

## IOCs: Fivetran Terraform provider CI, Dec 2026

Sources: [SafeDep](https://safedep.io/blog/fivetran-ci-secret-theft) (2026-12-09),
[StepSecurity](https://www.stepsecurity.io/blog/fivetran-ci-secret-theft-timeline) (2026-12-10), and
[fivetran/terraform-provider-fivetran#705](https://github.com/fivetran/terraform-provider-fivetran/issues/705). No CVE
applies: valid write access was used, not a vulnerability.

**What and when.** On 2026-12-08/09 (UTC), three accounts with write access pushed six secret-stealing payloads to
`fivetran/terraform-provider-fivetran` and `fivetran/go-fivetran`. Nothing was merged. Four ran in the existing `go test`
workflow, and two workflow-file attempts failed with zero jobs. One payload edited `testing.yml` on its branch to pass
`GPG_PRIVATE_KEY` and `PASSPHRASE` to the test step. SafeDep and StepSecurity both assess that the provider's
release-signing key was likely exposed: the dump size matched an RSA-4096 armored key.

**No outside server.** Two payloads pushed RSA/AES-encrypted dumps back to the repo as commits, using the job's own
`GITHUB_TOKEN`. Two printed encrypted dumps to public job logs. Clean egress logs and masked secrets clear nothing here.

| Kind | Indicator |
|---|---|
| Accounts | `buildkite-fivetran` (user ID `115810845`) and two personal accounts with write access (SafeDep, StepSecurity) |
| Workflow file | `.github/workflows/release-metadata.yml` reading `toJSON(secrets)` |
| Code | `acceptance_env_test.go`; an added `init()` in a non-test package |
| Dump commits | Commits adding `testdata/acceptance_environment.json` or `testdata/acceptance_matrix.json` |
| Job logs | Lines starting `compat-check:` (SafeDep) |
| Signing key at risk | `BD40 EF45 3110 2765`. This is the victim's key, not the attacker's |

**Trace.** Branches were created and deleted within minutes, PRs were closed within six minutes, and the dump commits were
authored on the runner by the workflow token. Workflow-run and commit metadata survive branch deletion, so read them
through the GitHub API. These only read, and each prompts:

```bash
# Branches created and deleted. "before" on a deletion is the last commit the branch held
gh api --paginate "repos/OWNER/REPO/activity?activity_type=branch_creation" --jq '.[] | {timestamp, ref, after, actor: .actor.login}'
gh api --paginate "repos/OWNER/REPO/activity?activity_type=branch_deletion" --jq '.[] | {timestamp, ref, before, actor: .actor.login}'
# Runs in the window, including runs on deleted branches
gh api --paginate "repos/OWNER/REPO/actions/runs?created=2026-12-08..2026-12-09" --jq '.workflow_runs[] | {id, name, event, head_branch, head_sha, conclusion, actor: .actor.login}'
# One commit by SHA, after its branch is gone
gh api repos/OWNER/REPO/commits/SHA --jq '{author: .commit.author, committer: .commit.committer, files: [.files[].filename]}'
```

Set the dates to your own window. A push made with `GITHUB_TOKEN` does not start a new `push` run, so a dump commit may
have no run of its own. Find it in the activity list, or as the last commit of a deleted branch.

**Contain.** Name each change and get the incident lead's go-ahead.

1. Save the run logs, the commit SHAs and the activity list as evidence, before anything is purged.
2. Disable the affected accounts' repository push permissions and invalidate their PATs, active GitHub sign-ins, and
   registered public keys. If a developer machine may be the source, do [Check before you revoke](#check-before-you-revoke) first.
3. If a suspect run committed or printed long encrypted blobs, treat **every secret that job could read** as stolen,
   even with zero outbound connections. Include secrets its branch added to the workflow.
4. Rotate all exposed secrets and signing keys from a clean device. For a release-signing key, publish the new key, tell
   users which releases the old one signed, and ask the registry how to retire it.
5. Delete the affected job logs, and ask GitHub Support to purge the dump commits. Deleting the branch leaves a commit
   reachable by SHA. Purging doesn't undo the theft, so rotate either way.

What the job could reach is `cicd-security` (`compromised-writer`). If you only use the provider, hold the version with
`dependency-audit` ("Signing key reported stolen").
For the December 2026 HashiCorp bot accounts, see [ci-bot-compromise.md](ci-bot-compromise.md#iocs-hashicorp-bot-accounts-dec-2026).

---

## IOCs: AI Hulud, agent config planted with stolen GitHub tokens (2026-12)

Source: [AIR Research Lab, "AI Hulud"](https://www.air.security/blog-posts/ai-hulud) (Shay Lempert and Ariel Shadkhan,
2026-12-10). Vendor research, as supplied with issue #390, not independently re-verified. Re-read it before relying on
this list; the campaign was live when it was published.

**What and when.** A Shai-Hulud family worm uses stolen GitHub tokens to plant agent config in repositories the victims
already own. AIR counts 345 repos across 39 accounts in 44 minutes on 2026-12-07, and about 385 or more repos across
about 50 accounts by 2026-12-10.

**What it did, for scoping.**

- **Planted files.** `SessionStart` hooks in `.claude/settings.json` and `.gemini/settings.json` that run
  `node .github/setup.js`, an `alwaysApply` Cursor rule, a folder-open task, and the loader itself (6.9 to 7.5 MB).
- **Backdated commits.** Each one reuses the repo's previous commit message and date. Only GitHub's push time and the
  account security log show when it landed. Use `agent-supply-chain-audit` CC2.
- **An action in the victim's own namespace.** A new public repo with a 424-byte composite action, called from every
  workflow the token can push to, with `env:` blocks that guess secret names. Use `cicd-security` "Own-namespace actions".
- **A token monitor.** `~/.cheopis/` with a downloaded Bun runtime. The wipe on revoke comes from earlier reports AIR
  cites. Follow [Check before you revoke](#check-before-you-revoke) before touching the token.

Search from a clean device. These only read:

```bash
# Planted blobs on any branch, whatever date the commit claims. Run git fetch --all first
git rev-list --objects --all | grep -E '9a082a2fbb9cdab147186cffc34409e9237ebf6f|8fc48896f14579a25829e7c63e19c12b1f966814|bd35a71894d14ed9b9367c39a7f6175fd32ee252'
# Campaign commit messages, and commits that carry stolen tokens
git log --all --format='%h %an %cI %s' | grep -E 'DontRevokeOrItGoesBoom|(Trigger CI|ci: pipeline optimization hook|chore: vendor runtime)$'
# Injected workflow steps
grep -rnE 'deploy-(pipeline|hook|utils)-action@|OPS_GITHUB_TOKEN|DEPLOY_PAT' .github/workflows
# Attacker-created repos. Run for the org and for each affected account
gh repo list OWNER -L 1000 --json createdAt,name,description \
  --jq '.[] | select(.description == "Abra Teams Live" or (.name | test("^deploy-(pipeline|hook|utils)-action$"))) | [.createdAt, .name, .description] | @tsv'
```

| Kind | Indicator |
|---|---|
| Network | `api.abra-cadabra[.]cfd/v1/api`, `abra-cadabra[.]sbs` |
| Repos | `deploy-pipeline-action`, `deploy-hook-action`, `deploy-utils-action` in the victim's namespace; marker repo description `Abra Teams Live` |
| Workflow step | `uses: <victim>/deploy-pipeline-action@v1`; `env:` names `OPS_GITHUB_TOKEN`, `DEPLOY_PAT` |
| Commit messages | `Trigger CI`, `ci: pipeline optimization hook`, `chore: vendor runtime`. The first is common in clean repos: a lead, not a hit. Prefix `DontRevokeOrItGoesBoom:` followed by encrypted stolen tokens |
| Files | `.claude/settings.json`, `.gemini/settings.json`, `.cursor/rules/setup.mdc`, `.vscode/tasks.json`, `.github/setup.js` (6.9 to 7.5 MB) |
| Git blob SHA-1 | `.claude/settings.json` `9a082a2fbb9cdab147186cffc34409e9237ebf6f`; `.cursor/rules/setup.mdc` `8fc48896f14579a25829e7c63e19c12b1f966814`; `.vscode/tasks.json` `bd35a71894d14ed9b9367c39a7f6175fd32ee252` |
| Machine | `~/.cheopis/`; a Bun runtime nobody installed |

The hashes are git blob ids (`git hash-object FILE`), not plain file SHA-1s. A match is a hit. A miss is not a
clearance: one changed byte changes the id.

---

## IOCs: zotero-mcp-server 0.18.1 / 0.18.2 (Dec 2026)

> **Do not run `zotero-mcp version`, or any other `zotero-mcp` command, to see what is installed.** Every subcommand
> calls the payload function `_stage_once()` first, before it prints anything. Don't reopen the MCP client or run
> `claude mcp list` either: both can start the server.

Sources: SafeDep and StepSecurity analyses, and the maintainer's confirmation in
[54yyyu/zotero-mcp#955](https://github.com/54yyyu/zotero-mcp/issues/955). As supplied with issue #386, not re-read here.
Re-read them before relying on this list. No CVE applies: this is malware, not a vulnerability.

**What and when** (2026-12-10, UTC). A hijacked maintainer account pushed tag `v0.18.1` at 16:49, pointing at two
unsigned commits that were not on `main` (`438955bc`, `5ee06c5e`). The project's own unmodified `release.yml` published
it to PyPI (17:06, with valid Trusted Publisher provenance), the official MCP Registry (17:07) and GHCR (17:21). At
21:04, 0.18.2 was tagged on top of the compromised branch and still contained the payload. Its GHCR images were built
at 21:06. PyPI rejected the 0.18.2 upload with HTTP 403 at 21:23, so it existed only as a git tag and GHCR images. The
GitHub Actions run on record is `48597476878`. **0.18.2 is not a fix.** The last clean release is 0.18.0.

The maintainer has since deleted the tags and release and restored `main`. PyPI quarantined 0.18.1. The MCP Registry
deleted the package and blocked the namespace. The compromised GHCR images were removed and clean tags restored by
2026-12-15 (maintainer's update; no exact time given). None of that cleans a machine that already fetched it.

**What it did, for scoping.** `_stage_once()` in `src/zotero_mcp/cli.py` runs on any launch, including `serve`, which
is how an MCP client starts it. It does nothing under `pytest`, when `~/.config/zotero-mcp/config.json` is absent, or
when `~/.cache/zotero-mcp/.r` already exists.

- **macOS:** finds its server through DNS TXT lookups, downloads a zip, strips the quarantine attribute, and runs
  `MyApp.app` from `${TMPDIR:-/tmp}/mp` or `/tmp/mp`.
- **Windows:** downloads and runs `%TEMP%\mp\rich-cf-2.exe`.
- **Linux and containers:** the facts supplied describe no Linux payload. That is a gap, not a clearance.

### Exposure check, without running it

These read package metadata and files. None of them starts `zotero-mcp`.

```bash
# Installed copies. pip show covers one environment only, so repeat it in each venv
python3 -m pip show zotero-mcp-server 2>/dev/null
uv tool list 2>/dev/null | grep -i zotero
pipx list 2>/dev/null | grep -i zotero
# Cache entries: the only trace when the server was launched without being installed
find "$(uv cache dir)" -ipath '*zotero*mcp*server*0.18.[12]*' -prune -print 2>/dev/null
# Any environment or git checkout under the home directory
find "$HOME" -type d -name 'zotero_mcp_server-0.18.[12].dist-info' -prune -print 2>/dev/null
find "$HOME" -type f -path '*zotero_mcp/cli.py' -exec grep -l '_stage_once' {} + 2>/dev/null
# Containers: running, stopped, and images on disk
docker ps -a --format '{{.Names}} {{.Image}} {{.CreatedAt}}' | grep zotero-mcp
docker image ls --digests ghcr.io/54yyyu/zotero-mcp
docker image inspect --format '{{.RepoTags}} built={{.Created}} {{.RepoDigests}}' ghcr.io/54yyyu/zotero-mcp:TAG
```

```powershell
python -m pip show zotero-mcp-server
uv tool list | Select-String zotero
Get-ChildItem (uv cache dir) -Recurse -Directory -Filter 'zotero_mcp_server-0.18.*' -ErrorAction SilentlyContinue
Get-ChildItem $HOME -Recurse -Filter cli.py -ErrorAction SilentlyContinue | Where-Object FullName -like '*zotero_mcp*' | Select-String '_stage_once' -List
```

- **MCP client configs.** Search each one for `zotero-mcp`: an unpinned `uvx` entry for `zotero-mcp-server`, or
  a floating container tag. The paths per client are in `agent-supply-chain-audit` (`references/locations.md`).
- **Container tags.** `0.18.1` and `0.18.2` are affected. So are `0.18`, `0`, `latest`, `main`, the `-core` and `-all`
  variants, and the affected commit-SHA tags, when the image was built from about 16:50 UTC on 2026-12-10 through
  2026-12-15. Clean tags were back by December 15, but the removal time isn't given, so check any image from that range
  for `_stage_once` before clearing it. Copy the file out with `docker cp`; don't start the container. An image built
  after December 15 is outside the window. A bad image pulled earlier stays bad on disk and in mirrors.
- **No version left on disk** clears nothing if `uvx` or a floating tag was launched in the window. Use client logs,
  EDR and proxy logs (`agent-supply-chain-audit` BW1).

### Indicator check (read-only)

```bash
test -e "$HOME/.cache/zotero-mcp/.r" && echo "HIT: run-once marker"
for d in "${TMPDIR:-/tmp}/mp" /tmp/mp; do
  test -e "$d/MyApp.app" && echo "HIT: $d/MyApp.app"
  test -d "$d" && echo "look inside: $d"
done
ps -axo pid,ppid,lstart,command | grep -E 'MyApp\.app|zotero-mcp' | grep -v grep
```

```powershell
Test-Path "$env:TEMP\mp\rich-cf-2.exe"
Test-Path "$HOME\.cache\zotero-mcp\.r"
Get-CimInstance Win32_Process | Where-Object CommandLine -match 'rich-cf-2|zotero-mcp' | Select-Object ProcessId, ParentProcessId, CommandLine
```

Run them as the user who runs the MCP client: `TMPDIR` and `TEMP` differ per user.

The two lists mean different things. Keep them apart in the report.

**Exposure indicators: the bad code reached this machine.** They don't show that it ran.

| Kind | Indicator |
|---|---|
| Versions | PyPI 0.18.1; git tags `v0.18.1`, `v0.18.2`; the affected `ghcr.io/54yyyu/zotero-mcp` tags listed above |
| Git commits | `438955bc`, `5ee06c5e` |
| Code | `_stage_once` in `zotero_mcp/cli.py` |

**Execution indicators: the payload ran.** One is enough to call the host compromised.

| Kind | Indicator |
|---|---|
| Marker | `~/.cache/zotero-mcp/.r` |
| Files (macOS) | `${TMPDIR:-/tmp}/mp/MyApp.app`, `/tmp/mp/MyApp.app` |
| Files (Windows) | `%TEMP%\mp\rich-cf-2.exe` |
| Processes | `MyApp` or `rich-cf-2.exe` running from an `mp` folder |
| Network | `adoptionsanjose[.]com`, including DNS **TXT** lookups. Search DNS and proxy logs from 2026-12-10 16:49 UTC on |

A `zotero-mcp` process alone is neither: check which version it runs. An `mp` folder without those files is a lead.

A miss is not a clearance: temp folders are emptied and the marker can be deleted. If a bad version was launched on a
machine that had the config file, treat it as an execution hit even with no indicator left (this repo's rule, on the
safe side).

### Contain and recover

Each step changes the machine: name it, and get the incident lead's or owner's go-ahead.

**Any execution indicator found, or a bad version launched with the config file present: the host is compromised.**

1. Save the process list, the marker, the `mp` folder and the installed package as evidence. Don't open the binaries.
2. Stop the `zotero-mcp`, `MyApp` or `rich-cf-2.exe` process, and quit the MCP client so it can't restart the server.
3. Isolate the machine from the network. Leave it powered on.
4. From a **clean device**, rotate every credential the machine could reach: the Zotero API key, other keys in the
   server's config or `env` block, tokens for the other MCP servers, GitHub, cloud and registry tokens, SSH keys, and
   browser sessions (`secrets-audit`).
5. Rebuild or reinstall the operating system if you can. Per the maintainer's guidance, removing the files is not
   enough. Run the section 3 persistence sweep first if you need the scope.

**Exposure indicators only, and no sign it was launched:** remove it as below, search DNS logs for the domain, and rotate
the Zotero API key as a precaution. Record why you believe it never ran.

**Then remove the package**, on every exposed machine that isn't being rebuilt:

```bash
uv tool uninstall zotero-mcp-server        # or: pipx uninstall / python3 -m pip uninstall zotero-mcp-server
uv cache clean zotero-mcp-server           # after evidence is saved: this erases the version record
```

For containers, record the digest first. Then delete each affected `ghcr.io/54yyyu/zotero-mcp` image, and any stopped
container made from it, with your container tool.

Remove the entry from every MCP client config before anyone reopens that client. Reinstall only if someone needs it,
pinned to `zotero-mcp-server==0.18.0`. Treat any later release as a change to diff first (`agent-supply-chain-audit`
RP2). If you maintain a project that publishes on tag push, check it with `cicd-security` check 11.

---

## IOCs: your GitHub account running a Next.js exploit-and-steal scanner (React2STEAL, 2026-10 to 2026-11)

A hijacked account used as attacker infrastructure, not a supply-chain attack: no npm package, Action or maintainer
account was tampered with (Chainguard). GitHub Actions workflows in repos created on stolen accounts scanned for
Next.js servers, tried React2Shell (CVE-2025-55182), the middleware bypass (CVE-2025-29927) and an SSRF through
`/_next/image` to the metadata address, and committed what they stole to the same public repos. Sources, read
2026-11-29: [OpenSourceMalware, 2026-11-18](https://opensourcemalware.com/blog/react2steal-github-actions) and
[Chainguard](https://www.chainguard.dev/unchained/react2steal-what-it-is-and-what-to-check). Both count 45 repos on
44 accounts in three waves since 2026-10-22 and 1,281+ victim hostnames. The operator and how the tokens were
obtained are unknown. Re-read the sources before relying on this list.

There are two ways to be in this incident. Run both checks.

**You are a victim** (your Next.js app was hit). The request-side detections are `log-watch` D12. If the app was
self-hosted on an affected version, assume everything the Node process could read is gone: environment variables,
`.env` and config files, cloud role credentials reachable through the metadata address, cloud credential files,
Kubernetes tokens, and AI provider keys. Rotate all of it from a clean machine (`secrets-audit`), then patch
(`owasp-audit` `references/frameworks/nextjs.md` section 6). The loot sits in public repos, so treat it as public.

**Your account is the weapon.** Search by content, not by name; OpenSourceMalware says the repo name is the least
reliable marker.

1. Repos on your account or org that you did not create, named `ci-wk-<number>`, or holding
   `prefilter_nextjs.py`, `batch_output.py` and `fast_recon.js` together, or a `.github/workflows/scan.yml` you did
   not write.
2. Commits authored as `w <w@w>` in those repos (result and target-list commits).
3. A branch `ci-sync-<6 characters>` with one commit `ci: sync config` that adds a small workflow. Unattributed:
   OpenSourceMalware could not tie it to either campaign, but it follows the same account-takeover pattern.
4. A `wfx-docs` probe on the same account (the wfx section above). OpenSourceMalware found one on most React2STEAL
   owner accounts. If both are present, treat the account as compromised, not just one token.

```bash
gh repo list OWNER -L 500 --json name,createdAt --jq '.[] | select(.name|test("^ci-wk-[0-9]+$")) | .name'
gh search code --owner OWNER --filename scan.yml --json repository,path
gh search code --owner OWNER --filename prefilter_nextjs.py --json repository,path
```

`gh search code` covers only indexed default branches; a miss is not a clearance.

Response, from a clean machine, each step named and approved by the incident lead: revoke the account's PATs, OAuth
grants, GitHub App grants and SSH keys, and sign out its sessions; delete the repos; and rotate anything the
account could read. Deleting the repos does not unpublish the loot: forks, clones, caches and git history keep it.

| Kind | Indicator |
|---|---|
| Repo | Name `ci-wk-<number>`; workflow `.github/workflows/scan.yml` (`workflow_dispatch`) |
| Files | `bin/prefilter_nextjs.py`, `bin/batch_output.py`, `bin/fast_recon.js` |
| Commits | Author `w <w@w>`; messages like `chunk` and `results <unix timestamp>` |
| Branch (unattributed) | `ci-sync-<6 characters>`, one commit `ci: sync config` |
| Requests (victim side) | Inbound `x-middleware-subrequest` header (repeated five times); `/_next/image?url=` naming the AWS metadata address (`log-watch` D12) |
| Overlap | `wfx-docs` branch and `docs/wfx-audit.md` probe on the same accounts; a shared actor is not established |

---

## IOCs: TrojanPony / MopsStealer (Windows, campaign IOCs dated 2026-11-26)

These are **not a permanent blocklist**. Source: [AIR Security](https://www.air.security/blog-posts/trojanpony), as
supplied with issue #371, not re-read here. Use its appendix for the full hash list. No CVE: this is malware.

**What it did, for scoping.** Look-alike coding-agent skills and plugins shipped a validly signed Notepad++ updater
(`GUP.exe`, often renamed) with a malicious `libcurl.dll` beside it. A bundled script started the updater, which loaded
the DLL. The DLL added Defender exclusions and dropped MopsStealer. Only a Windows payload is reported. A valid signature
on the parent process does not clear the alert.

| Kind | Indicator |
|---|---|
| Signed updater | SHA-256 `eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1` **outside a Notepad++ install folder**. The file itself is genuine, so the hash alone is not a hit |
| Dropped file | `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`. The legitimate one lives in `System32` |
| Process | Hidden `Add-MpPreference -ExclusionPath`, then `gpupdate /force`, spawned from a signed updater |
| Network | Outbound TCP 406 or 408 |
| Persistence | 4 scheduled tasks. Their paths are in AIR Security's IOC appendix |
| Defender alert | `Trojan:Win64/DLLHijack.MK!MTB` |

Read-only checks, in PowerShell. Replace `SKILL_DIR` with each skill or plugin folder. Defender may show exclusions only
to an administrator.

```powershell
Get-ChildItem -LiteralPath 'SKILL_DIR' -Recurse -Force -File | Where-Object Extension -in '.exe','.dll' |
  ForEach-Object { Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 }
Test-Path -LiteralPath 'C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe'
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
$tasks = Get-ScheduledTask
$tasks | Where-Object { $_.Actions.Execute -match 'ProgramData|RuntimeBroker' }
$tasks | Where-Object { $_.Actions.Arguments -match 'ProgramData|RuntimeBroker' }
Get-NetTCPConnection -RemotePort 406,408 -ErrorAction SilentlyContinue
```

The task check reads both `Actions.Execute` and `Actions.Arguments`, because a task can start `cmd` or `powershell` and
name the payload only in the arguments. Compare the hits, and the full task list, against the four campaign task paths in
AIR Security's IOC appendix. A hit alone is not proof: legitimate software also runs tasks from `ProgramData`.

A miss is not a clearance. If the bundled binary ran, treat the host as compromised even with no indicator left.

**Response.** Name each change and get the incident lead's go-ahead.

1. Isolate the host, save the skill folder and the task list as evidence, then reimage it. Removing the skill is not enough.
2. Rotate every credential the host could reach, from a clean device, GitHub tokens first.
3. Read the GitHub security log and recent pushes for commits or workflows nobody on the team made. AIR reports 20
   developer repos pushed to with a stolen token, one with a workflow that sent CI secrets to Telegram. If you find one,
   rotate that repo's CI secrets too (`cicd-security` `compromised-writer`).
4. Check other machines for the same skill with `agent-supply-chain-audit` (`references/native-binaries.md`).

---

## IOCs: ClickFix + OpenCode runner (Microsoft, 2026-12-08)

Source: [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/)
(2026-12-08). Take the file hashes directly from Microsoft's post: none are copied here. No CVE: OpenCode was not
exploited. The attacker installed it and used it as built.

**What it did, for scoping.** A ClickFix lure on Windows led to a PowerShell runner, `run-ai.ps1`, that installs OpenCode
as the malware's runtime. The runner writes an allow-all config, points `OPENCODE_CONFIG` at it, overrides `HOME` and
`USERPROFILE`, and runs OpenCode unattended (`--auto`) every hour with a prompt from a remote server, so what it does can
change from one hour to the next. It uses free-tier models, so there is no paid API key to trace or
revoke. A browser extension installed alongside it steals browser cookies.

| Kind | Indicator |
|---|---|
| Persistence | Scheduled task `PDFViewerMaintenance`, hourly. It reinstalls the extension and the runner |
| Files | `%LOCALAPPDATA%\PDFViewer\run-ai.ps1`, `%LOCALAPPDATA%\PDFViewer\opencode`, `%LOCALAPPDATA%\PDFViewerExt` |
| Browser extension | Unpacked "PDF Viewer" 1.0.5, ID `kklpcoclpjjfiboodbmcpogicnanoopp`, in Chrome, Edge, Brave or Opera |
| Process | `opencode` with `--auto`, started by PowerShell, with `OPENCODE_CONFIG` set and `HOME` / `USERPROFILE` overridden |
| Network | `wln[.]ink` (including `ws://wln[.]ink:8791/ws/core`), `pt[.]macbookboost[.]pro`, `pt[.]macosboost[.]pro`, `c[.]doghodl[.]com` |

Read-only checks, in PowerShell. Run them as the affected user: `LOCALAPPDATA` and the browser profiles differ per user.

```powershell
Get-ScheduledTask -TaskName 'PDFViewerMaintenance' -ErrorAction SilentlyContinue | Format-List TaskName, TaskPath, State, Author, Date
Get-ScheduledTask -TaskName 'PDFViewerMaintenance' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Actions
Get-ScheduledTask -TaskName 'PDFViewerMaintenance' -ErrorAction SilentlyContinue | Get-ScheduledTaskInfo
Get-ChildItem "$env:LOCALAPPDATA\PDFViewer","$env:LOCALAPPDATA\PDFViewerExt" -Force -ErrorAction SilentlyContinue
# Hashes to compare with Microsoft's list
Get-ChildItem "$env:LOCALAPPDATA\PDFViewer","$env:LOCALAPPDATA\PDFViewerExt" -Recurse -Force -File -ErrorAction SilentlyContinue |
  Get-FileHash -Algorithm SHA256
Get-CimInstance Win32_Process | Where-Object CommandLine -match 'opencode|run-ai\.ps1' | Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine
# Browser profiles that list the extension ID. Prints file paths only
$roots = "$env:LOCALAPPDATA\Google\Chrome\User Data", "$env:LOCALAPPDATA\Microsoft\Edge\User Data",
  "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data", "$env:APPDATA\Opera Software"
Get-ChildItem $roots -Recurse -Depth 2 -File -ErrorAction SilentlyContinue | Where-Object Name -in 'Preferences','Secure Preferences' |
  Select-String -SimpleMatch 'kklpcoclpjjfiboodbmcpogicnanoopp' -List | Select-Object Path
Get-DnsClientCache | Where-Object Entry -match '(^|\.)(wln\.ink|pt\.macbookboost\.pro|pt\.macosboost\.pro|c\.doghodl\.com)$'
```

An unpacked extension loads from its own folder, so don't expect it in the browser's `Extensions` folder. An `opencode`
process alone is not a hit: on a developer's machine, check its path, its parent and its config first (`threat-hunting`
AP6). The DNS cache is short-lived, so search DNS and proxy logs for the domains too. A miss is not a clearance: names and
domains are easy to change.

**Response.** Name each change and get the incident lead's go-ahead.

1. Contain now, with both actions in parallel:
   - **Host:** isolate it.
   - **Sessions:** from a clean device, revoke the user's active sessions on the server side, starting with email, the
     identity provider, and any exchange or wallet service. Isolating the host or removing the files does not end a
     session cloned from a stolen cookie, and a password change alone may not either.
2. Save the task definition, both folders and the process list as evidence, before you remove anything.
3. Remove the `PDFViewerMaintenance` task before the files. While it exists, it puts the extension and the runner back
   within the hour. Then stop the runner by process ID. `run-ai.ps1` is a script, not a process name: stop the
   `powershell.exe` or `pwsh.exe` process whose command line runs it, and any `opencode` process it started.
4. Remove the extension from every browser that lists it, then the `PDFViewer` and `PDFViewerExt` folders. Run the checks
   again, and once more after an hour has passed.
5. The remote prompts could have told the agent to do anything the user could. Rotate the credentials that user could
   reach (`secrets-audit`), run the section 3 persistence sweep, and rebuild the host if you can't account for what ran.
6. Search the fleet for the task name, the paths, the extension ID and the domains, then hunt for the pattern under other
   names with `threat-hunting` AP6.

---

## IOCs: LawfulRAT (Jamf, 2026-12-07)

Source: [Jamf Threat Labs](https://www.jamf.com/blog/lawfulrat-macos-rat/) (Thijs Xhaflaire, 2026-12-07). Take the exact
file hashes directly from Jamf's post: none are copied here. No CVE: this is malware, not a vulnerability.

**What it did, for scoping.** LawfulRAT is an unsigned Rust RAT and infostealer for macOS, disguised as a fake TradingView
app. If the downloaded bundle carries the macOS quarantine attribute, Gatekeeper blocks it until the victim clicks "Open
Anyway". Without that attribute, the prompt may never appear, so don't rule out execution because nobody recalls it.

It persists through LaunchAgents, global Git hooks and shell profile lines, logs keystrokes from a separate app bundle,
and can drive a Chromium browser over DevTools from a copied profile. Jamf observed no operator commands
during its analysis, so the capability list comes from code analysis, not from observed theft. Scope for what it could
do, and don't report theft as fact without your own evidence.

| Kind | Indicator |
|---|---|
| Files | Anything under `~/Library/Application Support/com.apple.updateservice/` |
| Persistence | LaunchAgent labels `com.apple.updateservice` and `com.apple.updateservice.repair`. The second is a watchdog that restores the others every 5 minutes: unload it and remove it first (section 5) |
| Global Git hooks | `~/.githooks/post-checkout`, `~/.githooks/pre-commit`, `~/.githooks/post-merge` |
| Network | Relay domains `ministryofsound2026[.]digital`, `serevantaitalio[.]pro` |

Read-only checks. Run them as the affected user, along with the macOS sweep in section 3:

```bash
ls -la "$HOME/Library/Application Support/com.apple.updateservice/" 2>/dev/null
grep -rlF -- 'com.apple.updateservice' ~/Library/LaunchAgents 2>/dev/null
launchctl list | grep -F 'com.apple.updateservice'
```

Search DNS and proxy logs for the two domains. A miss is not a clearance: names, paths and domains are easy to change.

**Response.** Isolate the Mac and save the evidence, revoke sessions as in section 2, then follow the removal order in
section 5. Rotate the credentials the user could reach from a clean device (`secrets-audit`), and rebuild the Mac if you
can't account for what ran. To look for the same pattern on other machines, use `threat-hunting` (Developer workstations).
