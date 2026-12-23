# threat-hunting

> Conduct proactive, hypothesis-driven threat hunts — search SIEM / EDR / logs for adversaries who haven't tripped an alert yet. ATT&CK-driven, hypothesis-based methodology. Use when the user mentions 'threat hunting,' 'proactive hunt,' 'TaHiTI,' 'PEAK framework,' 'MITRE ATT&CK hunt,' 'hypothesis-driven hunt,' 'hunt hypothesis,' 'living off the land,' 'LOLBins,' 'beaconing,' 'lateral movement detection,' 'data staging,' 'persistence hunting,' 'agent-parented hunt,' 'coding agent parent process,' 'AccessDenied burst,' 'agent-speed cloud hunt,' or wants to find threats that have evaded existing detections.

# Threat Hunting — Proactive Adversary Detection

Hunt for adversaries who are already inside but haven't tripped an alert. Distinct from `incident-triage` (reactive, alert is firing) and from `siem-detection` (engineer rules so future alerts fire). This skill is the *proactive* layer — assume something has slipped through, look for it.

Hunting is hypothesis-driven, not browse-driven. "Let's look around the SIEM" is not hunting; "let's check for the specific pattern of T1059.001 (PowerShell) being launched by Office processes" is.

Cross-references: `siem-detection` (queries you write here often graduate to detection rules), `incident-triage` (what to do if a hunt confirms a finding), `breach-patterns` (a rich source of hunt hypotheses), `disk-forensics` (deeper analysis on confirmed hits), `agent-supply-chain-audit` (hunting for malicious or rug-pulled AI coding-agent extensions on developer machines), `secrets-audit` (its exfiltration-collector domain list is a ready-made egress hunt: DNS / proxy hits to webhook.site, requestbin, ngrok, or chat webhooks from servers or CI runners), `malware-triage` (the hashes, imphash and behaviours to hunt for, from a triaged sample).

## Authorization

Hunt only in environments the user owns or is authorized to investigate, with the logs and telemetry they've given you access to. Hunting reads; it doesn't contain. If a hunt finds confirmed malicious activity, stop and hand off to `incident-triage` instead of acting on hosts or accounts. Hunting in employee activity stays within what HR and legal have authorized.

## Methodology — PEAK framework

The PEAK (Prepare, Execute, Act, Knowledge) framework from Splunk SURGe — the most actionable hunting methodology I've seen.

### Step 1: Prepare

Form the hypothesis. Strong hypotheses share three properties:

1. **Specific** — names a technique, log source, and expected artifact
2. **Testable** — describes what evidence would confirm or deny
3. **Bounded** — has a defined time window and scope

**Bad hypothesis:** "Look for anomalies in the SIEM"
**Good hypothesis:** "Within the last 30 days, no service account should have run interactive PowerShell with `-encodedCommand` flag (T1059.001 + T1027). Search Sysmon event 1 for parent process = service-account-launched scheduled task, child = `powershell.exe`, command line contains `-enc` or `-encodedcommand`."

Hunt hypothesis sources, ranked by yield:

| Source | Yield | Effort |
|---|---|---|
| Recent incident (yours or peer's) | High | Low — pattern is concrete |
| `breach-patterns` skill catalog | High | Low — generalizes from public breaches |
| MITRE ATT&CK technique you don't have a detection for | Medium | Medium — read the technique, design the hunt |
| Threat intel report (CrowdStrike, Mandiant, vendor reports) | Medium | Medium — current patterns |
| Anomaly: "this number went up — why" | Low | Low — often FP, occasionally gold |

### Step 2: Execute

Run the hunt. Three execution patterns:

**Pattern A — Pivot from indicator.** Start with a specific IOC (IP, hash, domain) and look for any host or user that touched it.

```kql
// Sentinel — pivot from a suspicious IP across all log sources
union *
| where TimeGenerated > ago(90d)
| where contains("198.51.100.42")
| project TimeGenerated, Type, Computer, _ResourceId
```

**Pattern B — Pivot from technique.** Start with an ATT&CK technique and look for any host doing that.

```spl
// Splunk — T1547.001 Registry Run Keys persistence
index=sysmon EventCode=13 
  TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\*"
| stats values(Details) by Computer, User
| where len(values(Details)) > 1
```

**Pattern C — Anomaly hunt.** Establish a baseline; look for outliers.

```kql
// Sentinel — service accounts authenticating from new geographies
SigninLogs
| where TimeGenerated > ago(30d)
| where UserType == "Service"
| summarize Countries = make_set(Location) by UserPrincipalName
| where array_length(Countries) > 1
```

### Step 3: Act

For every hit, three possible outcomes:

| Outcome | Action |
|---|---|
| Confirmed malicious | Escalate to `incident-triage` immediately |
| Confirmed benign | Document and move on |
| Unknown / unable to confirm | Deepen investigation (host artifacts, network traffic, user interview) |

Don't leave hits in the "unknown" state. Either resolve, or hand off with a documented next-step.

### Step 4: Knowledge

The hunt's value isn't the one hit — it's the artifacts.

For each hunt:

- If you found something, **write a detection rule** so future occurrences fire automatically (see `siem-detection`)
- If you didn't find anything, **document the hunt** — query, scope, time window, conclusion. Future hunters won't re-do it
- If the hunt was hard because of missing log coverage, **document the gap** and create a backlog item to fix log ingestion

Hunts that don't produce artifacts are work without compounding return. The whole point of the methodology is to turn every hunt into either a rule, a documented dead-end, or a coverage improvement.

## High-yield hunt catalog

### Persistence

- **Scheduled tasks created outside business hours** — `schtasks.exe /create` from Sysmon event 1 + EventCode 4698 from Windows Security
- **Run-key persistence** — registry writes to `HKCU\...\Run`, `HKLM\...\Run`, `HKCU\...\RunOnce`
- **Service installation outside known software-install windows** — EventCode 7045
- **WMI persistence** — `__EventFilter` and `CommandLineEventConsumer` subscriptions
- **Login items / launch daemons (macOS)** — `/Library/LaunchDaemons/*.plist`, `~/Library/LaunchAgents/*.plist`
- **Cron / systemd timers (Linux)** — `/etc/cron.*`, `/etc/systemd/system/*.timer`, user crontabs

### Developer workstations (dev-tool backdoors)

The patterns malicious IDE extensions, MCP servers and packages use, so the hunt doesn't depend on one incident's IOCs
(for those, and the response, see `incident-triage` → dev-tool compromise):
- **`authorized_keys` on laptops at all** — most dev laptops shouldn't accept inbound SSH. Then keys with service-like comments (`svc-*`, `telemetry`, `backup`) or a recent modification time
- **User-level persistence with vendor-impersonating names** — `~/Library/LaunchAgents/com.apple.*`, `com.google.*`, scheduled tasks named `SysMon` or `Microsoft*`, `@reboot` user crontabs
- **Executable hidden scripts in `~/.config/`**
- **Reverse tunnels** — `ssh -R` or `autossh` processes; `StrictHostKeyChecking=no` with `UserKnownHostsFile=/dev/null` in any command line
- **Remote Login / OpenSSH Server turned on** without a ticket — macOS `systemsetup -getremotelogin`, Windows `OpenSSH.Server` capability
- **Recently changed `extension.js`** in IDE extension folders whose first bytes aren't the bundler's banner
- **Tampered installer** — Homebrew's git remote is not the Homebrew/brew repository, a tap the developer does not recognize, or an agent CLI whose install URL came from a search result (`agent-supply-chain-audit` IN1–IN2)
- **Interview homework on a work machine** — a repository from a recruiter or interviewer, cloned or unpacked in the last 90 days. Endpoint protection staying quiet is not a clean result (`incident-triage` dev-tool compromise)
- **Global Git hooks the user didn't set** — `git config --global core.hooksPath` or `init.templateDir` in process telemetry, run by an unsigned binary or a non-interactive shell, especially when the value is `~/.githooks` or another hidden path. Those hooks then run in every repo or new clone. Dotfiles managers and company setup scripts set these too, so confirm with the owner
- **Browser driven over DevTools from a copied profile** — Chrome, Brave, Edge or Opera started with `--remote-debugging-port` together with a `--user-data-dir` outside the browser's normal profile folder, and a parent that isn't a known automation tool (Playwright, Puppeteer, Cypress, Selenium). An off-screen window position or a virtual display raises confidence: the takeover runs inside the user's signed-in sessions, out of sight (Jamf LawfulRAT, December 2026). On a confirmed hit, hand off to `incident-triage`, which covers revoking sessions on the server side

### Agent-parented high-severity outcomes

The agent binary is a known tool, usually vendor-signed, so a parent of `claude`, `Cursor Helper`, `codex`, `opencode`, or the ChatGPT app looks normal and alerts on its children get closed. Judge the agent by what it launches, and by what launched it (AP6). Read-only. These IDs are ancestry hunts. They are not the checks for what was loaded into the agent (`agent-supply-chain-audit`). No CVE: once someone held a session, the agents did what they were built to do. Elastic Security Threat Command (November 2026) and the August 2026 Security Labs note are the sources for AP1–AP5, and Microsoft Threat Intelligence (December 2026) for AP6. Some of this has two readings — a developer exposing their own local dashboard, or an intrusion. Keep the hit and write both readings down.

| ID | Hunt | What to look for | Finding |
|---|---|---|---|
| AP1 | Credential store under an agent | Ancestry includes `claude`, `Cursor Helper`, `codex`, `opencode`, or `ChatGPT`, and the child runs `security dump-keychain`, `security find-generic-password -w` for any item other than the agent's own, or reads browser `Login Data` / `Cookies` | High. Allow-list exactly Claude Code's own `"Claude Code-credentials"` keychain item. That read is documented normal behavior |
| AP2 | Free reverse tunnel under an agent | A child named `cloudflared` or `ngrok`, `ssh -R` toward localhost.run, or a connection to `*.trycloudflare.com`, `*.lhr.life`, or `*.ngrok-free.app` | High together with AP3 or with credentials on the command line. Otherwise needs validation (dual-use) |
| AP3 | Persistence written under an agent | A new or modified file in `~/Library/LaunchAgents/`, `launchctl bootstrap` or `load`, a `PlistBuddy` edit, a write to `~/.zshenv` or `~/.zshrc`, or a new `authorized_keys` entry, with agent ancestry | High |
| AP4 | Quarantine stripped, then ad-hoc signed | `xattr -d com.apple.quarantine`, or `codesign -s -` on a freshly downloaded binary, under agent ancestry | High |
| AP5 | Permission-bypass session | The agent was started with `--dangerously-skip-permissions` or `--allow-dangerously-skip-permissions` (Claude Code), or another agent's full-auto mode, on a machine that holds production credentials | Medium alone. Raises a confirmed AP1–AP4 on that same session by one level |
| AP6 | Agent the user didn't start | A coding agent binary (`opencode`, `claude`, `codex`, `gemini`) combined with a non-interactive / no-prompt flag (such as OpenCode's `--auto`, per Microsoft's hunting query), plus any one of: a script or shell as the direct parent (`powershell.exe`, `pwsh.exe`, `wscript.exe`); a scheduler further up the ancestry (Windows Task Scheduler, seen as `svchost.exe -k netsvcs -p -s Schedule`; `launchd` running a LaunchAgent; `cron`), often with a script between it and the agent; a non-standard path (`%LOCALAPPDATA%\<app>\`, `%TEMP%`); an agent-config variable (`OPENCODE_CONFIG`) pointing outside the user's normal config folder; or an overridden `HOME` / `USERPROFILE` | **High** whenever the user never installed that agent, even on a developer machine. **Medium** only when the user did install it on a dev machine, until the unexpected launch chain and the config are explained |

On a machine with no developer, *any* coding agent install is a lead: Microsoft's guidance is to govern agent tools as execution software and control unattended configurations. Microsoft observed the AP6 campaign (ClickFix + OpenCode) on Windows only; LaunchAgent and cron are this repo's portable equivalents. Indicators and response: `incident-triage` `references/dev-tool-compromise.md`.

Search process telemetry for those commands. Do not run `security dump-keychain` to see what it returns.

Without an EDR, on macOS: `log show --predicate 'process == "launchd"' --last 7d` and `ls -lt ~/Library/LaunchAgents`, then the agent's transcripts (`~/.claude/projects/*/`, Codex session logs) for which prompt produced the command. Linux: the same ancestry test against user systemd units, cron, and `authorized_keys`. Windows: `claude.exe` parenting PowerShell, or `curl.exe --socks5-hostname` to port 1080. Response is `incident-triage` (when a coding agent ran it). A rule that should keep firing belongs in `siem-detection`.

### Defense evasion

- **PowerShell with `-EncodedCommand`** — base64-encoded scripts are evasion 80% of the time
- **`certutil.exe -decode`** — LOLBin used to decode dropper payloads
- **Sysmon EventCode 7 (Image loaded) for known-bad DLLs from non-standard paths**
- **Process executing from `%TEMP%`, `%APPDATA%`, `\Users\Public`** — non-standard exec paths
- **Command-line obfuscation patterns** — large amounts of `^`, backticks, `cmd /c echo y | ...`

### Credential access

- **LSASS access from unexpected processes** — Sysmon EventCode 10 with TargetImage = `lsass.exe` and SourceImage not in `[mssense.exe, NisSrv.exe, ...]`
- **`procdump.exe` or `comsvcs.dll` use** — process-dumping LOLBins
- **NTDS.dit access outside backup windows** — domain controller DB
- **AWS `GetSessionToken` or `AssumeRole` from new IPs** — credential capture pivot
- **OAuth consent grants for high-scope applications** — see `iam-audit`

### Discovery

- **`net group "Domain Admins"`** or equivalent enumeration commands
- **AD service ticket requests for high-value SPNs** (Kerberoasting prep) — EventCode 4769 with RC4 encryption
- **`whoami /all`, `quser`, `nltest /domain_trusts`** — situational awareness commands run by service accounts (humans rarely run these)
- **Cloud API listing — `ListBuckets`, `ListUsers`, `DescribeInstances` from unusual principals.** A single odd call is the weak form of this. Hunt the burst in [Agent-speed cloud intrusions](#agent-speed-cloud-intrusions-aws)

### Lateral movement

- **WMI execution to remote hosts** — Sysmon EventCode 1 with `wmic.exe` or `Invoke-WmiMethod`
- **PsExec / remote service creation patterns** — EventCode 7045 with random service name
- **Remote registry connections to unusual hosts**
- **SSH key reuse — one private key authenticating to many hosts in a short window**
- **AWS / GCP `AssumeRole` chains across accounts** — pivot detection

### Collection / staging / exfil

- **Large-volume reads from cloud storage by single principal** — unusual S3 / GCS access patterns
- **Archive creation patterns** — `Compress-Archive`, `7z.exe`, `tar`, `zip` operating on directories outside user home
- **DNS queries to recently-registered domains** — exfil over DNS or C2 beacon resolution
- **Outbound TLS to high-risk geographies** — depends on your organization's normal pattern
- **Beaconing patterns** — regular-interval connections (every N seconds ± jitter) to the same destination over hours

### Cloud-specific

- **IAM credential exfiltration patterns** — `GetCredentialReport`, `GenerateCredentialReport` from unusual principals
- **IMDS access from unusual processes / containers** — anything reaching `169.254.169.254` that isn't the cloud SDK
- **CloudTrail / Audit Log tampering attempts** — `StopLogging`, `DeleteTrail`, log-bucket access from non-logging principals
- **Cross-region resource creation by single principal in short window** — pivot or coin-mining setup

### Agent-speed cloud intrusions (AWS)

Hunt the burst as one unit. A valid identity that issues hundreds of `List` / `Get` / `Describe` calls across unrelated services in about half an hour, mostly `AccessDenied` or `UnauthorizedOperation`, is the shape Arctic Wolf (AntiFox) and Datadog (ARTEX) published in November 2026. There is no CVE: the calls used stolen credentials, and AWS said its services operated as designed. Do not close the hunt because most requests were denied. List only the successful calls in that window. Those are the findings.

- **Denial burst with embedded successes.** One identity or source IP, many `AccessDenied` / `UnauthorizedOperation` results across 5 or more unrelated services in under an hour. Then list only the successes in that window.
- **One source, many identities.** One source IP using several access keys, IAM users, or assumed roles in a short window (a harvested set under test).
- **Secret pairs.** `ListSecrets` then `GetSecretValue`, and `DescribeParameters` then `GetParameter` / `GetParameters` with decryption, from an identity or ASN not seen before for that principal.
- **Storage pairs.** `GetCallerIdentity` then `ListBuckets` then `ListObjects` / `ListObjectVersions` then `HeadObject` / `GetObject`, then `CopyObject` / `DeleteObject`. Object reads need S3 data events on the sensitive buckets. Most small accounts do not have those on. If the trail cannot show object reads, say so; do not report "no storage access."
- **Instance-role credentials used off-AWS.** An EC2 role session whose name is `i-*`, calling APIs from a non-AWS source IP.
- **Log mining for secrets.** A burst of CloudWatch `FilterLogEvents`. Datadog saw a constant `limit` of 1000 and search terms such as `AKIA`, `password`, `mongo`, `s3://`, and `presigned`.
- **Anonymous S3 probing first.** Reads whose `userIdentity.accountId` is `anonymous`, including a request for a placeholder object (`zzz_nonexistent_abc.txt`, `Notexist-xyz`) immediately before a burst of guesses.
- **Public Cognito pools.** A burst of `SignUp` / `PreSignUp` trigger failures, then `CognitoIdentityCredentials` sessions trying `ListBuckets`, `ListSecrets`, `ListFunctions`, `DescribeLogGroups`.
- **Scripting SDK from a new hosting ASN.** A Boto3/Botocore or curl user agent from a hosting provider never seen for that identity raises confidence. User agents are trivial to change. Never use one alone.

**Web foothold.** The same agents also break in through web apps, so hunt the server as well as the cloud account. These are the system-side signs Microsoft published for ARTEX (November 2026). None of them depends on an agent being involved.

- **Web server process starting a shell.** `php-fpm`, `httpd` / `apache2`, a Java app server or `w3wp.exe` as the parent of `sh`, `bash`, `cmd.exe` or PowerShell. Some apps do this normally (image conversion, PDF export), so baseline each app first.
- **New or changed scripts in web or upload directories.** `.php`, `.jsp`, `.aspx` and similar, outside a deploy. Include files written by a database process after its log path was pointed at a web directory.
- **Short-lived web shells with incrementing names.** Several in a row, each running a different command, as the agent fixes errors until one runs cleanly. Search file-creation events, because the files may already be gone from disk.
- **Outbound requests from the server to webhook or file-sharing services.** Check egress logs against the collector domain list in `secrets-audit` (webhook.site and others), and add the file-sharing services your servers have no reason to call.

The request side of the same activity is `log-watch` D4b. Two default ARTEX user agents can raise confidence but must never be the only alert: [web user agents](references/agent-speed-aws.md#artex-web-user-agents-microsoft-november-2026).

**Web foothold to cloud.** When you find a web shell or an app compromise, pull the app's credentials (config files, env vars, SDK profiles, Secrets Manager references) and hunt each one in CloudTrail from the compromise time forward. Arctic Wolf saw cloud activity begin soon after config discovery.

Dated indicators, and the remediation that already lives in `cloud-audit`, `iam-audit`, and `incident-triage`: [references/agent-speed-aws.md](references/agent-speed-aws.md). A small team without a SIEM pages a narrower form of the denial burst and the secret read with `log-watch` (D11).

### Identity-provider-specific

- **OAuth app grants of high-scope permissions** (Google Workspace, M365) — adversary technique for persistence outside the user's password
- **MFA method enrollment from new device** — attacker registering their own MFA after stealing a session
- **Sign-ins from impossible geographies** — geolocation jumps that exceed travel time
- **Service-account authentication from new client / new IP** — service accounts should be predictable

## Tools

- **SIEM** — Splunk, Sentinel, Elastic, Chronicle, Sumo, Wazuh
- **EDR** — CrowdStrike (RTR), SentinelOne (deep visibility), Microsoft Defender (advanced hunting), Carbon Black
- **Sysmon** — open-source endpoint logging on Windows, output to SIEM
- **osquery** — SQL queries over endpoint state (cross-platform)
- **Velociraptor** — open-source live response and hunting framework (much more capable than free EDR)
- **Zeek** — network metadata for traffic analysis
- **MITRE ATT&CK Navigator** — coverage visualization
- **Hunt-Evil** — hunting playbook content (open-source)
- **MaxMind GeoIP** — geolocation lookup for IP-based hunts

## Output Format

```markdown
# Threat Hunt Report
## Hunt name: [descriptive — e.g., "Office process → encoded PowerShell"]
## Hypothesis: [specific, testable, bounded]
## Date range: [from - to]
## Hunter: [name]

### Methodology
- ATT&CK technique(s): [TXXXX.NNN]
- Data sources queried: [list]
- Query / queries:
  [the actual SIEM query]

### Findings
| Hit ID | Host / User / Resource | Outcome | Notes |
|--------|------------------------|---------|-------|

### Conclusion
- [Confirmed malicious / All benign / Inconclusive]
- [Confidence level — Low / Medium / High]

### Artifacts produced
- [ ] Detection rule added (link)
- [ ] Coverage gap documented (link)
- [ ] Negative-result documentation filed (link)

### Recommended follow-up
[Anything that needs deeper investigation, escalation, or future hunts]
```

## Boundaries

- Hunt only environments the user has authorization for
- Never query SIEM / EDR data outside the user's authority — even if the dataset is available, scope matters
- For confirmed-malicious findings, escalate to `incident-triage` immediately — do not continue hunting and risk tipping the adversary
- Live response actions (host isolation, account disablement) are incident response, not hunting — escalate
- Refuse to use threat-hunting techniques to surveil employees beyond what HR / legal has authorized
- Negative hunt results are valuable evidence, not failure — document and credit accordingly

## References

- PEAK Threat Hunting Framework (Splunk SURGe)
- TaHiTI (Targeted Hunting integrating Threat Intelligence) — Dutch model
- MITRE ATT&CK
- "The ThreatHunter Playbook" (Cyb3rWard0g) — open-source content
- Sigma rules repo — many rules can become hunt queries
- "Practical Threat Intelligence and Data-Driven Threat Hunting" — Valentina Costa-Gazcón
- David Bianco's "Pyramid of Pain" — IOC value hierarchy
- SANS FOR508 / FOR578 course materials
- Velociraptor community hunt content
- [Elastic Security Labs, "Living off the coding agent"](https://www.elastic.co/security-labs/threat-command/coding-agent-launchagent-tunnel-detection) (2026-08-07) — tunnels, LaunchAgents, and the two-readings caveat
- [Elastic Threat Command report, November 2026](https://www.elastic.co/pdf/elastic-threats-etc-elastic-security-threat-command-nov-2026.pdf) — Claude Code on Windows, ChatGPT desktop keychain dump, coding-agent cases on macOS
- [Microsoft Threat Intelligence, ClickFix campaign with an AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (2026-12-08) — OpenCode as an attacker-installed runtime on Windows (AP6)
- [Jamf Threat Labs, LawfulRAT](https://www.jamf.com/blog/lawfulrat-macos-rat/) (2026-12-07) — global Git hooks and DevTools-driven browser profiles on macOS
- [Arctic Wolf Labs, AntiFox alert pack](https://github.com/rtkwlf/wolf-tools/tree/main/pack_alerts/202611-antifox-alibaba-hosted-platforms-facilitate-web-cloud-intrusions) (2026-11-10) — burst shape and embedded successes
- [Microsoft Threat Intelligence, ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) (2026-11-25) — web foothold signs and default web user agents- [Datadog Security Labs, "On the hunt for ARTEX"](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) (2026-11-09) — anonymous S3 reads, `FilterLogEvents`, Cognito, perishable IOCs in [references/agent-speed-aws.md](references/agent-speed-aws.md)

## Reference files

This skill links to supporting files under `references/`. They are not inlined in this adapter; open them on GitHub (or in `skills/threat-hunting/references/` if you have the repo checked out):

- [references/agent-speed-aws.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/threat-hunting/references/agent-speed-aws.md)
