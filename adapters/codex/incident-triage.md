# incident-triage

> Guide rapid triage and initial response to a live security incident happening right now (ransomware hitting a file server, an attacker still in the network, a new admin user nobody created, a host compromised through a CVE, or a SaaS vendor you use that was breached) following NIST SP 800-61 Rev. 3 (CSF 2.0 Respond and Recover) — declare, validate and prioritize, contain, preserve evidence, scope, extract IOCs, start the notification clocks, and hand off to eradication, recovery and lessons learned. Use when the user mentions 'incident response,' 'security incident,' 'incident triage,' 'active incident,' 'we've been hacked,' 'we've been breached,' 'compromised,' 'ransomware,' 'contain the incident,' 'malware detected,' 'suspicious activity,' 'IOC,' 'indicators of compromise,' 'vendor breach,' 'told to rotate keys,' 'coding agent ran it,' 'Railway RCA,' 'vendor build history,' 'vendor AI breach,' 'zero data retention,' 'Notion Insights,' 'Fireworks breach,' or needs help handling a security event.

# Incident Triage — Security Incident Response

Guide rapid triage and initial response to security incidents. Follow NIST SP 800-61 Rev. 3 (April 2025), which
replaced Rev. 2's four-phase lifecycle with the CSF 2.0 Functions: Govern, Identify and Protect are the preparation that
happens before an incident; Detect, Respond and Recover are the response. This skill covers the first hours — Detect
through the start of Respond — and hands off the rest. Each step names the CSF 2.0 outcomes it produces, so the report
maps straight onto the organization's CSF profile (see `csf-mapping`).

Cross-references: `siem-detection` for the rules that produced the alert this triage is responding to, `disk-forensics` for deeper disk and memory analysis once a host is contained, `breach-patterns` for the post-incident pattern extraction that hardens against recurrence, `soc-operations` for the operational layer above this skill (runbooks, escalation, handoff), `security-comms` for the stakeholder / customer notifications the response generates, `privacy-engineering` / `hipaa-audit` / `pci-audit` for the regulatory-clock determination when personal data, PHI, or cardholder data is involved, `ai-risk-management` for AI-specific incident classes (model failure, fairness drift, jailbreak exploitation in production), `agent-supply-chain-audit` when the suspected entry point is an AI coding-agent extension (a skill, plugin, hook or MCP server), `log-watch` for the scheduled log review that often raises the first alert on small teams, `secrets-audit` for its exfiltration-collector domain list (webhook.site, requestbin, ngrok, Discord / Telegram / Slack webhooks) to check egress logs against when credential theft is suspected, and for the vendor-held secrets inventory when a platform you use reports a breach, `malware-triage` for static triage of a recovered sample (verdict, defanged indicators, a tested YARA rule), and `cicd-security` for what a stolen GitHub credential could reach in CI.

## Authorization

Act only for the system owner or the incident lead, on systems in scope. The read-only commands below (process,
network, user and file listings) are pre-approved. Every containment action — blocking, isolating, disabling an
account, stopping a service — changes production: name the action and its blast radius, and get the incident lead's
go-ahead before running it. Never touch systems outside the declared scope, even if indicators point there; report
them instead.

## Priorities (in order)

1. Preserve human safety
2. Contain the incident to prevent further damage
3. Preserve evidence for investigation
4. Identify root cause and scope
5. Document everything

## Step 1: Declare, validate and prioritize (DE.AE-02, DE.AE-08, RS.MA-02, RS.MA-03)

Is it an incident? Validate the report before mobilizing: confirm the alert against a second source (raw log, the
host itself), rule out a known change or test, and record who reported it and when. If it meets the organization's
incident criteria, **declare it** and record the declaration time (UTC) — regulatory clocks often start from discovery
or determination, not from the attack. If the IR plan names an incident lead, third parties (MSSP, IR retainer,
cyber insurer — many policies require notice before you engage outside responders), or a war-room channel, start
them now (RS.MA-01).

Determine incident type:
- **Malware:** ransomware, trojan, worm, cryptominer
- **Unauthorized access:** compromised credentials, exploitation
- **Data exfiltration:** data theft, insider threat
- **Denial of service**
- **Web compromise:** defacement, skimming, backdoor
- **Phishing / social engineering**
- **Dev-tool compromise:** a malicious IDE extension, MCP server, npm `postinstall`, skill or plugin on a developer machine, or a stolen GitHub credential used to push a CI secret stealer. It has its own playbook (scope, contain before cleaning, IOC sweep for SSH keys, reverse tunnels and vendor-named persistence, fleet scope, and committed agent config plus AI-named tokens in every repo the identity could push to) and dated IOC lists for the October 2026 malicious Claude Code extension in Cursor's marketplace, for the November 2026 wfx CI-token campaign, for the December 2026 Fivetran Terraform provider CI compromise (encrypted secrets sent out as commits and public job logs, with no outbound connection), for the December 2026 HashiCorp bot accounts (probe branches, PRs closed within seconds, base64 and hex secrets in job logs: [references/ci-bot-compromise.md](references/ci-bot-compromise.md#iocs-hashicorp-bot-accounts-dec-2026)), for the December 2026 AI Hulud worm (planted agent config, backdated commits, actions in the victim's own namespace), for the December 2026 trojaned `zotero-mcp-server` 0.18.1 / 0.18.2 MCP server (check exposure without running it: even `zotero-mcp version` starts the payload), for TrojanPony / MopsStealer (November 2026, Windows: look-alike agent skills with a signed updater that side-loads a malicious DLL), for the December 2026 ClickFix + OpenCode campaign (Windows: a coding agent the attacker installed and runs from an hourly scheduled task), for LawfulRAT (December 2026, macOS: a fake TradingView app with self-repairing persistence that can drive a cloned browser profile, so revoke sessions on the server side: [references/dev-tool-compromise.md](references/dev-tool-compromise.md#iocs-lawfulrat-jamf-2026-12-07)), and for React2STEAL (hijacked accounts running a Next.js exploit-and-steal scanner from GitHub Actions): [references/dev-tool-compromise.md](references/dev-tool-compromise.md). What that token could have reached in CI, before you rotate, is `cicd-security` (`compromised-writer`). After a developer machine or token is compromised, check those repos for new agent config before anyone reopens them in an agent.
- **Vendor breach:** a SaaS or platform you use says an attacker reached its systems. Your own code and machines may be fine. Inventory what you handed that vendor, rotate at the issuer, and check the issuer's logs: [references/vendor-breach-notice.md](references/vendor-breach-notice.md). If the vendor's script runs on your pages (tag manager, A/B testing, analytics), you also served its code to your visitors: see that file's script-vendor section. If the vendor's notice or promo feed was poisoned and renders in your admin UI (ExtendThemes and Popup Maker, December 2026), don't open that UI to check; follow [Poisoned vendor content and admin-notice feeds](references/vendor-breach-notice.md#poisoned-vendor-content-and-admin-notice-feeds). If it is a hosted IaC platform (HCP Terraform / Terraform Cloud, suspended 2026-12-09 and restored 2026-12-15, or Spacelift, Scalr, env0), its workspaces and state files can hold cloud credentials: follow [Hosted IaC platform breached](references/vendor-breach-notice.md#hosted-iac-platform-breached), which you can start while the platform is down. Once it is back, export its audit logs and review API-token activity

**When a coding agent ran it.** If the parent is `claude`, `Cursor Helper`, `codex`, `opencode`, or the ChatGPT app, do not close the alert because that parent is vendor-signed or a known tool. Judge the child. The hunts are `threat-hunting` AP1–AP6.

If the user never installed that agent, treat it as a suspected compromise (AP6) until you verify who installed it and what config it uses. An enterprise deployment or another admin can explain it. Find what starts it, and compare it with the [ClickFix + OpenCode section](references/dev-tool-compromise.md#iocs-clickfix--opencode-runner-microsoft-2026-12-08).

- Pull the session transcript (`~/.claude/projects/*/`, Codex session logs, the Cursor transcript). Decide whether a human typed the prompt. It may instead have come from a planted instruction file or an untrusted launch directory (`agent-supply-chain-audit`, issue #234), a hook or MCP result a desktop app added (issue #253), or a remote-control or browser session (issue #254). `prompt-injection` is the audit for that class of input.
- Rotate what the session could read: keychain items it touched, `.env` files in the project, OAuth tokens for MCP servers. Revoke sessions before issuing new keys. If the agent may have run a worm's loader, follow Step 2's "Check before you revoke" first.
- Then run the persistence checks in [references/dev-tool-compromise.md](references/dev-tool-compromise.md) (issue #223): reverse tunnels, LaunchAgents, `authorized_keys`.

Elastic is explicit that some of this has two readings (a developer exposing their own dashboard, or an intrusion). Keep the alert loud and write both readings down.

Determine severity:
- **Critical:** active data exfiltration, ransomware spreading, critical system compromise
- **High:** confirmed compromise, malware detected, unauthorized access
- **Medium:** suspicious activity, potential indicators, failed attacks
- **Low:** policy violation, reconnaissance detected, likely false positive

Escalate (RS.MA-04) when severity is High or above, regulated data (personal data, PHI, cardholder data) may be
involved, the attacker may still be active, or the scope crosses teams or vendors.

## Step 2: Initial Containment (RS.MI-01)

Based on type and severity:
- **Network:** block suspicious IPs/domains at firewall
- **Host:** isolate affected system (network disconnect, NOT power off — volatile memory is evidence)
- **Account:** disable compromised accounts, force password resets
- **Application:** disable affected service if safe to do so
- **Credentials and tokens:** revoke sessions and rotate keys the attacker could hold; `secrets-audit` for where they live. If a credential-stealing worm may have run on a developer machine, follow the order below first

**Check before you revoke (Shai-Hulud / AI Hulud family).** Some of these worms are reported to leave a token monitor
that wipes the user's home directory when the stolen token stops working. AIR (2026-12-10) cites earlier reports for
this and did not observe it directly. Treat it as likely. Isolate the machine at once so the check does not leave the
attacker connected, then work in this order:

1. **Keep affected repos closed** in VS Code, Cursor, Claude Code and Gemini CLI. Opening one can run the loader.
2. **Check every machine that may have run the loader** for the token monitor and its runtime (see
   indicators in the reference). Save evidence, then stop and remove it, or keep the machine isolated, **before**
   revoking any token.
3. **Rotate from a clean device:** PATs, OAuth grants, SSH and deploy keys, repo and org secrets. Pause Actions in
   affected repos first, or an injected step can read the new secrets.
4. **Clean up last:** injected workflow steps, planted config and loader files, attacker-created repos.

Commands, evidence and indicators: [references/dev-tool-compromise.md](references/dev-tool-compromise.md#check-before-you-revoke).

**Rotate the key family, not just the key.** After any CI or secrets-store compromise, answer four questions before you
call rotation done: what else is sealed, encrypted or derived with the same key; where else was that key material
reused; what did the last incident leave unrevoked on purpose; and which credentials are wider than their job needs.
Julia's December 2026 CI compromise followed an incomplete rotation in May. The table, with an owner action for each:
[references/dev-tool-compromise.md](references/dev-tool-compromise.md#rotate-the-key-family-not-just-the-key).

**A push under someone's name may be a deploy key.** GitHub shows deploy-key pushes under the username of whoever
created the key. Before concluding that person's account was compromised, list the repo's deploy keys
(`gh api --paginate repos/OWNER/REPO/keys`, which prompts) and look for `read_only: false`:
[deploy-key attribution](references/dev-tool-compromise.md#deploy-key-attribution).

**Machine-speed intrusions.** Use this when the alert is a burst: `log-watch` D4b or D11, or a `threat-hunting`
agent-speed hunt. An AI agent may be driving. In several ARTEX-driven Storm-0940 intrusions, Microsoft saw privileged
access less than three hours after initial targeting.

1. **Contain identities and hosts in parallel.** Prioritize identity and credential containment (revoke sessions, disable
   or rotate compromised keys) alongside isolating affected hosts or routes. Keep replacement credentials off a host that
   is still compromised. Don't rely on IP blocks first: alone they are short-lived, because these actors rotate through
   VPN, proxy and Tor exits (T1090). If a credential-stealing worm may have run, follow "Check before you revoke" above
   first.
2. **Assume more than one chain.** Microsoft saw two or three active at once. Scope the web app, cloud credentials, CI
   and mail in parallel, not one after another.
3. **Keep watching after containment.** Expect new attempts through other paths. Hold the incident open and keep the
   burst detections paging for a window the team picks after the first block. Microsoft gives no fixed number.
4. **Decide ahead of time what can run without waiting.** The window is hours, not days. The IR plan should name
   pre-approved actions and who may take them: disable a key, revoke sessions, put a route in maintenance mode. That is
   the go-ahead the Authorization section asks for, given in advance. Anything not on the list still needs the incident
   lead.
5. **Rotate old copies too.** Keys in historical backups, directory exports and old dumps stay live until rotated. In
   CrowdStrike's VAPOR PANDA case, the operator gave the agent a 2022 mail-server directory export whose authentication
   keys had likely not been rotated, and the agent forged an admin token. Cover signing keys, preauthentication keys and
   service credentials.

Contain without tipping off an active attacker when you can: if they're still inside, coordinate the isolate,
disable and rotate steps to happen together, or they'll pivot to the persistence you haven't found.

**Critical: Do NOT power off systems.** Volatile memory contains evidence.

## Step 3: Evidence Preservation (RS.AN-06, RS.AN-07)

Capture in order of volatility (most volatile first):

```bash
# 1. Running processes
ps auxf                         # Linux
tasklist /v                     # Windows

# 2. Network connections
ss -tupn                        # Linux
netstat -anob                   # Windows

# 3. Logged-in users
who -a                          # Linux
query user                      # Windows

# 4. Open files
lsof -nP                        # Linux

# 5. System logs
journalctl --since "1 hour ago" # Linux/systemd
```

If memory forensics tools are available (LiME, WinPmem), capture a memory dump before anything else.

Preserve integrity and provenance: hash every artifact at collection (`sha256sum`), record who collected it, from
where, and when, and keep an action log of every command run and containment step taken (time, actor, result). Copy
cloud and SaaS logs before their retention window rotates them out. Deeper image and memory analysis goes to
`disk-forensics`.

## Step 4: Initial Analysis and Scoping (RS.AN-03, RS.AN-08)

For each suspicious indicator, document:
- **What:** describe the artifact
- **When:** timestamps in UTC
- **Where:** affected system(s)
- **How:** how it was detected

Common analysis:
- **Process tree:** look for unusual process names, paths, or parent-child relationships
- **Network indicators:** unusual outbound connections, DNS queries to suspicious domains, beaconing patterns (regular intervals)
- **File indicators:** recently modified files in unusual locations, hidden files, new executables
- **Log analysis:** authentication failures, privilege escalation, service changes, cleared logs
- **Persistence:** crontab, systemd units, registry Run keys, scheduled tasks, startup items

Estimate magnitude (RS.AN-08) and keep it current: which systems, accounts and data sets are affected, what the
attacker could reach from there, and the earliest known activity. Write scope as known / suspected / ruled out, each
with its evidence — the notification decision depends on it.

## Step 5: IOC Extraction (RS.AN-07, RS.CO-03)

Extract and document all indicators of compromise:

| Type | Examples |
|------|---------|
| IP addresses | Source and destination IPs |
| Domains | C2 domains, phishing domains |
| File hashes | MD5 and SHA256 of suspicious files |
| File paths | Malware locations, dropped files |
| Email addresses | Phishing sender addresses |
| URLs | Malicious URLs, C2 endpoints |
| User agents | Unusual or known-malicious user agents |

Feed the IOCs back into detection (`siem-detection`, `threat-hunting` to sweep for them elsewhere) and share them
with the designated parties (ISAC, vendor, IR retainer) once the incident lead approves.

## Step 6: Communication and notification clocks (RS.CO-02, RS.CO-03)

Notify internal stakeholders per the IR plan, and identify which external clocks may have started. Counsel makes
the determination; your job is to surface the facts and the deadlines early. Common ones (verify current text):

| Regime | Clock |
|---|---|
| GDPR (personal data) | 72 hours from awareness, to the supervisory authority |
| NIS2 (EU essential / important entities) | 24-hour early warning, 72-hour notification, final report in a month |
| HIPAA (PHI) | Without unreasonable delay, no later than 60 days from discovery |
| SEC Form 8-K Item 1.05 (US public companies) | 4 business days after the incident is determined material |
| PCI DSS (cardholder data) | Per the card brands and acquirer — usually immediately |
| US state breach laws, contracts, cyber insurance | Vary; check the contract and policy |

Draft messages with `security-comms`; the regulated-data determination lives in `privacy-engineering`,
`hipaa-audit` and `pci-audit`.

## Step 7: Hand off eradication, recovery and lessons learned (RS.MI-02, RS.MA-05, RC.RP, ID.IM)

Triage ends when the incident is contained and scoped. Record, for the next owner:

- **Eradication** (RS.MI-02): every persistence mechanism and credential to remove or rotate, and how you'll confirm
  it's gone
- **Recovery** (RS.MA-05, RC.RP): the criteria for starting recovery, restore points known to be clean, and the
  checks that confirm restored systems are healthy before they rejoin production
- **Lessons learned** (ID.IM): schedule the post-incident review; `breach-patterns` turns it into audit questions

## Output Format

```markdown
# Incident Triage Report
## Incident ID: [ID]
## Date/Time: [UTC]
## Severity: [Critical/High/Medium/Low]
## Classification: [incident type]
## Status: [Triage/Contained/Analyzing/Recovering/Closed]
## Declared: [UTC time and who declared]   ## Incident lead: [name]

### Summary
[2-3 sentence overview]

### Scope
| Asset (host / account / data set) | Status (known / suspected / ruled out) | Evidence |
|-----------------------------------|----------------------------------------|----------|

### Timeline
| Time (UTC) | Event | Source | Notes |
|------------|-------|--------|-------|

### Indicators of Compromise
| Type | Value | Context | Confidence |
|------|-------|---------|------------|

### Action Log
| Time (UTC) | Actor | Action | Approved by | Result |
|------------|-------|--------|-------------|--------|

### Evidence Preserved
| Type | Location | Hash | Notes |
|------|----------|------|-------|

### Recommended Next Steps
1. [Immediate priority]
2. [Short-term action]
3. [Follow-up investigation]

### Notification Clocks
| Regime | Clock started (UTC) | Deadline | Owner | Status |
|--------|---------------------|----------|-------|--------|

### Escalation Checklist
- [ ] Incident lead and management notified
- [ ] Legal / counsel notified (if regulated data may be involved)
- [ ] Cyber insurer notified (before engaging outside responders, if the policy requires it)
- [ ] Law enforcement (if applicable)
- [ ] Affected parties notified (per counsel)

### Handoff
- Eradication: [persistence and credentials to remove, how to confirm]
- Recovery: [criteria, clean restore points, health checks]
- Lessons learned: [review date, owner]
```

## Boundaries

- Focus on defense and containment, not counter-attack
- Preserve evidence — never modify logs or timestamps
- Recommend legal/management escalation for confirmed breaches
- If unsure about a containment action's impact, advise caution and ask
- Never recommend "hacking back" or retaliatory actions
- Refuse requests to cover up incidents or tamper with evidence

## References

- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): Incident Response Recommendations and Considerations for Cybersecurity Risk Management — a CSF 2.0 Community Profile; supersedes Rev. 2 (2012)
- Vendor-breach notice (a SaaS you use was breached): [references/vendor-breach-notice.md](references/vendor-breach-notice.md)
- NIST Cybersecurity Framework 2.0 (Respond and Recover Functions)
- SANS Incident Handler's Handbook
- MITRE ATT&CK Framework
- [Elastic Security Labs, "Living off the coding agent"](https://www.elastic.co/security-labs/threat-command/coding-agent-launchagent-tunnel-detection) (2026-08-07) — do not close on a vendor-signed coding-agent parent
- [AIR Research Lab, "AI Hulud"](https://www.air.security/blog-posts/ai-hulud) (2026-12-10) — check before you revoke. Vendor research, not re-verified; indicators are in [references/dev-tool-compromise.md](references/dev-tool-compromise.md)
- [Julia security advisory, wide-scale compromise of CI secrets](https://discourse.julialang.org/t/security-advisory-no-user-action-required-wide-scale-compromise-of-ci-secrets/143871) (Keno Fischer, 2026-12-16) — rotate the key family; deploy-key attribution. As supplied with issue #393, not re-read
- [fivetran/terraform-provider-fivetran#705](https://github.com/fivetran/terraform-provider-fivetran/issues/705), [SafeDep](https://safedep.io/blog/fivetran-ci-secret-theft) (2026-12-09) and [StepSecurity](https://www.stepsecurity.io/blog/fivetran-ci-secret-theft-timeline) (2026-12-10) — stolen secrets sent out through the repo itself
- [Aikido Security](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk) and [The Register](https://www.theregister.com/security/2026/12/07/hashicorps-keys-to-the-kingdom-allegedly-nicked-in-github-raid/5314969) (2026-12-07) — HashiCorp bot accounts, encoded secrets in job logs
- [Jamf Threat Labs, LawfulRAT](https://www.jamf.com/blog/lawfulrat-macos-rat/) (2026-12-07) — global Git hooks, a watchdog LaunchAgent and DevTools-driven browser profiles on macOS
- [Microsoft Threat Intelligence, ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) (2026-11-25) and [CrowdStrike, VAPOR PANDA](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) (2026-10-29) — machine-speed intrusions: parallel chains, re-entry after containment, old keys in exports- GitHub Docs, [REST API endpoints for deploy keys](https://docs.github.com/en/rest/deploy-keys/deploy-keys)

## Reference files

This skill links to supporting files under `references/`. They are not inlined in this adapter; open them on GitHub (or in `skills/incident-triage/references/` if you have the repo checked out):

- [references/ci-bot-compromise.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/incident-triage/references/ci-bot-compromise.md)
- [references/dev-tool-compromise.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/incident-triage/references/dev-tool-compromise.md)
- [references/vendor-breach-notice.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/incident-triage/references/vendor-breach-notice.md)
