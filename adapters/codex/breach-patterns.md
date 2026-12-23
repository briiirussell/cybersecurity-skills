# breach-patterns

> Learn from public breach disclosures — extract the audit question each one implies and turn it into a checklist for your own stack. Capital One IMDS abuse, LastPass vault exfiltration, Okta Lapsus$, Snowflake credential reuse, MOVEit, SolarWinds, Equifax, Target POS, Codecov, Uber, Twilio, Polymarket's compromised DebugBear script, the OPTIMJACK Optimizely snippet injection, React2STEAL's sweep of unpatched Next.js apps, 1Password's stolen developer GitHub account — what would you check now if your boss said 'could that happen to us?' Use when the user mentions 'breach analysis,' 'lessons learned,' 'security postmortem,' 'breach patterns,' 'breach lessons,' 'has this happened to us,' 'apply breach lessons,' 'preempt breaches,' 'security retrospective,' 'real-world security incidents,' 'Optimizely compromise,' 'tag manager hacked,' or wants to harden against known attacker playbooks.

# Breach Patterns — Preemptive Hardening from Public Breach Disclosures

The inverse of `incident-triage`. That skill is "we're on fire, what now." This skill is "go read the breach writeups, extract the audit question each one implies, and check your own stack."

Breaches catalogued here are public, well-documented, and pattern-bearing. Each pattern surfaces a control or check that often falls between OWASP categories — IMDS abuse, supplier credential blast radius, secrets-in-CI, single-sign-on lateral movement, log-tampering pre-breach. These are the controls people add *after* their first incident; reading other people's breaches is cheaper than writing your own.

Cross-references: every audit skill in this repo. Use this skill to surface "have we considered X?" questions, then pivot to the relevant audit skill for the deep dive. When a breach pattern surfaces a regulatory implication — health data exposure, payment card data exposure, PII exposure — also reach for `hipaa-audit`, `pci-audit`, or `privacy-engineering` to understand the regulatory clock and notification obligations that come with that breach class. When the pattern started with one person's account (a phished founder, a SIM-swapped admin, a developer laptop), run `personal-opsec` on the people who hold the keys.

## Authorization

This skill reads public breach write-ups and checks the user's own stack against them. Check only systems and code the user owns or is authorized to review, read-only. The patterns describe how real attacks worked so you can close the gap; don't turn one into a working attack against anyone's system. If a check shows the pattern is happening now, stop and switch to `incident-triage`.

## How to use this skill

For each breach pattern below:

1. **Read** the one-paragraph summary of the breach
2. **Ask** the audit question(s) it implies for your environment
3. **Map** to specific checks in the existing audit skills
4. **Decide** disposition — "we've confirmed this can't happen," "we have a gap, here's the plan," or "we accept-risk for these reasons"

The output is a "breach-pattern coverage" document — not a fixed report, an evergreen checklist you re-run against your evolving stack.

## Pattern 1 — IMDS abuse (Capital One, 2019)

**What happened:** A misconfigured WAF allowed SSRF. An attacker used SSRF to reach the EC2 instance metadata service (IMDSv1, no token requirement), pulled temporary IAM credentials, and used them to enumerate and exfiltrate S3 buckets containing 100M+ records.

**Audit question:** Does any service that takes a URL from user input also have IAM credentials reachable via IMDS?

**Check:**
- IMDSv2 enforced on every EC2 launch template (`MetadataOptions.HttpTokens: required`) — see `cloud-audit`
- SSRF defences on every URL-taking endpoint — see `owasp-audit` A01 SSRF bypass matrix (especially the cloud metadata endpoints row: `169.254.169.254`, `metadata.google.internal`, `169.254.170.2`)
- WAF rules log + alert on metadata-endpoint patterns

## Pattern 2 — Supplier credential blast radius (SolarWinds, 2020)

**What happened:** Attackers compromised SolarWinds' build pipeline and inserted a backdoor (Sunburst) into the Orion product. Customers who installed legitimate Orion updates received the backdoored binary. The backdoor enabled lateral movement into customer networks, including the US federal government.

**Audit questions:**
- Which suppliers have credentials in your environment that could similarly compromise you if the supplier was breached?
- Do your CI / CD systems have credentials that could move laterally into prod?
- Are software updates verified against signatures, or trusted by source URL?

**Check:**
- CI/CD secrets minimized to scope (read-only deploy tokens, not full admin)
- Signed commit / signed artifact enforcement where critical
- Third-party JavaScript pinned to specific versions or SHA-pinned via SRI. Vendor scripts that can't be pinned (RUM, tag managers) are Pattern 11
- Vendor-managed services audited for blast radius — see `iam-audit` for cross-account trust patterns

## Pattern 3 — Vault exfiltration via developer endpoint (LastPass, 2022)

**What happened:** Attackers initially compromised an engineer's home computer via a vulnerable third-party media plugin. That gave them access to the engineer's corporate vault. Months later, they used that access to exfiltrate customer vault data — including unencrypted URLs that helped target customers for phishing.

**Audit questions:**
- Which engineering accounts can reach production data, and what device posture is required?
- Are device security policies enforced for personal devices used to access corporate systems?
- What metadata is stored unencrypted around encrypted user data?

**Check:**
- Device-trust requirements for any high-value access (Zero Trust posture — see `iam-audit`)
- Privileged access through dedicated workstations / jump hosts, not engineer personal laptops
- Encrypt the metadata too, not just the "important" payload — URLs are PII

## Pattern 4 — SSO push fatigue (Okta / Lapsus$, 2022)

**What happened:** Attackers obtained credentials for a third-party support engineer (Sitel). They spammed the engineer with push-notification MFA prompts until the engineer approved one out of habit / annoyance. They then used the support engineer's access to view (but not modify) some Okta customer tenants.

**Audit questions:**
- Is MFA on your admin accounts phishing-resistant (FIDO2 / hardware key), or just push?
- Are third-party support / contractor accounts treated with the same controls as employees?
- What's the blast radius of a support / customer-success role being compromised?

**Check:**
- Phishing-resistant MFA (FIDO2 / WebAuthn) for admins and privileged users — see `iam-audit`
- "Number matching" enabled on push MFA (where allowed) so users can't approve blindly
- Push-fatigue detection — repeated push prompts in a short window trigger an alert
- Third-party access reviewed quarterly with same rigor as employee access

## Pattern 5 — Stolen credentials → SaaS lateral movement (Snowflake customers, 2024)

**What happened:** Attackers used credentials stolen from infostealer malware on personal devices to log into Snowflake customer environments (which had no MFA enforced). They exfiltrated data from Ticketmaster, AT&T, Santander, and others. Snowflake itself wasn't breached — customers were.

**Audit questions:**
- Are there SaaS services in your stack where users can authenticate without MFA?
- Is access to SaaS gated on enterprise SSO with MFA enforcement, or are local accounts allowed?
- Could credentials stolen from a personal device unlock your business-critical SaaS?

**Check:**
- Every SaaS in your environment audited for MFA enforcement and SSO federation
- Local-account access disabled where SSO is available
- Conditional Access policies require compliant device — see `iam-audit`
- Credential monitoring (HIBP, internal dark-web monitoring) for employee emails

## Pattern 6 — Unpatched zero-day in file transfer (MOVEit, 2023)

**What happened:** Cl0p ransomware group exploited an SQL injection zero-day (CVE-2023-34362) in Progress MOVEit Transfer. They exfiltrated data from hundreds of customers — many of whom were transferring sensitive HR / financial / health data via MOVEit. Patches arrived after the exploitation campaign was already running.

**Audit questions:**
- For internet-facing third-party software in your environment, what's your patch SLA when a zero-day surfaces?
- What sensitive data sits in pre-built / off-the-shelf software you don't control the code of?
- Do you have detection for unusual data egress from third-party systems?

**Check:**
- Inventory of internet-facing third-party software, owners, patch process
- Network egress monitoring on third-party systems (see `siem-detection`)
- CISA KEV monitoring — automatic alerting when listed CVEs apply to your stack (see `vuln-research`)
- Data classification — sensitive data minimized in third-party platforms

## Pattern 7 — Compromised CI build artifact (Codecov, 2021)

**What happened:** A flaw in Codecov's Docker image creation process let attackers extract a credential. They modified Codecov's Bash uploader script to exfiltrate environment variables from every CI run using Codecov. CI environments leak: AWS keys, Stripe keys, npm tokens, GitHub tokens.

**Audit questions:**
- What third-party tools run inside your CI with access to env vars?
- Are CI env vars scoped to just what each job needs, or do all jobs see everything?
- Would you notice if a CI step started phoning home?

**Check:**
- CI secrets scoped per-job and per-workflow, not global — see `secrets-audit` and `iam-audit`
- Third-party CI integrations reviewed (every uploader, scanner, deployer that has access to env vars)
- CI network egress monitored where feasible
- Build artifact provenance — SLSA framework, signed builds, sigstore

## Pattern 8 — Insider access misuse (Twitter / X internal tool abuse, 2020)

**What happened:** Attackers social-engineered Twitter employees to access an internal admin tool with broad customer-account powers. They used it to hijack high-profile accounts and run a Bitcoin scam.

**Audit questions:**
- Which employees have access to powerful internal admin tools?
- Is access logged and reviewed?
- Could one employee take a high-impact action without a second party?

**Check:**
- Internal admin tooling treated as high-trust — strong auth, JIT access, audit log
- Two-person rule for sensitive actions (account takeover, mass data export)
- Quarterly review of who has admin tool access — see `iam-audit`
- Honeypot accounts that alert on access

**Canary credentials.** The same idea for keys: a fake credential, planted where a thief or a probing agent would look (an admin tool's config, a decoy `.env`, a wiki page), that only works against an endpoint you control. Nobody legitimate ever uses it, so any use is a certain alert, with the source address attached. Pair it with the `log-watch` D4b probe-path tripwire. What it is not: it detects, it doesn't block, and a careful attacker or a capable agent can leave it alone. It must never be a real or once-real key, and never point at a third party's service.

## Pattern 9 — Long-standing breach undetected (Equifax, 2017)

**What happened:** Attackers exploited unpatched Apache Struts CVE-2017-5638 (a known vulnerability with a 2-month-old patch available). They were inside for 76 days before detection, exfiltrating 147M credit records. Patch had been available; vulnerability scanning didn't find it because scan target lists were stale.

**Audit questions:**
- How long would it take you to detect an attacker with valid credentials sitting in your environment?
- Is your patch SLA enforced in practice, or only on paper?
- Does your vuln-scan inventory match your actual asset inventory?

**Check:**
- Asset inventory cross-checked against vuln-scan targets quarterly
- Patch SLA per severity is measured, not just stated (`vuln-research`)
- Detection coverage for post-exploitation behavior (lateral movement, data staging, exfil) — see `siem-detection`
- MTTD (Mean Time To Detect) measured for representative scenarios

## Pattern 10 — Cookie / token theft → MFA bypass (Uber breach via contractor, 2022)

**What happened:** Attackers compromised a contractor's credentials, used MFA-prompt-fatigue to get in, and then explored. They found PowerShell scripts on a network share containing privileged credentials, and from there accessed AWS, GCP, Google Workspace, and Slack. Among the goodies: a Privileged Access Management tool that the attackers could use to grant themselves more access.

**Audit questions:**
- What credentials are sitting on network shares?
- If an attacker got to your network share, what would they find?
- What's the blast radius of contractor accounts?

**Check:**
- Credential discovery scan on every internal file share, wiki, ticketing system — see `secrets-audit`
- Contractor accounts subject to same MFA and review as employees
- Privileged Access Management (PAM) systems themselves audited as crown-jewel assets

## Pattern 11 — Compromised monitoring script in logged-in sessions (Polymarket via DebugBear, 2026)

**What happened:** Polymarket loaded DebugBear's real-user-monitoring script on its app. On 2026-10-29 the file served from DebugBear's CDN was a wallet drainer for about an hour. It read the session from localStorage, borrowed the page's own trading client, and moved positions out of 33 accounts through Polymarket's relayer, with roughly $2.2–2.7M lost by various estimates. No password or key was sent anywhere; the script used the authority the logged-in page already had. Polymarket's CSP was in place, and the exfil host was the allowed vendor domain. How the file was replaced isn't public yet.

On 2026-11-16 (OPTIMJACK) an attacker wrote code into the Project JavaScript of Optimizely Web customer projects through a flaw in Optimizely's signup flow. Optimizely's CDN served it to 178 organisations' pages for most of a day: a wallet-address swapper, a card skimmer, cookie theft and an iOS exploit loader. Allowlisting the vendor host didn't help; a restrictive `script-src` did.

**Audit question:** If any third-party script on our logged-in or money-moving pages were swapped tonight, could it move money, change account details or read session tokens without the user approving?

**Check** (TP1–TP7, greps and sources in [references/third-party-scripts.md](references/third-party-scripts.md)):
- Inventory third-party scripts by page type (logged-in, checkout, payout, admin)
- Vendor scripts that change by design can't take SRI: self-host a reviewed copy, keep them off authenticated pages, or remove them. Versioned files get SRI — see `owasp-audit` A03
- Withdrawals, payouts, email or password changes and API key creation need a step-up page JavaScript can't complete — see `business-logic-testing` Step 5
- No long-lived session or API credentials in web storage — see `owasp-audit` A04 and A07
- CSP allowlists aren't a fence for vendor domains. Avoid `'strict-dynamic'` and `'unsafe-eval'` on pages that load vendor snippets, and restrict `connect-src`. Monitor the hash or size of each vendor script that stays, and search it for `atob(` / `eval(`, not just the IoC domain
- Who can publish code through the tag manager or experimentation dashboard (TP7): edit rights, SSO and MFA, write tokens, audit log. On payment pages this is also PCI DSS 6.4.3 / 11.6.1 — see `pci-audit`

These defenses are our recommendations, not claims the sources make.

## Pattern 12 — A patched framework CVE swept by automated scanners within weeks (React2STEAL, 2026)

**What happened:** From 2026-10-22, GitHub Actions workflows in repos on hijacked GitHub accounts scanned the internet for Next.js servers and tried two already-patched bugs, React2Shell (CVE-2025-55182) and the middleware bypass (CVE-2025-29927), plus an SSRF through `/_next/image` to the cloud metadata address. Where one worked, a script in the victim's Node process collected environment variables, `.env` and config files, cloud and AI keys, and committed them to a public repo. OpenSourceMalware and Chainguard count 1,281+ victim hostnames. No package or Action was tampered with (Chainguard). The gap on the victims' side was time-to-patch.

**Audit question:** If a critical CVE in our web framework is published tomorrow, how many days until every app we run is on the fixed version, and do we know which apps are self-hosted rather than on a platform that mitigates it?

**Check:**
- Inventory of every app on Next.js (or any framework you run), its version, and where it's hosted. Vercel-hosted apps weren't affected by CVE-2025-29927; self-hosted ones were — fixed versions in `owasp-audit` `references/frameworks/nextjs.md` section 6
- Patch SLA for framework CVEs measured in days, with KEV and EPSS as the trigger — see `dependency-audit` (exploitation signals) and `patch-sweep`
- `images.remotePatterns` is tight (no wildcard host) and IMDSv2 is enforced, so the image optimizer can't reach credentials — see `owasp-audit` and Pattern 1
- Request-side detection for the two shapes — see `log-watch` D12
- What to assume lost if one app was exploited: everything the process could read — env vars, `.env` and config files, AWS role credentials via the metadata address, AI provider keys. `NEXT_PUBLIC_`-prefixed values were already public. Rotate the rest — see `incident-triage` (dev-tool compromise, React2STEAL section)

These defenses are our recommendations, not claims the sources make.

## Pattern 13 — One developer account ships to production (1Password, 2026)

**What happened:** On 2026-11-19 1Password started investigating signs that an attacker had an employee's corporate GitHub account. With it the attacker copied private source code, got into the CI/CD system (which holds infrastructure secrets), and pushed malicious code to backend services, which then downloaded account records for a subset of customers: names, emails, account and user ids, timestamps, public keys, SRP parameters, and the tokens in invitation, provisioning and recovery emails. Vault contents were not affected. 1Password disabled the account, revoked the stolen token, rotated exposed credentials, and lengthened emailed codes from 6 digits to 10 characters. How the account was first compromised hasn't been disclosed; don't infer one.

**Audit question:** If one engineer's GitHub account or token were stolen tonight, could the attacker get code running in production, or read CI/CD secrets, without anyone else approving?

**Check:**
- Deploy branches are protected: required review from someone other than the author, no admin bypass, force-push and deletion blocked, and rulesets cover the deploy path, not just `main` — see `cicd-security`
- Deploys run from protected branches or environments with required reviewers, not from any branch one account can push
- CI secrets are scoped per environment and job and short-lived (OIDC to the cloud, not stored keys), and production secrets aren't readable from PR or feature-branch workflows — see `cicd-security` (`compromised-writer`)
- PATs and OAuth app grants are fine-grained, expiring and org-approved, and the org can list and revoke one account's in one place — see `iam-audit`
- Alerts on the GitHub audit-log events that matter here: new PATs, SSH keys or OAuth grants; pushes or deploys from a new IP or at odd hours; many private repos cloned in a short window — see `log-watch` D3
- Emailed one-time codes (invites, recovery, provisioning) are treated as sensitive at rest, expire fast, and are long enough not to be guessed — see `api-audit`
- The incident playbook says "rotate every CI/CD secret that account could reach", not just "reset the user's password" — see `incident-triage`

These defenses are our recommendations, not claims the source makes.

## Pattern 14 — Vendor notification feed poisoned to run script in customers' admin sessions (ExtendThemes & Popup Maker, 2026)

**What happened:** Two WordPress plugin vendors' promotional / notification feeds were poisoned within about a week, and the plugins rendered the content inside wp-admin. ExtendThemes (Wordfence, 2026-12-06; Kubio AI Page Builder and 7 sibling plugins, ~225k active installs) printed the feed message unescaped, and four legacy plugins fetched it over plain HTTP. Popup Maker (Wordfence, 2026-12-13; Core 1.17.1–1.24.0, 600k+ active installs) did sanitize, but its custom `wp_kses()` allowlist permitted `<script>`, and the injected script loaded a second stage from a look-alike domain, `wpopupmakerr[.]com`. The Popup Maker plugin files still matched the upstream checksums, so an integrity check came back clean. No CVE was assigned to either as of 2026-12-14.

**Audit question:** If any vendor's announcement or remote-config feed were poisoned tonight, would its content run as script in our admins' sessions, and would anything we monitor notice?

**Check:**
- Inventory every runtime vendor feed rendered in a privileged UI: plugin notices, "what's new" banners, changelog popups, remote config. Greps and audit rules: `owasp-audit` [references/checklist-details.md](../owasp-audit/references/checklist-details.md#a05-runtime-remote-vendor-content)
- Feed content is escaped as plain text or strictly sanitized. Read each custom allowlist; a sanitizer call alone proves nothing
- Feeds are fetched over HTTPS only, and carry structured fields (title, URL, date) rather than HTML
- Alerts fire on new admin accounts and on plugin or extension installs nobody planned — see `log-watch` and `siem-detection`
- Alerts fire when feed content references a domain that isn't the vendor's, look-alikes above all
- Detection notes from Wordfence: the ExtendThemes payload used an off-screen `<img src=x>`, which leaves 404s for `/wp-admin/x` in access logs. For Popup Maker, search for `FZ_N10`, `pum-cache-repair-js` and `wpopupmakerr[.]com`
- If any of these match, don't open the admin UI to look. Follow `incident-triage` [references/vendor-breach-notice.md](../incident-triage/references/vendor-breach-notice.md#poisoned-vendor-content-and-admin-notice-feeds)

The incident facts and indicators are Wordfence's ([ExtendThemes](https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/), [Popup Maker](https://www.wordfence.com/blog/2026/12/popup-maker-supply-chain-compromise/)). The hardening checks are our recommendations.

## Patterns to add (your job)

This skill should grow with each major public breach. Process:

1. Read the post-mortem (vendor, news writeup, regulatory filing)
2. Extract the **one-sentence pattern** that generalizes beyond the specific vendor
3. Phrase it as an audit question your stack should be able to answer "no" to
4. Map to specific checks in existing audit skills
5. Add to this skill

Good post-mortem sources:
- Vendor security blogs (the breached company's own writeup is usually most accurate)
- SEC 8-K filings for public companies (legal-grade detail)
- "BleepingComputer," "Risky.Biz News," "Krebs on Security" — solid breach coverage
- The Verizon DBIR (annual) — patterns across the year aggregated
- The MITRE ATT&CK in the wild reports

## Output Format

```markdown
# Breach Pattern Coverage Assessment
## Environment: [name]
## Date: [date]

### Coverage status
| Pattern | Audit question | Status | Owner |
|---------|----------------|--------|-------|
| IMDS abuse (Capital One) | SSRF-to-metadata reachable? | Clean | sec |
| Supplier blast radius (SolarWinds) | CI/CD blast radius? | Gap — plan attached | platform |
| Third-party script in session (Polymarket/DebugBear) | Can a swapped vendor script move money without user approval? | Gap — plan attached | web |
| Developer account ships to prod (1Password) | Can one stolen GitHub account change production or read CI secrets? | Gap — plan attached | platform |
| Poisoned vendor feed in admin UI (ExtendThemes / Popup Maker) | Can a vendor's notice feed run script in an admin session? | Gap — plan attached | web |
| ... | | | |

### Gaps with plans
[For each Gap row above — what's the plan, by when]

### Patterns not yet evaluated
[Patterns where you don't yet have data to mark Clean / Gap]
```

This is a quarterly-rerunable document — not one-and-done. Industry patterns evolve.

## Boundaries

- This skill is preemptive ("does this happen to us?"), not exploitive ("could we do what Lapsus$ did")
- Public breach details are public; use them. Do not seek leaked credential dumps or non-public details
- If your assessment surfaces an active issue (not "could happen" but "is happening"), pivot to `incident-triage`
- Do not generate attack patterns or detailed attacker playbooks beyond what's necessary to assess defensive coverage

## References

- "Cyber Incident Reporting and Analysis Methods" — DHS / CISA
- Verizon Data Breach Investigations Report (DBIR) — annual industry breach analysis
- MITRE ATT&CK in the wild reports
- CISA cybersecurity advisories
- Krebs on Security (krebsonsecurity.com)
- "Risky.Biz" news podcast / newsletter
- Project Zero — Google's offensive security team writeups
- Mandiant / CrowdStrike threat reports
- "Tracing Stolen Bitcoin" — investigative writeups on attacker workflows

## Reference files

This skill links to supporting files under `references/`. They are not inlined in this adapter; open them on GitHub (or in `skills/breach-patterns/references/` if you have the repo checked out):

- [references/third-party-scripts.md](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/breach-patterns/references/third-party-scripts.md)
