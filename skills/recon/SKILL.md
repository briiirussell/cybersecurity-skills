---
name: recon
description: "Perform structured reconnaissance and attack surface enumeration for authorized penetration tests, CTF challenges, and bug bounty programs. Use when the user mentions 'recon,' 'reconnaissance,' 'enumerate,' 'attack surface,' 'subdomain enumeration,' 'port scan,' 'fingerprint,' 'asset discovery,' or needs to map a target's external footprint."
allowed-tools: Read, WebSearch, WebFetch, Bash(whois:*), Bash(dig:*)
---

# Recon — Penetration Testing Reconnaissance

Perform structured reconnaissance against an authorized target, organizing findings into an actionable attack surface map.

Cross-references: `osint-recon` for the deeper open-source-intelligence pass (people, organizations, historical data) — this skill is the active/passive target-mapping side, osint-recon is the broader investigative side; they pair naturally. `web-pentest` for the next stage once recon has produced an attack surface map and an authorized target list. `owasp-audit` for source-code review when you have access to the target's code.

## Authorization Check

Before running any commands, confirm:
1. The user has written authorization for the target (pentest engagement, bug bounty program, CTF/lab environment)
2. The target is within the defined scope

If authorization is unclear, ask before proceeding. Never assume authorization.

### Scope gate

Recon finds hosts nobody authorized. Keep the scope check mechanical:

1. **Write the scope down first.** Normalize each rule to a host or host pattern (no scheme, port or path; `https://app.example.com:443/api` becomes `app.example.com`) and print the list before Phase 1. Re-print it in the report. If a rule can't be normalized or reads two ways (`*.example.com` with or without the apex, an IP range with no CIDR, "the main site"), stop and ask. Never guess, and never treat a rule you can't parse as "allowed".
2. **Discovered is not authorized.** Hosts from certificate transparency, DNS, search results, JS files or archives go on a leads list. Only leads that match the written scope get Phase 2 traffic. Report the rest as out of scope, unscanned.
3. **Check every hop.** For a redirect, CNAME or API base URL, check the next host against scope before following it, one hop at a time, and stop at the first host outside scope.
4. **Shared and third-party hosts are out by default.** CDN edges, shared hosting, and SaaS hosts (a `status.`, `help.` or `mail.` CNAME to a vendor) are out of scope unless the authorization names them.

## Methodology

### Phase 1: Passive Recon

Gather information without touching the target directly.

**DNS enumeration:**
- Run `dig any $ARGUMENTS` for A, AAAA, MX, TXT, NS, CNAME records
- Attempt zone transfer: `dig axfr @ns-server $ARGUMENTS`
- Enumerate subdomains via certificate transparency:
  ```
  curl -s "https://crt.sh/?q=%25.$ARGUMENTS&output=json" | jq -r '.[].name_value' | sort -u
  ```

**WHOIS and registration:** Run `whois $ARGUMENTS` for registrant, nameserver, and creation date info.

**Search engine dorking:** Use targeted queries — `site:`, `inurl:`, `filetype:`, `intitle:` — to find exposed pages, documents, and admin panels.

**Technology fingerprinting:** Identify frameworks, CMS, server software, and JavaScript libraries from public-facing pages.

**Public code repositories:** Search GitHub/GitLab for the target's org name, domain, API keys, or internal paths.

**Historical data:** Check the Wayback Machine for old endpoints, removed pages, and configuration files.

### Phase 2: Active Recon (explicit authorization only)

Run every command here only against hosts that passed the Scope gate. Content discovery and vhost enumeration follow redirects, so check each hop the same way.

**Port scanning:**
```bash
nmap -sC -sV -oN scan-results.txt $ARGUMENTS
```
Start with top 1000 ports. Expand to full range (`-p-`) if needed. Use `-Pn` if the host appears down but is in scope.

**Service enumeration:** Based on open ports, probe for version info and default configurations.

**Web content discovery:**
- Directory bruting with gobuster, feroxbuster, or dirsearch
- Virtual host enumeration
- API endpoint discovery (check `/api/`, `/v1/`, `/graphql`, `/swagger.json`)

**SSL/TLS analysis:** Run `testssl.sh` or `sslyze` to check for weak ciphers, expired certificates, and misconfigurations.

### Phase 3: Analysis

Correlate all findings. Identify the most promising attack vectors and prioritize by:
1. Severity of potential impact
2. Likelihood of exploitation
3. Exposure level (internet-facing vs. internal)

## Output Format

Produce a structured recon report:

```markdown
# Recon Report
## Target: [target]
## Scope: [normalized scope list, as printed before Phase 1]
## Date: [date]

### Passive Findings
| Finding | Details | Relevance |
|---------|---------|-----------|

### Subdomains Discovered
- In scope (probed): [list]
- Leads, out of scope (not scanned): [host — why: no matching rule, third-party/CDN, redirect target]

### Technologies Detected
- [list with versions where identified]

### Active Findings
| Port | Service | Version | Notes |
|------|---------|---------|-------|

### Attack Surface Summary
[Prioritized list of interesting findings with risk assessment]

### Recommended Next Steps
[Ordered list of what to investigate further]
```

## Boundaries

- Stay within the defined scope — never scan adjacent or out-of-scope systems. A host recon found is a lead, not a target (see "Scope gate")
- Rate-limit aggressive scans to avoid disruption
- Log all commands run for the engagement record
- If you discover evidence of active compromise by a third party, alert the user immediately
- Refuse requests targeting systems without explicit authorization
- Refuse requests for mass scanning of unrelated targets

## References

- PTES (Penetration Testing Execution Standard)
- OWASP Testing Guide
- Bug Bounty Methodology (jhaddix/tbhm)
