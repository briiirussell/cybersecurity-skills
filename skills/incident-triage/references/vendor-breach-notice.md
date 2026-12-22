# A vendor you use was breached

Companion to `incident-triage` Step 1, for when a SaaS or platform you use says an attacker reached **its** systems. Your own code and machines may be fine. The work is every secret you handed that vendor: find it, rotate it at the issuer, and check the issuer's logs.

Read-only inventory first. Revoking a token, rotating a key, or disconnecting an integration changes production: name it and get the incident lead's go-ahead, the same rule as Step 2. Never use a found credential to probe the vendor or anyone else.

The October and early November notices below were checked on 2026-11-03 against each vendor's own page, except where a row says otherwise. No CVE is assigned to any of them. How any of these attackers got in, whether the "AI agents" claims are accurate, how many customers are affected, and whether a stolen key was used beyond what customers reported to Northflank are **not known and not claimed**.

GitBook, Northflank, and Warp each describe an AI-agent or "agent swarm" attack, but only as that vendor's own early assessment. Northflank also ties the AI-key misuse to Wiz's "Black October" report. Treat the "AI agents" attribution as vendor-reported, not confirmed.

## Vendor notices

| Vendor | What happened (as the vendor described it) | What customers were told |
|---|---|---|
| **GitBook** ([status page](https://www.gitbook.com/status/security-incident-2026-11-03), incident 2026-11-02, disclosed 2026-11-03) | At 19:00 CET on Nov 2 an attacker "using AI agents" got some of GitBook's infrastructure credentials. GitBook says the attacker may have accessed integration tokens, Git Sync secrets, API tokens, and visitor questions to GitBook Assistant. No evidence content was modified. | Rotate GitBook API tokens (all personal tokens were revoked), rotate third-party secrets used to connect other tools, rotate secrets in published integrations, and re-authenticate the GitBook MCP server. The 13:15 CET update said "Action required: None at this time". The 16:21 CET update reversed that. |
| **Northflank** ([status page](https://status.northflank.com), from 2026-10-30) | Wiz threat alert Oct 30 11:43 UTC. By 13:58 UTC: "Assume all environment variables have been decrypted." Customers later reported unauthorised use of AI provider keys. On Nov 2 Northflank said evidence suggests the attack focused on secrets in its control plane and that running workloads were unaffected. | Rotate all secrets now, even with no suspicious activity: integration and project secrets, starting with AI provider keys, cloud credentials, payment keys, private keys, and database credentials. Review provider logs. Sign in again and reconnect integrations. |
| **Bubble** ([status incident](https://status.bubble.io/incidents/01M5WJ5HV7RWPN15GFDHZMCSSS), 2026-10-26) | Unauthorized access. The attacker reached plugin metadata, including private keys stored in plugins, and downloaded data from apps whose editor was set to publicly viewable. Later probing of individual apps for common misconfigurations. Read from the incident page and the Bubble forum Q&A, not fetched in full on 2026-11-03. | Check third-party account activity, rotate possibly exposed credentials, run the security dashboard, mark credentials "Private", and set apps to "Private app". Official messages come only from Bubble's own domain and status page. Bubble does not ask for passwords by email. |
| **Allium** ([status page](https://status.allium.so/), detected 2026-10-25) | Unauthorized access. The app was offline for days. Read from a status-page excerpt on 2026-11-03: API keys revoked Oct 28. | Existing API keys were revoked and must be recreated. Set a new password and turn on MFA. |
| **Warp** (CEO statement, via [BleepingComputer](https://www.bleepingcomputer.com/news/security/warp-discloses-breach-exposing-ai-agent-logs-user-telemetry-data/), incident 2026-10-23, disclosed 2026-10-26) | An unnamed vendor in Warp's infrastructure was exploited. Attackers reached "a limited amount of agent trace and telemetry data", upper bound roughly 1% of users. Warp has not said whether code, prompts, or credentials were in that data. The vendor, the vulnerability, and the exposed fields are not disclosed. | Follow Warp's notice. Third-party write-ups suggest rotating anything pasted or printed in an agent session. That advice is from the write-ups, not from Warp. |
| **Railway** ([final RCA](https://blog.railway.com/p/incident-report-october-security-incident), published 2026-11-10; incident Oct 20–21; [preliminary guidance](https://blog.railway.com/p/preliminary-report-october-security-incident) Oct 22) | Multi-tenant build-sandbox escape (Oct 20 07:28 UTC) led to an over-trusted build credential being accepted by Temporal. That exposed 353 build histories (secrets, a GitHub App token) and a Railway monorepo cache. Re-entry used misconfigured OIDC, then SSH/VPC access and a decrypt credential on an orchestration box. Queries prioritized AI provider keys by variable-name regex (names like `OPENAI_API_KEY`) and also matched cloud, database, and payment names. Railway's forensics, read 2026-11-10, not re-verified here. No CVE. "Abliterated models" and ARTEX-like harness language is Railway citing Wiz, not independently verified. | Follow Railway's notice. Rotate at the issuing provider, not only in the Railway UI. Inventory more than the dashboard env vars (below). Treat "at most 1.85%" (~100k workspaces) as Railway's ceiling on workspaces that *could* have had variables decrypted, not a confirmed victim count. 1,852 BYOK / GitHub OAuth tokens were reset. About $740k unauthorized key spend was reported. |
| **Fireworks** ([Oct 10 bulletin](https://fireworks.ai/security/bulletins/october-2026-security-incident), incident identified Oct 6; [Nov 9 update](https://fireworks.ai/security/bulletins/october-2026-security-incident-update)) | Oct 6: unauthorized use of internal credentials, and access to environment variables used in evaluation jobs in a limited number of customer accounts. The Oct 10 bulletin reported no detected unauthorized access to customer models, datasets, training data, personal information, or inference traffic, and described the platform as zero-data-retention by default. The Nov 9 update reported later-discovered impact to account and billing information and, for a limited set of accounts, secrets, datasets, and incomplete model weights. A third-party cloud provider that hosted Fireworks R&D machines had an incident on Oct 23; on Oct 24 the actor reached Fireworks development machines. Fireworks says it has not detected impact to Inference, Training SDK, and Nexus, which it states are zero-data-retention by default. Investigation ongoing. Read 2026-11-11. No CVE. | Direct notice to identified affected customers, with account-specific actions. If you have not received a notice, Fireworks says it has not identified your account as affected based on the investigation to date. |
| **Notion** ([advisory, updated Nov 10](https://www.notion.com/security/advisories/security-incident-involving-a-third-party-ai-vendor); [help center](https://www.notion.com/help/security-incident-involving-a-third-party-ai-vendor)) | Notion was not the breached party. Nov 2: Fireworks notified Notion of accessed data that Notion first assessed as synthetic testing data only. By the morning of Nov 3 Notion disconnected, deleted data at Fireworks, and stopped communication. Nov 6: Fireworks said malicious actors may have accessed potential customer data. Nov 8: Fireworks confirmed the dataset, which included Notion AI chat transcripts used for the Insights feature. Notion reports less than 1% of workspaces may be affected. Notion used Fireworks for Insights classification and as a general inference provider for open-weight models. Insights is disabled, and Notion is no longer serving open-weight models through Fireworks. Read 2026-11-11. No CVE. | Notion contacted impacted customers on Nov 9. If you have not heard from Notion, it says it has not identified your workspace as affected and no action is needed right now; the investigation is ongoing. Affected workspace owners review the export on desktop: workspace sidebar, then ?, then Security incident review. Treat the data as exposed and rotate passwords, API keys, or other credentials pasted into Notion AI during the incident window. AI Meeting Notes were not affected unless used as input in a Notion AI chat. |
| **Cursor** ([incident report](https://cursor.com/blog/security-incident-update), published 2026-11-13; incident first disclosed 2026-10-29; last attacker activity 2026-11-01, blocked) | An access key Cursor issued to Fireworks, its AI subprocessor, was exposed by Fireworks. The attacker used it to copy a read-only bucket Cursor used to share data with Fireworks. The bucket held limited coding-agent traces, mostly from 2025, from sessions not in Privacy Mode that Cursor was permitted to use for training. Some traces held unredacted credentials. Those led into select SaaS tools: archived non-production repos, limited support data and email, usage metrics and contact details, summaries of some agent conversations, and some credentials users had sent to Cursor support. A stolen credential from that data let the attacker write malicious copies of the Claude Code extension to the cache serving Cursor's marketplace; Open VSX, the source, never had the malware. At most 5,000 users who requested those cached versions on Oct 29 may have received the build, live about 11 hours. Under 0.05% of users had traces exposed; under 0.01% of customers had API credentials exposed. Cursor does not say which Fireworks incident exposed the key. Cursor's forensics, read 2026-11-18, not re-verified here. No CVE. | If you installed 2.1.312 or 2.1.313, follow the [Oct 30 notice](https://cursor.com/blog/claude-code-extension-security-notice): uninstalling may not be enough, because the payload drops persistence scripts. Where credentials were exposed, Cursor emailed team admins a list of keys to rotate and asked the issuing services to revoke them. Rotate each listed key at the issuer. For agent traces, Cursor says no notification means your data was not in them. |
| **HashiCorp HCP Terraform (Terraform Cloud)** ([status page](https://status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W), [HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-9-2026/78844), updates of 2026-12-09 16:13 UTC, 2026-12-15, and 2026-12-17) | **Dec 9, 16:13 UTC (initial containment):** unauthorized access inside HCP Terraform, detected Dec 5. HashiCorp suspended the service to contain it, and the status page listed a full outage. **Dec 15:** service restored. **Dec 17:** HashiCorp reported no evidence of customer data access through platform compromise, and noted potential misuse of customer API tokens. Stated on Dec 9 as not affected by this access: self-managed Vault, Terraform, Packer, Boundary, Consul, Nomad, and Terraform Enterprise. Release integrity: HashiCorp verified its releases on releases.hashicorp.com and its own providers on the Registry. Do not extend that to partner or community providers, or to modules. The Signore signing key investigation (Dec 8 update) found no evidence the key was exfiltrated and no unauthorized successful release-signing activity Dec 4–8. No CVE. | HashiCorp said it would notify customers if impact was found. It extended Standard and Premium audit log retention back to Nov 26 (through Dec 28): export those records now. Review HCP Terraform API-token activity, then work through [Hosted IaC platform breached](#hosted-iac-platform-breached). |

## Playbook

1. **Inventory what you gave the vendor.** Use the [vendor-held secrets inventory](../../secrets-audit/SKILL.md#vendor-held-secrets) in `secrets-audit`: env vars and secrets stored there, Git Sync and VCS tokens, integration and OAuth tokens, API keys, cloud IAM roles or service accounts the vendor can use, MCP servers or agents connected to it, and anything pasted into its chat or agent features. Names and owners only. Do not print secret values into the session.

2. **Rotate the highest-value keys first.** AI provider keys, cloud credentials, payment keys, private keys, database credentials. Revoke at the **issuing provider**, not only in the vendor's UI. Rotate new-then-revoke-old, as in `secrets-audit` step 5: create the new key, deploy it, then revoke the old one. Revoke-first breaks production.

3. **Check the issuing providers' logs, not the vendor's.** Look for unexpected usage or spend on AI and cloud keys from the breach window onward. Northflank customers reported AI-key abuse that showed up at the AI provider, not in Northflank's UI.

4. **Don't wait for the vendor to say "action required."** GitBook's first notice said none, and its second said rotate. Rotate on the first notice of unauthorized access to credentials, and note the time.

5. **Treat "revoked for you" as partial.** GitBook revoked personal API tokens, and customers still had to rotate third-party secrets in integrations. Northflank revoked some sessions and IAM roles, and customers still had to reconnect. Record what the vendor revoked and what is still yours.

6. **Phishing watch.** A breach notice is a pretext. Bubble warned that official messages come only from its own domain and status page, and that it never asks for passwords by email. Verify any "rotate now" email against the vendor's status page that you already know. Open that page yourself. Do not use a link from the email.

7. **Log the clock.** Record when the vendor's breach began (as the vendor stated it), when you were told, when you declared, and when each secret was rotated. This feeds Step 6 notification clocks. Unknown stays unknown.

| Event | Time (UTC) | Source |
|---|---|---|
| Vendor says the breach began | | vendor status page |
| We were told | | the notice you actually received |
| Declared (Step 1) | | incident lead |
| Each secret rotated | | issuer audit log |

## Railway, October 2026

The row above is the first full root-cause writeup in this set. Steps 1–7 still apply. Add these, from what the RCA actually says.

1. **Provider notification may precede the customer notice.** Railway notified GitHub, GitLab, Anthropic, OpenAI, OpenRouter, SpaceXSI, Google, and Stripe first. A key may already be revoked or flagged when you first hear. Record what the issuer already did, then rotate whatever is still yours.

2. **Inventory more than dashboard env vars.** Include CI and build or task histories, cached snapshots, GitHub App / OAuth / BYOK tokens, and agent keys. The same classes belong on the `secrets-audit` vendor-held inventory, not only the variables visible in the project UI.

3. **Rotate at the issuer.** Same rule as step 2. Railway reported about $740k of unauthorized key spend. A hard spend cap on the leaked key limits that bill. Caps, scope, and short-lived credentials are the controls. Renaming is not.

4. **Do not treat env-var renaming as a primary control.** The queries matched conventional names (`OPENAI_API_KEY` and similar). Renaming is evasion at best.

5. **Keep upper bounds honest.** "At most 1.85%" is a ceiling, not a count of affected workspaces. Unknown stays unknown.

Do not copy Railway's indicators into a hunt as if they were independently verified, and do not claim any attacker tooling worked. A Railway project inventory stays in `cloud-audit` (`references/paas.md`). This section is the incident response, not a second PaaS checklist.

## AI subprocessors and zero-data-retention claims

Notion / Fireworks is a different shape from the rows above. The SaaS you pay was not itself breached. Its classification vendor was, and a zero-data-retention promise did not cover stored chat transcripts sent for an Insights job. Checked 2026-11-11 against Notion's advisory and help center (including the ZDR FAQ) and both Fireworks bulletins. No CVE.

Notion's word "unattributable" means the chats were not labeled with who wrote them or which workspace they came from, and the transcripts did not contain tool-call results. Notion says that for the vast majority of impacted workspaces the Insights transcripts were unattributable. That is not the same as the transcript text being non-identifying. Notion still tells affected customers to treat the content as exposed.

Notion's Enterprise zero-data-retention terms, in its own FAQ: they apply to the API requests Notion sends to third-party model vendors to generate responses to Notion AI requests. They are not intended to cover features that store requests and responses, including chat history and Insights. For Insights, Notion sent those stored chats to Fireworks for classification. Fireworks had given Notion a contractual zero-data-retention commitment. Notion later learned that data was retained from the Fireworks endpoints it used.

A screenshot attached to a 2026-11-11 post by @kepano shows an Enterprise customer who said they received a Fireworks notice and that the export contained both sides of conversations in detail. Treat that as the customer's report, not as Notion's wording.

Steps 1–7 still apply. Add these.

1. **Inventory AI subprocessors and secondary copies, not only the primary SaaS.** List features that re-send stored chats or agent transcripts for insights, classification, usage dashboards, training, or eval, and which third party receives them. Record that on the `secrets-audit` vendor-held inventory.

2. **Ask what a zero-data-retention claim actually covers.** In this case it covered the API requests that generate Notion AI responses, not features that store chats. A contractual commitment from Fireworks also did not prevent retention on the Insights endpoints. Fireworks separately says Inference, Training SDK, and Nexus were not detected as impacted and are zero-data-retention by default. Record the scope. "ZDR" is not a single yes or no.

3. **Do not treat "unattributable" or unlabeled transcripts as harmless.** Missing workspace or user labels is not the same as non-identifying content. If a notice and an export exist, review the transcript text and rotate anything sensitive pasted into that vendor's AI. Notion's `__analysis` column in the annotated export is an aid for that review, not a complete finding list.

4. **Do not treat the first "no customer data" bulletin as final.** This extends step 4. Fireworks' Oct 10 bulletin reported no detected dataset or prompt access. The Nov 9 update, and Notion's Nov 6–9 timeline, added stored datasets used for classification.

5. **If you have not received a notice, follow the vendor's current guidance and keep watching.** Both vendors say that no notice means they have not identified your account or workspace as affected, and that the investigation is ongoing. Do not claim that an unnotified customer was in the unattributable pool.

Not known, and not claimed: how the Fireworks actor got in, a complete list of every dataset, whether any specific unattributable transcript identified a company from its text, notification timing to any authority, or a CVE number.

## Cursor, October 2026: two hops from an AI subprocessor

Cursor's report shows a chain that starts at the same AI subprocessor as the Notion rows. A key Cursor issued to Fireworks was exposed there. The shared bucket held agent traces, and some traces held credentials. Those credentials reached Cursor's SaaS tools, its support data, and finally the cache that serves its extension marketplace. Checked 2026-11-18 against Cursor's incident report and Oct 30 notice, with BleepingComputer and The Hacker News coverage. No CVE.

Steps 1–7 and the AI subprocessor steps still apply. Add these.

1. **Treat agent sessions and traces as a secrets location.** A trace can hold anything the agent read or printed: a `cat .env`, shell output, a pasted token. When privacy or zero-retention mode is off, the tool vendor or its subprocessors may keep those traces, for training or otherwise. Add them to the `secrets-audit` vendor-held inventory, and rotate keys that were ever in a session sent with that mode off.

2. **Treat support tickets as a secrets location.** Credentials users had sent to Cursor support were in scope. List the keys anyone ever shared in a support thread or support email, with any vendor, and rotate them. Our recommendation, not Cursor's: never send a long-lived key to support. If a ticket needs one, send a scoped, short-lived key and revoke it when the ticket closes.

3. **Ask about your vendor's vendors.** Fireworks to Cursor to Cursor's users is two hops. When an AI subprocessor discloses a breach, ask each tool you use whether it uses that subprocessor and what it shared there: training data, traces, keys, buckets. "We don't use Fireworks directly" does not end the question.

4. **Rotate the keys the vendor lists, at the issuer.** Cursor gave team admins a list of specific keys and asked issuers to revoke them. Confirm each revocation at the issuer and check its logs from the incident window, as in step 3. A revocation request is not proof the key is dead.

5. **Read "not notified" for exactly what it covers.** Cursor says that if you were not notified, your data was not in the agent traces. That does not speak to support data, the SaaS tools, or the extension window. Check each part separately.

6. **A clean upstream registry does not clear a cache or mirror.** Open VSX was never affected; the cache serving Cursor's marketplace was. For the extension side, use `agent-supply-chain-audit` (IDE extensions, `references/ide-extensions.md`) and the `dev-tool-compromise.md` playbook.

Not known, and not claimed: which Fireworks incident exposed the key, which SaaS tools were reached, or whether the "Black October" campaign Wiz describes includes Cursor. BleepingComputer reports that framing from Wiz and does not place Cursor in it.

## A script vendor you load was breached (Optimizely, November 2026)

Different from the rows above. The vendor didn't hold your secrets; it served code to your visitors from your pages.
On 2026-11-16 attacker code was added to the Project JavaScript of Optimizely Web Experimentation customer projects
and served from Optimizely's CDN for most of a day (OPTIMJACK). Checked 2026-11-18 against
[Optimizely's status page](https://status.optimizely.com/incidents/ftw0fh9wx43z), which says a flaw in the account
signup flow was exploited, the code was removed, and Web Experimentation customers were contacted directly, and
against [Report URI's write-up](https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/)
and its checklist. No CVE. Incident detail and the CSP results: `breach-patterns` `references/third-party-scripts.md`.

Steps 1, 6 and 7 still apply. Add these.

1. **Assume you served malware to your visitors for the window.** Record the window from the vendor's notice and the
   researchers' timeline, not from a clean fetch today. The files were cleaned the same evening.
2. **Read your own copy of the vendor code.** Every Project JavaScript field and experiment custom code (or custom HTML
   tag in a tag manager). Look for the published domain, `atob(` calls and unfamiliar scripts. One variant hid the
   domain in base64. Snippets served from your own domain count too.
3. **Audit who and what can write to the vendor account, and rotate those credentials.** Users, API tokens,
   integrations. See `breach-patterns` TP7.
4. **Rotate secrets in non-`HttpOnly` cookies.** Page scripts could read them. Session tokens stored there are exposed.
5. **Treat card data typed into your own forms that day as exposed.** Cards entered in a hosted payment iframe were
   out of the skimmer's reach, as Report URI reported. If card data may be exposed, PCI breach response applies (`pci-audit`
   Boundaries).
6. **Decide on customer notice.** Report URI's checklist says to consider telling customers they were served malicious
   code. Counsel decides whether a clock started. Draft with `security-comms`.

Report URI also lists a restricted `connect-src`, no `'unsafe-eval'` where possible, and CSP reporting. That is
hardening for afterwards (`breach-patterns` TP5), not containment.

## Hosted IaC platform breached

For HCP Terraform (Terraform Cloud), Spacelift, Scalr, env0, and similar. These platforms run your infrastructure code
for you, so a workspace often holds long-lived cloud credentials, and its state file can hold secrets in plain text.
The worked example is HCP Terraform, suspended on 2026-12-09 and restored on 2026-12-15 (row above). A suspension also
takes away the UI and API you would normally use to look things up and to deploy a rotated key. The steps cover both
what you can do while the platform is down and what to check once it is back.

Steps 1–7 still apply. Add these.

1. **Inventory every credential and trust relationship in the org.** Read-only first. If the platform is suspended,
   work from your own side: cloud IAM, VCS settings, the Terraform code that defines the workspaces, and any state
   backups you hold. Record names, owners, and how fast each can be rotated. Do not print values.

   | What | Where to find it with the platform down |
   |---|---|
   | Variable sets and workspace variables | the code or runbook that set them; cloud IAM users and service account keys made for the platform |
   | Dynamic-credential (OIDC) trust policies | cloud IAM: identity providers for the platform's issuer (`app.terraform.io` for HCP Terraform), and every role that trusts them |
   | Agent tokens | the hosts or clusters running self-hosted agents, plus the cloud role each host has |
   | VCS connections | the GitHub or GitLab org's installed apps, OAuth grants, and webhooks |
   | Secrets in state files | resources in your code that store them: database passwords, API keys, TLS private keys |

2. **Export the platform's audit logs, then review them with your cloud and VCS logs.** A detection date is not
   necessarily the earliest compromise date. For HashiCorp, Dec 5 is when the access was detected. HashiCorp extended
   Standard and Premium audit log retention back to Nov 26 (through Dec 28), so export those records immediately and
   start every review at Nov 26, not Dec 5. Use the HCP Terraform audit log, AWS CloudTrail, GCP Audit Logs, Azure
   Activity Log, and the GitHub or GitLab audit log. Look for:
   - HCP Terraform API-token activity you cannot explain: user, team, or organization tokens used from unfamiliar
     addresses, at odd hours, or by an owner who has left. The Dec 17 update noted potential misuse of customer API
     tokens, so check this even though it reported no evidence of customer data access through platform compromise
   - the platform's identities used from unfamiliar addresses, regions, or services, or with no matching run
   - role assumptions through the platform's OIDC provider (`AssumeRoleWithWebIdentity` in CloudTrail) for a workspace
     or run you do not recognize
   - workspace runs nobody started, and repo reads or pushes by the platform's app

   Check each log's retention and export what you need before it expires. No hits is not proof that state was not read:
   reading a state file on the platform leaves nothing in your cloud logs.

3. **Prepare and execute rotation at the issuer.** Do not wait for the suspended platform to return. Name each change
   and get the incident lead's go-ahead.
   - **Static cloud keys and VCS tokens:** rotate at the cloud or VCS provider, broadest permissions first.
   - **Secrets found in state:** rotate at the database, API provider, or certificate authority that issued them.
     Moving a secret out of state does not undo an earlier read.
   - **Platform API tokens:** once the platform is reachable, list them. Revoke any that are unused, unrecognized, or
     show suspicious activity. Reissue the rest with an expiry and the narrowest scope that works.
   - **Agent tokens:** the IaC platform issues these, so you may not be able to revoke them while it is down. Stop the
     agents and narrow their hosts' cloud roles now. Revoke and reissue the tokens when the platform returns.
   - **OIDC trust policies:** there is no stored key to rotate. Disable or narrow the trust on your cloud side
     immediately if customer-data impact is confirmed, or if you cannot tolerate exposure while the vendor
     investigates. Runs that depend on that trust will fail until you restore it.

   Record every change made by hand. Your code and state will not know about it, and the first run after recovery may
   try to revert it. Review that plan before anyone applies it.

4. **Harden after recovery.** Prefer short-lived OIDC dynamic credentials over static cloud keys. Scope each trust
   policy to the specific org, project, and workspace, and to the run phase where supported. In HCP Terraform the `sub`
   claim carries all four:
   `organization:<org>:project:<project>:workspace:<workspace>:run_phase:<plan or apply>`.

   `sub` scoping limits which roles a workspace can assume. It cannot stop a compromised issuer from asserting claims
   that match your policy, so in that case every role that trusts the issuer is reachable. Always pair `sub` scoping
   with least-privilege permissions on the cloud IAM role itself: a read-only role for the plan phase, and an apply
   role limited to the resources that workspace manages. If the issuer is compromised, those permissions are what
   limit the damage.

As of the Dec 9 16:13 UTC update, HashiCorp had not said whether customer state or variable-set secrets were read. On
Dec 17 it reported no evidence of customer data access through platform compromise. That does not clear your own API
tokens: a misused token can read whatever it is scoped to. Until your token and audit log review is done, record your
exposure as unknown, neither "our state was stolen" nor "we were not affected". Follow HCSEC-2026-64 for changes.

Sources: [HashiCorp status page](https://status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W),
[HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-9-2026/78844),
[Aikido](https://www.aikido.dev/blog/hcp-terraform-unauthorized-access),
[Scalr](https://scalr.com/learning-center/hashicorp-ci-breach-what-terraform-users-should-do).

## Poisoned vendor content and admin-notice feeds

The vendor's notification or promo feed was poisoned, and a product you run rendered it inside your admin UI. The product's
own files can be untouched, so a clean checksum doesn't clear you. The worked examples are two WordPress cases reported by
Wordfence: [ExtendThemes](https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/) (2026-12-06, Kubio
AI Page Builder and 7 sibling plugins) and
[Popup Maker](https://www.wordfence.com/blog/2026/12/popup-maker-supply-chain-compromise/) (2026-12-13, Core 1.17.1 to
1.24.0). No CVE as of 2026-12-14.

Steps 1, 6 and 7 still apply. Add these.

1. **Investigate and remediate out of band.** Opening the privileged UI (wp-admin here) is what triggers the payload, so
   tell every admin to stay out of it. Work from the host panel or a CLI with plugins and themes disabled.

   **Inspect `wp-content/mu-plugins` before you run WP-CLI.** WP-CLI still loads must-use plugins, even with
   `--skip-plugins`, and the ExtendThemes payload planted one, so a `wp` command can execute the attacker's code. Read
   that directory as plain files from the host panel or over SFTP, and preserve copies of what you find. If anything there
   is unexplained, don't run WP-CLI against the live site: use a trusted bootstrap or an isolated copy. Once that is
   settled, list users and plugins:

   ```bash
   wp --skip-plugins --skip-themes user list --role=administrator --fields=ID,user_login,user_email,user_registered
   wp --skip-plugins --skip-themes plugin list --skip-update-check
   ```

   Compare the user list with the users and usermeta tables in the database. An admin that appears only in the database
   may be hidden by malicious code, but multisite role scope or a stale cache can cause the same mismatch. Compare the
   capabilities for each site (`wp_capabilities`, or `*_capabilities` with a custom prefix or multisite), and investigate
   any mismatch you can't explain.

   Then, with the incident lead's go-ahead, update from the CLI: Kubio to 2.9.5.1 or later, Popup Maker Core to 1.25.0 or
   later, and each ExtendThemes sibling plugin to the fixed release its vendor names.

2. **Purge every cached copy.** Cached copies outlive the fix. On Dec 14 Wordfence still saw the poisoned Popup Maker feed
   served as a Cloudflare cache hit with a 31-day max-age, and sites keep a local copy in the `pum_plugin_notices`
   transient or the object cache. With the same go-ahead, clear your CDN, the transient and the object cache before anyone
   reopens the admin UI. The vendor's CDN is out of your hands, so update the plugin before you clear local copies, or the
   old version can fetch the feed again.

3. **Check for rogue admins and fake plugins or extensions.** Updating the plugin does not remove what the script already
   created. Patterns in the table are marked *glob* (shell or file search) or *regex* (`rg`, SQL `REGEXP`); everything else
   is a literal string or a description.

   | Case | Indicators (Wordfence) |
   |---|---|
   | ExtendThemes | Fake plugin "WP Object Cache Extension" 1.1.3 (`wp-object-cache-ext`); a visible rogue admin plus a hidden, backdated admin; an XOR-encrypted mu-plugin; 404s for `/wp-admin/x` in access logs |
   | Popup Maker, network | `wpopupmakerr[.]com/c-assets/loader.js` (SHA-256 `b587b7d74b3d09e07f50fa413abdd6d16a73b3724bfac60cebc3cb80bc8f5589`); `wpopupmakerr[.]com/07ca0686dde1/wp-cron-health.php` |
   | Popup Maker, on the site | Markers `FZ_N10` and `pum-cache-repair-js`; `wp-content/plugins/wp-uploads-manager`; files matching *glob* `xjox-*.php`; cron hook `xjox_hb`; options matching *regex* `xjox_[0-9a-f]{6}_cfg`; file paths matching *regex* `wp-content/uploads/fz[0-9a-z]{6}\.php` |

   Don't trust an admin's registration date, since one was backdated. Compare the list with the people who should have
   access. Then weigh each match (the confidence split is this repo's, not Wordfence's):

   - **High confidence:** the fake plugin, the XOR-encrypted mu-plugin, a file with the loader's hash, or the `xjox` files,
     options or cron hook. Any one is enough to treat the site as compromised: go back to Step 2 in `SKILL.md`, and plan
     to replace admin passwords, sessions, salts and any keys the site held.
   - **Low confidence, needs corroboration:** a lone 404 for `/wp-admin/x` in access logs, which a scanner or a broken link
     can also cause. Look for a high-confidence artifact, an admin nobody can account for, or an admin session at the same
     time before you call it a compromise. Keep the logs and record it as unconfirmed until then.

   Corroborate any other match before you rule it in or out. No match is not proof of a clean site.

To find other feeds like this in your own stack, use `breach-patterns` Pattern 14 and `owasp-audit`
[checklist-details.md](../../owasp-audit/references/checklist-details.md#a05-runtime-remote-vendor-content).

## What not to do with these notices

- Do not state that AI agents carried out the intrusion. That is the vendor's early assessment.
- Do not treat a third-party write-up as the vendor's instruction. Warp's "rotate anything pasted into an agent session" advice is from write-ups, not from Warp.
- Do not copy a status page into a customer notice. Draft that with `security-comms` after counsel decides whether a clock has started.
