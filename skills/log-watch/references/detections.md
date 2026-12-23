# Log Watch — Detection Queries by Source

Starter queries for the detections in `SKILL.md`. Every query reads `[checkpoint − overlap, now]`. Run each one by hand first, look at real output, and adjust field names to what the source actually emits. Items marked **(verify)** use flags or fields that vary by plan or version; check `--help` or the provider's schema before relying on them.

All credentials here are read-only. If a query needs more than read, the query is wrong.

## Discovery first

Before writing any detection, find out what each source records. Ten minutes here saves a week of tuning.

```sql
-- Postgres / Supabase: what auth-ish tables exist?
SELECT table_schema, table_name FROM information_schema.tables
WHERE table_name ~* '(auth|login|session|audit|event|api_key|token|member|role)'
ORDER BY 1, 2;

-- Supabase: which actions does the auth audit log actually record in this project?
SELECT payload->>'action' AS action, count(*)
FROM auth.audit_log_entries
WHERE created_at > now() - interval '7 days'
GROUP BY 1 ORDER BY 2 DESC;
```

Supabase's `auth.audit_log_entries` records auth events with a JSON `payload` (the `action` key names the event) — but whether **failed** password logins appear there depends on version and configuration; they are reliably in the Auth logs (Logs Explorer / log drain). If the table doesn't have them, read the Auth logs or add an app-level `login_failed` record.

```bash
vercel logs --help                      # current flags; they change between CLI versions
vercel logs requests --since 15m --limit 5 --json # one JSON line per record, fields under .data
heroku logs -a APP -n 20 --dyno router   # confirm router line format
```

## Reference app tables

Most detections are easier if the app has one append-only table. If it doesn't, recommend it (that's a logging gap, not a finding):

```sql
CREATE TABLE security_events (
  id          bigserial PRIMARY KEY,
  created_at  timestamptz NOT NULL DEFAULT now(),
  event_type  text NOT NULL,   -- login_succeeded, login_failed, role_changed, api_key_created, export_requested, webhook_sig_failed
  actor_id    text,            -- user/account id (not email)
  target_id   text,            -- affected user / org / key id
  ip          inet,
  user_agent  text,
  detail      jsonb
);
CREATE INDEX ON security_events (event_type, created_at);
-- Watcher role: SELECT only.
CREATE ROLE log_watch LOGIN PASSWORD '…';
GRANT USAGE ON SCHEMA public TO log_watch;
GRANT SELECT ON security_events TO log_watch;
```

The queries below assume `security_events`; translate to the team's real tables.

## D1 — Credential stuffing / brute force

```sql
-- Per IP: many failures or many distinct accounts
SELECT ip, count(*) AS failures, count(DISTINCT target_id) AS accounts,
       min(created_at) AS first_seen, max(created_at) AS last_seen
FROM security_events
WHERE event_type = 'login_failed'
  AND created_at > now() - interval '10 minutes'
GROUP BY ip
HAVING count(*) >= 20 OR count(DISTINCT target_id) >= 10;

-- Per account: targeted guessing
SELECT target_id, count(*) AS failures, count(DISTINCT ip) AS ips
FROM security_events
WHERE event_type = 'login_failed'
  AND created_at > now() - interval '10 minutes'
GROUP BY target_id
HAVING count(*) >= 10;

-- Escalation: a success from an IP that just crossed the failure threshold
SELECT s.target_id, s.ip, s.created_at
FROM security_events s
WHERE s.event_type = 'login_succeeded'
  AND s.created_at > now() - interval '10 minutes'
  AND s.ip IN (
    SELECT ip FROM security_events
    WHERE event_type = 'login_failed' AND created_at > now() - interval '30 minutes'
    GROUP BY ip HAVING count(*) >= 20);
```

Dedupe key: `D1:ip:<ip>` and `D1:acct:<target_id>`. Distributed attacks spread across thousands of IPs — add a global rate check (total failures in 10 min > 5× the trailing 7-day same-hour mean).

## D2 — New admin / owner grant

```sql
SELECT created_at, actor_id, target_id, detail->>'old_role' AS old_role, detail->>'new_role' AS new_role, ip
FROM security_events
WHERE event_type = 'role_changed'
  AND detail->>'new_role' IN ('owner', 'admin', 'superuser')
  AND created_at > :checkpoint;
```

If roles live in a `memberships` table with no history, there's nothing to diff. Recommend an audit trigger that writes to `security_events` on `UPDATE OF role`.

GitHub (Enterprise Cloud orgs):

```bash
gh api -X GET "/orgs/$ORG/audit-log" \
  -f phrase="action:org.update_member created:>=$SINCE_DATE" -f per_page=100
gh api -X GET "/orgs/$ORG/audit-log" \
  -f phrase="action:org.add_member created:>=$SINCE_DATE" -f per_page=100
```

`-X GET` matters: without it, `gh api -f` sends a POST. `created:` takes a date (`YYYY-MM-DD`); filter to the exact checkpoint client-side on `@timestamp`. Other useful actions: `repo.add_member`, `team.add_member`, `hook.create`, `org.add_outside_collaborator` **(verify names against the audit-log docs for your plan)**.

## D3 — API key / token created or rotated

```sql
SELECT created_at, actor_id, target_id AS key_id, detail->>'scopes' AS scopes, ip
FROM security_events
WHERE event_type IN ('api_key_created', 'api_key_rotated')
  AND created_at > :checkpoint;
```

AWS access keys: `CreateAccessKey` via CloudTrail (D9 query with `EventName`). GitHub org audit log: `phrase=action:personal_access_token` (fine-grained token access requests and grants to the org) and `phrase=action:public_key.create` (an SSH key added to an account, or a deploy key added to a repo). Token creation itself (`personal_access_token.create`) is in each user's security log, not the org log.

## D4 — 401/403/404 spikes on sensitive paths

Path pattern (portable ERE):

```
^/(\.env(\..*)?|\.git(/.*)?|wp-admin(/.*)?|wp-login\.php|admin(/.*)?|api/internal(/.*)?|.*\.(bak|sql|zip|tar\.gz))$
```

Vercel, from a log drain in NDJSON. The drain's `proxy.path` is the request path with the query string, next to `proxy.statusCode` and `proxy.clientIp`; the top-level `path` is the function or dynamic route, without it ([Vercel Log Drains reference](https://vercel.com/docs/drains/reference/logs), read 2026-11-29):

```bash
jq -c 'select((.proxy.path // "") | test("^/(\\.env|\\.git|wp-admin|wp-login|admin|api/internal)"))
       | {ts: .timestamp, status: .proxy.statusCode, path: .proxy.path, ip: .proxy.clientIp}' drain.ndjson
```

For a quick look without a drain, `vercel logs requests --environment production --since 10m --limit 2000 --json` lists CDN request records; each line is `{"type":"request","data":{...}}`, so read `.data.requestPath` and `.data.httpStatus`. These records carry no client IP, and the CLI docs don't say whether `requestPath` keeps the query string, so look at one line before you rely on it.

Heroku router lines (`path="…" status=404 fwd="1.2.3.4"`):

```bash
heroku logs -a APP -n 1500 --dyno router \
| grep -E 'path="/(\.env|\.git|wp-admin|wp-login\.php|admin|api/internal)' \
| grep -E 'status=(401|403|404|200)'
```

For scheduled runs, read from the drain destination instead; `heroku logs` is a small rolling buffer.

Cloudflare GraphQL Analytics **(verify dataset and field names for your plan)**:

```graphql
query ($zone: String!, $since: Time!) {
  viewer {
    zones(filter: { zoneTag: $zone }) {
      httpRequestsAdaptiveGroups(
        limit: 100
        filter: { datetime_geq: $since, edgeResponseStatus_in: [200, 401, 403, 404], clientRequestPath_like: "%/.env%" }
        orderBy: [count_DESC]
      ) {
        count
        dimensions { clientIP clientRequestPath edgeResponseStatus }
      }
    }
  }
}
```

Severity: probes returning 4xx are background noise on the internet — low, digest only, unless one IP is persistent. **Any 2xx on `/.env` or `/.git/config` is critical**: something sensitive is being served.

### D4b — Probe-path tripwire (breadth per source)

The same paths, read a different way. No real user and no part of the app ever requests them, so each hit is a free tripwire, and a 404 counts as much as a 200: the request itself says someone is scanning. AI pentest agents walk many of these in a short burst: the FBI's FLASH on ARTEX (FLASH-20261113-001, 2026-11-13) lists web-directory fuzzing across 500+ requests and "compressed bursts of activity". What separates them from the old background scanners is breadth and pace from one source, not any one path.

Count **distinct** probe paths per source per window, all statuses:

```bash
# Vercel log drain (NDJSON). proxy.path carries the query string, so strip it before matching;
# `vercel logs requests` has no client IP, so it can't do a per-source count
jq -r '((.proxy.path // "") | sub("\\?.*$"; "")) as $p
       | select($p | test("^/(\\.env|\\.git|wp-admin|wp-login|admin|api/internal)|\\.(bak|sql|zip|tar\\.gz)$"))
       | [.proxy.clientIp, $p] | @tsv' drain.ndjson \
| sort -u | cut -f1 | sort | uniq -c | sort -rn | awk '$1 >= 8'

# Generic combined access log ($1 = client IP, $7 = path)
awk '$7 ~ /^\/(\.env|\.git|wp-admin|wp-login\.php|admin|api\/internal)|\.(bak|sql|zip|tar\.gz)$/ {print $1, $7}' access.log \
| sort -u | cut -d' ' -f1 | sort | uniq -c | sort -rn | awk '$1 >= 8'
```

Run it by hand over a normal day first: count how many sources cross the line, and set the threshold above that. Starter: ≥8 distinct probe paths from one source in 10 minutes → medium, one page per source. Add the app's own never-served names to the pattern (an old admin path, a retired API version); those are the highest-signal tripwires because no generic scanner list has them. Dedupe key: `D4b:ip:<ip>`.

The high-volume end: Microsoft's [starting hunt for ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) (2026-11-25) is one client IP requesting **100 or more distinct paths with 50 or more client errors (4xx) in one minute**. It counts distinct paths in general, not only the probe list, so it can catch fuzzing that avoids the obvious names. D4b catches the slower, smaller sweep. Keep D4b's threshold, and add this one if your logs carry client IP, path and status. Tune both on a normal day, since a crawler following stale links can cross it.

Honest limits:
- `/.env` and `/.git/config` hits are constant background noise from old scanners. A single hit is not an agent.
- This tells you someone looked. It blocks nothing, and a capable agent that skips the obvious paths won't trip it.
- Before tuning, rule out a real exposure: a 200 on any of these paths is D4 critical, and checking that the app doesn't serve `.env` or `.git` is `owasp-audit`.
- If you put a decoy file at a probe path, it serves only made-up values. Never real ones, never a "rotated" old key.
- Detection only. Don't serve content meant to steer an attacker's agent into acting against third parties, and don't hit back. The alert goes to a human.

## D5 — Webhook signature failures

The provider doesn't know your verification failed; only your app does. Make the handler log a structured line (`event=webhook_sig_failed provider=stripe ip=…`) or a `security_events` row, then:

```sql
SELECT detail->>'provider' AS provider, ip, count(*)
FROM security_events
WHERE event_type = 'webhook_sig_failed' AND created_at > now() - interval '10 minutes'
GROUP BY 1, 2 HAVING count(*) >= 5;
```

Sentry, if the handler raises on bad signatures **(verify search syntax in your Sentry version)**:

```bash
curl -s -H "Authorization: Bearer $SENTRY_READ_TOKEN" \
  "https://sentry.io/api/0/organizations/$ORG/issues/?project=$PROJECT_ID&statsPeriod=1h&query=is:unresolved%20signature"
```

A spike right after a deploy is usually a rotated secret, not an attack — check the deploy log before paging high.

## D6 — Unusual export / download volume

```sql
WITH recent AS (
  SELECT actor_id, count(*) AS n
  FROM security_events
  WHERE event_type = 'export_requested' AND created_at > now() - interval '1 hour'
  GROUP BY actor_id),
baseline AS (
  SELECT actor_id, percentile_cont(0.95) WITHIN GROUP (ORDER BY n) AS p95
  FROM (SELECT actor_id, date_trunc('hour', created_at) AS h, count(*) AS n
        FROM security_events
        WHERE event_type = 'export_requested' AND created_at > now() - interval '14 days'
        GROUP BY 1, 2) x
  GROUP BY actor_id)
SELECT r.actor_id, r.n, coalesce(b.p95, 0) AS p95
FROM recent r LEFT JOIN baseline b USING (actor_id)
WHERE r.n > greatest(5 * coalesce(b.p95, 0), 50);
```

Include signed-URL generation and bulk list endpoints with large `limit` if exports aren't a discrete action.

## D7 — Impossible travel

Needs IP geolocation (e.g. MaxMind GeoLite2 loaded locally — don't send customer IPs to a third-party geo API without saying so). Compute in code, not SQL, unless PostGIS is present:

```
for each account with ≥2 login_succeeded in the last 24 h, ordered by time:
  d = haversine(geo(prev.ip), geo(cur.ip)) in km
  t = (cur.ts − prev.ts) in hours
  if d > 500 and d / max(t, 0.01) > 900 and asn(cur.ip) not in known_vpn_or_cloud_asns:
      alert D7:acct:<id>
```

High false-positive rate (VPNs, mobile carriers, corporate egress). Keep at medium and route to digest until tuned.

## D8 — Stripe refund / dispute spikes

Restricted key with **Events: read** only.

```bash
curl -sG https://api.stripe.com/v1/events -u "$STRIPE_RESTRICTED_KEY:" \
  -d "types[]=charge.refunded" -d "types[]=charge.dispute.created" \
  -d "created[gte]=$CHECKPOINT_UNIX" -d limit=100
```

Paginate with `starting_after` while `has_more` is true. Compare hourly refund count to the trailing 7-day hourly mean; disputes are rarer, so use an absolute count. A refund spike can be a compromised admin account or support tool — check D2/D3 for the same window.

## D9 — CloudTrail IAM changes and root logins

Read-only policy: `cloudtrail:LookupEvents` on `*`. `lookup-events` takes one lookup attribute per call, covers 90 days of management events, and is rate-limited (~2 requests/s per account per region). IAM is a global service whose events, and most sign-in events, are recorded in `us-east-1`.

```bash
# IAM writes since checkpoint
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=iam.amazonaws.com \
  --start-time "$CHECKPOINT" --end-time "$NOW" --output json \
| jq -c '.Events[].CloudTrailEvent | fromjson | select(.readOnly == false)
         | {eventTime, eventName, principal: .userIdentity.arn, type: .userIdentity.type, ip: .sourceIPAddress, eventID}'

# Root console logins
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin \
  --start-time "$CHECKPOINT" --end-time "$NOW" --output json \
| jq -c '.Events[].CloudTrailEvent | fromjson | select(.userIdentity.type == "Root")
         | {eventTime, ip: .sourceIPAddress, result: .responseElements.ConsoleLogin, mfa: .additionalEventData.MFAUsed}'

# Logging tampering — any is critical
for ev in StopLogging DeleteTrail UpdateTrail PutEventSelectors; do
  aws cloudtrail lookup-events --region "$TRAIL_REGION" \
    --lookup-attributes AttributeKey=EventName,AttributeValue=$ev \
    --start-time "$CHECKPOINT" --end-time "$NOW" --output json
done
```

Exclude the deploy pipeline's role ARN from "IAM write outside pipeline", but never from root-login or logging-tamper rules. Use `eventID` as part of the evidence link. At higher volume, an EventBridge rule on these event names is cheaper and faster than polling — mention it, but that's moving toward `siem-detection` / `cloud-audit` territory.

## D11 — Cloud enumeration burst or secret read from a new source

Opt-in. Leave it off until the sample below returns the fields you will group on (`userIdentity.arn`, `sourceIPAddress`, `errorCode`, `eventSource`, and for SSM `requestParameters.withDecryption`). Read-only policy: `cloudtrail:LookupEvents` on `*`, same limits as D9 (management events, 90 days, ~2 requests/s, one region, one lookup attribute per call). IAM and many sign-in events are in `us-east-1`; secret reads are regional — query each region the account uses.

`GetSecretValue` is a Secrets Manager management event, so this call can see it. S3 `GetObject` / `ListObjects` are data events and will not come back. Say that gap in the plan. Do not treat an empty object-read lookup as a clean bill.

```bash
# Sample before you enable anything. Stop if the fields you need are missing.
aws cloudtrail lookup-events --region "$REGION" \
  --lookup-attributes AttributeKey=EventName,AttributeValue=GetSecretValue \
  --start-time "$CHECKPOINT" --end-time "$NOW" --max-results 5 --output json \
| jq -c '.Events[].CloudTrailEvent | fromjson
         | {eventTime, eventName, error: .errorCode,
            principal: .userIdentity.arn, ip: .sourceIPAddress, eventID}'
```

Repeat with `EventName` = `GetParameter` and `GetParameters`. A `GetSecretValue` success (`errorCode` null) is enough — that API has no decryption flag. For `GetParameter` / `GetParameters`, keep a success only when `requestParameters.withDecryption` is true, and only after a sample shows that field. Page when the source IP is not in the principal's baseline in watcher state. An ASN comparison is optional and comes from a lookup of that IP (MaxMind or the team's existing feed). CloudTrail does not include an ASN field. A principal with an empty baseline stays in shadow until one quiet week has filled it. The first observation of the app's normal secret read is not an alert.

`lookup-events` has no `errorCode` attribute, so an account-wide denial burst (one principal, ≥25 `AccessDenied` or `UnauthorizedOperation` across ≥3 `eventSource` values in 30 minutes) means paging through events you cannot filter. Do not do that on a 5-minute cron. Two practical shapes:

- You already know the access key or username (a web-shell lead, a key from `threat-hunting`). Look up `AccessKeyId` or `Username`, then count errors by `eventSource` in `jq`. The successes in that window are the finding. Do not close it because most calls were denied.
- You don't. Leave the burst half of D11 off and point the team at `threat-hunting` against a trail, or at `siem-detection`. Keep only the secret-read half here.

Starter threshold for the burst half, once a narrow lookup is possible: ≥25 errors, ≥3 services, 30 minutes. Tune it in shadow for 7–14 days. Severity: medium for errors only; high for a new-source secret read or any success inside the burst. Dedupe key: `D11:principal:<arn>` and `D11:key:<access-key-id-last-4>`.

## D10 — Outbound to collector domains

Only if egress/DNS logs exist (Route 53 Resolver query logs, Cloudflare Gateway, a forward proxy, VPC flow logs + DNS).

Domain pattern (portable ERE, match against the queried hostname or `Host`):

```
(^|\.)(webhook\.site|requestbin\.(com|net)|pipedream\.net|ngrok\.io|ngrok-free\.app|ngrok\.app|burpcollaborator\.net|oast\.(fun|live|site|online|pro|me)|interact\.sh)$
```

Plus URL-level matches where full URLs are logged: `discord(app)?\.com/api/webhooks/`, `api\.telegram\.org/bot`.

Any match from a server workload is high; from a developer laptop it's likely legitimate testing — scope the rule to production egress.

## D12 — Next.js exploit attempts: middleware-bypass header, image-optimizer SSRF

Two request shapes that automated Next.js sweeps send (React2STEAL, November 2026, ran them from GitHub Actions on hijacked accounts). One targets a patched bug and the other a permissive image config, so the real question each hit raises is "is this app on a fixed version, self-hosted, and is `images.remotePatterns` tight?" Versions and fixes: `owasp-audit` `references/frameworks/nextjs.md` sections 2 and 6.

**(a) Any inbound `x-middleware-subrequest` header.** Next.js sets it internally; a real browser or API client never sends it. Sweeps repeat the value several times in one header (OpenSourceMalware saw five). CVE-2025-29927 used it to skip middleware; fixed in 12.3.5, 13.5.9, 14.2.25 and 15.2.3.

**(b) `/_next/image?url=` pointing at a metadata or link-local address.** The image optimizer fetches the URL server-side, so a public request naming the AWS, ECS or GCP metadata address (the three in the pattern below, the same ones the `owasp-audit` SSRF matrix lists) is someone trying to use it as an SSRF proxy to cloud credentials. The address itself is normal inside a VPC; the flag is an outside request asking your site to fetch it.

Path pattern for (b), against the raw request line or path plus query (portable ERE; the `url` value is usually percent-encoded, but the dots usually aren't):

```
^/_next/image\?(.*&)?url=[^&]*(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)
```

Decimal, hex and other obfuscated IP forms won't match; the `owasp-audit` A01 SSRF matrix lists them if you want to widen it.

Vercel, from a log drain in NDJSON. The drain's `proxy.path` is the request path with the query string; the top-level `path` is the function or dynamic route, without it ([Vercel Log Drains reference](https://vercel.com/docs/drains/reference/logs), read 2026-11-29):

```bash
jq -c 'select((.proxy.path // "") | test("^/_next/image\\?(.*&)?url=[^&]*(169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal)"))
       | {ts: .timestamp, status: .proxy.statusCode, path: .proxy.path, ip: .proxy.clientIp}' drain.ndjson
```

For a quick look without a drain, `vercel logs requests --environment production --since 1h --json --query 'requestPath:*_next/image*'` lists CDN request records; each line is `{"type":"request","data":{...}}`, so read `.data.requestPath` and `.data.httpStatus`. These records carry no client IP, and the CLI docs don't say whether `requestPath` keeps the query string, so look at one line before you rely on it.

Vercel request logs don't carry arbitrary request headers, so (a) isn't visible there; it also doesn't matter there (below).

Self-hosted behind nginx or another proxy, access log:

```bash
grep -E '"GET /_next/image\?([^" ]*&)?url=[^&" ]*(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)' /var/log/nginx/access.log
```

For (a), the default access log format drops headers. Add the header to the log format (nginx: `$http_x_middleware_subrequest`), or read it from the WAF or CDN (Cloudflare Logpush: add `x-middleware-subrequest` as a request-header [custom field](https://developers.cloudflare.com/logs/logpush/logpush-job/custom-fields/) on the zone, then put `RequestHeaders` in the HTTP requests job's fields; use `ClientRequestURI` for path plus query, since `ClientRequestPath` drops the query), then alert on any non-empty value.

Severity, by where the app runs:
- **Vercel-hosted:** per the Next.js advisory, not affected by CVE-2025-29927. A hit on (a) is "attempt seen, not exploited": low, digest.
- **Next.js 16** blocks image optimization of local IPs by default (`images.dangerouslyAllowLocalIP`). A (b) hit with that left off is also low, digest. Check the config before you downgrade.
- **Self-hosted on an affected version**, or (b) returning 200 with a non-image body: high. Hand to `incident-triage` and assume the process environment was read.

Edge hotfix while you patch: strip `x-middleware-subrequest` from inbound requests at the proxy or WAF, and enforce IMDSv2 so a metadata fetch without a token gets nothing. These are mitigations, not the fix; the fix is the upgrade.

Dedupe key: `D12:ip:<ip>`. One source sending both shapes in one window is a scanner working a list; group them in one page.

## Stage 1 input normalization

What the Stage 1 classifier actually sees per row — fields truncated, no free-form blobs:

```json
{"id": "evt_…", "src": "vercel", "ts": "2026-10-26T14:03:11Z", "status": 404,
 "method": "GET", "path": "/api/v1/../../.env", "ip_prefix": "203.0.113.0/24",
 "ua": "Mozilla/5.0 … (truncated to 200)", "msg": "(error message truncated to 300)"}
```
