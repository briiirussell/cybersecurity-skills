# PickBucket: S3-compatible storage — fleet sweep (December 2026)

Storage-server row for Step 4. On an affected server, whoever holds a presigned **PUT** URL can add one unsigned header,
`x-amz-copy-source`, and the server runs CopyObject instead of PutObject, as the key that signed the URL. The source object
lands in the upload slot, where the attacker may be able to download it. The signature covers only the headers named in
`X-Amz-SignedHeaders` (usually just `host`), and the server never rejects the extra one.

**AWS S3 is not affected:** it answers the same request with 403 `AccessDenied`.

Supabase checked 2026-12-21 against
[GHSA-3m3f-pjv4-x2fp](https://github.com/supabase/storage/security/advisories/GHSA-3m3f-pjv4-x2fp). The other rows are from
issue #391, checked there on 2026-12-15 against
[Act Security's table](https://act.security/resources/pickbucket-s3-vulnerability). That issue found no known exploitation
and no KEV entry for CVE-2026-97731 or CVE-2026-122267; KEV and EPSS were not checked on 2026-12-21.

## Fixed versions

| Implementation | Id | Fixed in |
|---|---|---|
| Supabase Storage (`@supabase/storage-api` <= 1.89.9) | GHSA-3m3f-pjv4-x2fp (high, 7.1) | **1.89.10**. Hosted is already fixed; self-hosted must upgrade |
| MinIO, open source (archived) | CVE-2026-97731 (7.1) | **No upstream fix**: move to a fixed fork |
| Chainguard's MinIO fork | CVE-2026-122267 / GHSA-48rv-pgqh-mhjg (8.8) | RELEASE.2026-09-22T19-25-18Z |
| pgsty Silo | SN-2026-011 | RELEASE.2026-09-16 |
| otterio | PR #13 | RELEASE.2026-10-04T09-24-10Z |
| Storj | commit 103c23b | storj/edge v1.118.0 |
| OpenStack Swift (signed upload URLs, `X-Copy-From`) | CVE-2026-97149 / OSSA-2026-041 | 2.38.2 |
| Ceph (Swift signed upload URLs, `X-Copy-From`) | PR #73114 | commit 3cae84f on main |
| rclone `serve s3` | GHSA-w3h7-jxxq-vfrp | v1.75.2 |
| RustFS | GHSA-xm99-m3gq-83g8 | 1.0.1 |
| S3Proxy | GHSA-966x-qw22-5rv3 | 4.1.1 |
| lakeFS | GHSA-96f7-c79c-crg8 | v1.88.0 |
| Incus | CVE-2026-115374 / GHSA-mmj7-8rgf-mx2h | v7.5.1 |
| s3s (Rust library) | GHSA-94jf-pgr5-43m6 | 0.16.1 |
| Pydio Cells | no advisory | v5.0.3 |
| Appwrite | PR #14799 | 2.6.2 |
| NooBaa (Red Hat ODF) | CVE-2026-94368 | **No fix yet** (PR #10079 open on 2026-12-15) |
| JuiceFS S3 gateway, CubeFS, libreFS, Samsung dss-minio | none | **No fix yet**: scope the signing key |

An S3-compatible product that isn't listed is `unknown`, not safe; for hosted object storage outside AWS, ask the provider.
Re-read the "no fix yet" rows before the sweep closes.

## Per app

1. **Find the server.** It is rarely in a lockfile: look in compose files, Helm charts, Dockerfiles and the S3 endpoint the
   app is configured with.
   ```bash
   rg -n --hidden -g '!node_modules' -g '!.git' -i \
     -e 'image:.*(minio|storage-api|rustfs|s3proxy|juicefs|lakefs|noobaa|ceph)' -e 'rclone serve s3' .
   ```
2. **Read the running version**, not the tag in the repo. `latest` says nothing. Self-hosted Supabase Storage reports its own
   at `/version`.
3. **Find the signer.** Which key signs upload URLs, and what else can it read? The greps are in `owasp-audit`'s
   `references/checklist-details.md` (A01 "Presigned upload URLs that can copy"); key scope is `cloud-audit` Storage.

| Goes first | Lower priority |
|---|---|
| Upload URLs go to untrusted users, and the signer is a root or service-wide key | The app issues no presigned uploads, or the signer can read nothing beyond that user's prefix: still upgrade, normal cadence |

## While the fix waits

Scope the signing key to one user's prefix, with no read access beyond it. In Act Security's test on a still-vulnerable
MinIO, that made the copy return 403 (their result, not reproduced here). A key scoped to a shared `uploads/` prefix still
exposes every other user's uploads. The row is `Mitigated (platform/config)`, not `Fixed`.

## Closing the row

- The running server reports a fixed version, on every node and in every environment.
- "No upstream fix" closes as `Fixed` only once the data is served by a fixed fork or another verified unaffected or
  patched backend.
- Keep the narrower signing key after the upgrade.
- If the server was exposed, look in its logs for copy operations arriving on presigned PUT URLs. Suspected use goes to
  `incident-triage`, and any credentials stored in readable objects get rotated.
