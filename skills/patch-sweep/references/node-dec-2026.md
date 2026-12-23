# Node.js December 2026 — runtime floors and exposure triage

Node runtime row for Step 4. Two announcements, details from issue #382 (checked there on 2026-12-09 and 2026-12-17):

- **2026-12-09:** [security releases](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases) for 17
  CVEs (4 high, 12 medium, 1 low), with llhttp, OpenSSL, undici and zstd bumps.
- **2026-12-17:** [CVE-2026-143945](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability),
  critical (CVSS 3.0 9.8 from the CNA), a use-after-free in V8's `JsonParser::ParseJsonValue()`. The fix is in 26.15.1,
  which was released as a regular release, not a security one.

KEV, per the issue: none of the 17 listed on 2026-12-09; CVE-2026-143945 not listed on 2026-12-17. Neither KEV nor EPSS
was checked on 2026-12-21, so look them up before filling the `kev` column.

| Line | Floor | CVE-2026-143945 |
|---|---|---|
| 22.x | **22.24.0** | not affected |
| 24.x | **24.24.0** | not affected |
| 26.x | **26.15.1** (26.15.0 has the Dec 9 fixes but is still vulnerable) | affected below 26.15.1 |
| 27 alpha | **27.0.0-alpha.0.4.0** (for CVE-2026-143945; the Dec 9 post doesn't cover 27) | affected below that |
| 18, 20 and other EOL majors | no fix: "needs a major-version upgrade" | — |

Not every Dec 9 CVE affects all three lines. Read the affected lines for a given CVE from the Node post.

## Find the Node that actually runs

```bash
node --version   # on the host or in the container: any v26.x below v26.15.1 is affected
rg -n --hidden -g '!node_modules' -g '!.git' '"node":\s*"[^"]*26|node-version:\s*["\x27]?v?26|FROM (\S+/)?node:26' .
rg --files --hidden -g '.nvmrc' -g '.node-version' -g '!node_modules' . | xargs -r grep -H .
```

The pins are only a lead. An open range (`>=22`), `node:latest`, `lts/*` or no pin at all can also resolve to 26, so read
the version from the running process.

- **Managed runtimes:** Vercel lists 26.x as the default for new projects and says it
  [rolls out minor and patch updates itself](https://vercel.com/docs/functions/runtimes/node-js/node-js-versions).
  Confirm the rollout from the platform, for the build runtime and the function runtime (they can differ). Until then the
  row is `unknown (platform rollout not confirmed)`, not fixed.
- **Containers:** rebuild on the new base tag and redeploy. An image built from an older `node:26` stays vulnerable.
- **undici:** the Dec 9 releases also bump the vendored copy, so re-run the check in
  [undici-nov-2026.md](undici-nov-2026.md). The Node versions named there are older than the floors above; use these floors.

## CVE-2026-143945: emergency for Node 26

Malformed, deeply nested JSON corrupts memory in `JSON.parse()`. The call throws a `SyntaxError` and the process keeps
running with corrupted memory, so `try/catch` does not help. Remote code execution was demonstrated to the project against
an official 26.15.0 binary.

**Patch first:** any internet-facing Node 26 service that parses attacker-supplied JSON: request bodies, `express.json()`
and other framework body parsers, webhooks, queue consumers. Other Node 26 processes follow in the same sweep.

| Raises priority | Lowers the odds of code execution (a crash is still possible) |
|---|---|
| The endpoint echoes the parsed JSON in its response | An HTTP reverse proxy in front of Node (nginx in the project's test) |
| Node is reached directly, with no reverse proxy | A custom or distro Node build (the exploit is binary-specific) |

This describes the one exploit the project received. Use it to order the rows, never to mark one `not affected` or
`Mitigated`: nginx in front does not close a row.

After upgrading, restart every Node process, including workers and other long-running services. The row closes when the
running process reports 26.15.1 or later, not when the pin changes.

## Dec 9 batch: which apps were exposed

The bump is normal cadence unless a pattern below is present, or Node terminates HTTP/2 itself and faces the internet.
The version alone doesn't say whether the app was exposed while it ran the old runtime. These patterns do.

| CVE | Exposed when the app... | Grep |
|---|---|---|
| CVE-2026-143942 (high) | does mTLS in app code with `requestCert: true`, a `ca` and `rejectUnauthorized: false`, then authenticates users from `socket.authorized` plus the peer cert. A client can renegotiate (TLS 1.2) to an untrusted cert and stay `authorized: true` | A |
| CVE-2026-143943 (high; incomplete fix for CVE-2026-106072) | passes a bracketed IPv6 host (`[::1]`, what `new URL().hostname` returns) to `https.request()` or `tls.connect()`. A DNS-name cert can authenticate the IPv6 endpoint | B |
| CVE-2026-143948 (high) | passes untrusted key or cert PEM to `crypto.createPublicKey()`, `crypto.verify()`, `Verify#verify()`, `publicEncrypt()`, `publicDecrypt()` or `encapsulate()`. `Proc-Type: 4,ENCRYPTED` plus `DEK-Info` headers make OpenSSL block on a pass-phrase read from stdin or the TTY; `try/catch` does not help. Look at JWT checks with caller-supplied keys, webhook checks with uploaded certs, SAML | C |
| CVE-2026-143941 (high) | serves files over HTTP/2 with `stream.respondWithFD()`. A client `RST_STREAM` during the read crashes the process, over TLS or cleartext, with default settings | D |
| CVE-2026-143937, CVE-2026-143938, CVE-2026-143940, CVE-2026-143947, CVE-2026-144277 (medium) | runs mTLS with SNI contexts, `ca: []`, an external TLS session cache or PSK tickets. Several resumption paths cross trust policies or skip hostname checks | E |
| CVE-2026-144283 (medium) | rejects a client with `socket.destroy()` in a `'secureConnection'` listener and assumes the request handler won't run | F |
| CVE-2026-143949 (medium) | relies on a `net.Server` `blockList` and transfers the server to a Worker | G |
| CVE-2026-143946 (medium), CVE-2026-123873 (low) | relies on the Node Permission Model (`--permission`, `--allow-fs-*`) as a sandbox, e.g. for agent or plugin code | H |

```bash
s() { rg -n --hidden -g '!node_modules' -g '!.git' -e "$1" .; }
s 'requestCert|rejectUnauthorized:\s*false|\.authorized\b|getPeerCertificate'                     # A
s 'new URL\(.*\)\.hostname|tls\.connect|checkServerIdentity'                                      # B
s 'createPublicKey|crypto\.verify|createVerify|publicEncrypt|publicDecrypt|encapsulate'           # C
s 'respondWithFD|respondWithFile|http2\.create(Secure)?Server'                                    # D
s 'SNICallback|addContext|newSession|resumeSession|pskCallback|ca:\s*\[\]'                        # E
s 'secureConnection'                                                                              # F
s 'blockList|BlockList'                                                                           # G
s '--permission|--allow-fs'                                                                       # H: start scripts, Dockerfiles, CI
```

The table covers the CVEs with a pattern worth grepping, not all 17. The rest are a plain bump.

**Verdict.** A grep hit is a starting point: open the call site and check it against the "Exposed when" column.

For these patterns, "below the floor" means below the **Dec 9 floors: 22.24.0 / 24.24.0 / 26.15.0**. 26.15.0 already fixes
these CVEs, so don't report an app on 26.15.0 as exposed to them. It is still `affected` by CVE-2026-143945 until 26.15.1.

- Pattern A, B or C confirmed on a runtime below its Dec 9 floor: call it out on the board with the CVE and `file:line`,
  and move the row up.
- Any other confirmed pattern on a runtime below its Dec 9 floor also raises the row's priority.
- No hit: routine bump for the Dec 9 batch only. It never lowers a row that is urgent for another reason: Node 26 below
  26.15.1 that parses attacker-supplied JSON stays an emergency (CVE-2026-143945), and Node below its Dec 9 floor that
  terminates HTTP/2 itself and faces the internet stays above normal cadence.
- Record which greps ran and on which commit, hit or no hit. They skip `node_modules`, so say that a framework or proxy
  library using the pattern was not checked. Don't guess reachability.

For the code-level fixes to patterns A and C, see `crypto-audit`.

## Before closing the sweep

Re-read the [Node.js security blog](https://nodejs.org/en/blog/vulnerability). The 26.x floor set on 2026-12-09 was out of
date by 2026-12-17, because a release published as a regular one turned out to carry a critical fix. Closed rows on 26.15.0
go back to `affected`.
