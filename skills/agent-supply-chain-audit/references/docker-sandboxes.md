# Docker Sandboxes and Docker MCP Gateway (SB1–SB3)

Loaded from `agent-supply-chain-audit` Step 4. Read-only. Both tools sit between an agent and the user's real credentials:
Docker Sandboxes holds provider keys for sandboxed agents, and the MCP Gateway holds secrets and OAuth tokens for the MCP
servers it proxies. Never start a sandbox, a kit or a gateway to test it, and never print a key value.

## Contents

- [What went wrong](#what-went-wrong)
- [Inventory](#inventory)
- [SB1: sandbox version](#sb1-sandbox-version)
- [SB2: kit pinning and credential bindings](#sb2-kit-pinning-and-credential-bindings)
- [If a third-party kit was updated on an affected version](#if-a-third-party-kit-was-updated-on-an-affected-version)
- [SB3: MCP Gateway version and exposure](#sb3-mcp-gateway-version-and-exposure)
- [Sources](#sources)

## What went wrong

**Docker Sandboxes (`sbx`, `sandboxd`): CVE-2026-136998 / GHSA-h7m7-wfj3-cprf.** Provider keys stay on the host. The sandbox
sees a placeholder, and a host proxy swaps in the real key on the way out. A kit's `inject` setting says which domains get it.

- **Affected:** 0.43.0, which added the credential approval prompt, to before 0.55.0. **Fixed:** 0.55.0 (2026-11-30).
- Approvals were stored per service name in the `sbx` approvals YAML (`~/.config/sbx/`, file `credentials` with `.yaml` extension).
  The approved `domains` list was not enforced at request time, and the approval was not tied to the kit's version or digest.
- So a third-party kit that got one honest approval could ship an update at the same tag, branch or directory that points
  `inject` at an attacker's host. The proxy then sent the real key there with no new prompt. It logged
  the allowed outbound connection, but not that a credential was injected.
- Any of the 13 built-in services (Anthropic, OpenAI, GitHub and others) is in reach by design. Only `anthropic` was demonstrated.
- `sbx secret set` stores keys globally by default, so a key set for one project is available to the others.
- **Severity differs by source, so cite both.** GitHub advisory: CVSS v4 5.6 (medium). Endor Labs: CVSS 3.1 8.2 and
  CVSS 4.0 6.9. Not in CISA KEV as of 2026-12-02.
- The same researcher reported an earlier Docker Sandboxes bug, CVE-2026-103916: file copy could reach past the allowed
  folders (per Endor Labs).

**The general rule:** an approval keyed by a name, rather than by reviewed content or a digest, transfers to every later version.
Treat "approved once" as approved for that digest only, and review again on every update.

**Docker MCP Gateway: CVE-2026-76092 / GHSA-g879-4j4f-6vj7.** This is a separate product with a separate bug: no
authentication on its HTTP transports in container mode. See [SB3](#sb3-mcp-gateway-version-and-exposure).

## Inventory

| Record | Where |
|---|---|
| Sandbox config folder | `~/.config/sbx/` |
| Credential approvals | The `sbx` approvals YAML, in that folder |
| Installed version | `sbx version` |
| Kits in use | Ask the owner, then match against project config and scripts that call `sbx` |
| Origin of each kit | Built-in, or a third-party reference: tag, branch, digest or local directory |

A local directory counts as third-party unless the owner wrote it. Record who did.

## SB1: sandbox version

```bash
sbx version
```

| What you found | Verdict |
|---|---|
| 0.43.0 to before 0.55.0, and a third-party kit declares a credential for a built-in service | `confirmed`, **high** |
| 0.43.0 to before 0.55.0, with a third-party kit whose declarations have not been inspected | `needs_validation`, **high** if confirmed. Inspect the kit (SB2) |
| 0.43.0 to before 0.55.0, built-in kits only | Hardening note: upgrade before adding any other kit |
| Below 0.43.0 | `needs_validation`. The approval prompt did not exist yet, and Endor Labs did not assess that range. Don't report it as unaffected |
| 0.55.0 or later | No SB1 finding. Still run SB2, because approvals given on an older version need another look |

Title it `[SB1] Docker Sandboxes <version> can send stored keys to a host a kit update chose`. The fix is 0.55.0 or later.

## SB2: kit pinning and credential bindings

Don't open or grep these files directly: either can hold a hard-coded key. This read-only check parses the YAML and prints
only top-level names and the hostnames under `domains` or `inject`. Anything else is counted, not shown.
Set `SBX_APPROVALS_FILE` to the full path of the `sbx` approvals YAML, and replace `<kit-yaml-files>` with each kit's YAML:

```bash
# SBX_APPROVALS_FILE points to the sbx approvals YAML under ~/.config/sbx/
python3 -I - "$SBX_APPROVALS_FILE" <kit-yaml-files> <<'EOF'
import re, sys, yaml
NAME = re.compile(r'[a-z][a-z-]{1,23}')
HOST = re.compile(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}')
KEYS = ('domains', 'inject')

def values(node, wanted=False):
    if isinstance(node, dict):
        for key, child in node.items():
            if wanted and key not in KEYS:
                yield str(key)
            yield from values(child, wanted or key in KEYS)
    elif isinstance(node, list):
        for child in node:
            yield from values(child, wanted)
    elif wanted:
        yield str(node)

for number, path in enumerate(sys.argv[1:], 1):
    try:
        with open(path) as f:
            doc = yaml.safe_load(f)
        for name, body in doc.items():
            found = list(values({name: body}))
            hosts = [v for v in found if HOST.fullmatch(v)]
            label = name if NAME.fullmatch(str(name)) else '(name not shown)'
            print(f'file {number}: {label}: {hosts}, {len(found) - len(hosts)} not shown')
    except Exception:
        print(f'file {number}: unexpected format, nothing more shown')
EOF
```

- It needs PyYAML. If the import fails, don't fall back to printing the file: record `needs_validation`.
- **"Not shown" and "unexpected format" are not a pass.** The value may be a setting name, a wildcard, a host with a port, or a
  key. Mark the row `needs_validation`, ask the owner what it is without pasting it, and send a suspected key to `secrets-audit`.
- An empty host list is not proof that a kit injects nothing. The kit may use another field name or file format.
- Read the copy the sandbox uses, not only the current upstream page. A mutable reference may have moved since it was fetched.

For each row in the `sbx` approvals YAML, record the service, its domains and the kit it was approved for. Compare every
`inject` domain with the provider's own API host, such as `api.anthropic.com`, `api.openai.com` or `api.github.com`. Match the
whole hostname: `api.anthropic.com.example.net` is not Anthropic's.

| What you found | Verdict |
|---|---|
| A kit's `inject` domain is not the provider's own API host | `confirmed`, **critical**. Stop and hand off to `incident-triage` |
| A third-party kit on a mutable reference: a branch, a moving tag or a local directory | `confirmed`, **medium** |
| A row in the `sbx` approvals YAML that can't be linked to a kit | `needs_validation`. Ask the owner which kit it was for |
| A third-party kit pinned to a digest or commit that someone reviewed, with provider hosts only | No SB2 finding |

If the owner says an unexpected host is their own (a company API gateway, for example), get that confirmed from their
records before closing the candidate as `rejected`. The kit's README is not evidence.

The fix for a mutable reference is to review one version, pin its digest or commit, and treat each update as a new kit: diff
it (RP2), then review the credential approval again.

## If a third-party kit was updated on an affected version

This applies when a third-party kit changed while the machine ran 0.43.0 to 0.54.x. The proxy logged
the allowed outbound connection without recording that a credential was injected. So check the log for unexpected hosts, but
the lack of an injection record does not clear the kit. The owner carries out each step:

1. Upgrade to 0.55.0 or later.
2. Review the credential approvals for that kit again, against the kit's current content.
3. Rotate every provider key stored with `sbx secret set`. GitHub tokens first (repo access), then AI provider keys
   (billing abuse).
4. Check each provider's usage dashboard for spend you did not make, and GitHub's audit log for activity you don't recognize.

If an `inject` domain pointed somewhere unexpected, save the kit and `~/.config/sbx/` as evidence first and let
`incident-triage` lead.

## SB3: MCP Gateway version and exposure

CVE-2026-76092 (CVSS v4 9.2 per the CNA, CWE-306) affects `github.com/docker/mcp-gateway` 0.25.0 and later, and is fixed in
**0.43.1** (PR #508). The advisory was published 2026-07-09 and the CVE was indexed in December 2026. Not in CISA KEV as of 2026-12-02.

In container mode (`DOCKER_MCP_IN_CONTAINER`), three things line up:

- The bearer-token middleware is never installed on `/sse` and `/mcp`.
- The listener binds to `0.0.0.0`.
- The Origin check lets through a request with no `Origin` header, which is what curl and SDKs send.

Any LAN peer that can reach the port, or any container on the same Docker network, then gets every proxied server's tools,
along with the stored secrets and OAuth tokens behind them. Docker's advisory lists trusted networks as a mitigation, so a
non-loopback port alone does not prove that an untrusted caller can reach the gateway.

```bash
docker mcp version
docker ps --format '{{.Names}} {{.Image}}'
docker ps --format '{{.Names}} {{.Ports}}'
# Container mode and transport, printing only those settings
rg -n -o -e 'DOCKER_MCP_IN_CONTAINER["=: ]*\w*' -e '--transport[=", ]+\w+' <compose-files>
```

- `docker mcp version` reports the CLI plugin. For a gateway that runs as a container, use the tag of its
  `docker/mcp-gateway` image. `latest` or a bare digest doesn't give a version: ask the owner.
- `0.0.0.0:8811->8811/tcp` or `[::]:8811->8811/tcp` is published on every interface. `127.0.0.1:8811->8811/tcp` is loopback only.
- Empty ports don't clear it. With host networking nothing is listed, so check the listener ([mcp-listeners.md](mcp-listeners.md)).
  Containers on the same Docker network don't need a published port at all.
- The image can set the variable itself, so its absence from a compose file proves nothing. Don't dump the container's
  environment to find out, because it can hold tokens.
- **Check reachability from records, not by connecting.** Ask the owner which network the host is on (office, guest or shared
  Wi-Fi, cloud subnet), what the host firewall allows, and which containers share the gateway's Docker network and who wrote them.

| What you found | Verdict |
|---|---|
| 0.25.0 to before 0.43.1, container mode, an HTTP transport (`--transport sse` or `streaming`), **and** evidence of untrusted reachability: a port exposed to an untrusted LAN, or an untrusted container on the same Docker network | `confirmed`, **critical**. Upgrade to 0.43.1 or later |
| Same version, mode and transport, reachability not checked yet, whatever the port binding | `needs_validation`, **critical** if confirmed. Upgrade either way |
| Same version, mode and transport, and the check shows only trusted callers can reach it | Hardening note: upgrade to 0.43.1 or later, because a network change would expose it |
| Before 0.43.1, with the mode, transport or exact version not established | `needs_validation` |
| Before 0.25.0 | `needs_validation`. Outside this advisory's range, but check the older advisories below, and upgrade |
| 0.43.1 or later on a non-loopback bind | Hardening note: use loopback or a trusted network only, or put an authenticating reverse proxy in front |
| stdio transport only | No SB3 finding. There is no listener |

SB3 replaces the MC4 verdict for this gateway, so don't report both. If an untrusted caller could reach an affected gateway, the owner
rotates the secrets and OAuth tokens it held (`secrets-audit`), and signs of use go to `incident-triage`.

Related older gateway advisories: GHSA-46gc-mwh4-cc5r (CVE-2025-64443, DNS rebinding in sse and streaming mode) and GHSA-r2xf-7jw5-pjg6 (CVE-2026-55887, argument injection through YAML in an OCI image label).

## Sources

Checked 2026-12-02, as supplied with issue #375. The sources were not re-read while writing this page. The verdict rules
are this repo's.

- Docker Sandboxes: [GHSA-h7m7-wfj3-cprf](https://github.com/advisories/GHSA-h7m7-wfj3-cprf),
  [CVE-2026-136998](https://nvd.nist.gov/vuln/detail/CVE-2026-136998),
  [v0.55.0 release](https://github.com/docker/sbx-releases/releases/tag/v0.55.0) (2026-11-30),
  [credential docs](https://docs.docker.com/ai/sandboxes/configuration/credentials),
  [Endor Labs write-up](https://www.endorlabs.com/learn/cve-2026-136998-docker-sandboxes) (vendor research, also the source for CVE-2026-103916)
- Docker MCP Gateway: [GHSA-g879-4j4f-6vj7](https://github.com/docker/mcp-gateway/security/advisories/GHSA-g879-4j4f-6vj7) (2026-07-09),
  [v0.43.1 release](https://github.com/docker/mcp-gateway/releases/tag/v0.43.1)
- Older gateway advisories: [GHSA-46gc-mwh4-cc5r](https://github.com/advisories/GHSA-46gc-mwh4-cc5r),
  [GHSA-r2xf-7jw5-pjg6](https://github.com/advisories/GHSA-r2xf-7jw5-pjg6)
