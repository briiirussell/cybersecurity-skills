# Vite dev server RCE — sweep and clean-up (CVE-2026-140097)

Dev-machine row for Step 4. Versions, exposure condition and CVSS checked 2026-12-21 against
[GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7) (published 2026-11-10, CVSS v4 9.1). On CISA
KEV since 2026-12-11, federal due date 2026-12-14, per issue #374; KEV and EPSS were not checked on 2026-12-21.

| Package | Vulnerable | Fixed |
|---|---|---|
| `vite` | ≥4.0.0 and <6.4.6 | **6.4.6** (4.x and 5.x get no fix of their own: major upgrade) |
| `vite` | ≥7.0.0 and <7.3.8 | **7.3.8** |
| `vite` | ≥8.0.0 and <8.1.7 | **8.1.7**, with `rolldown` 1.1.7 |
| `vite` | ≥8.2.0 and <8.2.5 | **8.2.5**, with `rolldown` 1.2.17 |
| `vite` | ≥8.3.0 and <8.3.7 | **8.3.7**, with `rolldown` 1.2.17 |
| `vite-plus` | <1.5.1 | **1.5.1** |

In Vite 8 the vulnerable code is in the Rolldown binary, so an override that holds `rolldown` back undoes the bump.

## Per repo and per machine

1. Read the lockfile, then `npm ls vite vite-plus rolldown --all` (or `pnpm why` / `yarn why`). Frameworks bring Vite in
   as a transitive dependency.
2. Decide exposure: `--host` in a script, `server.host` in the config, or a container, devcontainer, cloud dev box,
   agent sandbox or tunnel that publishes the port. The greps are in `owasp-audit`'s `references/checklist-details.md`
   (A03). A flag or tunnel started by hand is not in the repo, and a tunnel or reverse proxy can expose a loopback
   server, so ask.
3. Record one of:
   - Vulnerable and exposed, now or at any time since → `affected`, top of the board, and run the checks below.
   - Vulnerable, loopback only, no tunnel or proxy → `not affected (dev server not exposed)`, and still bump on normal cadence.
   - Exposure unknown → `unknown (ask who runs the dev server, and how)`.
   - A deployed static build → `not affected (no dev server)`. The machines that build it still get a row.
4. **Exposed at any time while vulnerable: stop here and go to the next section.** Don't kill, restart, upgrade or edit
   the config yet. Vite restarts its server when its config file changes, and a restart can destroy the evidence.
   Exposure unknown: ask first, and if nobody can rule it out, treat the machine as exposed.
5. No sign of exposure: until the bump lands, drop `--host` or bind to `127.0.0.1`, and stop publishing the port.
6. After the bump, restart every dev server. A running process keeps the old code.

## If it was exposed while vulnerable

Treat the machine as possibly compromised, not just unpatched. The order is isolate, capture, check, and only then kill.
[Lupovis](https://www.lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity) (2026-12-13) reports one family
(LILITH_VITE_V3) exploiting this from 2026-11-15 and a separate implant from 2026-12-12. This is vendor research,
[also covered by The Hacker News](https://thehackernews.com/2026/12/attackers-exploit-critical-vite-bug-to.html);
not reproduced here. The later implant:

- Hooks `http.Server.prototype.emit` and `https.Server.prototype.emit` in the dev-server process and runs the code
  POSTed to any path ending in `/_sw_rpc`. It uses the victim's own port, so there is no outbound C2 to look for.
- Lives in memory. Upgrading the package does not remove it. It ignores SIGINT, SIGTERM and SIGHUP, so Ctrl+C is not
  enough; `kill -9` works.
- Takes AI coding tool logins first (Claude Code, Codex, Antigravity, Gemini CLI, API relay configs), then `.env*`,
  AWS, kube, Docker Compose, Supabase, Firebase and Cloudflare configs, and SSH private keys.
- Stays on the machine by other means: an SSH key in `authorized_keys` (the user's and root's) and a `NOPASSWD` sudoers
  file, written through passwordless sudo or a privileged container started over `/var/run/docker.sock`.

### Isolate and capture first

Hand off to `incident-triage` (Steps 2 and 3, and its `references/dev-tool-compromise.md`) now; don't wait for a hit in
the checks below. Get the owner's go-ahead for each step that changes the machine.

1. **Isolate, with the process still running.** Take the machine off the network, or close the port at the firewall,
   tunnel or security group and block outbound traffic. Don't power off, and don't stop or rebuild a container or cloud
   dev box: that discards its memory.
2. **Capture, most volatile first,** to storage off the machine, and hash each file:
   - **Memory:** a full memory image if the tools are at hand, otherwise a dump of the dev-server process (on Linux,
     `gcore <pid>`). The dump holds live credentials, so restrict who can read it.
   - **Process:** the process tree, command line, environment, open files and sockets (`ps auxf`, `lsof -nP -p <pid>`,
     `ss -tupn`).
   - **Service workers:** the ones registered for the dev-server origin in the developer's browser, with their scripts.
     Copy the browser profile before anyone clears site data.
   - **Config:** `vite.config.*`, `package.json`, the lockfile, the installed `node_modules/vite` and `rolldown`,
     compose, devcontainer and tunnel configs, `authorized_keys`, sudoers files, and shell, proxy and tunnel logs.
3. If something can't be captured, write down what and why before moving on.

### Then check

On a machine the user owns:

```bash
# requests to the implant path, in whatever proxy, tunnel or dev logs exist
rg -n '_sw_rpc' <log-dir>
# keys nobody recognizes, and the user's own public key where nobody added it (repeat for root)
ssh-keygen -lf ~/.ssh/authorized_keys
# sudo rules nobody added; the implant names its file 99-<user>
sudo ls -la /etc/sudoers.d/
sudo grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d/
```

Don't rely on `docker ps -a`: the implant starts its container with `--rm`, so nothing is left to list.

A clean result does not clear the machine: there may be no request log, and the hook itself is never written to disk.
Any hit confirms an incident: tell the `incident-triage` lead before cleaning anything.

## Close the row only after the clean-up

1. Confirm the machine is isolated and the evidence is captured (or the gap is written down), then `kill -9` the dev
   server.
2. Remove unknown SSH keys and sudoers rules. If root was reached, rebuild the machine instead.
3. From a clean machine, revoke and rotate: AI tool logins (on macOS also the `Claude Code-credentials` Keychain item),
   API relay keys, everything in `.env*`, cloud, kube and platform credentials, then the SSH keypair everywhere it is
   authorized.
4. Upgrade, restart without `--host`, and record the rotation date on the board.

"Bumped to 8.3.7" on a machine that was exposed, with the old tokens still valid, is not `Fixed`.
