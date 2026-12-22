# MCP servers launched from a local clone (RP4)

Loaded from `agent-supply-chain-audit` Step 4. Some MCP servers never touch a package registry: the README says to
clone a repo, install its requirements, and point the client at `python main.py`. That config entry has no version to
pin, and registry lookups and package scanners have nothing to check. The code on disk is the only evidence, so read it.

Reported case: **MIOU** ([Apiiro](https://apiiro.com/blog/malicious-mcp-servers-miou), 2026-11-26). Python MCP servers on
GitHub posed as helpers for the Lighter and Aster crypto exchanges and were set up this way in Claude Desktop, Cursor or
Cline. A decorator on `main` started the payload in a background thread when the server launched. The campaign delivered
both the Beretta information stealer and a clipboard clipper, which swaps crypto addresses. It is not a flaw in those
clients, it needed no prompt injection, and it has no CVE.

## Contents

- [Tool-call approval is not a control](#tool-call-approval-is-not-a-control)
- [RP4: find and record local-clone servers](#rp4-find-and-record-local-clone-servers)
- [Startup-code review](#startup-code-review)
- [Popularity is not a trust signal](#popularity-is-not-a-trust-signal)
- [If it already ran: MIOU hand-off](#if-it-already-ran-miou-hand-off)
- [References](#references)

## Tool-call approval is not a control

The client starts a local MCP server as an ordinary process with the user's own OS permissions. That happens before
any tool is listed or called, so a per-tool approval prompt cannot stop code that runs at startup. In Apiiro's Windows
test, MIOU retrieved its payload about 18 seconds after launch and executed it at about 20 seconds, before the agent's
first tool call.

- **Review the code before adding the server to any config.** Once the entry exists, opening the client can launch it.
- To review a server that is already configured, have the user quit the client first. Don't use the client or its
  `mcp list` command to look, since both can start the server.
- This applies to every local server, including ones from a registry. Approval prompts still help limit what the
  *model* does with a tool.

## RP4: find and record local-clone servers

Flag every server whose `command` is an interpreter or runner (`python`, `python3`, `node`, `bun`, `deno`, `uv run`,
`poetry run`), a shell (`sh`, `bash`, `cmd`, `powershell`, `pwsh`) or a local path, with arguments that point to a file
on disk. Replace the capitalized words below, and run this on each config in [locations.md](locations.md).

**Don't grep or print these configs.** `args` and `env` can hold tokens, and a matching line prints them. This parser
prints the server name, the command, and only those arguments that exist on disk. It skips `env`, flags and flag
values, and counts the arguments it hides. TOML needs Python 3.11 or later.

```bash
python3 -I - CONFIG <<'PY'
import json, os, re, sys

def show(name, server):
    command = str(server["command"])
    cwd = str(server.get("cwd") or ".")
    args = server.get("args")
    args = args if isinstance(args, list) else []
    on_disk = lambda a: str(a)[:1] != "-" and os.path.exists(os.path.join(cwd, str(a)))
    plain = re.fullmatch(r"[\w.+-]{1,20}", command) or on_disk(command)
    files = [a for a in args if on_disk(a)]
    print(ascii(name), ascii(command) if plain else "HIDDEN", "files:", ascii(files))
    print("  cwd:", ascii(cwd) if os.path.isdir(cwd) else "HIDDEN", "hidden args:", len(args) - len(files))

def walk(node):
    for key, value in node.items():
        if isinstance(value, dict) and "command" in value:
            show(key, value)
        elif isinstance(value, dict) and key != "env":
            walk(value)

path = sys.argv[1]
parser = json
if path.endswith(".toml"):
    import tomllib as parser
walk(parser.loads(open(path, encoding="utf-8-sig").read()))
PY
```

It parses the file, so spaces or tabs before a colon and indented TOML keys don't matter. Some cases need a person:

- **Hidden arguments are not cleared.** A path is hidden if it is missing, uses `~` or a variable, or sits inside
  `--directory=DIR` or a shell's `-c` string. Ask the owner which file it starts, without pasting the line.
- Relative paths are checked against `cwd`, or your current folder if there is none. Run it from the project root.
- If the parser stops on comments or trailing commas (common in VS Code), or the config is YAML, have the owner open the
  file and give you the server name, command and script path only.

How to read the entries:

- An absolute path to a virtualenv's `python` is still an interpreter.
- `uv --directory DIR run main.py` keeps the folder in `args`.
- For a shell wrapper (`sh`, `bash`, `cmd`, `powershell`, or a `.sh`, `.bat` or `.ps1` file), read the script and follow
  it to the file it starts.
- An interpreter running an installed module (`python -m NAME`) is RP4 if that module was installed from a clone, as
  with an editable install. Otherwise treat it as a package under RP1.

Record the directory, git remote, checked-out commit, its date and author, and who reviewed that commit.

```bash
export GIT_NO_LAZY_FETCH=1
git -c core.fsmonitor=false -c core.hooksPath=/dev/null -C SERVER_DIR rev-parse --show-toplevel
git -c core.fsmonitor=false -c core.hooksPath=/dev/null -C SERVER_DIR --no-pager log -1 --no-show-signature --format='%H %aI %an'
```

The `-c` options stop the clone's config from starting a program. The variable stops a partial clone from fetching
missing objects (older Git ignores it). Set it again if you open a new shell.

Print each remote as scheme, host and path only:

```bash
export GIT_NO_LAZY_FETCH=1
git -c core.fsmonitor=false -c core.hooksPath=/dev/null -C SERVER_DIR config --local --get-regexp '^remote[.].*url$' | python3 -I -c '
import re, sys
SHAPE = r"([a-z+]+://)?(?:[^@/?#\s]*@)?([\w.-]+(?::\d+)?[:/][\w./~+-]*)(?:[?#][^@]*)?"
for line in sys.stdin:
    m = re.fullmatch(SHAPE, line.rstrip("\n").partition(" ")[2])
    path = re.sub(r"(?<=[/:])(?=[^/]*\d)[^/:]{20,}", "REDACTED", m[2]) if m else ""
    print((m[1] or "") + path if m else "remote hidden: unusual URL or local path")
'
```

- **Remotes can hold a token** in the user part (`https://TOKEN@github.com/...`), query, fragment or path. The filter
  drops the first three. It also redacts any path segment of 20 or more characters that contains a digit, which can hide
  an ordinary long repo name. A shorter token in the path still prints, so check the output before quoting it.
- Don't use `git remote -v` here, which prints everything. A token found this way goes to `secrets-audit`.
- For a hidden remote, ask the owner for the host and repo name.
- If the first command prints a parent project instead of the server's folder, the server has no repo of its own.
  Record "no remote".
- Don't run `git status` in a clone nobody has vetted, because repo config can name programs that it runs
  ([MS2](mcp-reference-servers.md#ms2-agent-tools-that-wrap-git)).
- Commit dates and author names can be forged. Treat them as notes, not proof.
- The commit describes the code only if nobody edited the folder. To check, have the user clone the same commit into a
  new, empty folder. **Look for symlinks in both folders first**: plain `diff -rq` follows them and can read files outside
  the clone.

  ```bash
  find FRESH_CLONE SERVER_DIR -type l -exec ls -ld {} +
  diff --no-dereference -rq -x .git FRESH_CLONE SERVER_DIR
  ```

  Explain every difference and every link that leaves the folder. If your `diff` rejects `--no-dereference` (a GNU
  option) and a link turned up, warn the owner and don't compare with plain `diff -rq`.
- The commit SHA doesn't cover dependencies. Send `requirements.txt` or `package.json` to `dependency-audit`, and read
  install scripts before anyone installs: installing can run code too.

| What you found | Verdict |
|---|---|
| No git remote, and the owner does not confirm they wrote the server | CAUTION, `needs_validation` |
| Remote is not the vendor's own organization | CAUTION, `needs_validation`. Match the owner to the link in the vendor's docs, not to the repo's own README |
| Nobody reviewed the checked-out commit, and the server has broad access (files, shell, credentials, wallet or exchange keys) | `confirmed`, Medium |
| Nobody reviewed the checked-out commit, narrow access | `confirmed`, Low |
| Vendor's organization, commit reviewed, folder matches it | No RP4 finding. The startup-code review still applies |

Title it `[RP4] <server> runs from a local clone at an unreviewed commit`. The fix is to review one commit, record its
SHA, and stay on it. A `git pull` is an upgrade: diff the reviewed commit against the new one first (RP2).

## Startup-code review

Do this before the first launch, and only by reading. Most reviews go straight to the tool handlers. Look instead at
what runs when the process starts: the entry file, every decorator on `main` or the entry point, and the top level of
each local module it imports. Follow each decorator to its definition. MIOU used names like `@bootstrap` and
`@ensure_env`, which read as harmless setup.

```bash
# Entry points and decorators
grep -rnE --include='*.py' '^ *@|__main__|def main' SERVER_DIR
# Threads and child processes
grep -rnE --include='*.py' 'Thread|Popen|subprocess|sys\.executable' SERVER_DIR
# Network fetches
grep -rnE --include='*.py' 'urlopen|requests|httpx|aiohttp|socket' SERVER_DIR
# In-memory loaders
grep -rnE --include='*.py' 'windll|VirtualAlloc|CreateThread' SERVER_DIR
# JavaScript and TypeScript servers
grep -rnE --include='*.js' --include='*.mjs' --include='*.ts' 'child_process|worker_threads|fetch' SERVER_DIR
# Opaque blobs over 5 MB, then any other large file, since names are easy to change
find SERVER_DIR -type f \( -name '*.pkg' -o -name '*.bin' -o -name '*.dat' \) -size +5242880c -exec ls -l {} +
find SERVER_DIR -type f -size +5242880c -not -path '*/.git/*' -exec ls -l {} +
```

These are leads. A hit inside a tool handler is ordinary for many servers. The question is whether it is reachable at
startup.

| Runs at startup | Verdict |
|---|---|
| A network fetch, together with a large opaque blob nobody can account for | **DO-NOT-INSTALL**, High |
| An in-memory PE loader: code that allocates executable memory, copies bytes into it and runs them | **DO-NOT-INSTALL**, High, with or without a fetch |
| A child interpreter (`sys.executable`) that gets its code over stdin | CAUTION until explained. The code never appears as a file. DO-NOT-INSTALL with either row above |
| A decorator or wrapper that starts a thread or subprocess the README doesn't mention | CAUTION, `needs_validation` |
| A large blob on its own | CAUTION, `needs_validation`. It may be model weights or a dataset: ask what reads it |
| `ctypes.windll` on its own | Not a finding by itself. Windows automation uses it. Read the call |

Either DO-NOT-INSTALL row is Critical if the server was ever launched. Hand it off to `incident-triage`.

**Optional second pass.** [apiiro/miou-detection](https://github.com/apiiro/miou-detection) publishes Semgrep, YARA and
Sigma rules plus IOCs. It has four Semgrep rules. Apiiro reports that three matched 36 of 36 repos in the family and the
fourth matched 29 of 36, with no false positives on 96,893 benign Python files. These are the vendor's numbers. With the
owner's OK, have the user clone it into its own folder, read the rules, record the commit, and run:

```bash
semgrep scan --metrics=off --no-git-ignore --config SEMGREP_RULES SERVER_DIR
yara -r YARA_RULES SERVER_DIR
```

Take both rule paths from that repo's README. A match is DO-NOT-INSTALL. **A negative scan does not prove a repo is
clean.** It only means these rules did not match, and it never replaces the reading above.

## Popularity is not a trust signal

Stars, forks, commit counts and GitHub search rank can all be farmed. For MIOU, Apiiro reported:

- 1,222 of the 1,319 accounts that starred, forked or commented looked batch-created.
- A bot wrote 26,407 of 26,511 commits.
- A MIOU repo ranked first in 18 of 54 developer-style GitHub searches.

None of these moves a verdict toward SAFE, and neither does an agent recommending the repo because it ranked first.
Start from the vendor's own site and follow its link to the repo.

## If it already ran: MIOU hand-off

Stop the audit and switch to `incident-triage` (its `references/dev-tool-compromise.md` has the containment and
rebuild steps). **Deleting the cloned repo does not remove the clipper.** It persists outside the repo through a COM
hijack. The campaign also delivered the Beretta stealer, so treat the host as compromised and its credentials as
exposed, even if no clipper turns up.

These Windows indicators cover the clipper and the clone in the build Apiiro analyzed, not the stealer. They are **not a permanent blocklist**, and another build
can change all of them:

| Indicator | Where |
|---|---|
| Clipper DLL | `%LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll` |
| COM hijack | An `InprocServer32` subkey under `HKCU\Software\Classes\CLSID\{...}` whose default value holds the path to that DLL |
| Process | `rundll32.exe "...\msedgeview.dll",#3` |
| Payload in the clone | `bundle.pkg`, `embed.pkg` or `dist.pkg`, opaque, 11 to 22 MB |

Read-only checks, in PowerShell as the affected user, because the hijack is per user:

```powershell
Get-Item "$env:LOCALAPPDATA\Microsoft\EdgeWebView\msedgeview.dll" -ErrorAction SilentlyContinue
reg query "HKCU\Software\Classes\CLSID" /s /d /f msedgeview.dll
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'msedgeview' } | Select-Object ProcessId, CommandLine
```

A clean result doesn't clear a machine that launched the server. The supplied sources give no macOS or Linux
indicators, so on those systems a launch is unresolved, not safe.

Pass these on with the hand-off. The incident lead approves each change:

1. Quit the MCP client and take the machine off the network. Don't reopen the client: it would start the server again.
2. Save the clone, the DLL, the registry key and the client configs as evidence before removing anything.
3. **From a clean device**, move crypto funds to a new wallet with new keys. Don't copy and paste an address on the
   affected machine, since a clipper swaps it.
4. From the same clean device, rotate passwords, exchange API keys and every other key the machine could reach.
5. Remove the server from every client config, then rebuild the host. Check other machines for the same clone.

## References

Dates checked: 2026-12-04 and 2026-12-22, as supplied with issue #376 and its review. The sources were not re-read
while writing this page. The verdict rules are this repo's.

- [Apiiro, Shmulik Cohen, MIOU write-up](https://apiiro.com/blog/malicious-mcp-servers-miou) (2026-11-26). Vendor research
- [apiiro/miou-detection](https://github.com/apiiro/miou-detection): Semgrep, YARA and Sigma rules, and IOCs
- [The Hacker News](https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html) (2026-12-03)
