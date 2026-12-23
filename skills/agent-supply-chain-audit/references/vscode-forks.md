# VS Code forks: upstream base and Restricted Mode (MC1)

Loaded from `agent-supply-chain-audit` Step 4. Read-only.

Cursor, Antigravity, Positron, Kiro, Devin Desktop and Windsurf are built on VS Code and ship its fixes on their own
schedule. "Latest version" of the fork says nothing about the VS Code core inside it. Read the base.

**CVE-2026-70094** (CVSS 8.8, CWE-426, public PoC) is why it matters. The built-in JavaScript debugger (`js-debug`)
let a repository name a program that the editor ran as soon as the folder opened, before the Workspace Trust prompt.
Opening the folder is enough, and Restricted Mode does not stop it. Fixed upstream in **VS Code 1.145.3** (2026-11-10).

## Read the base

The fork's About box and `--version` can show only its own version. List every version field in each installed app's
`product.json`, plus the bundled debugger. This reads files and doesn't start the editor:

```bash
find /Applications "$HOME/Applications" /usr/share /usr/lib /opt -maxdepth 6 -ipath '*/resources/app/product.json' 2>/dev/null |
while IFS= read -r f; do
  echo "== $f"
  jq -r '(.nameLong // "?"), (to_entries[] | select((.key | test("version"; "i")) and (.value | type == "string")) | "  \(.key) = \(.value)")' "$f"
  jq -r '"  bundled js-debug = \(.version)"' "$(dirname "$f")/extensions/ms-vscode.js-debug/package.json" 2>/dev/null || echo "  bundled js-debug = not found"
done
```

On Windows, and for portable or AppImage installs, find `resources/app/product.json` under the install folder.

- Field names differ by fork. In stock VS Code `version` is the VS Code version; in a fork it can be the fork's own.
  A `1.x.y` value doesn't identify the base: a fork can number its own releases that way. Accept a base only from a
  field whose name says it is the upstream VS Code version, or from vendor documentation that states the base for the
  installed version. Otherwise the base is unknown, not patched.
- For the debugger, compare with the `ms-vscode.js-debug` entry under `builtInExtensions` in
  [VS Code 1.145.3's `product.json`](https://github.com/microsoft/vscode/blob/1.145.3/product.json). Don't compare it
  with the editor's version; the two are numbered separately.
- An older bundled `js-debug` is a lead, not proof. Issue #397 gives no affected-version range for the debugger itself,
  so that version alone doesn't show the build is vulnerable.

## Verdict

| What you read | CVE-2026-70094 |
|---|---|
| Identified base 1.145.3 or later, and bundled `js-debug` at or above the 1.145.3 copy | `rejected` (fixed) |
| Any other base, known or not, and the vendor documents a backport of this CVE in the installed version or an earlier one | `rejected`; cite the release note |
| No documented backport, and the installed version is reported vulnerable, in the table below or by the vendor or a published advisory | `confirmed`, **high**; cite the report |
| Anything else, including: base unknown; `js-debug` older than the 1.145.3 copy or not found, whatever the base; `js-debug` updated with no vendor statement | `needs_validation`; ask the vendor which upstream build or backport it ships |

A backport of this CVE doesn't clear the MCP-client fixes in the same upstream release. Those stay
`needs_validation` until the vendor names them or the base reaches 1.145.3 ([mcp-client.md](mcp-client.md)).

## Vendor status

**Reported by Pluto Security as of 2026-12-21.** Not re-tested here, and it goes stale fast: check the vendor's current
release before you cite a row. A version newer than the one listed is unknown, not fixed.

| Editor | Status |
|---|---|
| Microsoft VS Code (upstream) | Fixed in 1.145.3 (2026-11-10) |
| Cognition Devin Desktop | Fixed in 3.17.16 (2026-12-08) |
| Amazon Kiro | 1.7.25 includes the fixed component; not yet independently confirmed by Pluto |
| Anysphere Cursor | Vulnerable in 3.34.14 (tested 2026-12-13; reported 2026-12-14, awaiting vendor response) |
| Google Antigravity IDE | Vulnerable in 2.8.0 (tested 2026-11-30; accepted, fix in progress) |
| Posit Positron | Vulnerable in 2026.11.1-4 (tested 2026-11-30; acknowledged) |

Windsurf: No vendor status supplied in #397. For it and any fork not listed, use the checks above.

## Until the fork is fixed

Treat "open it in Restricted Mode just to look" as running the repo's code. Read unfamiliar repositories in a browser,
with a read-only CLI (`cat`, `rg`), or in a disposable VM or container that holds no credentials. If an unfamiliar repo
was already opened in a vulnerable build, ask when and which one, and hand anything suspicious to `incident-triage`.

## Sources

- [Pluto Security, Exploited&Behind](https://pluto.security/blog/ai-ides-zero-click-rce/) (2026-12-21), as reported in issue #397
- [MSRC CVE-2026-70094](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-70094)
- Proposed by @coreyhaines31 in issue #397
