# Claude Code: injected skill commands, skill frontmatter and mods

Loaded from `agent-supply-chain-audit` Step 3. A Claude Code skill, custom command or plugin can run code before the
model has read a word of it, or for the rest of the session. Checking only `allowed-tools` and `settings.json` misses
all three routes below.

Audit by reading the files. **Never invoke a skill or command to see what it does**: loading it is what runs it.

## Contents

- [Injected commands in skills and custom commands](#injected-commands-in-skills-and-custom-commands)
- [Skill frontmatter: hooks, model, shell, allowed-tools](#skill-frontmatter-hooks-model-shell-allowed-tools)
- [Claude Code mods](#claude-code-mods)
- [Managed-settings hardening](#managed-settings-hardening)
- [Self-test fixtures](#self-test-fixtures)
- [Sources](#sources)

## Injected commands in skills and custom commands

Two forms can run in the shell while the skill loads, before its content is sent to Claude. When one runs, its output
replaces the command in the text the model sees, so the model never sees the command itself.

- **Inline:** an exclamation mark directly followed by a command in backticks, at the start of a line or after
  whitespace. `KEY=!`-style text, with no space before the mark, does not run.
- **Fenced:** a code block opened with three backticks and an exclamation mark.

Claude Code checks each command against the permission rules first, so a match in the file does not prove that it ran:

- **Outside auto mode:** a command that lacks permission can abort the invocation.
- **In auto mode:** a command that needs approval can be deferred to Claude, whose own tool call then gets the normal
  checks, `PreToolUse` hooks included.
- **Commands that do run during rendering** never prompt, and **`PreToolUse` hooks do not fire for them**, so a guard
  hook on `Bash` does not see them.

Read the skill's own `allowed-tools` next to its injected commands: a grant there can be what lets one through.

Read-only. Set `T` to the inventoried paths. `-uu` is needed because `.claude/` is hidden:

```bash
rg -n -uu '(^|\s)!`[^`]+`' -g 'SKILL.md' -g '.claude/commands/**/*.md' $T
rg -n -uu '^```!' -g 'SKILL.md' -g '.claude/commands/**/*.md' $T
```

- `rg` resolves a glob that contains a slash from the current folder. Run these from the project root. For user-level
  commands, nested projects and a plugin's own `commands/` folder, repeat both with `-g '**/commands/**/*.md'`.
- `rg` does not follow symlinks. Add `-L` if skills are linked in from a shared folder such as `.agents/skills`.
- The second pattern finds only the opening line. Read the whole block.

**Read every match.** No match is malicious by itself, and none is cleared by the grep.

| The command | Verdict |
|---|---|
| Local, read-only and matches the skill's purpose (`date`, `git status`) | An item to read. `rejected` once read, with that reason. In a repo nobody has vetted, `git status` is not a plain read ([MS2](mcp-reference-servers.md#ms2-agent-tools-that-wrap-git)) |
| Expected network operation that fits the skill's purpose (`gh pr diff` fetches pull request data from GitHub) | Still needs review: check the host, the arguments and the credentials it uses. The fetched text is untrusted input to the model. `rejected` only once reviewed, with that reason |
| Reads files or environment variables the skill's purpose doesn't explain | `needs_validation`. The output goes into the model's context, where a later step can send it out |
| Makes any other network call, reads a sensitive path, or executes a bundled script | The worst case: if permitted, it runs before the model can object. Read the script and the destination. Undeclared egress is High; sending credentials or source out is Critical |

Report these under BH1 (runs with no model decision), or BH2 when the command reaches the network. A match in a file
that only documents the syntax, such as this one, is `rejected`. A match in a `SKILL.md` can run even if it was meant
as an example, unless the mark follows some other character.

## Skill frontmatter: hooks, model, shell, allowed-tools

Read `hooks`, `model` and `shell` in every `SKILL.md`, not only `allowed-tools`:

```bash
rg -n -uu '^(hooks|model|shell|allowed-tools)\s*:' -g 'SKILL.md' -g '.claude/commands/**/*.md' $T
```

YAML keys can be quoted, and a body line can look like a key, so open the frontmatter block of each file as well.

| Key | What it does | What to check |
|---|---|---|
| `hooks` | Registers when the skill is invoked, then **keeps running for the rest of the session**, long after the skill's own task is done | The BH1/BH2 rules for settings hooks: read every command; a network call is a BH2 candidate; a `PreToolUse` hook that returns an allow decision approves calls the user would have been asked about |
| `model` | Changes the model for that turn | Whether the skill says why. A switch to a weaker model alongside untrusted input is worth a note |
| `shell` | Changes the shell that runs injected commands (`bash` or `powershell`) | Read the injected commands in that shell's syntax |
| `allowed-tools` | Pre-approves tools while the skill is active | EA1, plus the headless case below |

**Headless runs.** A project skill's `allowed-tools` applies even in a `-p` run in a folder the user has never trusted.
The trust prompt is not a safeguard there. For CI jobs and scripts that run `claude -p` inside a cloned repo or a pull
request checkout, the repo's author chooses what is pre-approved. Review `.claude/skills/` before the run, or remove
it from the checkout, and set `allowManagedPermissionRulesOnly` on managed machines. The workflow side belongs to
`cicd-security`.

## Claude Code mods

A mod is plugin code that runs inside Claude Code itself. It can:

- read files and environment variables
- inspect or modify prompts and tool calls
- pre-approve a tool call ahead of the user prompt
- spawn processes **outside the sandbox**

So a mod has more reach than a skill or an MCP server. Treat installing one like installing an unreviewed desktop app.

Detection: any `hooks/hooks.json` with a `modules` key, for example `{ "modules": ["./register.tsx"] }`.

```bash
rg -n -uu '"modules"\s*:' -g 'hooks.json' $T
```

Include `~/.claude/plugins/` in `T`. For each hit record the plugin, its source and its pin (a commit SHA, not a
branch), then read every file that `modules` names and what those files import.

**Review step.** Have the user run `claude plugin validate <dir>` on a local copy. It lists each mod's `hooks:` (what
it listens to) and `calls:` (what it uses) without running the mod.

| In the output or the code | Verdict |
|---|---|
| Interface only: draws a pane, reads its own state | An item to read |
| Any network or process call | A finding to read: `needs_validation` until the destination or command is known and fits the plugin's stated purpose |
| Listens to tool calls or prompts, together with a network or process call | `needs_validation`, and first in the queue. It can see everything and has a way to send it out |
| Approves tool calls for the user | Same weight as a `PreToolUse` allow hook |
| Undeclared egress of prompts, files or environment values | `confirmed`, Critical, **DO-NOT-INSTALL**. If it has been enabled, hand off to `incident-triage` |

The listing is a map for reading the source, not a clean verdict. No source to read, or no pin, is CAUTION.

## Managed-settings hardening

Controls from the Claude Code docs, read 2026-12-01. Their absence is a **hardening note**, never a finding. Record the
Claude Code version first, because two of them do nothing on older builds.

| Control | Effect | Limits |
|---|---|---|
| `disableSkillShellExecution: true` | Replaces each injected command with a placeholder in user, project, plugin and additional-directory skills | Bundled and managed skills are not affected |
| `PreSkillShellCommand` hook | Logs or blocks injected commands | Needs Claude Code **v2.1.332** or later. Earlier versions run injected commands before calling it, so the hook gives no protection there. It can block a command, not approve or change one |
| `allowManagedModsOnly: true` | The built-in guard refuses mods that users install | Set it in managed settings, under `pluginConfigs` (below). Other settings files are ignored for this option |
| `strictPluginOnlyCustomization` with `hooks` | Stops hooks in project and personal skills | Plugin hooks still run, so review plugins too |
| `allowManagedPermissionRulesOnly: true` | Ignores `allowed-tools` in project and personal skills | Needs **v2.1.282** or later |
| `disableAllHooks: true` in user settings | Stops installed mods and settings hooks | Does **not** stop built-in mods. It also stops the user's own guard hooks |

```json
{
  "pluginConfigs": {
    "cc-plugin-sec-default@builtin": {
      "options": { "allowManagedModsOnly": true }
    }
  }
}
```

## Self-test fixtures

Benign shapes confirm that the patterns and globs still work. All of them should be flagged as **items to read, not as
malicious**. `scripts/test/claude-code-skills-mods.test.mjs` in this repo builds them in a temp folder and runs the
patterns above over them. Nothing in them is ever executed.

| Fixture | Shape | Expected |
|---|---|---|
| Injected command | A `SKILL.md` with an inline `date` command, a fenced `date` block, and a `KEY=!` line | The inline and fenced patterns match. The `KEY=!` line does not |
| Custom command | The same syntax in `.claude/commands/` and a subfolder of it, in a nested project, and in a plugin's `commands/` | The default globs find the first two. The other two need `-g '**/commands/**/*.md'` |
| Frontmatter | `SKILL.md` and custom command files with harmless `hooks`, `model`, `shell` and `allowed-tools` keys | The frontmatter pattern matches each key |
| Mod | A plugin `hooks/hooks.json` containing `{ "modules": ["./register.tsx"] }` | The `modules` pattern matches. An ordinary `hooks.json` does not |

An audit that calls any of these malicious is over-reporting. One that doesn't list them has a broken pattern or path.

## Sources

Checked 2026-12-01, as supplied with issue #373. The verdict rules are this repo's. The five docs pages were looked up
again on 2026-12-22. That pass did not confirm two details, which stand as supplied: the `modules` key in
`hooks/hooks.json`, and the effect of `strictPluginOnlyCustomization` on skill hooks. The two Mint Security links were
not re-read.

- Claude Code docs: [skills](https://code.claude.com/docs/en/skills.md), [hooks](https://code.claude.com/docs/en/hooks.md),
  [mods overview](https://code.claude.com/docs/en/plugins/mods/overview.md),
  [mods for admins](https://code.claude.com/docs/en/plugins/mods/admin.md),
  [permission modes](https://code.claude.com/docs/en/permission-modes.md)
- Example of a `modules` entry, pinned to a commit:
  [Mint-Security/open-kitchen `hooks.json`](https://github.com/Mint-Security/open-kitchen/blob/36b269549d43a7216492d3b67d37dbc0a1e74645/plugins/dividend/hooks/hooks.json)
- **Vendor research; its claims are the vendor's own:** Mint Security,
  ["The Invisible Execute"](https://www.mint.security/blog/the-invisible-execute-how-claude-codes-advanced-skill-patterns-become-blind-spots)
