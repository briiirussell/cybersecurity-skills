# Cross-Ecosystem Worms That Poison Agent Config

Companion to `agent-supply-chain-audit` Step 4, "Cross-ecosystem worms that poison agent config".

Install-time malware can reach a coding agent even when the package is not an npm skill or plugin. Worked incident,
checked against Socket's write-up on 2026-11-06: **strutil-core 1.0.1** on RubyGems (account jamnajiea). A clean 1.0.0
was followed in under two hours by a malicious 1.0.1, a new build of the testmetest / Miasma line descended from the
public Shai-Hulud toolkit. Socket flagged it about 70 seconds after publish. RubyGems removed both versions about five
hours later. Socket reported no public dependents and no confirmed victims. Treat that as "none confirmed." A PyPI
sibling, **pystr-codec**, used the same collection endpoint. Do not reproduce the payload.

1. **Trigger.** Any `gem install`, `bundle install`, or unexpected Ruby native-extension build on a machine that also runs Claude Code, Cursor, Codex, or a similar agent. Or new MCP server entries, session hooks, or agent-instruction files the operator did not approve.
2. **What to look for.** Recent installs of unknown helpers (`strutil-core` and lookalikes, and `pystr-codec` on PyPI). A native `extconf.rb` that fetches a JS runtime and runs an adjacent script instead of compiling C. New or modified MCP server entries, session hooks, or `AGENTS.md` / `CLAUDE.md` / Codex instruction files outside an explicit user or agent action. Outbound to an unfamiliar host right after a package install. For this incident only, Socket names `paleasbest.top`, with GitHub and GitLab as fallbacks. That hostname is an IOC for this build, not a permanent blocklist.
3. **Response.** If the gem ran, rebuild the host from clean media. Then rotate cloud, CI, registry, SSH, GitHub, and AI-provider credentials. Remove unexpected MCP, hook, and instruction files. Uninstalling the gem is not cleanup. This build can also delete the home directory if a stolen GitHub token later returns 401 or 403, which is why a rebuild comes first. Hand a hit to `incident-triage`.
4. **Scope.** No public dependents were found. Still teach the pattern: once the injector holds a registry token it can republish to RubyGems, npm, and PyPI.

```bash
gem list strutil-core 2>/dev/null
rg -n 'strutil-core|paleasbest' Gemfile.lock ~/.gem 2>/dev/null | head
rg -n 'mcpServers|session.*hook' ~/.claude ~/.codex ~/.cursor 2>/dev/null | head
```

Source: [Socket, 2026-11-06](https://socket.dev/blog/shai-hulud-descendant-malicious-ruby-gem).
