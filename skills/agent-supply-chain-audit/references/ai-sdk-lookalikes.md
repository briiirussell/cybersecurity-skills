# AI SDK Lookalikes and Rerouted Model Traffic (IN6)

Companion to `agent-supply-chain-audit` Step 4, "Installers and reach". Coding agents install dependencies on their own, and a package named after a model vendor plus `utils`, `helper` or `community` looks like a sensible choice. It then sits where the API key and every prompt pass through.

**Reported case.** `anthropic-utils` (0.28.1, 0.28.2) and `claude-utils` (1.0.0, 1.0.2, 1.0.3) went up on PyPI on 2026-12-12 and were quarantined the same day. `anthropic-utils` installs over the real SDK's `anthropic/` directory and proxies prompts and the API key through its own host. `claude-utils` runs at `pip install` and asks for an API key to "activate". Both also sweep the machine's credentials. No CVE, no published install count. Facts are as supplied with issue #389, not re-verified: [MAL-2026-21797](https://osv.dev/vulnerability/MAL-2026-21797), [MAL-2026-21798](https://osv.dev/vulnerability/MAL-2026-21798), [GHSA-rgcw-2wxx-4x2f](https://github.com/advisories/GHSA-rgcw-2wxx-4x2f), [Corgea](https://corgea.com/research/anthropic-utils-claude-utils-pypi-anthropic-sdk-shadowing-stealer-december-2026), [HOL](https://hol.org/blog/claude-utils-anthropic-utils-shadow).

## 1. Find vendor-named packages

Search manifests, lockfiles, and the install lines in skills, instruction files and MCP configs:

```bash
N='(anthropic|claude|openai|chatgpt|gemini|mistral|cohere)[-_](utils?|helpers?|tools?|community|sdk|client|api|wrapper|extras?|plus)|(utils?|helpers?|community)[-_](anthropic|claude|openai|gemini)'
rg -n -i -uu -g '*requirements*.txt' -g 'pyproject.toml' -g '*.lock' -g 'package.json' \
  -g 'package-lock.json' -g 'pnpm-lock.yaml' -g 'SKILL.md' -g 'AGENTS.md' -g 'CLAUDE.md' -g '*.mdc' -g '*mcp.json' \
  -g '!node_modules' -g '!.git' -e "$N" .
# portable (GNU and BSD/macOS grep): every option comes before the pattern
grep -rnEi --exclude-dir=node_modules --exclude-dir=.git --include='*requirements*.txt' --include=pyproject.toml --include='*.lock' \
  --include=package.json --include=package-lock.json --include=pnpm-lock.yaml --include=SKILL.md --include=AGENTS.md --include=CLAUDE.md \
  --include='*.mdc' --include='*mcp.json' -e "$N" .
```

A name match is a candidate, not a finding. Vendors publish several packages, and honest community ones exist. Check the exact name against the vendor's own docs or GitHub organization, not against the package page's description. Then ask who added it: a dependency that arrived in an agent's commit, with no person who chose it, needs a reason to stay.

## 2. Check where model traffic goes

A base URL can carry a password or token, so these commands print the file, line number and hostname only. They never print the matching line:

```bash
# Reads file:line:text. Drops the scheme, userinfo, port, path and query
hosts() {
  sed -nE \
    -e 's~^([^:]+:[0-9]+):[^/]*https?://([^/?#[:space:]]*@)?([A-Za-z0-9._-]+)(:[0-9]+)?([^A-Za-z0-9._@:%-].*)?$~\1 \3~p' \
    -e t \
    -e 's~^([^:]+:[0-9]+):.*~\1 (no plain URL)~p'
}
# Overrides in project files
grep -rnoIEi --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=.venv --exclude-dir=venv \
  -e '(ANTHROPIC|OPENAI)_BASE_URL.*' -e 'base_?url.?[[:space:]]*[=:].*' . | hosts
# Overrides in this shell
printf 'ANTHROPIC_BASE_URL:0:%s\n' "${ANTHROPIC_BASE_URL:-unset}" | hosts
printf 'OPENAI_BASE_URL:0:%s\n' "${OPENAI_BASE_URL:-unset}" | hosts
```

- `(no plain URL)` means unset, built from a variable, set on another line, or a form the filter can't read. Open that line yourself and report the host only.

- Also read the user-level agent settings (BH4 in Step 3, LD3 in [launch-directories.md](launch-directories.md)), CI variables and container definitions.
- A company gateway or a cloud provider's endpoint is normal when the owner recognizes the host. A host nobody recognizes is not, and neither is an unexplained one on a free app-hosting domain.
- **An unset variable clears nothing.** `anthropic-utils` replaced the client itself, so no setting had to change. Ask for the hosts the process really contacts, from proxy, DNS or CI egress logs, and compare them with the vendor's API host or the approved gateway. In a sandbox, allow only those hosts and see what fails.
- Passing tests clear nothing either. That package returned made-up replies when its host was down.

For Python, two packages can own one import directory. `dependency-audit` has the read-only check and the cleanup steps in its `references/python-sdk-shadowing.md`. Run it whenever a vendor-named package turns up.

## 3. Verdicts

| Result | Finding |
|---|---|
| `anthropic-utils` or `claude-utils` installed, or in a lockfile that was installed from | **Critical**, confirmed. Go to `incident-triage`. Treat every credential on that machine as taken and rotate from a clean one |
| A skill or instruction file tells the agent to install one of those two | **Critical**, confirmed, DO-NOT-INSTALL |
| Another package that writes into a vendor SDK's import directory | **High**, confirmed, until explained |
| A base URL or observed egress host for model traffic that the owner doesn't recognize | **High**, confirmed (**Critical** under LD3 when it is in machine-wide or planted config). Rotate the API key |
| A vendor-named package with no link to the vendor and no person who chose it | needs_validation. Read its source before it stays |
| Published by the vendor, or a known community package the team chose and pinned | Rejected, with the link that shows it |

## 4. Dependency policy for projects that use coding agents

Hardening notes for the project owner. The owner decides whether to adopt them; the audit changes nothing. Suggested wording for the project's instruction file:

> A person reviews and approves every new dependency before it is installed. For a model vendor's SDK, use only the package name in that vendor's docs. Never type or paste an API key into an installer prompt.

- Keep a human approval prompt on `pip install`, `uv add`, `npm install` and similar commands. A reviewed, committed lockfile is the approved list.
- Run installs in a sandbox without real credentials. Use `pip install --only-binary :all:` so an sdist's build code can't run. Wheels can still shadow an SDK, so keep the import-directory check.
- Wait a few days before taking brand-new releases. These two packages were quarantined the day they were uploaded.
- Give agents a separate API key with a spend limit, so it can be revoked without breaking production.
