# Package-Source Redirection, Agent Extensions, Shipped Bytecode, and Bare-Name Installs

Companion to `dependency-audit` Steps 1 and 4. Covers four supply-chain surfaces that manifest-and-lockfile audits miss:

1. config that **adds or replaces where packages come from** (registry, index, mirror)
2. **agent extensions** (MCP servers, skills, plugins) that run code fetched at launch, often unpinned
3. **compiled Python bytecode** shipped without matching source
4. **install lines in skills and docs** that send a local or private package name to the public registry

Detection ideas adapted (paraphrased) from NVIDIA SkillSpector's dependency-source-redirection, MCP rug-pull, and supply-chain patterns (Apache-2.0). The greps here are written for this repo.

## 1. Package-source redirection

A changed source means every package name now resolves somewhere else. That's how dependency confusion and registry hijacks work, and a one-line `.npmrc` change in a PR is easy to miss. Check committed config files, CI env, Dockerfiles, and install scripts, since redirection often lives in `ENV` lines or `run:` steps rather than in the config file.

| Ecosystem | Config file / setting | CLI form | Env-var form |
|---|---|---|---|
| npm | `.npmrc`: `registry=`, scoped `@scope:registry=`, `//host/:_authToken` | `npm config set registry ...`, `npm install --registry ...` | `NPM_CONFIG_REGISTRY`, `npm_config_registry`, `NPM_CONFIG_@SCOPE:REGISTRY` |
| pnpm | `.npmrc` (same keys), `pnpm-workspace.yaml` | `pnpm config set registry ...` | same `npm_config_*` vars |
| Yarn v1 | `.yarnrc`: `registry "..."` | `yarn config set registry ...` | `YARN_REGISTRY`, `npm_config_registry` |
| Yarn Berry | `.yarnrc.yml`: `npmRegistryServer`, `npmScopes.<scope>.npmRegistryServer`, `unsafeHttpWhitelist` | `yarn config set npmRegistryServer ...` | `YARN_NPM_REGISTRY_SERVER` |
| pip | `pip.conf` / `pip.ini` / `requirements*.txt`: `index-url`, `extra-index-url`, `--index-url`, `--extra-index-url`, `--trusted-host`, `--find-links` | `pip config set global.index-url ...` | `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_TRUSTED_HOST`, `PIP_FIND_LINKS` |
| uv | `pyproject.toml` `[[tool.uv.index]]`, `uv.toml` | `uv pip install --index-url / --extra-index-url` | `UV_INDEX_URL`, `UV_EXTRA_INDEX_URL`, `UV_INDEX`, `UV_DEFAULT_INDEX` |
| Poetry | `pyproject.toml` `[[tool.poetry.source]]` (`priority = primary / supplemental / explicit`) | `poetry source add ...` | `POETRY_REPOSITORIES_<NAME>_URL` |
| Maven | `settings.xml` `<mirrors>` / `<mirrorOf>`, `pom.xml` `<repositories>` / `<pluginRepositories>` | `mvn -s custom-settings.xml` | `MAVEN_OPTS`, `MAVEN_ARGS` pointing at a different settings file |
| Gradle | `repositories { maven { url ... } }`, `settings.gradle` `dependencyResolutionManagement`, `init.gradle` | `--init-script` | `GRADLE_USER_HOME` (relocates `init.d` scripts) |
| Cargo | `.cargo/config.toml`: `[source.crates-io] replace-with = ...`, `[source.<name>]`, `[registries.<name>]` | `cargo install --registry / --index` | `CARGO_REGISTRIES_<NAME>_INDEX`, `CARGO_REGISTRY_DEFAULT`, `CARGO_SOURCE_*` |
| Go | `go.env`, `go.mod` `replace` | `go env -w GOPROXY=...` | `GOPROXY`, `GONOSUMDB`, `GOPRIVATE`, `GOINSECURE`, `GOSUMDB=off` |
| RubyGems / Bundler | `Gemfile` `source`, `.gemrc` `:sources:`, `.bundle/config` `BUNDLE_MIRROR__*` | `bundle config set mirror.https://rubygems.org ...` | `BUNDLE_MIRROR__RUBYGEMS__ORG` |
| Composer | `composer.json` `repositories` | `composer config repositories.<name> ...` | `COMPOSER_MIRROR_PATH_REPOS` |
| NuGet | `nuget.config` `<packageSources>` (and missing `<clear/>`) | `dotnet nuget add source ...` | |

```bash
# Config files that set or replace a source
grep -rnE "^\s*(@[^:]+:)?registry\s*=|npmRegistryServer|unsafeHttpWhitelist|^\s*registry\s+\"" \
  --include=".npmrc" --include=".yarnrc" --include=".yarnrc.yml" . 2>/dev/null | grep -v node_modules
grep -rnE "(extra-)?index-url|trusted-host|find-links|\[\[tool\.(poetry\.source|uv\.index)\]\]" \
  --include="pip.conf" --include="pip.ini" --include="requirements*.txt" --include="pyproject.toml" --include="uv.toml" . 2>/dev/null
grep -rnE "<mirror>|<mirrorOf>|<repository>|<pluginRepository>" --include="settings.xml" --include="pom.xml" . 2>/dev/null
grep -rnE "replace-with|^\[source\.|^\[registries\." .cargo/ 2>/dev/null
grep -rnE "<packageSources>|<add key=" --include="nuget.config" --include="NuGet.Config" . 2>/dev/null

# CLI and env-var forms in CI, Dockerfiles, scripts
grep -rnE "(npm|pnpm|yarn|pip|uv|poetry|bundle|composer|dotnet nuget|go env) (config set|source add|config repositories|add source|-w GOPROXY)|--(extra-)?index-url|--registry[ =]|NPM_CONFIG_REGISTRY|npm_config_registry|YARN_(NPM_)?REGISTRY|PIP_(EXTRA_)?INDEX_URL|PIP_TRUSTED_HOST|UV_(EXTRA_)?INDEX|POETRY_REPOSITORIES_|CARGO_REGISTR(Y|IES)_|GOPROXY|GONOSUMDB|GOINSECURE|GOSUMDB=off|BUNDLE_MIRROR" \
  .github/ .gitlab-ci.yml .circleci/ Dockerfile* docker-compose*.y*ml Makefile scripts/ *.sh 2>/dev/null
```

**How to judge a hit:**
- An org's private registry for its own scope (`@acme:registry=https://npm.acme.internal`) is normal. Record it in the inventory, then check the scope is reserved on the public registry too.
- **`extra-index-url` is the dependency-confusion pattern.** pip consults every index and takes the highest version it finds, so a public package with the same name as a private one and a higher version wins. Prefer one `index-url` pointing at a proxy that serves both, or uv's per-index pinning / Poetry `priority = "explicit"` sources bound to specific packages.
- A **default-registry replacement** (`registry=`, `replace-with`, `GOPROXY`, Maven `mirrorOf *`) pointing at a host the org doesn't control, or over plain `http://`, or added in the PR under review, is a candidate finding. Show who controls the host and which builds use the config.
- `--trusted-host`, `unsafeHttpWhitelist`, `GOSUMDB=off`, `GONOSUMDB`, and `GOINSECURE` turn off transport or checksum verification. Record which packages they cover.
- Tokens in `.npmrc` (`_authToken=`) committed to the repo are a `secrets-audit` finding.

## 2. Agent extensions inventory

Coding agents load code at launch from MCP configs, installed skills, and plugin marketplaces. That code runs with the developer's (or CI's) filesystem and credentials, so it belongs in the dependency inventory.

**Where to look:**

```bash
# MCP server configs (project and user scope)
ls -la .mcp.json .cursor/mcp.json .vscode/mcp.json .gemini/settings.json .codex/config.toml \
  ~/.claude.json ~/.cursor/mcp.json "$HOME/Library/Application Support/Claude/claude_desktop_config.json" 2>/dev/null
# Installed skills, rules, and plugins
find . ~/.claude -maxdepth 4 \( -name SKILL.md -o -path "*/.claude/agents/*" -o -path "*/.claude/commands/*" \
  -o -name "*.mdc" -o -name "AGENTS.md" -o -name "plugin.json" -o -name "marketplace.json" \) 2>/dev/null | grep -v node_modules
# Plugin marketplaces and auto-enabled plugins in settings
grep -nE "extraKnownMarketplaces|enabledPlugins|enableAllProjectMcpServers|enabledMcpjsonServers" \
  .claude/settings*.json ~/.claude/settings*.json 2>/dev/null
```

Record each one in the Stack Inventory: name, source (marketplace / repo / registry), version or commit, and the command it launches.

**Unpinned launch commands.** An MCP server launched as `npx -y some-mcp-server` runs whatever version is newest on every start. If the package is compromised or changes hands, the next launch runs the new code with no review step (the "rug pull" pattern).

```bash
# npx / bunx / pnpm dlx without @version (also catches @latest)
rg -n '"(npx|bunx)"|"pnpm",\s*"dlx"|npx\s+-y' .mcp.json .cursor/mcp.json .vscode/mcp.json 2>/dev/null
grep -nE '"(-y|--yes)",\s*"(@[a-z0-9._-]+/)?[a-z0-9._-]+(@latest)?"' .mcp.json .cursor/mcp.json .vscode/mcp.json 2>/dev/null
# uvx / pipx run without ==version
grep -nE '"(uvx|pipx)"' -A3 .mcp.json .cursor/mcp.json 2>/dev/null | grep -vE '==[0-9]'
# docker run without a tag or digest (or with :latest)
grep -nE '"docker"' -A8 .mcp.json .cursor/mcp.json 2>/dev/null | grep -E '"[a-z0-9./-]+(:latest)?"\s*[,\]]' | grep -v '@sha256:'
# Remote MCP servers (code you can't pin at all; review the host and auth instead)
grep -nE '"(url|serverUrl)"\s*:' .mcp.json .cursor/mcp.json 2>/dev/null
```

Pinned looks like `npx -y some-mcp-server@1.4.2`, `uvx some-tool==0.9.1`, `docker run ...image@sha256:<digest>`. Skills and plugins installed from a marketplace should be pinned to a commit or release where the tool allows it.

**Lookalike agent CLI packages.** An agent CLI is a dependency too, in `package.json`, as a global install, or in the install line of a README. Its package name and scope must match the vendor's install docs. `@claudecode/cli` on npm is malware that impersonates Claude Code: every version is affected, there is no fixed version, and the advisory says any computer that installed or ran it should be considered fully compromised ([GHSA-vp2q-gp5r-xh5j](https://github.com/advisories/GHSA-vp2q-gp5r-xh5j), published 2026-11-13; OSV [MAL-2026-19243](https://osv.dev/vulnerability/MAL-2026-19243); no CVE; checked 2026-11-18). The official package is `@anthropic-ai/claude-code`.

```bash
rg -n '"@claudecode/cli"' package.json package-lock.json pnpm-lock.yaml yarn.lock 2>/dev/null
npm ls -g --depth=0 2>/dev/null   # compare each agent CLI's scope with the vendor docs
rg -n 'npm (i|install).*(claude|codex|gemini|copilot)' README* docs/ CONTRIBUTING* 2>/dev/null
```

A hit on `@claudecode/cli` in a lockfile or global install is a confirmed critical: hand the machine to `incident-triage` and rotate from a clean machine. A lookalike in install docs that nobody has run yet is still a finding: fix the docs. `agent-supply-chain-audit` IN5 runs the same check on developer machines.

**Scope boundary:** this skill inventories extensions and checks pinning and provenance. Reviewing what an extension's instructions or tool descriptions tell the agent to do (hidden instructions, overbroad permissions, exfiltration) is `agent-supply-chain-audit`. Hand off each extension that is unpinned or from an unreviewed source.

## 3. Shipped `.pyc` without matching source

Compiled `.pyc` files in a repo or package can carry code that doesn't match any `.py` next to them, and reviewers rarely open them. A `.pyc` with no source, or whose source has changed since compile, is worth a look.

```bash
# Bytecode tracked in git (should almost never be)
git ls-files | grep -E '\.py[co]$|__pycache__/'
# .pyc with no matching .py (handles both __pycache__/name.cpython-3XX.pyc and legacy name.pyc)
find . -name "*.pyc" -not -path "*/.venv/*" -not -path "*/node_modules/*" | while read -r f; do
  base=$(basename "$f" | sed -E 's/\.cpython-[0-9]+(\.opt-[0-9])?\.pyc$|\.pyc$//')
  dir=$(dirname "$f"); [ "$(basename "$dir")" = "__pycache__" ] && dir=$(dirname "$dir")
  [ -f "$dir/$base.py" ] || echo "no source: $f"
done
# Inside a wheel or sdist before publishing / after downloading
unzip -l dist/*.whl 2>/dev/null | grep -E '\.pyc$'
```

Finding when a `.pyc` with no source is imported at runtime (a sibling module imports its name, or it sits on `sys.path` ahead of the source). Otherwise it's a hardening note: remove it and add `__pycache__/` and `*.pyc` to `.gitignore` and the package's exclude list. Other concealed executables (prebuilt `.so` / `.node` / `.exe` / `.jar` files in a source package) deserve the same check: is there a build recipe that produces them from source in this repo?

## 4. Bare-name installs in skills and docs, and the 404 retry loop

A README or `SKILL.md` that says `pip install acme-utils` asks whatever index the client is configured to use for that name, and by default that is the public registry. If `acme-utils` is a folder in this repo or a package on a private registry, the public name may belong to nobody, and whoever registers it gets run by every agent and developer who follows the line. Bloom Security (2026-12-15) lists both as root causes of rotted install targets in agent skills: local packages written as public installs, and private packages with no registry configured.

```bash
# names this repo defines
git ls-files -z -- '*package.json' | xargs -0 jq -r '.name // empty' | sort -u
NAME='(^|[(,[:space:]])name[[:space:]]*='   # also matches setup(name="acme-utils", ...)
rg -n "$NAME" -g pyproject.toml -g setup.cfg -g setup.py -g Cargo.toml .
# install lines in docs, skills and agent rules
S='[[:space:]]+'
INST="(^|[^A-Za-z0-9_.-])(pip[0-9.]*${S}install|uv$S(add|pip${S}install)|(npm|pnpm)$S(i|install|add)|yarn${S}add)${S}[^[:space:]]"
rg -n --hidden -g '*.md' -g '*.mdc' -g '.cursorrules' "$INST" .
# portable, same shell
grep -rnE --include=pyproject.toml --include=setup.cfg --include=setup.py --include=Cargo.toml "$NAME" .
grep -rnE --include='*.md' --include='*.mdc' --include='.cursorrules' "$INST" .
```

The manifest search is a starting list, not a complete one. It misses a name built at run time (`setup(name=NAME)` shows the line but not the value, `setup(**meta)` shows nothing) and metadata a build backend generates. It also prints other `name =` keys, such as a Poetry source. Read every `setup.py` in the repo, matched or not; don't run one to get the name.

Compare whole names, not substrings. Python treats case, `-`, `_` and `.` as the same (`Acme_Utils` is `acme-utils`). Ask the user for the list of private package names; the repo may not show them all.

**Check the effective registry config before you classify a line.** The command alone doesn't show where the name goes. Config files, environment variables, npm scope mappings and a private proxy (§1) can send a bare name somewhere private, and an extra index can send a private-looking command to the public registry. Run the §1 greps, then ask the client from the directory where the line would run:

```bash
# index URLs can embed credentials, so mask them
pip config list | sed -E 's#//[^/@]*@#//***@#g'      # config files and PIP_* variables
npm config get registry
npm config get @acme:registry                        # repeat for each private scope
```

- These show this machine only. Check the CI job, the container and the agent's environment as well: a developer's private `pip.conf` doesn't protect anyone else who follows the line.
- uv doesn't read pip's config. Read its own settings and variables from the §1 table. For Yarn and pnpm, read the committed config files.
- A private proxy counts as private only if it won't serve a public package under the private name. Ask the owner how it handles names it doesn't hold.
- If you can't see the config that applies, the line is `needs_validation`.

**A private package must have no public fallback index.** `--index-url` replaces the main index only. pip still searches every `extra-index-url` from a config file, `PIP_EXTRA_INDEX_URL` or a requirements file, so the public registry can still win on version. Remove those entries for the install and confirm with `pip config list`. If the machine's config can't change, `PIP_CONFIG_FILE=/dev/null pip --isolated install --index-url <private-index> ...` ignores config files and `PIP_*` variables, including any proxy or CA setting they held; `--extra-index-url` lines in a requirements file still apply.

| The package is | Wrong | Right |
|---|---|---|
| In this repo (Python) | `pip install <name>`, `uv add <name>` | `pip install .`, `pip install -e .`, `uv add --editable ./packages/<name>` |
| In this repo (Node) | `npm install <name>` | `npm install ./packages/<name>`, npm workspaces, or `workspace:*` in pnpm, Yarn Berry and Bun |
| On a private index (Python) | `pip install <name>` | `pip install --index-url <private-index> <name>==<version>`, with no extra index from flags, config, environment or requirements files. For uv, an index with `explicit = true` plus a `[tool.uv.sources]` entry |
| On a private registry (Node) | `npm install <name>` | A scoped name with `@acme:registry=<private-registry>` in a committed `.npmrc`. An unscoped name can't be mapped this way: rename it, or use a registry proxy that blocks the public name |

Inside a configured workspace, a bare name can resolve to the local member. Check the workspace config before you flag it, and check where the instruction says to run it: the same line outside the workspace goes to the registry.

**Verdict.** Looking up a name sends it to a public registry, and internal names are sensitive, so ask the owner first. Read metadata only. Never run the install to see what happens.

- The effective config lets the name reach a public registry, the public name is shown to be registerable or belongs to someone else, and an agent, CI job or developer follows the line: `confirmed`, High. A 404 alone doesn't show that a name is registerable. If someone else's package was already installed, hand off to `incident-triage`.
- Config not checked, name not looked up, or claimability not shown: `needs_validation`, with the missing check as the plan.
- The organization owns the public name, or the config everyone uses sends the name only to the private registry, with no public fallback: a hardening note. Make the line explicit.

Fingerprint: `dependency-audit/bare-name-install/<file>/<package>`.

**The 404 retry loop.** A person who gets a 404 usually stops. A coding agent often doesn't: it retries close variants of the name or searches the public registry for something similar, and installs what it finds with nobody reviewing the choice. One dead name becomes several guesses, and any of them may be registered by someone hostile. In Bloom's telemetry, 6% of agent install attempts asked for a package the queried registry doesn't have, so this comes up often.

Check for:

- Skills or agent rules that say to retry, try alternatives, or find a similar package when an install fails.
- Package installs pre-approved with a wildcard (`Bash(npm install:*)`, `Bash(pip install:*)`), so no guess is ever shown to a person.
- Install lines with no version or digest. Pin them: an exact version plus a lockfile or `--require-hashes`, and `@sha256:` for images. An exact version alone doesn't protect a name nobody owns, because whoever claims the name can publish that version.
- No rule for a failed install. On its own this is a hardening note.

Wording to recommend for `AGENTS.md`, `CLAUDE.md` or the skill:

> If a package install returns 404 or "not found", stop. Do not retry with a different name, scope, or registry, and do not search for a similar package. Report the exact name and the file that asked for it, and wait for a person to confirm the right source.

An unexpected 404 is a lead for this audit too. Find the line that asked for the name, then decide whether it is local, private, misspelled or gone. In session or CI logs, a 404 followed by a successful install of a similar name means the second package needs review now. GitHub repos, images and domains named by skills are `agent-supply-chain-audit` SK4.

## Sources

- Bloom Security, ["Skill Rotsquatting: Your Agents Install It. Anyone Can Own It."](https://bloom.security/blog/skill-rotsquatting) (Golan Myers, 2026-12-15): root causes and the 6% figure in §4. Vendor research, as supplied with issue #394, not re-verified. The verdict rules are this repo's.
- NVIDIA SkillSpector (Apache-2.0): [`docs/DEPENDENCY_SOURCE_REDIRECTION.md`](https://github.com/NVIDIA/SkillSpector/blob/main/docs/DEPENDENCY_SOURCE_REDIRECTION.md), [`mcp_rug_pull.py`](https://github.com/NVIDIA/SkillSpector/blob/main/src/skillspector/nodes/analyzers/mcp_rug_pull.py), [README supply-chain patterns](https://github.com/NVIDIA/SkillSpector/blob/main/README.md#supply-chain-10-patterns). Patterns paraphrased; greps written for this repo.
- Alex Birsan, "Dependency Confusion: How I Hacked Into Apple, Microsoft and Dozens of Other Companies" (2021)
- pip documentation, "Secure installs" and `--extra-index-url` notes; Cargo book, "Source replacement"; Maven "Using Mirrors for Repositories"
