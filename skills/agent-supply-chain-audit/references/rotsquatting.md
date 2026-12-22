# Rotted install targets (SK4)

Loaded from `agent-supply-chain-audit` Step 2. A skill can be honest and still hand the machine to a stranger: it names
a package, repo, image or domain that no longer exists, or never did, and whoever registers that name next decides what
the agent installs. Check every install target in the skills, instruction files and MCP configs you inventoried.

Reported case: Bloom Security,
["Skill Rotsquatting: Your Agents Install It. Anyone Can Own It."](https://bloom.security/blog/skill-rotsquatting)
(Golan Myers, 2026-12-15). Vendor research, not re-verified here.

- **Scale.** Over 1.5 million skills on five marketplaces and 925,065 public GitHub repos scanned. 10,185 skills had at
  least one rotted reference, to 5,377 distinct missing names. 56 of the affected repos had over 1,000 stars and 11 had
  over 10,000, so stars don't clear a reference.
- **Open to claim.** 2,692 of those names, used by 5,183 skills, could be registered by anyone with a free account: 960
  PyPI projects, 696 npm packages or scopes, 442 domains, 440 GitHub accounts or repos, 106 crates, gems, Go modules and
  VS Code publishers, 33 Docker Hub namespaces, 10 GitHub Pages sites and 5 Homebrew taps.
- **Shared failure.** 337 skills pointed at one deleted GitHub account. 549 named packages that don't exist under
  `@anthropic/`; the official scope is `@anthropic-ai/`, and an unrelated account holds `@anthropic`.
- **Real traffic.** Bloom registered over 870 of the names as harmless placeholders and recorded over 200,000 downloads
  in 48 hours. In its runtime telemetry, 6% of agent install attempts asked for a package the queried registry didn't have.

## Four ways a target rots

| Class | What happened | Typical sign |
|---|---|---|
| **Vanished** | The account was deleted or renamed, the package unpublished, or the domain expired | The target worked when the skill was written. After a GitHub rename the old URL still redirects to the new owner, so the reference looks healthy until someone claims the old handle |
| **Misplaced** | An internal package is installed by bare name with no private registry configured | A company-style name, and no index, scope mapping or proxy next to the command |
| **AI slop** | A model invented the name, or used the wrong vendor scope | A plausible name the vendor's docs never mention, such as anything under `@anthropic/` |
| **Local** | A package in the same repo is written as a registry install | The name matches a `pyproject.toml` or `package.json` in that repo |

## Step A — Extract the targets (offline)

Fill the Bash array `D` from the Step 1 inventory ([locations.md](locations.md)), as in [skill-origin.md](skill-origin.md).
For this check it also holds the instruction files and MCP configs, not only skill directories.

```bash
D=(./skills-under-review ./AGENTS.md ./.mcp.json)   # one quoted entry per inventoried folder or file
```

Always expand it as `"${D[@]}"` and never leave it empty. A quoted `~` does not expand; write the full path.

Set the patterns in the same shell as `D`. They are plain ERE, so `rg` and `grep -E` read them the same way.
`[[:space:]]+` covers tabs and repeated spaces, and the leading group is a portable word boundary.

```bash
B='(^|[^A-Za-z0-9_.-])'; S='[[:space:]]+'
PKG="$B((npm|pnpm)$S(i|install|add|exec|dlx|x)|npx|pnpx|yarn$S(add|dlx|global${S}add)|bunx|bun$S(i|install|add|x)|deno$S(run|install|add|x)|pip[0-9.]*${S}install|pipx$S(install|run)|uvx|uv$S(add|pip${S}install|tool$S(install|run))|cargo$S(install|add)|gem${S}install|go$S(install|get|run)|code${S}--install-extension)${S}[^[:space:]]"
MCP='"?command"?[[:space:]]*[:=][[:space:]]*"([^"]*/)?(npm|npx|pnpm|pnpx|yarn|bun|bunx|deno|pip[0-9.]*|pipx|uv|uvx|docker|podman|cargo|go)(\.cmd|\.exe)?"'
GIT="(github\.com[/:]|raw\.githubusercontent\.com/)[A-Za-z0-9-]+/[A-Za-z0-9._-]+|[A-Za-z0-9-]+\.github\.io|brew$S(tap|install)${S}[A-Za-z0-9-]+/[A-Za-z0-9._/-]+"
IMG="$B(docker|podman)$S(run|pull)[[:space:]]|ghcr\.io/|cdn\.jsdelivr\.net/|unpkg\.com/"
URL='https?://[A-Za-z0-9.-]+'
```

**SK4a: packages and runners.**

```bash
rg -n -L -uu -g '!node_modules' "$PKG" "${D[@]}"
rg -n -L -uu -g '!node_modules' -C6 "$MCP" "${D[@]}"   # locates the entry only
# wrong vendor scope; the official one is @anthropic-ai/
rg -n -L -uu -g '!node_modules' '@anthropic/' "${D[@]}"
```

An MCP entry splits the command over `command` and `args`: `{"command":"npm","args":["exec","foo"]}` installs `foo`.
Six lines of context can miss `args`, so read the full array of every entry. `jq` prints each one whole, at any depth,
and leaves out `env`:

```bash
find -L "${D[@]}" -type f -name '*.json' -not -path '*/node_modules/*' -exec \
  jq -c '.. | objects | select(has("command")) | {file: input_filename, command, args}' {} \;
```

`jq` can't parse TOML or JSON with comments; open those files and read the entry. Do the same for a wrapper (`sh -c`,
`cmd /c`) or a runner the pattern doesn't list. Arguments can hold tokens: redact them in the report.

**SK4b: GitHub and Homebrew.**

```bash
rg -n -o -L -uu -g '!node_modules' "$GIT" "${D[@]}"
```

**SK4c: containers, CDNs and domains.**

```bash
rg -n -L -uu -g '!node_modules' "$IMG" "${D[@]}"
# every host, once each
rg -o -I -N -L -uu -g '!node_modules' "$URL" "${D[@]}" | sort -u
```

**Portable versions**, in the same order (the `jq` command above is already portable):

```bash
find -L "${D[@]}" -type f -exec grep -nE "$PKG" /dev/null {} +
find -L "${D[@]}" -type f -exec grep -nE -C6 "$MCP" /dev/null {} +
find -L "${D[@]}" -type f -exec grep -nE '@anthropic/' /dev/null {} +
find -L "${D[@]}" -type f -exec grep -nEo "$GIT" /dev/null {} +
find -L "${D[@]}" -type f -exec grep -nE "$IMG" /dev/null {} +
find -L "${D[@]}" -type f -exec grep -hEo "$URL" {} + | sort -u
```

These find lines, not verdicts. A flag placed between a tool and its subcommand hides the line from the first pattern,
so skim the install sections too. For each hit record the file and line, ecosystem, exact name, owner or scope, version or
digest, and what makes it run: an MCP launch, a hook, a step the agent follows, or a link a person might read. Flags
come before the name (`-y`, `--from`, `-g`), one line can name several packages, and a package can sit in a
`requirements.txt` the skill points at. A template such as `<owner>/<repo>` is not a target.

## Step B — Judge what you can offline

- **Local:** does the name match a manifest in the repo the skill came from? Then the line should be a path or workspace
  install (`pip install .`, `pip install -e .`, `npm install ./packages/<name>`).
- **Misplaced:** is the name internal, and does the effective registry config (flags, config files, environment, proxy)
  still let it reach a public index? The check and the fix are `dependency-audit`'s.
- **Wrong scope or name:** compare with the vendor's own install docs. The skill's text, a search result and a model's
  memory are not sources. A mismatch the vendor's docs establish is `confirmed` without looking the name up.
- **Pin:** use an immutable identifier: a full commit SHA for a git source, a digest (`@sha256:`) for an image, a
  verified artifact hash for a package (lockfile integrity, `--require-hashes`). Git tags, container tags and npm
  dist-tags can be moved. An exact package version isn't enough here either: whoever claims a missing name can publish
  that same version. A SHA, digest or hash can't be re-created with other content.

Two questions, two rules:

- **Is the name available?** This can't be answered offline. Without a lookup, say so and leave it `needs_validation`.
- **Is it the wrong publisher or scope?** The vendor's docs answer this. `@anthropic/` where the vendor documents
  `@anthropic-ai/` is `confirmed`, High, whether or not anyone holds the wrong name today. If you couldn't check the
  vendor's docs either, it is `needs_validation`.

## Step C — Check that it exists (network, ask first)

These lookups send names to a registry, GitHub or DNS. Tell the owner which names go where and wait for a yes, as in
[reputation-lookup.md](reputation-lookup.md). An internal package name is itself sensitive; let the owner drop those.

**Never run the install command to see whether a name exists.** If someone has claimed it, that runs their code. Use
metadata lookups only, and never launch an MCP server or pull an image for this.

| Target | Metadata lookup | How to read it |
|---|---|---|
| npm | `npm view <name> name repository.url maintainers` | A 404 can also mean a private package. For a scoped name, check who holds the scope as well |
| PyPI | HTTP status of `https://pypi.org/pypi/<name>/json` | A 404 is a candidate. Some missing names are reserved or blocked and can't be registered |
| crates.io, RubyGems, Go, VS Code | The registry's page for the exact name | A Go module follows its host: check that GitHub owner or domain |
| GitHub repo | `gh api repos/<owner>/<repo> --jq .full_name` | It follows renames. A different `full_name` means the reference survives on a redirect |
| GitHub owner | `gh api users/<owner> --jq '.login, .created_at'` | A 404 means no visible account, not a free handle: GitHub can reserve or withhold names. A 404 while the repo still resolves means the reference survives only on a redirect |
| GitHub Pages | The owner lookup, for the `<owner>` in `<owner>.github.io` | The site follows the handle, so a missing owner is a candidate only. It is claimable only if the handle is shown to be |
| Homebrew tap | The repo lookup, for `<owner>/homebrew-<tap>` | `brew tap a/b` reads `github.com/a/homebrew-b` |
| Docker Hub, GHCR | The namespace's page; for GHCR, the GitHub owner lookup | GHCR also refuses private images, so a refusal isn't proof of absence |
| jsDelivr, unpkg | The npm or GitHub lookup for the package in the path | The CDN serves whatever the upstream name serves |
| Domain | `dig +short NS <domain>`, then the registry's RDAP or WHOIS record | No DNS answer is not proof; only the registration record shows the domain is unregistered |

- **Existing is not enough.** Match the owner to the vendor's docs. A name first published long after the skill was
  written, or by an account with no link to the project, may already have been claimed by someone else.
- **Missing is not the same as claimable.** Private, reserved, suspended and retired names also return 404. Call a
  name registerable only with evidence separate from the 404: for a domain, an RDAP or WHOIS
  record showing it unregistered; for a package, the registry's published rules, showing the exact name isn't reserved,
  blocked, too close to an existing one or under a scope someone holds; for a GitHub or Docker Hub account, the service
  itself reporting the name available, checked by the owner without completing a sign-up. Otherwise keep it
  `needs_validation` and record what you saw.
- **For GitHub, check the handle and the repo path separately.** If the owner account exists, only that account can
  create the missing repo. If the handle is free, GitHub may still have retired the old `<owner>/<repo>` path.
- **A timeout, rate limit or 403 is no answer.** Keep it `needs_validation`.
- Record the source and date of each lookup. The answer can change the same day.
- **Don't register a name to prove the point or protect it.** Whether to claim one is the owner's decision, under that
  registry's rules.

## Verdicts

| What you found | Finding |
|---|---|
| Lookup shows the target is missing, separate evidence shows it is registerable (Step C), and an active skill, instruction file or MCP config installs or fetches it | `confirmed`, High |
| Lookup shows the target is missing, but nothing shows whether it can be claimed. Includes a GitHub owner, repo or Pages site known only from a 404 | `needs_validation`. Blocker: claimability. Plan: the evidence listed in Step C |
| The first row, and it runs with no person in between: an MCP server started at launch, a hook, a run-on-install directive (SK3) | `confirmed`, Critical |
| The name exists but belongs to someone other than the documented publisher | `confirmed`, High. Critical if a reputation source lists it as malicious (RL1). If it was ever installed, hand off to `incident-triage` |
| Wrong vendor scope or name, such as `@anthropic/` for `@anthropic-ai/`, checked against the vendor's docs | `confirmed`, High, with or without a lookup: the vendor doesn't control what is served there |
| GitHub reference resolves only by redirect, and the old owner handle and repo path are shown to be claimable | `confirmed`, High. With only a 404 on the handle, `needs_validation`. If the same organization still holds the old handle, a hardening note: update the URL |
| Local or internal package written as a bare public install | High when the public name is shown to be registerable or is someone else's, and the effective registry config sends the install there. `needs_validation` when any of that is unchecked. A hardening note when the same organization owns the public name |
| Target missing, and shown not to be registerable | `confirmed`, Low: a broken reference |
| Dead domain or repo in a citation the agent is not told to fetch, run or follow | Low if registerable, otherwise a hardening note |
| No lookup was allowed, or it gave no answer, and the wrong-scope row above doesn't apply | `needs_validation`. Blocker: whether the name exists and who owns it. Plan: the Step C lookup |
| Target exists, the owner matches, no pin | Not SK4. Use the pinning rules (RP1) |

A High here doesn't mean the skill's author is hostile. The per-item verdict is still DO-NOT-INSTALL until the reference
is fixed; say that the reference is the reason. An SK4 item marked `needs_validation` is CAUTION: don't let an agent run
that line yet.

**Fix:** correct the name or scope from the vendor's docs, point at the repo's current owner, pin by SHA, digest or
hash, use a path install for local packages and an explicit registry for private ones, and delete references nobody
needs. Search every other inventoried skill for the same name, since copied text spreads one dead reference widely.

An agent that gets a 404 on an install should stop and ask, not try a similar name. The wording to add to skills and
instruction files is in `dependency-audit`, in the bare-name install section of its source-redirection reference.

## Source

Bloom Security, ["Skill Rotsquatting"](https://bloom.security/blog/skill-rotsquatting), 2026-12-15. Figures are Bloom's,
as supplied with issue #394. The lookup table and verdict rules are this repo's.
