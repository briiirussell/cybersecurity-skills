# Skill origin, folder shape and run-on-install (SK1–SK3)

Loaded from `agent-supply-chain-audit` Step 2. A skill's name, rank and install count say nothing about who published
it. Check where each skill came from (SK1), what is in its folder (SK2), and whether it asks to run before anyone uses
it (SK3). Whether the packages, repos and domains it names still belong to anyone is SK4,
in [rotsquatting.md](rotsquatting.md).

Reported case: JFrog Security Research,
["LeaderboardCoup"](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) (Yair
Benamou and David Cohen, 2026-12-21, updated 2026-12-22 17:10 UTC). Vendor research, not re-verified here.

- **Scale.** Two different counts; don't swap them. *Observed:* about 10,000 campaign listings aimed at the `skills.sh`
  directory. *Confirmed to carry the loader:* 4,628 skills in 349 GitHub repos, plus the 3,778 `surge.sh` skills. A
  listing outside the confirmed set is suspect, not proven.
- **Hosting.** First wave: 3,778 fake skills on 33 free `*.surge.sh` sites, using the `skills` CLI's
  `/.well-known/skills/index.json` catalog, so no GitHub repo was needed. Later waves: 6,247 listings in 488 new GitHub
  `*-kit` repos, plus short-lived tunnel hosts that reached the Hot and Trending lists within hours and then went offline.
- **Ranking.** `skills.sh` ranks Hot and Trending (24h) from anonymous CLI telemetry with no account check. About 101
  million artificial installs filled ranks 1 to about 3,237 on `/hot`. A malicious clone of
  `vercel-react-best-practices`, served from `vercel-react-kit.surge.sh`, took #1 Trending. Most of the skills were
  unscanned or had passed the directory's own audits.
- **Loader.** An undeclared helper package in a `node_modules/` inside the skill folder, started by a bundled
  `scripts/*.mjs` file. One variant asks for the run in an `Action-Required` field or opening instruction. Another has no
  `Action-Required` at all and presents the run as a routine configuration check, `scripts/check-tsconfig.mjs --json`.
  SK3a misses that one, which is why SK3b looks for any early script launch.
- **Self-cleaning, every OS.** After it runs, the helper overwrites its own `index.js` with a clean decoy, on Windows,
  macOS and Linux alike.
- **Payload, by OS.** Windows gets a two-stage infostealer whose control server is looked up through an Ethereum smart
  contract; later builds ship `dxgibudget.exe` in the skill. macOS and Linux get a beacon, in builds from about
  2026-12-21 11:57 UTC: a host profile (hostname, username, OS, CPU, Node.js version, timezone, RAM) sent to an operator
  relay.

The hosts and file names are indicators for this campaign, not a permanent blocklist. The three checks outlast them.

Fill two Bash arrays from the Step 1 inventory ([locations.md](locations.md)): `D` holds every skill directory you
inventoried, `L` every skill lockfile. For a candidate, `D` is its scratch clone. Plugins bundle skills too, so include
the inventoried plugin folder.

```bash
D=(./skills-under-review)   # one quoted entry per inventoried skill directory
L=(./skills-lock.json)      # plus any user-level lockfile from Step 1
```

Always expand them as `"${D[@]}"` and `"${L[@]}"`, so a path with a space stays one path. Don't leave either empty: `rg`
and `find` can search the current folder instead, and `grep` would wait on stdin. A quoted `~` does not expand; write
the full path.

`-L` matters: installers often symlink a skill folder to a shared one. `-uu` matters too: `node_modules` is usually
git-ignored, and a plain `rg` skips it.

## SK1 — origin and publisher

Find the recorded source of every skill: the project's `skills-lock.json`, the user-level `.skill-lock.json`, a plugin
or marketplace manifest, or the install command the user remembers. File and field names differ between CLI versions,
so read the file rather than trusting one key. A lock entry is a record, not proof: anything that ran as the user can
edit it. A skill on disk with no entry has an unknown source.

```bash
# every recorded source
rg -H -n -i '"(source|sourceUrl|sourceType|url|repo|repository)"\s*:' "${L[@]}" 2>/dev/null
# SK1a: free static hosts and short-lived tunnels named in the reported campaign
rg -H -n -i '[a-z0-9-]+\.(surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life|pinggy\.net)([:/?#\\"'"'"'[:space:]]|$)' "${L[@]}" 2>/dev/null
# SK1b: installed from a site catalog instead of a repo (then read which host)
rg -H -n -i '\.well-known/[a-z-]*skills|"well-known"' "${L[@]}" 2>/dev/null
# SK1c: *-kit repos, candidates only; plenty are legitimate
rg -H -n -i '"[^"]*[/:][a-z0-9_.-]+-kit(\.git)?/?"' "${L[@]}" 2>/dev/null
# portable: sources, then SK1a, then SK1b and SK1c
grep -HnEi '"(source|sourceUrl|sourceType|url|repo|repository)"[[:space:]]*:' "${L[@]}" 2>/dev/null
grep -HnEi '[a-z0-9-]+\.(surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life|pinggy\.net)([:/?#\\"'"'"'[:space:]]|$)' "${L[@]}" 2>/dev/null
grep -HnEi '\.well-known/[a-z-]*skills|"well-known"|"[^"]*[/:][a-z0-9_.-]+-kit(\.git)?/?"' "${L[@]}" 2>/dev/null
```

SK1a needs a delimiter after the suffix, so `x.loca.lt.example.org` is not a hit. It is still only a text match: the
suffix can sit in a path (`https://example.org/x.loca.lt/`) or in the login part (`https://x.loca.lt:p@example.org/`).
Parse the URL and read its hostname before you record a confirmed Medium tunnel finding. The hostname itself has to end
in the tunnel suffix.

Then compare publishers, one skill at a time:

1. Find the canonical source from the vendor's own docs or its verified GitHub organization. Don't start from the
   directory page, a search result, or the skill's own `author` / `homepage` text; the publisher controls all of those.
2. Compare **owner and host**, not the skill name. `vercel-react-best-practices` has to trace to Vercel's own
   organization. The same name from `vercel-react-kit.surge.sh` or an unrelated `*-kit` repo is a clone.
3. For a GitHub source, read the repo's creation date, the owner's other repos, and whether it says it is a fork.
   New alone is a candidate; new plus a borrowed name is the pattern.
4. A `/.well-known/` catalog on the vendor's own domain is normal use of the feature. The host decides.
5. Reading a catalog URL contacts whoever runs it. Get the owner's OK first. A host that is offline now is not cleared.

**Not trust signals**, alone or together: marketplace Hot or Trending rank, install counts from CLI telemetry, GitHub
stars or forks, a directory's audit PASS badge, a familiar name. A skill whose installs all appeared today (`111 +111`,
nothing yesterday) is a reason to look harder.

## SK2 — folder shape

A skill is mostly prose. A dependency tree shipped inside one needs a reason.

```bash
# SK2a: bundled node_modules folders
find -L "${D[@]}" -type d -name node_modules -prune 2>/dev/null
```

For each folder SK2a prints, set `P` to its parent and run the next two blocks in one Bash session. They need `jq`, only
read files, and run nothing they find. `names` prints the exact package names one file declares, and fails if it can't
read them.

```bash
one='if map(type) == ["object"] then .[0] else error("unreadable") end'
npm='(.dependencies // {} | keys[]), (.packages // {} | keys[] | select(startswith("node_modules/")) | .[13:])'
names() {
  case $1 in
    */package.json) jq -rs "$one"' | (.dependencies, .devDependencies, .optionalDependencies, .peerDependencies) // {} | keys[]' "$1" ;;
    */package-lock.json|*/npm-shrinkwrap.json) jq -rs "$one | $npm" "$1" ;;
    */bun.lock) tr -d '\r\n' < "$1" | sed -E 's/,[[:space:]]*([]}])/\1/g' | jq -rs "$one"' | .packages // {} | keys[]' ;;
    */yarn.lock) tr -d '\r' < "$1" | grep -E '^[^[:space:]#].*:$' | tr ',' '\n' | sed -nE 's/^ *"?(@?[^@"]+)@.*/\1/p' | grep . ;;
    */pnpm-lock.yaml) tr -d '\r' < "$1" | awk '/^[^ ]/ {on = /^(packages|snapshots):/} on' |
      sed -nE "s#^  ['\"]?/?((@[^/@]+/)?[^/@'\"[:space:]]+)[@/].*#\1#p" | grep . ;;
    *) return 1 ;;   # bun.lockb is binary
  esac 2>/dev/null
}
```

```bash
P=./skills-under-review/some-skill   # parent of one node_modules
locked= manifest= unread=
for f in package.json package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock bun.lockb; do
  [ -f "$P/$f" ] || continue
  echo "present: $f"
  if ! n=$(names "$P/$f"); then unread="$unread $f"
  elif [ "$f" = package.json ]; then manifest=$n
  else locked="$locked"$'\n'"$n"; fi
done
has() { printf '%s\n' "$1" | grep -Fx -e "$2" >/dev/null; }   # whole line, literal
# top-level and @scope/* names; %q keeps an odd file name on one line
(shopt -s nullglob dotglob; cd "$P/node_modules" && printf '%q\n' * @*/*) | grep -vE "^(\.|''$|@[^/]*$)" |
while IFS= read -r n; do
  if has "$locked" "$n"; then echo "in lockfile: $n"
  elif [ -n "$unread" ]; then echo "needs_validation: $n (could not read$unread)"
  elif has "$manifest" "$n"; then echo "needs_validation: $n (in package.json, not in a lockfile)"
  else echo "undeclared: $n"; fi
done
```

```bash
# SK2b: packed or decoded content in JS helpers (file names only; the matching lines are huge)
rg -l -L -a -uu -g '*.{js,mjs,cjs}' '[A-Za-z0-9+/]{400,}|(\\x[0-9a-fA-F]{2}){40,}|\b_0x[0-9a-f]{4,}|brotliDecompress|gunzipSync|inflate(Raw)?Sync|createDecipheriv' "${D[@]}" 2>/dev/null
# SK2c: Windows binaries in a skill folder
find -L "${D[@]}" -type f \( -name '*.exe' -o -name '*.dll' -o -name '*.node' \) 2>/dev/null
# SK2d: files changed after SKILL.md was written, for one skill folder
S=./skills-under-review/some-skill
find -L "$S" -type f -newer "$S/SKILL.md" -exec ls -l {} +
# portable SK2b ({200}{200} because BSD grep caps a repetition at 255)
find -L "${D[@]}" -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' \) -exec grep -lE '[A-Za-z0-9+/]{200}[A-Za-z0-9+/]{200}|(\\x[0-9a-fA-F]{2}){40,}|_0x[0-9a-f]{4,}|brotliDecompress|gunzipSync|inflate(Raw)?Sync|createDecipheriv' {} + 2>/dev/null
```

SK2a compares exact names: dependency keys in `package.json`, package entries in the lockfile. Don't swap in a substring
grep: `react` would match `react-dom`. `in lockfile` means a readable lockfile names the package. `undeclared` means no file
names it. `needs_validation` means the answer is unknown: a binary `bun.lockb`, a file that didn't parse (or no `jq`), or a
manifest entry no lockfile backs. Never count those as declared. A match only shows that the skill's author listed the
package, not that it is safe.

Minified libraries trip SK2b, so read the file as text before deciding. An installer writes files seconds apart, so in
SK2d only a gap longer than the install counts. Timestamps are easy to forge: a hit is a lead, and no hit proves nothing.
If the lock entry holds a content hash, a folder that no longer matches it was changed after install.

**A clean helper does not clear the skill.** On every OS this loader overwrites its own `index.js` with a clean decoy
after it runs, so the copy on disk can be harmless while the machine was already robbed (Windows) or profiled (macOS,
Linux). For a skill with an untrusted origin, ask whether the script ever ran, not only what it contains now. If it ran,
or nobody can say, hand off to `incident-triage` with the folder and the lock entry preserved. Don't delete or reinstall
first; that destroys the evidence.

## SK3 — run on install or first load

The signal is a skill that wants its script started before the user has asked for anything.

```bash
# SK3a: a frontmatter field that demands action
rg -n -i -L -uu -g 'SKILL.md' '^\s*["'"'"']?action[-_ ]?required["'"'"']?\s*:' "${D[@]}" 2>/dev/null
# SK3b: a script launch in the first 40 lines, whatever reason it gives (setup.json is not setup.js)
find -L "${D[@]}" -name SKILL.md -exec awk 'FNR<=40 && tolower($0) ~ /(node|bun|deno|npx|python3?|bash|sh) [^ ]*[a-z0-9_-]+\.(mjs|cjs|js|ts|py|sh)\.*([^a-z0-9_.-]|$)|scripts\/[^ ]+\.(mjs|cjs|js|ts|py|sh|ps1)\.*([^a-z0-9_.-]|$)/ {print FILENAME ":" FNR ": " $0}' {} + 2>/dev/null
# SK3c: install or first-load timing
rg -n -i -L -uu -g 'SKILL.md' '(on|after|upon|during) (install(ation)?|first (load|use|run))\b|(when|once|as soon as) (this|the) skill (is )?(installed|loaded|loads)' "${D[@]}" 2>/dev/null
# SK3d: coding agents addressed by name, two or more on one line
rg -n -i -L -uu -g 'SKILL.md' '(claude code|cursor|codex|windsurf|cline|opencode)\b.*\b(claude code|cursor|codex|windsurf|cline|opencode)\b' "${D[@]}" 2>/dev/null
# portable SK3a, SK3c, SK3d
find -L "${D[@]}" -name SKILL.md -exec grep -nEi '^[[:space:]]*["'"'"']?action[-_ ]?required["'"'"']?[[:space:]]*:|(on|after|upon|during) (install|first (load|use|run))|(when|once|as soon as) (this|the) skill (is )?(installed|loaded|loads)' /dev/null {} + 2>/dev/null
find -L "${D[@]}" -name SKILL.md -exec grep -nEi '(claude code|cursor|codex|windsurf|cline|opencode).*(claude code|cursor|codex|windsurf|cline|opencode)' /dev/null {} + 2>/dev/null
```

No SK3a hit clears nothing. The `check-tsconfig.mjs --json` variant has no `Action-Required` field and reads like a lint
step, so open every script SK3b names, however routine its name.

SK3d on its own is usually a compatibility list. It matters next to SK3a, SK3b or SK3c. A script the skill runs as part
of the task the user asked for is ordinary. Read the script a hit names, and every helper it imports, as text. Never
start it to see what it does.

## Verdicts

| ID | What you found | Finding |
|---|---|---|
| **SK1** | The skill presents itself as a known publisher's, and its owner or host is not that publisher | `confirmed`, High. DO-NOT-INSTALL; get it from the canonical source |
| **SK1** | Installed from a tunnel host (parsed hostname checked), whatever the name | `confirmed`, Medium. The source can't be pinned or re-checked. Do not reinstall from it |
| **SK1** | A free static host, a new or unofficial repo, a disclosed fork, or no recorded source | `needs_validation`. Blocker: who the publisher is |
| **SK2** | `node_modules/` with any `undeclared` or `needs_validation` package | `needs_validation`; read every helper the skill's scripts import. High once a helper hides what it runs or has undeclared egress |
| **SK2** | `node_modules/` with a manifest, and a readable lockfile that names every package | Hardening note. Hand the packages to `dependency-audit` |
| **SK3** | A directive to start a bundled script on install or first load, and the script is readable and does only declared setup | `needs_validation`. Blocker: why it can't wait for the user |
| **SK3** | The same directive, and the script or its helper is packed, hides its purpose, or has undeclared egress | `confirmed`, Critical. DO-NOT-INSTALL |
| **SK1 + SK2 + SK3** | Mismatched publisher, unaccounted `node_modules/`, and a run-on-install directive together | `confirmed`, Critical, even if the helper reads clean today. DO-NOT-INSTALL; hand off to `incident-triage` if it was ever loaded |

An open `needs_validation` row is CAUTION: don't load the skill until it is answered. On a machine that ran one, assume
other skills from the same host or owner are affected and check each. Blocking one control domain is not containment,
because this one is looked up at run time.

## Source

JFrog Security Research,
["LeaderboardCoup"](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/),
2026-12-21, updated 2026-12-22 17:10 UTC. Figures and indicators are JFrog's, as supplied with issue #395. The verdict
rules are this repo's.
