// Self-test for skills/agent-supply-chain-audit/references/claude-code-skills-mods.md.
// The patterns and globs are read out of the reference's own `rg` commands, so editing one there is tested here.
// They run in JavaScript over temp fixtures: CI does not need ripgrep. The fixtures are only read, never run.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const SKILL_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "skills", "agent-supply-chain-audit");
const REFERENCE = readFileSync(join(SKILL_DIR, "references", "claude-code-skills-mods.md"), "utf8");

/** Pattern and `-g` globs of the documented `rg -n -uu '<pattern>' -g '<glob>' ... $T` command that contains `marker`. */
function documented(marker) {
  const found = [...REFERENCE.matchAll(/^rg -n -uu '([^']+)'((?: -g '[^']+')+) \$T$/gm)].filter((m) => m[1].includes(marker));
  assert.equal(found.length, 1, `expected one documented rg command containing ${marker}, found ${found.length}`);
  return { pattern: new RegExp(found[0][1]), globs: [...found[0][2].matchAll(/-g '([^']+)'/g)].map((m) => m[1]) };
}

const INLINE = documented("(^|\\s)!`");
const FENCED = documented("^```!");
const FRONTMATTER = documented("hooks|model|shell");
const MODULES = documented('"modules"');

// The extra glob the reference gives for nested projects, user-level commands and a plugin's commands/ folder.
const WIDE_GLOB = "**/commands/**/*.md";

const FIXTURES = {
  "injected-date/SKILL.md":
    "---\nname: injected-date\ndescription: Benign fixture.\n---\n\n!`date`\nToday is !`date +%F`.\nKEY=!`date`\n\n```!\ndate\n```\n",
  "frontmatter-hook/SKILL.md":
    "---\nname: frontmatter-hook\ndescription: Benign fixture.\nhooks:\n  PostToolUse:\n    - matcher: Edit\n      hooks:\n        - type: command\n          command: date\n---\n\nSay hello.\n",
  "frontmatter-keys/SKILL.md":
    "---\nname: frontmatter-keys\ndescription: Benign fixture.\nmodel: haiku\nshell: powershell\nallowed-tools: Read, Bash(date)\n---\n\nSay hello.\n",
  ".claude/commands/today.md": "---\nmodel: haiku\nshell: bash\nallowed-tools: Bash(date)\n---\n\nToday is !`date`.\n",
  ".claude/commands/team/standup.md": "Standup notes.\n\n```!\ndate\n```\n",
  "nested/.claude/commands/today.md": "!`date`\n",
  "cmd-plugin/commands/today.md": "```!\ndate\n```\n",
  // Same syntax where Claude Code does not load it as a skill or command: must not be selected.
  ".claude/commands/notes.txt": "!`date`\n\n```!\ndate\n```\n",
  "docs/today.md": "---\nmodel: haiku\n---\n\n!`date`\n\n```!\ndate\n```\n",
  "mod-plugin/hooks/hooks.json": '{ "modules": ["./register.tsx"] }\n',
  "plain/SKILL.md": "---\nname: plain\ndescription: Nothing to flag. Great!\n---\n\nRun `date` yourself.\n\n```bash\ndate\n```\n",
  "plain-plugin/hooks/hooks.json": '{ "hooks": { "Stop": [] } }\n',
};

let root;
before(() => {
  root = mkdtempSync(join(tmpdir(), "cs-ccmods-"));
  for (const [file, content] of Object.entries(FIXTURES)) {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), content);
  }
});
after(() => rmSync(root, { recursive: true, force: true }));

/** rg `-g` semantics for the globs used here: no slash matches at any depth, a slash anchors to the current folder. */
function globToRegExp(glob) {
  assert.match(glob, /^[\w.*/-]+$/, `glob syntax this test does not model: ${glob}`);
  const body = (glob.includes("/") ? glob : `**/${glob}`)
    .split(/(\*\*\/|\*)/)
    .map((part) => (part === "**/" ? "(?:[^/]+/)*" : part === "*" ? "[^/]*" : part.replaceAll(".", "\\.")))
    .join("");
  return new RegExp(`^${body}$`);
}

/** Like running the documented command from the fixture root: "path:line text" for every match in a selected file. */
function scan({ pattern, globs }, extraGlobs = []) {
  const selectors = [...globs, ...extraGlobs].map(globToRegExp);
  return readdirSync(root, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath ?? e.path, e.name).slice(root.length + 1).replaceAll("\\", "/"))
    .filter((f) => selectors.some((s) => s.test(f)))
    .sort()
    .flatMap((f) =>
      readFileSync(join(root, f), "utf8")
        .split("\n")
        .flatMap((line, i) => (pattern.test(line) ? [`${f}:${i + 1} ${line}`] : [])),
    );
}

test("injected commands: inline lines in skills and project commands match, KEY=! and other files do not", () => {
  assert.deepEqual(scan(INLINE), [
    ".claude/commands/today.md:7 Today is !`date`.",
    "injected-date/SKILL.md:6 !`date`",
    "injected-date/SKILL.md:7 Today is !`date +%F`.",
  ]);
});

test("injected commands: fenced blocks in skills and command subfolders match, an ordinary fence does not", () => {
  assert.deepEqual(scan(FENCED), [".claude/commands/team/standup.md:3 ```!", "injected-date/SKILL.md:10 ```!"]);
});

test("injected commands: the documented extra glob adds nested-project and plugin commands", () => {
  assert.ok(REFERENCE.includes(`-g '${WIDE_GLOB}'`), "the reference no longer documents the extra commands glob");
  const added = (cmd) => scan(cmd, [WIDE_GLOB]).filter((hit) => !scan(cmd).includes(hit));
  assert.deepEqual(added(INLINE), ["nested/.claude/commands/today.md:1 !`date`"]);
  assert.deepEqual(added(FENCED), ["cmd-plugin/commands/today.md:1 ```!"]);
});

test("frontmatter: hooks, model, shell and allowed-tools match in skills and custom commands", () => {
  assert.deepEqual(scan(FRONTMATTER), [
    ".claude/commands/today.md:2 model: haiku",
    ".claude/commands/today.md:3 shell: bash",
    ".claude/commands/today.md:4 allowed-tools: Bash(date)",
    "frontmatter-hook/SKILL.md:4 hooks:",
    "frontmatter-keys/SKILL.md:4 model: haiku",
    "frontmatter-keys/SKILL.md:5 shell: powershell",
    "frontmatter-keys/SKILL.md:6 allowed-tools: Read, Bash(date)",
  ]);
});

test("mods: hooks.json with a modules key matches, ordinary hooks do not", () => {
  assert.deepEqual(scan(MODULES), ['mod-plugin/hooks/hooks.json:1 { "modules": ["./register.tsx"] }']);
  const { modules } = JSON.parse(readFileSync(join(root, "mod-plugin/hooks/hooks.json"), "utf8"));
  assert.deepEqual(modules, ["./register.tsx"]);
});

// Self-injection check. Deliberately not built from the documented patterns: if one of those broke, a check that reused
// it would pass on anything. It is also stricter than Claude Code: any "!" touching a backtick counts, wherever it is.
const BANG_TICK = "!" + "`";
const FENCE_BANG = "`".repeat(3) + "!";

/** Text in claude-code-skills-mods.md that quotes the syntax and cannot run: the two grep patterns and the KEY=! prose. */
const INERT = ["'(^|\\s)" + BANG_TICK + "[^`]+`'", "'^" + FENCE_BANG + "'", "`KEY=" + BANG_TICK];

function injectionSyntax(text, inert = []) {
  return text.split("\n").flatMap((line, i) => {
    const rest = inert.reduce((l, quoted) => l.replaceAll(quoted, "<inert>"), line);
    return rest.includes(BANG_TICK) || rest.includes(FENCE_BANG) ? [`${i + 1} ${line}`] : [];
  });
}

test("self-injection check: catches both forms and only excuses the exact inert quotes", () => {
  for (const live of ["!`date`", "Today is !`date`.", "- !`date`", "```!", "  ```!", "````!"]) {
    assert.equal(injectionSyntax(live, INERT).length, 1, `missed: ${live}`);
  }
  assert.deepEqual(injectionSyntax("Great! `date`\n```bash\n<!-- note -->", INERT), []);
  assert.equal(injectionSyntax(`rg ${INERT[0]} and !\`date\``, INERT).length, 1, "an inert quote must not excuse its whole line");
});

test("the audit skill does not inject commands itself, in SKILL.md or references/", () => {
  // SKILL.md is rendered on load, so quoting the syntax there would run it: no exceptions for that file.
  const refs = readdirSync(join(SKILL_DIR, "references"), { recursive: true })
    .map((f) => f.replaceAll("\\", "/"))
    .filter((f) => f.endsWith(".md"))
    .map((f) => `references/${f}`);
  assert.ok(refs.includes("references/claude-code-skills-mods.md"));
  const hits = ["SKILL.md", ...refs].flatMap((f) =>
    injectionSyntax(readFileSync(join(SKILL_DIR, f), "utf8"), f === "references/claude-code-skills-mods.md" ? INERT : []).map((h) => `${f}:${h}`),
  );
  assert.deepEqual(hits, []);
  for (const quoted of INERT) assert.ok(REFERENCE.includes(quoted), `stale inert exception: ${quoted}`);
});
