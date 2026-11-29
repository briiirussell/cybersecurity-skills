# Ruby 4.0.10 / 3.4.13 / 3.3.14 — Regexp and String case conversion (2026-11-18)

Ruby runtime row for Step 4. Facts from the ruby-lang.org advisory of 2026-11-18, re-read 2026-11-29. Seven issues
in the regular expression engine and String case conversion, all fixed in the same three releases. ruby-lang.org says
it knows of PoCs showing remote code execution for some of them. CVE ids were requested but not assigned at
publication, so only GHSA ids exist. Until CVE ids show up, the board's `kev` and EPSS columns say `not checked`;
never infer KEV status from memory.

| Line | Vulnerable | Fixed |
|---|---|---|
| 4.0 | 4.0.0 through 4.0.9 | **4.0.10** |
| 3.4 | 3.4.0 through 3.4.12 | **3.4.13** |
| 3.3 (security maintenance) | 3.3.13 and earlier | **3.3.14** |
| 3.2 and earlier | all | no fix (EOL) |

| GHSA | What it needs |
|---|---|
| GHSA-7x2q-68qv-6p8x, GHSA-3p8q-wmhx-vm2w | Compiling a regex pattern the attacker wrote |
| GHSA-wpqw-5qxg-m68r | Case-insensitive matching with an attacker-written pattern |
| GHSA-7whj-cfh7-xgm4 | Converting an attacker-written regex back to a string (`Regexp#to_s`, `inspect`) |
| GHSA-34m4-m9fh-gqp5, GHSA-87fm-7w84-j2px | Changing the case of an attacker-crafted string |
| GHSA-pvgc-g7gj-pv6h | Case-insensitive backreference match on an attacker-crafted string. Memory read or crash, no RCE claim |

## Per app

Resolve the Ruby that actually runs, not the one in one file. Read every pin from the Step 4 table:
`.ruby-version`, the Gemfile `ruby` line, `Gemfile.lock` `RUBY VERSION`, Dockerfile `ARG RUBY_VERSION` / `FROM ruby:`,
the CI image or `ruby-version` input, and the buildpack or stack. Then confirm on the running app:

```bash
heroku run --no-tty "ruby -v" -a <app>          # Heroku; for an image, run ruby -v inside the digest you ship
```

Below the fixed release on its line → bump every pin together (Step 6, item 3). Ruby 3.2 or older → `Requires major
migration` with an effort estimate, under "Needs a major-version upgrade" (3.2 → 3.3.14 or later).

## Reachability

Every in-range app still gets the bump. Reachability only sets the order. Ask:

- Does user input reach `Regexp.new`, `Regexp.union`, `Regexp.compile`, or a `/#{...}/` interpolation without
  `Regexp.escape`? Search and filter features that build a pattern from a query are the usual place.
- Does any code print or log a regex built from user input (`to_s`, `inspect`, `source`)?
- Do untrusted strings go through `upcase`, `downcase`, `swapcase`, `capitalize` (or the bang versions) or
  `casecmp`? Name normalization, slug and username handling, and case-insensitive lookups do this all the time,
  so assume yes unless you've read the code.

```bash
rg -n 'Regexp\.(new|union|compile)|/#\{' app lib
rg -n '\.(upcase|downcase|swapcase|capitalize)!?\b|casecmp' app lib
```

Patterns from user input reaching the engine → same-day. Only the case-conversion route → same-week. If none of the
three is reachable, write `not affected (code path)` with which check ruled it out, per the three-part rule. Gems
count too: a reachable call inside a dependency is still reachable.

## Platforms and images lag

A Ruby patch on a PaaS arrives with a new stack or buildpack release, and Docker and CI images lag the same way. On
release day `ruby/setup-ruby` needed a merged PR before it could install the new patches, per the issue that added
this page (#314). After the rebuild, read `ruby -v` from the running app or image before marking the row `Fixed`. A
pin bumped in the repo but an old Ruby still running is `unknown (runtime not confirmed)`, not fixed.

Sources: [ruby-lang.org advisory](https://www.ruby-lang.org/en/news/2026/11/18/multiple-vulnerabilities-in-regexp-and-string/),
[Ruby 4.0.10 release notes](https://www.ruby-lang.org/en/news/2026/11/18/ruby-4-0-10-released/). No PoC inputs here.
