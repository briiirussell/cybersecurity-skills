# Codegen from untrusted specs

Detail for Step 5c. A code generator turns an OpenAPI document, GraphQL schema or similar file into source code. If the
generator doesn't escape a field, whoever writes the spec writes code. Paths, operation names, descriptions, enum values
and defaults are all inputs. Treat a spec you don't own like a dependency: pin it, review its changes, and keep it away
from secrets.

There are two moments when injected code can run:

1. **Generation:** on the machine running the generator, if it loads or executes what it produced.
2. **Use:** wherever the generated client is imported. That includes tests, builds, developer machines and production.

Isolating the generator only covers the first. Reviewing the output before anything imports it covers the second.

## 1. Find the generators

All checks here are read-only. Don't run the generator to test a finding.

```bash
# Declared in any package.json, including workspaces
grep -rnE --include=package.json --exclude-dir=node_modules \
  '"(@sap-cloud-sdk/openapi-generator|@openapitools/openapi-generator-cli|openapi-generator|openapi-typescript|orval|@hey-api/openapi-ts|swagger-typescript-api|graphql-codegen|@graphql-codegen/cli|quicktype|prisma)"' .

# Called from scripts, workflows or containers without being declared
grep -rnE --exclude-dir=node_modules --exclude-dir=.git \
  --include=package.json --include='*.yml' --include='*.yaml' --include='*.sh' --include=Makefile --include='Dockerfile*' \
  'openapi-generator|openapi-typescript|openapi-ts|orval|swagger-typescript-api|graphql-codegen|quicktype|prisma generate' .
```

`prisma` normally reads a schema the team wrote. It matters here only when that schema comes from someone else, or was
introspected from a database someone else controls.

## 2. Find where the spec comes from

```bash
# Remote specs in scripts, generator configs and workflows
grep -rnE --exclude-dir=node_modules --exclude-dir=.git \
  --include=package.json --include=openapitools.json --include='orval.config.*' --include='openapi-ts.config.*' \
  --include='codegen.*' --include='*.yml' --include='*.yaml' --include='*.sh' --include=Makefile \
  'https?://[^[:space:]"]*(openapi|swagger|api-docs|graphql|\.json|\.ya?ml)' .

# Vendored specs, and who last changed them
git ls-files | grep -iE '(openapi|swagger|api-docs)[^/]*\.(json|ya?ml)$|\.graphqls?$'
git log --oneline -5 -- path/to/spec.yaml

# Generated output that git ignores
grep -rnE --include=.gitignore --exclude-dir=node_modules 'generated|codegen|client|sdk' .
git check-ignore -v path/to/generated/client
```

These are leads. Open each hit: a `$schema` URL or a URL inside a spec's `servers:` block isn't a spec source, and a URL
built from variables won't match. Don't filter out lines containing `$schema`: in minified JSON the real spec URL can be
on the same line. For each generator, record the spec source, who can change it, where the generator runs, which
credentials that job or shell holds, and whether the output is committed.

## 3. SAP Cloud SDK for JavaScript: OpenAPI generator

Part of SAP's December 2026 Patch Day (2026-12-08). The generator put `operation.pathPattern` from the OpenAPI spec into
the generated JavaScript without escaping it. A crafted spec could inject JavaScript, leading to OS command execution,
access to environment variables and credentials, and file changes on the machine running the generator or the generated
client.

| Field | Value |
|---|---|
| Package | `@sap-cloud-sdk/openapi-generator` |
| Advisory | CVE-2026-120166 / [GHSA-8h93-fq5g-cghx](https://github.com/SAP/cloud-sdk-js/security/advisories/GHSA-8h93-fq5g-cghx) |
| Severity | Critical, CVSS 3.1 9.6 (vendor score), CWE-94 |
| Affected | >=1.41.0 <4.10.0 |
| Patched | **4.10.0**, the first stable release with the fix |
| Workaround | None. Upgrade |
| Exploitation | None reported, and not on CISA KEV, as of 2026-12-08. Re-check both (Step 2b) |

```bash
npm ls @sap-cloud-sdk/openapi-generator --all --package-lock-only   # npm: reads the lockfile
pnpm why -r @sap-cloud-sdk/openapi-generator                        # pnpm
yarn why @sap-cloud-sdk/openapi-generator                           # yarn
```

Treat a prerelease that sorts below 4.10.0 as affected, and move to 4.10.0 or later. An undeclared `npx` call has no
lockfile entry: find the version in the command, or record it as `needs_validation`.

After upgrading, regenerate the client from a reviewed spec and review the diff. Upgrading the generator doesn't change
code it already wrote. If an affected version processed a spec you can't vouch for, read the existing output for code
that doesn't belong. If you find any, stop and go to `incident-triage`.

## 4. Findings to report

**A. The generator reads a remote or third-party spec in CI or a dev shell that holds secrets.** This applies to any
generator, with or without a known CVE.

- Confirm it by naming who can change the spec, the job or shell that consumes it, and the credential in reach. It also
  needs a way for a spec field to become code: a generator version with a known injection flaw, or an unescaped field
  you traced. Without that, it's `needs_validation` or a hardening note.
- Remediation:
  1. Commit the spec, or pin it by SHA-256 and fail when the hash changes. A pin stops silent changes. It doesn't make
     the first copy safe, so review that one too.
  2. Review spec diffs like code. Look for quotes, backticks, template placeholders, comment markers and line breaks in
     paths, names and descriptions.
  3. Generate in an isolated job with no secrets: `permissions: {}`, no `id-token`, no cloud or registry tokens, no
     deploy environment. If the job must check out a private repo, grant only `contents: read` and set
     `persist-credentials: false`.
  4. Commit the output or pass it on as an artifact. Treat that artifact as untrusted until reviewed (Step 5b).
  5. Review the generated code in the PR before any job with secrets builds, tests or imports it.

**B. The generated client is gitignored and rebuilt on every CI run.** Injected code can ship without appearing in any
diff. Commit the output, or publish it as a reviewed, versioned artifact. If the spec is also remote and unpinned, the
code can change with no commit at all: report it with A. With a reviewed first-party spec, it's a hardening note.

**C. `@sap-cloud-sdk/openapi-generator` resolves to an affected version, >=1.41.0 <4.10.0.** This finding covers that
range only. Recommend the upgrade whatever the spec source is: specs change hands, and a first-party spec can still be
edited by someone with less access than the build has. The version alone doesn't settle the verdict.

Mark it `confirmed` only with evidence for every link in the trace ([verification.md](verification.md)):

1. **Entry:** someone less trusted than the build can change the spec. Name them and how.
2. **Processing:** a generator version in the affected range processes that spec. Cite the resolved version and the
   script, config or workflow line that passes the spec in.
3. **Execution:** the generated code, where injected code would land, reaches something that runs it. Cite the import or
   the step in the build, tests or app, or show that the generator run itself executes it.

If any link is missing, record `needs_validation`. Name the missing fact as the blocker ("who can change this spec?",
"which version does this `npx` call resolve to?", "does anything import the generated client?") and give the owner a
check that answers it. Being able to change the spec isn't enough on its own. A spec that looks first-party only is also
`needs_validation`, not a rejection. An open verdict doesn't hold back the upgrade.

Being a dev dependency doesn't lower the priority by itself. The generator runs where build credentials live, and its
output can ship to production.

Fingerprints: `dependency-audit/ci/<workflow-file>/untrusted-spec-codegen` for A and B (use the script or config file
when no workflow is involved), and `dependency-audit/GHSA-8h93-fq5g-cghx/<lockfile>/@sap-cloud-sdk/openapi-generator`
for C.

## 5. Anti-patterns

- **Fetch and generate in the deploy job.** A workflow downloads a vendor's spec over HTTP and gives it straight to a
  generator, in a job that also holds deploy credentials. Whoever controls that URL, or the connection when it isn't
  HTTPS, supplies input to a job that can deploy.
- **An agent generates a client from a web spec.** Someone asks a coding agent for a typed client, and it runs a
  generator on a spec it found online with the developer's full environment: cloud profiles, registry tokens, SSH agent.
  Have the agent save the spec for review first, then generate in a container or sandbox with no credentials.
- **Validation as a safety check.** A spec can be valid OpenAPI and still carry a hostile string. Schema validation
  doesn't replace review or isolation.

## Sources

- [GHSA-8h93-fq5g-cghx](https://github.com/SAP/cloud-sdk-js/security/advisories/GHSA-8h93-fq5g-cghx) (SAP, 2026-12-08):
  root cause, impact, version range and workaround
- The finding rules, isolation steps and anti-patterns are this repo's
