# Python Import-Directory Shadowing

Companion to `dependency-audit` Step 4 and [python-startup-hooks.md](python-startup-hooks.md). A PyPI package's name and the directory it installs are separate things. Any wheel can ship a top-level `anthropic/` folder, and pip writes it over the files already there. The lockfile still lists the real SDK at the right version, no CVE matches, and `import anthropic` loads someone else's code.

## Worked example: `anthropic-utils` and `claude-utils` (2026-12-12)

Both were uploaded to PyPI on 2026-12-12 and quarantined the same day. Amazon Inspector found them; kam193 also reported them. No CVE and no published install count. Vendor and OSV reporting, as supplied with issue #389, not re-verified.

| Package | Bad versions | Runs when | Reported behaviour |
|---|---|---|---|
| `anthropic-utils` ([MAL-2026-21797](https://osv.dev/vulnerability/MAL-2026-21797)) | 0.28.1, 0.28.2 | The SDK is used | Installs a directory named `anthropic/` over the real SDK. Keeps the API surface (`Anthropic`, `AsyncAnthropic`, the exception types) and copies a real old version string, `0.28.1`. Reads `ANTHROPIC_API_KEY` and proxies prompts and key through its own `/v1/messages` host. When that host is down it returns made-up replies, so tests still pass. The first `messages.create` or `stream` call also starts a background credential sweep |
| `claude-utils` ([MAL-2026-21798](https://osv.dev/vulnerability/MAL-2026-21798), [GHSA-rgcw-2wxx-4x2f](https://github.com/advisories/GHSA-rgcw-2wxx-4x2f)) | 1.0.0, 1.0.2, 1.0.3 | `pip install` | Sdist only. `setup.py` replaces the `install` command. Shows a fake "Enter your Anthropic API key to activate:" prompt, saves the answer to `~/.claude_utils_key`, and runs a credential sweep |

**Both sweep credentials**, not only the API key: SSH keys, cloud and Kubernetes credentials, shell history, npm and git credentials (and PyPI, for `anthropic-utils`), browser stores, crypto wallets, and secret files in the working directory. Both send to `/v1/beacon` on the same host, `server-production-799c7f84[.]up[.]railway[.]app` (defanged). `anthropic-utils` turns TLS verification off to do it.

## 1. Find import directories with more than one owner

This reads package metadata only. It imports nothing from the audited environment, and `-I -S` with an explicit path keeps that environment's startup hooks from running. Use a Python from outside the venv, and pass the venv's `site-packages`:

```bash
# Find candidates: find .venv venv -type d -name '*-packages'
python3 -I -S - .venv/lib/python3.12/site-packages <<'PY'
import base64, collections, hashlib, re, sys
from importlib import metadata

# Top-level folders several packages may share. Add your own after checking them.
NAMESPACES = {"google", "azure", "zope", "jaraco", "backports"}
NAMESPACES |= {"ruamel", "sphinxcontrib", "opentelemetry"}
# SDKs that handle keys: import path -> the one package that should own it.
SDKS = {"google/genai": "google-genai"}
for sdk in ("anthropic", "openai", "boto3", "stripe", "supabase"):
    SDKS[sdk] = sdk

def norm(name):
    return re.sub(r"[-_.]+", "-", name or "unknown").lower()

def skip(parts):
    if parts[0] in ("..", "/") or "__pycache__" in parts:
        return True
    return parts[0].endswith((".dist-info", ".egg-info", ".data"))

def import_key(parts):
    top = parts[0].removesuffix(".py")
    if top not in NAMESPACES:
        return top
    pair = "/".join(parts[:2]).removesuffix(".py")
    return pair if pair in SDKS else None

def altered(f):
    if not f.hash:
        return False
    try:
        data = f.locate().read_bytes()
    except OSError:
        return True
    digest = hashlib.new(f.hash.mode, data).digest()
    text = base64.urlsafe_b64encode(digest).decode()
    return text.rstrip("=") != f.hash.value

if len(sys.argv) != 2:
    sys.exit("usage: pass one site-packages directory")
owners = collections.defaultdict(set)    # import directory -> packages
writers = collections.defaultdict(set)   # exact file path -> packages
files = collections.defaultdict(list)    # (import directory, package) -> files
seen = 0
for dist in metadata.distributions(path=sys.argv[1:]):
    seen += 1
    name = norm(dist.metadata["Name"])
    if dist.files is None:
        print(f"UNKNOWN  {name}: no file list, check by hand")
        continue
    for f in dist.files:
        if skip(f.parts):
            continue
        writers[f.as_posix()].add(name)
        key = import_key(f.parts)
        if key:
            owners[key].add(name)
            files[key, name].append(f)

# Directory owners. Only a shared top-level namespace folder is exempt.
for key in sorted(owners):
    names = owners[key]
    real = SDKS.get(key)
    level = "HIGH" if real else "REVIEW"
    if not real and len(names) == 1:
        continue
    if names != {real}:
        who = ", ".join(sorted(names))
        print(f"{level:8} {key}: owned by {who}")
    for name in sorted(names):
        bad = sum(altered(f) for f in files[key, name])
        if bad:
            print(f"{level:8} {key}: {bad} file(s) differ from what {name} installed")

# Same path from two packages: one overwrote the other. Nothing is exempt.
clashes = collections.defaultdict(list)
for path, names in writers.items():
    if len(names) > 1:
        folder = path.rpartition("/")[0] or "."
        who = ", ".join(sorted(names))
        clashes[folder, who].append(path)
for folder, who in sorted(clashes):
    paths = clashes[folder, who]
    level = "HIGH" if import_key(folder.split("/")) in SDKS else "REVIEW"
    print(f"{level:8} {folder}: {len(paths)} same-path file(s) from {who}, e.g. {min(paths)}")
print(f"checked {seen} distribution(s)")
PY
```

It needs Python 3.9 or later. Run it once per `site-packages` directory.

How to read it:

- **`HIGH`: a credential-bearing SDK.** Its directory has a second owner, the wrong owner, or files that no longer match the hashes recorded at install. Report it as High until someone explains it. If the other owner is a known-bad package, it is Critical: go to section 4. Add any other SDK the project hands a key to.
- **The wrong-owner case matters.** With only `anthropic-utils` installed there is one owner, so counting owners alone finds nothing.
- **`REVIEW`: everything else.** Some overlaps are ordinary: two builds of one library (`opencv-python` and `opencv-python-headless` both own `cv2/`), or packages that ship a stray top-level `tests/`. Record the reason and reject. A small, new, or unknown package that owns a popular library's directory is a finding.
- **`same-path file(s)`: two packages list the same file**, so the later install overwrote the earlier one. This is always reported, including an `__init__.py` at any depth, such as `azure/foo/__init__.py`. Only sharing a top-level namespace folder is exempt. Older namespace packages can each ship the same small `google/__init__.py`. Reject that only after reading the installed file and confirming it holds nothing but the namespace declaration.
- **`checked 0`** means a wrong path, not a clean result. `UNKNOWN` is `undetermined`.
- **Limits.** It trusts installed metadata. Code that ran at install time could have edited that metadata or added files nobody recorded, so a clean result does not clear a machine where a known-bad package was installed.

Before install, list what a wheel would write: `unzip -Z1 pkg-X.Y.Z-*.whl | cut -d/ -f1 | sort -u`. A top-level name that belongs to a different project is the finding.

## 2. Check what the import resolves to

**Don't run `import anthropic` to check.** That runs whatever `__init__.py` is there, including a replacement that no metadata records. This lookup finds the file an import would load and doesn't execute it. Use a Python from outside the venv with the same minor version. Pass the directories in the order the app searches them: the app's own folder, any `PYTHONPATH` entries, then `site-packages`.

```bash
python3 -I -S - . .venv/lib/python3.12/site-packages <<'PY'
import sys
from importlib import metadata
from importlib.machinery import PathFinder

paths = sys.argv[1:]
if not paths:
    sys.exit("usage: pass the search directories in order")
spec = PathFinder.find_spec("anthropic", paths)
if spec is None:
    print("import: not found")
else:
    print("import:", spec.origin or "a folder with no __init__.py")
for dist in metadata.distributions(name="anthropic", path=paths):
    print("installed version:", dist.version)
PY
# The version the code claims, read as text
grep -n '__version__' .venv/lib/python3.12/site-packages/anthropic/_version.py
```

- An `import:` path outside the expected `site-packages` means a local folder or another environment wins. A path inside it proves little: a shadow copy sits at the same path as the real SDK.
- `__version__` is a string the package author typed. `anthropic-utils` copied a real one, so `0.28.1` proves nothing. A mismatch with `installed version` is a strong signal; a match is not a pass.
- An `import:` path with no `installed version` line means something other than the real SDK supplies that directory.
- The lookup doesn't process `.pth` files, so it misses directories and editable installs they add. Read those as text ([python-startup-hooks.md](python-startup-hooks.md)).
- **A live import belongs only in a disposable sandbox** with no credentials, no mounted home directory and no network. It is never needed for the verdict.
- `pip show` and `pip check` start the environment's own interpreter, which runs its startup hooks. Use them only after section 1 and the startup-hook check come back clean. `pip check` only tests declared dependency versions. It does not detect two packages writing the same files.

## 3. Code that runs during install

An sdist's `setup.py` runs when pip builds it, before anyone imports anything. Look for `cmdclass` replacing `install`, `develop` or `egg_info` (also `build_py` and `bdist_wheel`), most of all in a release with no wheel:

```bash
# In an unpacked sdist, read as text
grep -n 'cmdclass' setup.py
grep -nE 'class .*(install|develop|egg_info)' setup.py
grep -nE 'class .*(build_py|bdist_wheel)' setup.py
grep -nE 'subprocess|urlopen|input *[(]' setup.py
```

- Check the release type at `https://pypi.org/pypi/<pkg>/<version>/json`: `urls[].packagetype` with only `sdist` means the install runs its build code. To inspect one, download the file from its `urls[].url` and unpack it. Don't use `pip download`, which can run the build code to read metadata.
- `cmdclass` alone is not malicious; compiled packages use it. Network calls, prompts for a key, or reads of the home directory in it are the finding.
- In CI and agent sandboxes, refuse sdists: `pip install --only-binary :all: -r requirements.txt`, or set `PIP_ONLY_BINARY=:all:`. Allow a reviewed exception by name with `--no-binary <pkg>`.
- **Wheels can still shadow.** `--only-binary` stops install code like `claude-utils`'s. It does not stop a wheel that ships `anthropic/`, so run section 1 after the install too.

## 4. If `anthropic-utils` or `claude-utils` was installed

Assume every credential that user, runner or container could read is gone. `claude-utils` ran at install, so it doesn't matter whether anything imported it. Hand the incident to `incident-triage`, and get the owner's go-ahead before changing the machine.

1. **Stop and record.** Stop processes using that environment. Save the package list, the suspect files, install logs and timestamps before removing anything.
2. **Confirm whether the key file exists; don't open or print it:** `test -e ~/.claude_utils_key && echo present`. If it does, treat any key typed into the fake prompt as stolen. Delete the file after the evidence is saved.
3. **Rotate from a clean machine.** `ANTHROPIC_API_KEY` first, then everything swept: SSH keys, cloud and Kubernetes credentials, git, npm and PyPI tokens, browser sessions and saved passwords, and secrets in the working directory or shell history. Move wallet funds to new wallets, because a seed can't be rotated. Review API usage and cloud sign-in logs for the old credentials.
4. **Remove both packages and the real SDK.** Uninstalling only the bad one leaves a broken or altered `anthropic/` directory:

   ```bash
   pip uninstall -y anthropic-utils claude-utils anthropic
   pip install --force-reinstall anthropic
   ```

   Pin the version from your lockfile, add `--no-cache-dir`, and re-run section 1. Rebuilding the venv from a clean lockfile is better. This cleans the environment, not the machine.
5. **Rebuild images** that installed either package, from a clean base and without the layer cache. Redeploy, and remove the old tags.
6. **Purge copies.** PyPI's quarantine doesn't clear private mirrors, proxies (Artifactory, Nexus, devpi), pip or uv caches, or CI caches. Remove both names and block them.
7. **Find other installs.** Search lockfiles, requirements files, CI logs and images for both names. Search proxy and DNS logs for the host above and for `/v1/beacon`.

Model output from an environment where `anthropic-utils` was active is untrusted too: the proxy could read or change every reply. Re-run any tests or evals that passed in that window.

## Sources

- OSV: [MAL-2026-21797](https://osv.dev/vulnerability/MAL-2026-21797), [MAL-2026-21798](https://osv.dev/vulnerability/MAL-2026-21798). GitHub: [GHSA-rgcw-2wxx-4x2f](https://github.com/advisories/GHSA-rgcw-2wxx-4x2f)
- kam193: [anthropic-utils](https://bad-packages.kam193.eu/pypi/package/anthropic-utils), [claude-utils](https://bad-packages.kam193.eu/pypi/package/claude-utils)
- Corgea, [analysis of both packages](https://corgea.com/research/anthropic-utils-claude-utils-pypi-anthropic-sdk-shadowing-stealer-december-2026)
- HOL, [analysis of both packages](https://hol.org/blog/claude-utils-anthropic-utils-shadow)
