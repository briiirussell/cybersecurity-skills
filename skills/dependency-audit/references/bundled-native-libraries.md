# Bundled native libraries

Inventory step for Step 1. A lockfile lists packages, not the C libraries compiled into them. An image decoder inside
a prebuilt binary has no manifest line of its own, so a lockfile scan can come back clean while that decoder is
vulnerable. The 2026 libheif bug is the worked example: `next` → `sharp` → `@img/sharp-libvips-<platform>` →
libvips → libheif. Nothing in `package-lock.json` says "libheif".

## What to list

| Where | What carries the native code | How to read the library version |
|---|---|---|
| npm | `sharp` and its `@img/sharp-libvips-*` / `@img/sharp-<platform>` packages; `canvas`, `better-sqlite3` and other packages that ship prebuilt `.node` binaries | `npm ls sharp` / `pnpm why sharp`, then the libvips package's release notes; `node -p "require('sharp').versions"` prints the bundled libvips and, on prebuilt builds, its decoders |
| Python wheels | vendored shared objects in `<pkg>.libs/` (Linux, auditwheel) or `<pkg>/.dylibs/` (macOS): Pillow, `pillow-heif`, `pyvips`, OpenCV | `find "$(python3 -c 'import site;print(site.getsitepackages()[0])')" -path '*.libs/*' -o -path '*/.dylibs/*'`, then the package's release notes for the bundled version |
| Containers | base image packages (`libheif1`, `libde265-0`, `libvips42`, ImageMagick, Ghostscript) | `dpkg -l \| grep -Ei 'heif\|de265\|vips\|magick'`, `apk info -v`, `rpm -qa`, or an SBOM (`syft <image>`) |
| Anything else | a `.so` the app loads at runtime | `ldd <binary-or-.node>` to see whether it links a system copy or carries its own |

Run the `node -p` line only in the project you are auditing; it loads the native module.

## Recording it

One row per decoder that handles untrusted input: the package that ships it, the library, the version, and how you
read it. If the version can't be read from release notes, `ldd`/`dpkg -l`, or an SBOM, write `undetermined`. Never
mark it clean because the lockfile scan was clean.

Distro packages often carry a backported fix under the old upstream version number. For a system library, check the
distro's security tracker for that package, not only the upstream version.

Prebuilt npm and wheel copies are fixed by bumping the package that ships them (`sharp`, Pillow), not by patching the
host. A host `apt upgrade` does not touch them, and a bumped package does not touch the base image. Track each copy
separately.

## Example: libheif, August 2026

- libheif CVE-2026-84383: 1.22.0 through 1.23.1, fixed **1.23.2** (2026-08-25). Per Hacktron's advisory list, apps
  that bundle libheif have to update the bundled copy too.
- Next.js GHSA-2xp9-vwfh-vxw4 (critical, no CVE): unauthenticated RCE in the Image Optimization API with AVIF, from
  that libheif bug reached through `sharp`. Fixed in `next` 15.5.24 and 16.3.3. Framework detail:
  `owasp-audit` `references/frameworks/nextjs.md` check 6. Fleet rollout and mitigations: `patch-sweep`
  `references/libheif-aug-2026.md`.

Not on CISA KEV in the 2026-11-27 catalog.
