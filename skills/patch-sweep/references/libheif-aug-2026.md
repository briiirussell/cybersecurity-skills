# libheif / libde265 — image decoders bundled everywhere (2026-08-25)

Fleet row for Step 4. Facts checked 2026-11-29 against the Next.js advisory (GitHub API), Hacktron's advisory list
and Vercel's write-up. CVE-2026-84383 is not in the CISA KEV catalog dated 2026-11-27. Per-repo inventory commands
are in `dependency-audit`'s `references/bundled-native-libraries.md`. This page is the sweep rule.

| Id | Where | Vulnerable | Fixed |
|---|---|---|---|
| CVE-2026-84383 (critical, RCE) | libheif | 1.22.0 through 1.23.1 | **1.23.2** (2026-08-25) |
| [GHSA-2xp9-vwfh-vxw4](https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4) (critical, no CVE) | `next` Image Optimization API with AVIF, via `sharp` | `>= 10.0.0, < 15.5.24`; `< 16.3.3` on 16.x | **15.5.24** / **16.3.3** |

Hacktron's research traced libheif and libde265 through Next.js, Discourse (via ImageMagick) and other products.
The libheif advisory (GHSA-g89c-p67h-r497) names no libde265 CVE; libde265 has its own advisories, tracked
separately. Treat any service that decodes HEIF or AVIF uploads as in scope until you've read what it bundles.

## Per app

The decoder can live in three places, and each is patched differently:

- **Inside a prebuilt package** (`sharp`'s `@img/sharp-libvips-*`, a Pillow or `pillow-heif` wheel). Bump the
  package. A host upgrade does nothing for it.
- **In the base image or host** (`libheif1`, `libde265-0`, ImageMagick's delegates). Update and rebuild the image.
  Use the distro tracker: distros backport under the old version number, so `1.2x.y` from `dpkg -l` is not an answer
  on its own.
- **Inside a vendor's image** (Discourse and other self-hosted apps). Take the vendor release, then rebuild from it.

Version not readable from any of these: `undetermined`, not clear.

For Next.js, the row is closed by the `next` floor above plus a resolved `sharp` that came with it. Vercel turned off
AVIF optimization in its own image service on 2026-08-13, per its write-up, so Vercel-hosted image optimization was
covered before the release; self-hosted `next start` and Docker deployments were not. Still bump the dependency on
both.

## Mitigate while the bump waits

None of these closes the row.

- **Restrict accepted image formats.** Reject HEIF/HEIC/AVIF uploads at the edge or in the upload handler, by content
  sniffing, not file extension. For Next.js, drop `image/avif` from `images.formats`.
- **ImageMagick policy.** Deny the HEIC/HEIF/AVIF coders in `policy.xml` on hosts where ImageMagick processes uploads.
- **`VIPS_BLOCK_UNTRUSTED=1`** covers the HEIF loader only on libvips 8.18.6 or later built against libheif older than
  1.23.2; that release tags `heifload` untrusted for exactly that case. On older libvips (Heroku-24's 8.15.1, for
  one) `heifload` isn't untrusted and the variable doesn't stop HEIF or AVIF. To block it on any version, block the
  operation by name: `vips_operation_block_set("VipsForeignLoadHeif", TRUE)` in C, or in Node
  `sharp.block({ operation: ['VipsForeignLoadHeif'] })` (sharp ≥ 0.32.4). sharp also honours the environment
  variable. sharp's prebuilt libvips builds libheif without libde265, so its exposure is AVIF.
- **Sandbox image workers.** Run decoding in a separate process or container with no credentials, no outbound network
  and a read-only filesystem, so a decoder RCE lands somewhere with nothing to take.
