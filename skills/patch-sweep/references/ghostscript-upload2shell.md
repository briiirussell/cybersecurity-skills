# Ghostscript renderer track — Upload2Shell (CVE-2026-125396)

Companion to `patch-sweep` for hosts, images and dynos that render uploads through Ghostscript. Upload2Shell
(pwn.ai, published 2026-11-21) escapes Ghostscript's `-dSAFER` sandbox through the Type 1 font loader and runs
commands as whatever process renders the file. Most of the exposure is in apps that never asked for Ghostscript:
ImageMagick and Pillow hand it files based on their bytes, so an upload named `.png` or `.jpg` can still reach it.

The Rails Active Storage page ([active-storage-imagemagick.md](active-storage-imagemagick.md)) covers one stack.
This page is for every stack: Django, Gradio, PHP, workers, document and wiki apps, mail thumbnailers, print hosts,
and Rails apps whose host `gs` is still old.

| Item | Value |
|---|---|
| Affected | Ghostscript (ghostpdl) before **10.08.0** (CVE record). Fix commit 1484854 is in the 10.08.0 tag, released 2026-09-08 |
| Severity | CVSS 4.0 8.5 (CNA, local vector with user interaction; the researchers reached it remotely through upload paths) |
| KEV | not listed (checked 2026-11-29). Re-check on every sweep; never infer it from memory |
| Exploits | Public PoC repos on GitHub since 2026-11-22 (cve.now). EPSS 0.44% on 2026-11-29 |
| Ubuntu | USN-8949-1 (2026-10-21) builds: 26.10 `10.07.1~dfsg-1ubuntu2.1`, 26.04 `10.06.0~dfsg-3ubuntu1.2`, 24.04 `10.02.1~dfsg1-0ubuntu7.10`, 22.04 `9.55.0~dfsg1-0ubuntu5.15` (packages `libgs10` / `libgs9`) |
| Debian | 13: `10.05.1~dfsg-1+deb13u2` or later (`+deb13u3` current, per pwn.ai). 12 was still listed vulnerable on 2026-11-12 (pwn.ai) |
| Downstream app CVEs | WordPress core upload path CVE-2026-65640 (fixed in 7.0.4 and backported to older branches back to 4.7), Roundcube image resize CVE-2026-114727 (fixed in 1.6.20 / 1.7.5) |

USN-8949-1 doesn't name CVE-2026-125396. It lists CVE-2026-101258, CVE-2026-103226 and a font-loader operand check
with no CVE id, credited to Paulos Yibelo, which matches the upstream fix. pwn.ai treats these builds as the fix.
Ubuntu's own CVE page still shows every release as "Needs evaluation" with no fixed version (checked 2026-11-29). So
on Ubuntu (and Heroku) a row on these builds is "fixed per USN-8949-1, CVE page pending"; re-check the CVE page on
each sweep.

## Step 1 — Find every Ghostscript

Base images and buildpacks pull it in as an ImageMagick dependency, so "we don't use Ghostscript" is not an answer.
Read-only, on each host or inside each image you ship (by digest):

```bash
command -v gs && gs --version
dpkg -l ghostscript libgs10 libgs9 2>/dev/null | awk '/^ii/{print $2, $3}'
rpm -q ghostscript 2>/dev/null
rg -n 'ghostscript|libgs|imagemagick|\bgs\b' Dockerfile* Aptfile .buildpacks heroku.yml nixpacks.toml 2>/dev/null
```

Compare the package version with the distro's fixed build, not `gs --version` with 10.08.0. Backports keep the old
upstream number.

**Heroku ships it with no Aptfile.** The heroku-24 base image includes `ghostscript`, `libgs10`, `imagemagick` and
`libvips42t64`, so the file grep says "not found" on a plain buildpack app. Ask the running dyno:

```bash
heroku run --no-tty "gs --version; dpkg -l libgs10 libgs9 2>/dev/null | tail -2" -a <app>
```

Heroku shipped the USN-8949-1 builds effective 2026-10-22 (changelog item 3847 lists the package bumps, no CVE
ids): heroku-24 `10.02.1~dfsg1-0ubuntu7.10`, heroku-22 `9.55.0~dfsg1-0ubuntu5.15`, heroku-26
`10.06.0~dfsg-3ubuntu1.2`. Buildpack apps get them when a dyno starts. Apps on the `container` stack keep the old
build until the image is rebuilt and redeployed.

## Step 2 — Map the routes into the renderer

One reachability line per row. Any of these, with Ghostscript present, puts the app in scope:

- **ImageMagick** with the `PS`, `EPS`, `PDF` or `XPS` coders or the `gs` delegate allowed: `convert`, `magick`,
  MiniMagick, Imagick, Wand. Read the policy that actually loads (`magick -list policy`).
- **Pillow** on untrusted uploads. `Image.open()` alone only identifies the file. `load()`, `thumbnail()`, `crop()`
  and other pixel operations start `gs` for EPS content, whatever the file name. pwn.ai reached it through Gradio's
  `gr.Image` and several Python apps.
- **libvips built with ImageMagick.** Rails on `:vips` is not automatically clear: with system libvips 8.15.1 (the
  Heroku-24 build) pwn.ai saw `magickload` pick the file and hand it on to Ghostscript. Check with
  `vips -l | grep magickload`. libvips marks `magickload` untrusted, so `VIPS_BLOCK_UNTRUSTED=1` closes this route.
- **PDF previewers and thumbnailers**, document management and wiki PDF handlers (pwn.ai lists MediaWiki
  PdfHandler, DokuWiki, Mayan EDMS, ResourceSpace), and **email-attachment thumbnails** (Roundcube).
- **CUPS shared queues and print filters.** pwn.ai confirmed it through an anonymous IPP queue on Debian 13.
- **Who supplies the file:** anonymous, any account, or admin only. Anonymous upload or a shared print queue goes
  first.

Decoders that don't call Ghostscript (PHP GD, OpenCV, Go's standard image packages, per pwn.ai's tests) don't put a
row in scope on their own.

## Step 3 — Fix order

1. **Upgrade Ghostscript** to 10.08.0 or the distro's fixed build. Rebuild every image, redeploy, and read the
   version back from the running host, dyno or container.
2. **If the host doesn't need `gs`, remove it.** That is the cheapest full fix. Check nothing still shells out to it.
3. **Downstream apps** with their own CVE (WordPress, Roundcube) still take their own release.

Interim only. These lower urgency and never close the row:

- Deny the `PS`, `EPS`, `PDF` and `XPS` coders and the `gs` delegate in the host ImageMagick `policy.xml` (the same
  denies as the Active Storage page). PDF, EPS and PostScript previews through ImageMagick stop working; normal
  image thumbnails keep working. Rails' built-in PDF previews use `pdftoppm` (Poppler) or `mutool` (MuPDF), not
  ImageMagick, so the deny doesn't break them.
- In Pillow code, pass the formats you accept: `Image.open(fp, formats=["PNG", "JPEG", "WEBP"])`.
- `VIPS_BLOCK_UNTRUSTED=1` for the libvips route.
- On hosts you run yourself, confine the renderer: an AppArmor or SELinux profile, or an eBPF policy such as
  Tetragon, that stops the image or PDF worker from starting a shell, reading app secrets, or reaching cloud
  metadata and internal addresses. Run it in observe mode first. Not available on Heroku or Vercel; there the fix
  is the package update.

Each interim control gets the usual verify line, persist line and removal date ([linux-hosts.md](linux-hosts.md#step-5--mitigate-while-the-distro-hasnt-shipped)).

## Board

| host / app | where gs comes from | gs package | fixed build? | route in | who uploads | disposition | next |
|---|---|---|---|---|---|---|---|
| worker-1 | Debian 13 image | `10.05.1~dfsg-1+deb13u1` | no | Pillow `thumbnail()` on avatars | any account | Mitigated (platform/config): `formats=` allow-list | rebuild on deb13u3 |
| acme-rails | heroku-24 base | `10.02.1~dfsg1-0ubuntu7.10` | yes, per USN-8949-1 | `:vips` + magickload | anonymous | Fixed | re-check Ubuntu CVE page |
| print-01 | host package | — | — | CUPS shared queue | anonymous IPP | unknown (needs `dpkg -l` on host) | owner to run Step 1 |

`kev` for the advisory row: `not listed (checked <date>)`, and note that public PoCs exist.

**Sources:** NVD and CVE.org records for CVE-2026-125396; Artifex bug 709684 and fix commit 1484854; VulnCheck
advisory; pwn.ai Upload2Shell write-up and research notes; oss-security 2026-11-22; Ubuntu USN-8949-1 and the
Ubuntu CVE page; CVE.org records for CVE-2026-65640 and CVE-2026-114727; Heroku
changelog item 3847; cve.now; libvips `block_untrusted` docs. No PoC files, payloads or exploit steps here.
