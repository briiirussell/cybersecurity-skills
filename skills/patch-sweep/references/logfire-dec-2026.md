# Pydantic Logfire — fleet sweep (December 2026)

Python row for Step 4. Checked 2026-12-21 against
[GHSA-jr2p-9px8-3rhq](https://github.com/pydantic/logfire/security/advisories/GHSA-jr2p-9px8-3rhq) (published the same day).
Issue #396 records no known exploitation and no CISA KEV entry as of 2026-12-21; KEV and EPSS were not re-checked.

| Package | Id | Vulnerable | Fixed |
|---|---|---|---|
| `logfire` (PyPI) | CVE-2026-156488 / GHSA-jr2p-9px8-3rhq (critical, CVSS 4.0 9.2) | >= 0.27.0, < 6.0.1 | **6.0.1**; templates further restricted in 6.1.0 |

Keys of a logged mapping can overwrite the message template Logfire formats. Impact: arbitrary code execution under some
conditions, denial of service, and data disclosure if the attacker can read the formatted logs.

## Per app

Read the resolved version from the production lockfile (`uv.lock`, `poetry.lock`, `Pipfile.lock`, pinned requirements), or
run `pip show logfire` in the deployed image. Workers and cron images count too: they log webhook payloads.

| Goes first | Lower priority: still bump, normal cadence |
|---|---|
| `LogfireLoggingHandler`, with a user-keyed mapping as the logging args: `logger.info('signup from %(username)s', body)` or `logger.info('webhook received', body)` | Only positional arguments (`logger.info('form: %s', form)`) or `extra` |
| structlog processor, with user-controlled keys as keyword arguments (`**body`) | Keyword names fixed in code |
| Loguru handler with `enqueue=True`, same keyword pattern | Loguru without `enqueue=True` |

The greps are in `owasp-audit`'s `references/checklist-details.md` (A05 "Mapping args in Python logging").

The advisory lists 6.0.1 as the only patched version. An app on 0.x to 5.x needs a major upgrade: put it in "Needs a
major-version upgrade", with the stopgap below applied now if it is in the first column.

## While the fix waits

- Pass the mapping as one positional argument: `logger.info('webhook: %s', payload)`. For Loguru and structlog, use one fixed
  keyword (`body=payload`), not `**payload`.
- Or remove keys starting with `logfire.` before the logging call.

Fix every affected call, not just the first one found. The vulnerable package is still there, so the row is
`Mitigated (platform/config)`, not `Fixed`.

## Closing the row

- No resolved `logfire` in the affected range `>= 0.27.0, < 6.0.1` in any production image, with web and worker processes restarted.
- If an app in the first column was reachable by untrusted users, look for Logfire records whose message template isn't a
  string in your code. Finding none doesn't prove it wasn't used. Suspected use goes to `incident-triage`.
