# Decoded opaque tokens and "safe" deserializers (A08)

Detail for the A08 checklist item. "Safe" decode modes often still rebuild structs or objects from attacker input.
They become exploitable when that data reaches code that acts on it. Facts checked 2026-11-29 against the GitHub
advisories, OSV, the CISA KEV catalog, the hex.pm incident post and Mandiant's MNDT-2026-0048.

## 1. Find the decode sites

Flag every place the server decodes a value the client holds and sends back: pagination cursors, CSRF tokens, view
state, "signed" blobs, session cookies that don't go through the framework's signer, and request bodies in a binary
term or object format.

```bash
# Elixir / Erlang
rg -n 'binary_to_term\(' --type elixir --type erlang
rg -n ':erlang\.binary_to_term|Plug\.Crypto\.non_executable_binary_to_term' .
# .NET
rg -n 'BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SoapFormatter' --type cs
rg -n 'Idunno\.AntiCsrf' -g '*.config' -g '*.csproj'   # a DLL in bin/ registered in Web.config, not a NuGet package
# Node / Python / Ruby
rg -n 'node-serialize|serialize-javascript.*eval|funcster' .
rg -n 'pickle\.loads|yaml\.load\(|marshal\.loads|jsonpickle' --type py
rg -n 'Marshal\.load|YAML\.load\(|Oj\.load' --type ruby
```

Rate a candidate higher when:

- **The decode runs before auth.** Body parsers, plugs and middleware that run on every request reach anyone who can
  send a POST, whatever the route.
- **A "safe" flag is on, but structs still come through.** Erlang's `[:safe]` stops new atoms and new external
  function references. A struct is a map with an existing atom in `__struct__`, so it decodes fine.
  `Plug.Crypto.non_executable_binary_to_term` also blocks funs, but not structs either.
- **No HMAC check before the decode.** A cursor or token that isn't signed and verified first is attacker input,
  even if it looks opaque (base64 of a term is still a term).

## 2. Sinks that act on decoded data

A decoded struct is only half the bug. Trace where it goes:

- **Loggers and error reporters** that call `inspect` / `to_string` / string protocols on request data (Logger
  metadata, Sentry and similar). Protocol dispatch on an attacker-chosen struct runs that struct's implementation.
- **Method-override middleware** (`Plug.MethodOverride`, `Rack::MethodOverride`) that reads a decoded body field.
- **Query builders and DB layers that take MFA or callback tuples** (a `{module, function, args}` option such as a
  `:log` callback), where a decoded value can become the tuple.

Confirmed needs the whole chain: client-held value → decode → struct or object kept → a sink that dispatches on it.
A decode with no reachable sink is `needs_validation`, not a finding at full severity.

## 3. Recent cases

| Case | Shape | Fixed |
|---|---|---|
| hex.pm, CVE-2026-129514 / [GHSA-9pmm-hf4r-27pg](https://github.com/hexpm/hexpm/security/advisories/GHSA-9pmm-hf4r-27pg) (critical, CVSS 4.0 10.0) | The Erlang-term body parser ran before routing and auth. Struct values in the term were chained through method override, `inspect` in error reporting and a DB `:log` callback into command execution. Exploited on hex.pm on 2026-11-23 from 18:16 UTC, per the hex.pm incident post and the GHSA | Service patched 2026-11-23 |
| Ash keyset cursors, CVE-2026-124283 / [GHSA-m5v6-3qwf-6w9r](https://github.com/ash-project/ash/security/advisories/GHSA-m5v6-3qwf-6w9r) (high, 8.9) | A forged cursor decoded into struct-wrapped values: code execution and SQL injection | `ash` 3.38.0 (affected `>= 3.31.3, < 3.38.0`) |
| Flop cursors, CVE-2026-130411 (9.2) | Pagination cursor deserialization | `flop` 0.26.7, 0.27.3, 0.28.1, 0.29.2 (affected from 0.8.0, per OSV) |
| Idunno AntiCsrf, CVE-2026-131914 (critical, 9.3) | The double-submit cookie / form token check deserializes untrusted data: unauthenticated RCE. On CISA KEV since 2026-11-24 | None. Mandiant (MNDT-2026-0048) covers 0.9.1 Beta, the last release, reports exploitation in the wild and says there is no maintainer or patch. Remove or replace it |

Version rows for the lockfile check are in `dependency-audit` `references/deserializer-advisories-nov-2026.md`.

## 4. Fix

- Sign opaque tokens with an HMAC and verify the signature before decoding anything.
- Decode cursors into a fixed allow-list of primitive fields (ids, timestamps, strings). Never into structs or
  objects. Better still, use a format that can't carry types at all (JSON with a schema).
- Move parsers that don't need to run before auth to after it.
- Strip or redact request data before it reaches `inspect` in error reporters and log metadata.
- For .NET, drop `BinaryFormatter` and its relatives. For a library with no fix (Idunno AntiCsrf), replace it with
  the framework's built-in antiforgery.
