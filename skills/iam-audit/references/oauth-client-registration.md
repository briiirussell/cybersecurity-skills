# OAuth client registration and client_credentials

For any app that runs its own OAuth 2.0 / 2.1 authorization server, including remote MCP servers. Dynamic Client
Registration (DCR, RFC 7591) lets software register itself. The `client_credentials` grant (RFC 6749 section 4.4) issues a
machine-to-machine token without interactive user approval. If a stranger can do the first and then use the second, nobody approved the access.

Read the registration handler, the client store and the token handler together. Reviewing one alone misses the chain.

## Checks

| # | Check | Fails when |
|---|---|---|
| 1 | Registration never generates, stores or returns a `client_secret` when `token_endpoint_auth_method` is `none` | A secret is created before the method is read, or for every client |
| 2 | A client with no secret is stored as null, and null never passes a secret check | The store hashes an empty string. SHA-256 of `""` starts with `e3b0c442`, so the client looks like it has a secret |
| 3 | The token handler requires `client_credentials` in the **stored** client's `grant_types` | It checks only the id and secret, or trusts `grant_types` from the request |
| 4 | The token handler requires a confidential client: stored method is not `none`, and the client authenticates with that method (see below) | A public client that sends a secret is treated as confidential, or the registered method is never verified |
| 5 | Open registration can't produce a `client_credentials` client. That needs admin approval, or an initial registration credential (RFC 7591 section 3) | Anyone who can reach the endpoint can register for the grant and use it |

What check 4 requires depends on the registered method:

- **Secret-based** (`client_secret_basic`, `client_secret_post`, `client_secret_jwt`): a non-empty secret was provisioned. Then,
  by method:
  - `client_secret_basic` and `client_secret_post` send the secret itself: an empty submitted secret is rejected.
  - `client_secret_jwt` sends a JWT assertion signed (HMAC) with the secret, never the secret: the assertion's signature and
    claims verify against the provisioned secret and the client's registration. A missing submitted secret isn't a finding.
- **Other confidential methods** (`private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`): the signed assertion or client
  certificate verifies against what the client registered. These clients need no `client_secret` (RFC 8705 section 2 covers the two
  TLS methods), so a missing one isn't a finding.

Checks 3 and 4 are both required. Neither replaces check 5: a stranger who honestly registers as a confidential
`client_credentials` client passes 3 and 4.

RFC 7591 defaults matter for records with missing fields. No `grant_types` means `authorization_code` only, so deny
`client_credentials`. No `token_endpoint_auth_method` means `client_secret_basic`, so require a real secret.

Hosted identity providers: read the tenant's DCR setting, who may register clients, and which grants and scopes a
self-registered client gets.

## Evidence

- Source: the lines that create the secret, write the client and issue the token. Greps are in `owasp-audit`'s
  `references/checklist-details.md` (A07 "OAuth client registration and grants").
- Config: whether OAuth and DCR are on, and whether a registration key is set. Record set or unset, never the value.
- Client inventory: id, `grant_types`, `token_endpoint_auth_method`, created date, whether a secret exists. Flag public clients
  that have a secret, clients whose stored hash is the empty-string hash, and clients nobody recognizes.

Registering a client changes the server's state. Don't do it during the audit; give the owner the test for staging.

## Verdicts

- **`confirmed`:** the trace runs from an unauthenticated registration to an issued token, and shows what that token reaches.
  Rate it by that reach.
- **`needs_validation`:** the code allows it, but whether DCR is open or the endpoint is reachable is set somewhere you can't read.
- **`rejected`:** a check at a named line stops every path, such as a required registration key or a token handler that
  enforces 3 and 4 on a server where self-registration can't request the grant.
- **Hardening note:** open DCR limited to public `authorization_code` clients, with PKCE and a user approval step. Many MCP servers
  work this way on purpose. A public client that gets a secret no grant accepts is also a note.

Use the class `open-client-registration` for check 5 and `client-grant-not-enforced` for checks 1 to 4.

## Worked example

`mcp-memory-service` (PyPI), [CVE-2026-157275](https://cve.now/CVE-2026-157275) /
[GHSA-5p27-64mv-pr73](https://github.com/doobidoo/mcp-memory-service/security/advisories/GHSA-5p27-64mv-pr73), critical (CVSS 3.1
9.1, CVSS 4.0 9.3). Affected >= 10.20.0, < 11.8.2; fixed in 11.8.2. It needs `MCP_OAUTH_ENABLED=true` (off by default) and
`MCP_DCR_REGISTRATION_KEY` unset (the default).

It failed checks 1, 3 and 4: `/oauth/register` gave a secret to a client that declared `none`, and the token handler checked
neither `grant_types` nor the auth method. Enforcing any one of them breaks that chain; enforce all of them. It also failed
check 2 in `store_client()`. The owner's approval step protected `authorization_code`, and `client_credentials` never reached it.

Fleet response: `patch-sweep`'s `references/mcp-memory-service-dec-2026.md`.

## Sources

- [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) (sections 2, 3 and 3.2.1), [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) (sections 2.1 and 4.4),
  [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) (section 2)
- Advisory details as recorded in issue #405
