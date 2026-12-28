# Security

## Reporting a vulnerability

Please report security issues by email to info@zkpass.org, not in a public issue.

Include the package version, the server or the handshake bytes that reproduce the problem, what
`sendRequest` returns or throws, and the impact you see. You will get an acknowledgement within a
week. Confirmed reports are fixed in a release and published as a GitHub security advisory,
crediting the reporter unless they ask otherwise.

## Versions

Security fixes go into the latest release on npm. The built-in root certificates are Mozilla's list
as of the date at the top of `src/tls/trustStore.js`; they change only with a release.

## Scope

The code of `@zkpass/tls-session` as published on npm. The client trusts neither the server nor the
proxy node. In scope: a server accepted without a valid certificate chain for `host`; a forged or
changed handshake message or record that is still accepted; a dropped or reordered one that goes
unnoticed; keys, nonces or records in the result that are not those of the exchange.

## Known limitations

See [Scope](README.md#scope) in the README for what the client supports and what it does not check.
In particular:

- Revocation is not checked. The client asks for a stapled OCSP response and for signed certificate
  timestamps and validates neither.
- The result of `sendRequest` holds the session keys and the plaintext of the response. Keeping them
  out of logs and storage is up to the caller.
- A call to the node has no timeout of its own. A node that does not answer holds `sendRequest` for
  as long as the host's `fetch` allows.
