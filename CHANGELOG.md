# Changelog

Versions follow [Semantic Versioning](https://semver.org/).

## 1.0.1 (2026-12-29)

- README and SECURITY.md shortened; the code is unchanged.

## 1.0.0 (2026-12-29)

- `sendRequest`: one request over TLS through a zkPass proxy node. It returns the session keys
  and the nonce, plaintext and ciphertext of each record.
- Root certificates: curl's CA bundle dated 2026-12-03.
