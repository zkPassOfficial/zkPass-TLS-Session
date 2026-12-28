# @zkpass/tls-session

A TLS client that reaches the server through a zkPass proxy node.

The node holds the TCP connection to the server and relays TLS records in both directions. The
client does the handshake, derives the keys and encrypts and decrypts the records itself.
`sendRequest` sends one request and returns what a proof about the response needs: the session
keys, the nonces, and each response record as plaintext and as ciphertext.

[zkPass](https://zkpass.org) uses these to prove statements about an HTTPS response in zero
knowledge, without revealing the response.

## Install

```sh
npm install @zkpass/tls-session
```

ESM only, plain JavaScript with type declarations. It needs `fetch`, `crypto.subtle`,
`crypto.getRandomValues` and `atob` from the host, which Node 20 or later, browsers and Cloudflare
Workers provide. The tests run on Node 20, 22 and 24, not in a browser or a Worker.

## Usage

`sendRequest` needs a task on a proxy node: `node` is `{ domain, taskId }`, the node's host name
and the id of a task created there beforehand. This library does not create the task.

The node is the
[zkPass TLS proxy node](https://github.com/zkPassOfficial/zkPass-TLS-Proxy-Worker/tree/main/node).
Its README describes the protocol this client speaks and how a task is created: by
`POST /setup/connect`, signed by the task manager the node trusts. The task names the server the
node connects to, either a fixed host or a pattern. With a pattern, the node connects to the server
name in the ClientHello, which is `host`, and only if it matches.

```js
import { sendRequest } from '@zkpass/tls-session'

export async function requestHead(node) {
  const request = new TextEncoder().encode('GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n')
  const decoder = new TextDecoder()
  let head = ''

  const result = await sendRequest({
    host: 'example.com',
    request,
    // stop once the response header is complete
    onRecord: plaintext => {
      head += decoder.decode(plaintext, { stream: true })
      return !head.includes('\r\n\r\n')
    },
  }, node)

  return { head, result }
}
```

The last record read may also hold the start of the body. Avoid logging the whole `result`: it
holds the session keys and the plaintext of the response.

## API

### `sendRequest(options, node): Promise<SendRequestResult>`

| Option | Type | |
| --- | --- | --- |
| `host` | `string` | The server's DNS host name: ASCII, no port, no IP address; any other value is rejected before the node is called. The server's certificate must be valid for it. |
| `request` | `Uint8Array` | The request bytes, sent as the plaintext of one TLS record. At most 16,384 bytes: a longer request is rejected before the node is called, not split. |
| `alpn` | `string`, optional | The ALPN protocol to offer, such as `h2`. The handshake fails unless the server selects it. |
| `onRecord` | `(plaintext: Uint8Array) => boolean` | Called synchronously with the plaintext of each response record, in order. Return `false` to stop; the result includes that record. Treat the argument as read-only: the result reuses that array as `records[].data`. |

The client does not parse the response. It reads TLS records, and `onRecord` decides when the
response is complete.

`node` is the `{ domain, taskId }` described under Usage. The declarations export the types
`SendRequestOptions`, `ProxyNode`, `SendRequestResult`, `RequestRecord` and `ResponseRecord`.

The result:

| Field | Type | |
| --- | --- | --- |
| `records` | array | The records in the order received, including the one at which `onRecord` returned `false`. |
| `records[].nonce` | `Uint8Array` | The record's 12-byte AES-GCM nonce. |
| `records[].data` | `Uint8Array` | The plaintext, the same array `onRecord` received. |
| `records[].cipherData` | `Uint8Array` | The ciphertext followed by its 16-byte tag. |
| `serverKey` | `Uint8Array` | The server's 16-byte AES-128-GCM write key. |
| `clientKey` | `Uint8Array` | The client's 16-byte AES-128-GCM write key. |
| `request.nonce` | `Uint8Array` | The 12-byte AES-GCM nonce of the record that carried the request. |
| `request.cipherData` | `Uint8Array` | The request's ciphertext followed by its 16-byte tag. |

Each side uses sequence number 0 for its Finished, so the request and the first response record
have sequence number 1.

### Errors

`sendRequest` rejects with an `Error`, for example:

- `certificate is not valid for example.com`, when the server's certificate does not name `host`
- `the node responded to /app/data/recv with status 400: upstream closed, no more records`, when the
  node refuses a call; the text after the status is the node's reason, if it gave one
- `the node did not respond to /handshake/hello`, when a call failed five times; `cause` is the
  last failure
- `the server closed the connection`, when the server sends close_notify where a record is expected

An error thrown by `onRecord` is rethrown unchanged, whatever its type.

After the request has been sent, and only then, the client asks the node to end it, including when
reading fails or `onRecord` throws. In that case `sendRequest` rejects with the original error,
whether or not ending the request succeeds. If only ending the request fails, `sendRequest` rejects
with that error and returns no records.

## Scope

- Two cipher suites, `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` and
  `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. Key exchange over X25519, P-256 or P-384. The extended
  master secret is used when the server supports it. No resumption, no renegotiation, no client
  certificate.
- The server must send a chain from its certificate to one of the built-in roots, the roots of
  Mozilla's program as [curl publishes them](https://curl.se/docs/caextract.html).
- Every certificate in the chain must be within its validity period, and its basic constraints, key
  usage and extended key usage must allow its place in the chain. The server's certificate must
  name `host` in its subjectAltName.
- The server's key must be RSA, or ECDSA on P-256 or P-384. Each certificate below the root must be
  signed with RSA PKCS #1 v1.5 or ECDSA, over SHA-256, SHA-384 or SHA-512.
- A certificate with a critical extension the client does not process is rejected, and so is a CA
  with name constraints. Revocation is not checked.
- Each of the server's handshake messages must fit in one record. A server whose certificate
  chain spans records is rejected.
- The node is called at `https://<domain>/tls/3p/v1`. A call is retried only when `fetch` rejects,
  up to five attempts in all. A status other than 200 is final: the call is not retried and
  `sendRequest` rejects. A call has no timeout of its own: the host's `fetch` decides how long it
  may take.
- For the response, the client polls the node and pauses 200 ms after each poll. It gives up after
  100 polls without a record's header, or 100 without its body, and `sendRequest` rejects.

## Development

```sh
yarn install
npm run check        # everything below
npm run lint         # ESLint
npm run typecheck    # check the public types
npm test             # Jest
npm run test:entry   # Node imports the package by its name
```

The tests use local TLS servers behind a stand-in for the proxy node; the transport tests stub
`fetch`. No test calls a real node.

| Path | |
| --- | --- |
| `src/index.js` | `sendRequest` |
| `src/nodeTransport.js` | the calls to the node |
| `src/tls/` | the TLS client: the files directly in it are shared by the TLS versions, and each version has a folder of its own |

The files directly in `src/tls/` must not import from a version's folder, and a version must not
import from another. `npm run lint` checks both.

`yarn truststore <date> <SHA-256>` regenerates `src/tls/trustStore.js` from a dated archive of curl's
CA bundle; both values are listed on [curl's page](https://curl.se/docs/caextract.html).

Publish with `npm publish`, which runs `npm run check` first.

## Security

This library has not had an independent security audit. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## License

Apache-2.0, copyright 2026 zkPass. See [LICENSE](LICENSE). `src/tls/trustStore.js` holds Mozilla's
root certificates and is under the Mozilla Public License 2.0.
