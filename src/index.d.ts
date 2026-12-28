export interface ProxyNode {
  /** The node's host name, without scheme or path. The node is called at `https://<domain>/tls/3p/v1`. */
  domain: string
  /** The id of the task, which must exist on the node before `sendRequest` is called. */
  taskId: string
}

export interface SendRequestOptions {
  /**
   * The server's DNS host name: ASCII, no port, no IP address; any other value is rejected before the node is
   * called. The server's certificate must be valid for it.
   */
  host: string
  /**
   * The request bytes, sent as the plaintext of one TLS record. At most 16,384 bytes: a longer request is
   * rejected before the node is called, not split.
   */
  request: Uint8Array
  /** The ALPN protocol to offer, such as `h2`. The handshake fails unless the server selects it. */
  alpn?: string | undefined
  /**
   * The TLS version. Leave it out for the default; a value the client does not support is rejected before the
   * node is called.
   */
  version?: '1.2' | undefined
  /**
   * Called synchronously with the plaintext of each response record, in order. Return `false` to stop after
   * this record; the result includes it. Treat the argument as read-only: the result reuses that array as `data`.
   * An error thrown here ends the request and is rethrown by `sendRequest` unchanged.
   */
  onRecord: (plaintext: Uint8Array) => boolean
}

export interface RequestRecord {
  /** The record's 12-byte AES-GCM nonce. */
  nonce: Uint8Array
  /** The ciphertext followed by its 16-byte tag. */
  cipherData: Uint8Array
}

export interface ResponseRecord {
  /** The record's 12-byte AES-GCM nonce. */
  nonce: Uint8Array
  /** The plaintext, the same array `onRecord` received. */
  data: Uint8Array
  /** The ciphertext followed by its 16-byte tag. */
  cipherData: Uint8Array
}

export interface SendRequestResult {
  /** The records in the order received, including the one at which `onRecord` returned `false`. */
  records: ResponseRecord[]
  /** The server's 16-byte AES-128-GCM write key. */
  serverKey: Uint8Array
  /** The client's 16-byte AES-128-GCM write key. */
  clientKey: Uint8Array
  /** The record that carried the request. */
  request: RequestRecord
}

/**
 * Sends `request` to `host` over TLS through the proxy node and reads response records until `onRecord`
 * returns `false`. Rejects with an `Error`, or with whatever `onRecord` threw.
 */
export function sendRequest(options: SendRequestOptions, node: ProxyNode): Promise<SendRequestResult>