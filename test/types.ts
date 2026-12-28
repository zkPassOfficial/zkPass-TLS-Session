// Compile-only checks of the public API.
import { sendRequest } from '@zkpass/tls-session'
import type {
  ProxyNode,
  RequestRecord,
  ResponseRecord,
  SendRequestOptions,
  SendRequestResult,
} from '@zkpass/tls-session'

// Keep in sync with the README's example.
export async function requestHead(node: ProxyNode): Promise<{ head: string, result: SendRequestResult }> {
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

declare const protocol: string | undefined
const options: SendRequestOptions = {
  host: 'example.com',
  request: new Uint8Array(),
  alpn: protocol,
  version: '1.2',
  onRecord: () => false,
}
const node: ProxyNode = { domain: 'node.example', taskId: 'task' }
export const pending: Promise<SendRequestResult> = sendRequest(options, node)

declare const result: SendRequestResult
const record: ResponseRecord = result.records[ 0 ]
const sent: RequestRecord = result.request
export const byteFields: Uint8Array[] = [
  record.nonce,
  record.data,
  record.cipherData,
  result.serverKey,
  result.clientKey,
  sent.nonce,
  sent.cipherData,
]

// @ts-expect-error unknown option
sendRequest({ ...options, timeout: 1000 }, node)
// @ts-expect-error unknown field of the node
sendRequest(options, { ...node, port: 443 })
// @ts-expect-error TLS 1.2 is the only version
sendRequest({ ...options, version: '1.3' }, node)
// @ts-expect-error onRecord must be synchronous
sendRequest({ ...options, onRecord: async () => false }, node)
// @ts-expect-error request must be a Uint8Array
sendRequest({ ...options, request: 'GET / HTTP/1.1' }, node)
// @ts-expect-error onRecord is required
sendRequest({ host: 'example.com', request: new Uint8Array() }, node)
// @ts-expect-error taskId is required
sendRequest(options, { domain: 'node.example' })