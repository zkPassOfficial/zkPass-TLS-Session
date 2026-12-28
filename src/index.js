import NodeTransport from './nodeTransport.js'
import * as tls12 from './tls/tls12/index.js'

const VERSIONS = new Map([
  [ '1.2', tls12 ],
])

// The request is sent as one TLS record, whose plaintext is at most 2^14 bytes (RFC 5246, section 6.2.1).
const MAX_REQUEST_LENGTH = 2 ** 14

export async function sendRequest({ host, request, alpn, version = '1.2', onRecord }, node) {
  const tls = VERSIONS.get(version)
  if (!tls) {
    throw new Error(`unsupported TLS version ${JSON.stringify(version)}`)
  }
  if (request.length > MAX_REQUEST_LENGTH) {
    throw new Error(`request exceeds the single-record limit (${request.length} > ${MAX_REQUEST_LENGTH} bytes)`)
  }

  const transport = new NodeTransport(node)
  const session = await tls.handshake(transport, host, alpn)

  const sent = await tls.sendApplicationRecord(transport, session, request)
  const records = []
  try {
    for (;;) {
      const record = await tls.readApplicationRecord(transport, session)
      records.push(record)
      if (onRecord(record.data) === false) break
    }
  } catch (error) {
    // the original error is thrown even if ending the request fails too
    await transport.endRequest().catch(() => {})
    throw error
  }
  await transport.endRequest()

  return {
    records,
    serverKey: session.server.key,
    clientKey: session.client.key,
    request: sent,
  }
}