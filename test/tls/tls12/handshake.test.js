import net from 'node:net'
import tls from 'node:tls'
import { once } from 'node:events'
import { constants } from 'node:crypto'

import { handshake } from '../../../src/tls/tls12/handshake'
import NodeTransport from '../../../src/nodeTransport'
import { issue, ca, altNames, pem, DAY, RSA } from '../../helpers/pki'
import {
  HOST, LOOPBACK, NODE, TLS_1_2, root, serverCertificate, listen, attachNode, exchange, callsTo, rejectRoute,
  useLocalServers,
} from '../../helpers/localServer'

jest.mock('../../../src/tls/trustStore.js', () => ({ TRUST_STORE: '' }))
useLocalServers(jest.requireMock('../../../src/tls/trustStore.js'))

// The CertificateStatus body the test servers send. The client parses it without validating it.
const STATUS = [ 0x30, 0x03, 0x0a, 0x01, 0x00 ]
const P384 = { name: 'ECDSA', namedCurve: 'P-384' }

// Runs the client and then Node's TLS client against the same server. Each error is undefined for a completed
// handshake. `requests` are the client's calls to the node.
async function handshakes(certificate, { wrapFetch, ...options } = {}) {
  const listener = await listen(certificate, options)

  const node = attachNode(listener, wrapFetch)
  const clientError = await handshake(new NodeTransport(NODE), HOST).then(() => undefined, error => error)
  node.close()

  const socket = tls.connect({
    ...TLS_1_2,
    host: LOOPBACK,
    port: listener.address().port,
    servername: HOST,
    ca: pem('CERTIFICATE', (await root()).der),
  })
  const nodeTlsError = await once(socket, 'secureConnect').then(() => undefined, error => error)
  socket.destroy()

  listener.close()
  return { clientError, nodeTlsError, requests: node.requests }
}

const BOTH_COMPLETE = { clientError: undefined, nodeTlsError: undefined }

function recordsIn(bytes) {
  const records = []
  for (let at = 0; at < bytes.length;) {
    const end = at + 5 + bytes[ at + 3 ] * 256 + bytes[ at + 4 ]
    records.push({ type: bytes[ at ], payload: bytes.subarray(at + 5, end) })
    at = end
  }
  return records
}

// Each message includes its 4-byte header.
function messagesIn(payload) {
  const messages = []
  for (let at = 0; at < payload.length;) {
    const end = at + 4 + payload[ at + 1 ] * 65536 + payload[ at + 2 ] * 256 + payload[ at + 3 ]
    messages.push(payload.subarray(at, end))
    at = end
  }
  return messages
}

function record(type, ...parts) {
  const payload = Buffer.concat(parts)
  return Buffer.from([ type, 0x03, 0x03, payload.length >> 8, payload.length & 0xff, ...payload ])
}

const rewriteResponse = (path, change) => fetch => async (url, init) => {
  const response = await fetch(url, init)
  if (!url.endsWith(path)) return response
  const bytes = new Uint8Array(await response.arrayBuffer())
  return new Response(change(bytes))
}

// `group` maps the handshake messages of the first flight to records, each a list of messages.
const regroupFirstFlight = group => rewriteResponse('/handshake/hello', flight => {
  const messages = recordsIn(flight).flatMap(({ payload }) => messagesIn(payload))
  return Buffer.concat(group(messages).map(parts => record(0x16, ...parts)))
})

// hello[ 38 ] is the session ID length. The extension list follows the cipher suite and the compression method;
// its length and the message length are rewritten.
function withoutExtension(hello, type) {
  const list = 4 + 2 + 32 + 1 + hello[ 38 ] + 2 + 1
  const kept = []
  for (let at = list + 2; at < hello.length;) {
    const end = at + 4 + hello[ at + 2 ] * 256 + hello[ at + 3 ]
    if (hello[ at ] * 256 + hello[ at + 1 ] !== type) kept.push(hello.subarray(at, end))
    at = end
  }
  const extensions = Buffer.concat(kept)
  const length = list - 4 + 2 + extensions.length
  return Buffer.concat([
    Buffer.from([ 0x02, 0x00, length >> 8, length & 0xff ]),
    hello.subarray(4, list),
    Buffer.from([ extensions.length >> 8, extensions.length & 0xff ]),
    extensions,
  ])
}

const rewriteSecondFlight = change => rewriteResponse('/handshake/client/finish', flight =>
  Buffer.concat(change(recordsIn(flight)).map(({ type, payload }) => record(type, payload))))

// A server whose handcrafted ServerHello selects `protocol`, whether the client offered it or not: version, random,
// empty session ID, cipher suite, no compression and the ALPN extension. ServerHelloDone, in its own record, ends
// the first flight for the node.
async function listenWithAlpn(protocol) {
  const name = new TextEncoder().encode(protocol)
  const hello = [
    0x03, 0x03, ...new Uint8Array(32), 0x00, 0xc0, 0x2b, 0x00,
    0x00, name.length + 7, 0x00, 0x10, 0x00, name.length + 3, 0x00, name.length + 1, name.length, ...name,
  ]
  const flight = [
    0x16, 0x03, 0x03, 0x00, hello.length + 4, 0x02, 0x00, 0x00, hello.length, ...hello,
    0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00,
  ]
  const listener = net.createServer(socket => socket.once('data', () => socket.write(Uint8Array.from(flight))))
  await once(listener.listen(0, LOOPBACK), 'listening')
  return listener
}

describe('handshake', () => {
  test.each([
    [ 'a P-256 certificate and a SHA-256 signature', undefined, 'ECDSA+SHA256' ],
    [ 'a P-384 certificate and a SHA-384 signature', P384, 'ECDSA+SHA384' ],
    [ 'a P-384 certificate and a SHA-256 signature', P384, 'ECDSA+SHA256' ],
    [ 'a P-256 certificate and a SHA-384 signature', undefined, 'ECDSA+SHA384' ],
    [ 'an RSA certificate', RSA, undefined ],
  ])('should complete with %s', async (title, algorithm, sigalgs) => {
    expect(await handshakes(await serverCertificate({ algorithm }), { sigalgs })).toMatchObject(BOTH_COMPLETE)
  })

  // In the client's second flight its public key follows the record and message headers, 9 bytes, and a length
  // byte. On the NIST curves it is an uncompressed point, which starts with the byte 4 (RFC 8422, section 5.4.1).
  test.each([
    [ 'X25519', 32, [] ],
    [ 'prime256v1', 65, [ 4 ] ],
    [ 'secp384r1', 97, [ 4 ] ],
  ])('should exchange keys over %s with a public key of %i bytes', async (ecdhCurve, length, begins) => {
    const outcome = await handshakes(await serverCertificate(), { ecdhCurve })
    expect(outcome).toMatchObject(BOTH_COMPLETE)

    const { body } = outcome.requests.find(({ url }) => url.endsWith('/handshake/client/finish'))
    expect(body[ 9 ]).toBe(length)
    expect(body.slice(10, 10 + begins.length)).toEqual(begins)
  })

  test.each([
    // OpenSSL's SSL_OP_NO_EXTENDED_MASTER_SECRET, for which Node exports no constant
    [ 'does not support the extended master secret', { secureOptions: 1 } ],
    [ 'sends CertificateStatus', { status: STATUS } ],
    [ 'sends no session ticket', { secureOptions: constants.SSL_OP_NO_TICKET } ],
  ])('should complete with a server that %s', async (title, options) => {
    expect(await handshakes(await serverCertificate(), options)).toMatchObject(BOTH_COMPLETE)
  })

  test.each([
    [ 'one record', messages => [ messages ] ],
    [ 'two records of two messages each', ([ hello, certificate, keyExchange, done ]) => [ [ hello, certificate ], [ keyExchange, done ] ] ],
    [ 'a record for each message', messages => messages.map(message => [ message ]) ],
  ])('should complete with a server whose first flight comes in %s', async (title, group) => {
    expect(await handshakes(await serverCertificate(), { wrapFetch: regroupFirstFlight(group) })).toMatchObject(BOTH_COMPLETE)
  })

  test('should complete when CertificateStatus shares a record with other messages', async () => {
    const wrapFetch = regroupFirstFlight(([ hello, certificate, status, keyExchange, done ]) =>
      [ [ hello, certificate, status ], [ keyExchange, done ] ])

    expect(await handshakes(await serverCertificate(), { status: STATUS, wrapFetch })).toMatchObject(BOTH_COMPLETE)
  })

  test('should send the client Finished when CertificateStatus is omitted', async () => {
    // dropping CertificateStatus changes the server's transcript, so this only checks that the client reaches its
    // Finished
    const wrapFetch = regroupFirstFlight(messages => [ messages.filter(message => message[ 0 ] !== 0x16) ])

    const { calls } = await exchange({ wrapFetch }, { status: STATUS })

    expect(callsTo('/handshake/client/finish', calls)).toHaveLength(1)
  })

  test('should refuse a CertificateStatus the ServerHello did not announce', async () => {
    // the node removes status_request from the ServerHello
    const wrapFetch = regroupFirstFlight(([ hello, ...rest ]) => [ [ withoutExtension(hello, 0x0005), ...rest ] ])

    const { clientError } = await handshakes(await serverCertificate(), { status: STATUS, wrapFetch })

    expect(clientError?.message).toContain('handshake message (expected type 12, got 22)')
  })

  test.each([
    [
      'a handshake message fragmented across records',
      ([ hello, certificate, ...rest ]) => [ [ hello ], [ certificate.subarray(0, 100) ], [ certificate.subarray(100) ], rest ],
      /fragmented handshake messages are not supported \(length \d+, remaining 96\)/,
    ],
    [
      'trailing bytes after ServerHelloDone',
      messages => [ [ ...messages, Buffer.from([ 0x0e, 0x00, 0x00, 0x00 ]) ] ],
      /trailing bytes \(4\)/,
    ],
    [
      'ServerKeyExchange before Certificate',
      ([ hello, certificate, keyExchange, done ]) => [ [ hello, keyExchange, certificate, done ] ],
      /handshake message \(expected type 11, got 12\)/,
    ],
  ])('should refuse %s', async (title, group, message) => {
    const { clientError } = await handshakes(await serverCertificate(), { wrapFetch: regroupFirstFlight(group) })

    expect(clientError?.message).toMatch(message)
  })

  // ServerKeyExchange: a 4-byte header, 3 bytes of curve, the public key after its length byte, then the
  // signature, which ends the message.
  test.each([
    [ 'a ServerKeyExchange whose signature is modified', keyExchange => keyExchange.length - 1 ],
    [ 'a ServerKeyExchange whose public key is modified', () => 8 ],
  ])('should refuse %s', async (title, byteIndex) => {
    const group = ([ hello, certificate, keyExchange, done ]) => {
      const modified = Buffer.from(keyExchange)
      modified[ byteIndex(keyExchange) ] ^= 1
      return [ [ hello, certificate, modified, done ] ]
    }
    const { clientError } = await handshakes(await serverCertificate(), { wrapFetch: regroupFirstFlight(group) })

    expect(clientError).toEqual(new Error('invalid ServerKeyExchange signature'))
  })

  test.each([
    [
      'a ChangeCipherSpec that is not the byte 1',
      records => records.map(({ type, payload }) => ({ type, payload: type === 0x14 ? Buffer.from([ 2 ]) : payload })),
      /malformed ChangeCipherSpec/,
    ],
    [
      'a Finished without a preceding ChangeCipherSpec',
      records => records.filter(({ type }) => type !== 0x14),
      /record \(expected type 20, got 22\)/,
    ],
    [
      'another handshake message in place of NewSessionTicket',
      ([ ticket, ...rest ]) => [ { type: 0x16, payload: Buffer.from([ 0x0e, ...ticket.payload.subarray(1) ]) }, ...rest ],
      /handshake message \(expected type 4, got 14\)/,
    ],
    [
      'trailing bytes after NewSessionTicket',
      ([ ticket, ...rest ]) => [ { type: 0x16, payload: Buffer.concat([ ticket.payload, Buffer.from([ 0x0e, 0x00, 0x00, 0x00 ]) ]) }, ...rest ],
      /trailing bytes \(4\)/,
    ],
    [
      // the node flips the last byte of NewSessionTicket, which is part of the transcript
      'a Finished over a transcript the client did not read',
      ([ ticket, ...rest ]) => {
        const payload = Buffer.from(ticket.payload)
        payload[ payload.length - 1 ] ^= 1
        return [ { type: 0x16, payload }, ...rest ]
      },
      /^server Finished does not match the handshake transcript$/,
    ],
  ])('should refuse %s', async (title, change, message) => {
    const { clientError } = await handshakes(await serverCertificate(), { wrapFetch: rewriteSecondFlight(change) })

    expect(clientError?.message).toMatch(message)
  })

  // The server's Finished is the first record the client decrypts. `change` rewrites that plaintext, since the
  // tests cannot encrypt a replacement.
  test.each([
    [
      'trailing bytes after Finished',
      finished => Buffer.concat([ finished, Buffer.from([ 0x0e, 0x00, 0x00, 0x00 ]) ]),
      /trailing bytes \(4\)/,
    ],
    // verify_data is the 12 bytes after the 4-byte header
    [
      'a Finished whose first verify_data byte differs',
      finished => finished.map((byte, at) => at === 4 ? byte ^ 1 : byte),
      /^server Finished does not match the handshake transcript$/,
    ],
    [
      'a Finished whose last verify_data byte differs',
      finished => finished.map((byte, at) => at === 15 ? byte ^ 1 : byte),
      /^server Finished does not match the handshake transcript$/,
    ],
  ])('should refuse %s', async (title, change, message) => {
    const decrypt = crypto.subtle.decrypt.bind(crypto.subtle)
    jest.spyOn(crypto.subtle, 'decrypt').mockImplementation(async (...parameters) => change(Buffer.from(await decrypt(...parameters))))

    const { clientError } = await handshakes(await serverCertificate())

    expect(clientError?.message).toMatch(message)
  })

  test.each([
    [
      'a root that is not trusted',
      async () => serverCertificate({ issuer: await issue({ name: 'other', extensions: [ ca() ] }) }),
      'no path from the server certificate to a trusted root',
      'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
    ],
    [
      'a certificate for another host',
      () => serverCertificate({ extensions: [ altNames('other.test') ] }),
      'certificate is not valid for example.test',
      'ERR_TLS_CERT_ALTNAME_INVALID',
    ],
    [
      'an expired certificate',
      () => serverCertificate({ notBefore: new Date(Date.now() - 2 * DAY), notAfter: new Date(Date.now() - DAY) }),
      'certificate is expired or not yet valid',
      'CERT_HAS_EXPIRED',
    ],
  ])('should refuse %s', async (title, certificate, message, code) => {
    const { clientError, nodeTlsError } = await handshakes(await certificate())
    expect(clientError?.message).toBe(message)
    expect(nodeTlsError?.code).toBe(code)
  })

  test('should refuse an unsupported host before it calls the node', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('fetch failed'))

    await expect(handshake(new NodeTransport(NODE), 'example.test:443'))
      .rejects.toThrow(new Error('unsupported host name "example.test:443"'))
    expect(fetch).not.toHaveBeenCalled()
  })

  test('should use the host in lower case without its trailing dot for SNI and the certificate check', async () => {
    // the certificate is for other.test, not HOST
    const listener = await listen(await serverCertificate({ extensions: [ altNames('other.test') ] }))
    let serverName
    listener.on('secureConnection', socket => serverName = socket.servername)

    const node = attachNode(listener)
    const error = await handshake(new NodeTransport(NODE), 'Other.Test.').then(() => undefined, error => error)
    node.close()
    listener.close()

    expect(error).toBeUndefined()
    expect(serverName).toBe('other.test')
  })

  test('should report the node error if the server closes before ServerHello', async () => {
    const { clientError, nodeTlsError } = await handshakes(await serverCertificate(), {
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
    })

    expect(clientError?.message).toContain('/handshake/hello with status 400: read ServerHello: upstream closed, no more records')
    expect(nodeTlsError?.code).toBe('ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION')
  })

  test('should report the node error if the node refuses the client Finished', async () => {
    const wrapFetch = rejectRoute('/handshake/client/finish')

    const { clientError } = await handshakes(await serverCertificate(), { wrapFetch })

    expect(clientError?.message).toContain('/handshake/client/finish with status 400: wrong step')
  })

  test.each([
    [ 'no protocol', async () => listen(await serverCertificate()), 'none' ],
    [ 'another protocol', () => listenWithAlpn('http/1.1'), 'http/1.1' ],
  ])('should fail when alpn asks for h2 and the server selects %s', async (title, listening, got) => {
    const listener = await listening()

    const node = attachNode(listener)
    const error = await handshake(new NodeTransport(NODE), HOST, 'h2').then(() => undefined, error => error)
    node.close()
    listener.close()

    expect(error).toEqual(new Error(`unexpected ALPN protocol (expected h2, got ${got})`))
  })
})