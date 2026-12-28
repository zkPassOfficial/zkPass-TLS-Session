import { ByteReader, ascii, concat, hex, uint8, uint16, vector8, vector16 } from '../utils/bytes.js'
import { NAMED_CURVES } from './ecdhe.js'
import { HANDSHAKE_TYPE, bodyOf, encodeHandshakeMessage, readHandshakeMessage } from './messages.js'
import { RECORD_TYPE, TLS_VERSION, encodeRecord, expectType, readRecord } from './record.js'
import { SIGNATURE_ALGORITHMS } from './signature.js'

const EXTENSION = {
  SERVER_NAME: 0x0000,
  STATUS_REQUEST: 0x0005,
  SUPPORTED_GROUPS: 0x000a,
  EC_POINT_FORMATS: 0x000b,
  SIGNATURE_ALGORITHMS: 0x000d,
  APPLICATION_LAYER_PROTOCOL_NEGOTIATION: 0x0010,
  SIGNED_CERTIFICATE_TIMESTAMP: 0x0012,
  EXTENDED_MASTER_SECRET: 0x0017,
  SESSION_TICKET: 0x0023,
  RENEGOTIATION_INFO: 0xff01,
}

// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
const CIPHER_SUITES = [ 0xc02b, 0xc02f ]

// Four distinct GREASE values (RFC 8701), which a server must ignore.
function randomGreases() {
  const values = new Set()
  while (values.size < 4) {
    values.add(0x0a0a + 0x1010 * Math.floor(Math.random() * 16))
  }
  return [ ...values ]
}

const extension = (type, ...data) => concat(uint16(type), vector16(...data))

export function encodeClientHello({ host, alpn, random, greases = randomGreases() }) {
  const [ greaseSuite, greaseFirst, greaseGroup, greaseLast ] = greases
  const extensions = [
    extension(greaseFirst),
    // one name, of type host_name (0)
    extension(EXTENSION.SERVER_NAME, vector16(uint8(0), vector16(ascii(host)))),
    alpn ? extension(EXTENSION.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, vector16(vector8(ascii(alpn)))) : [],
    extension(EXTENSION.EXTENDED_MASTER_SECRET),
    extension(EXTENSION.RENEGOTIATION_INFO, vector8()),
    extension(EXTENSION.SUPPORTED_GROUPS, vector16(...[ greaseGroup, ...NAMED_CURVES ].map(uint16))),
    // uncompressed points only
    extension(EXTENSION.EC_POINT_FORMATS, vector8(uint8(0))),
    extension(EXTENSION.SESSION_TICKET),
    // OCSP (1), with an empty responder ID list and no request extensions
    extension(EXTENSION.STATUS_REQUEST, uint8(1), vector16(), vector16()),
    extension(EXTENSION.SIGNATURE_ALGORITHMS, vector16(...[ ...SIGNATURE_ALGORITHMS.keys() ].map(uint16))),
    extension(EXTENSION.SIGNED_CERTIFICATE_TIMESTAMP),
    extension(greaseLast, uint8(0)),
  ]
  return encodeHandshakeMessage(HANDSHAKE_TYPE.CLIENT_HELLO, concat(
    uint16(TLS_VERSION.TLS_1_2),
    random,
    vector8(), // empty session ID
    vector16(...[ greaseSuite, ...CIPHER_SUITES ].map(uint16)),
    vector8(uint8(0)), // no compression
    vector16(...extensions)
  ))
}

// The server's ALPN extension is a list of exactly one protocol name (RFC 7301, section 3.1).
function parseAlpn(data) {
  const extension = new ByteReader(data)
  const list = new ByteReader(extension.readBytes(extension.readUint16()))
  extension.finish()
  const name = list.readBytes(list.readUint8())
  list.finish()
  return String.fromCharCode(...name)
}

export function parseServerHello(message) {
  const body = bodyOf(message, HANDSHAKE_TYPE.SERVER_HELLO)
  const version = body.readUint16()
  if (version !== TLS_VERSION.TLS_1_2) {
    throw new Error(`server selected unsupported TLS version ${hex(version)}`)
  }
  const random = body.readBytes(32)
  body.readBytes(body.readUint8()) // session ID
  const cipherSuite = body.readUint16()
  if (!CIPHER_SUITES.includes(cipherSuite)) {
    throw new Error(`server selected unsupported cipher suite ${hex(cipherSuite)}`)
  }
  const compression = body.readUint8()
  if (compression !== 0) {
    throw new Error(`server selected unsupported compression method ${compression}`)
  }

  // a ServerHello without extensions ends here
  const extensions = []
  if (body.remaining > 0) {
    const list = new ByteReader(body.readBytes(body.readUint16()))
    while (list.remaining > 0) {
      extensions.push({ type: list.readUint16(), data: list.readBytes(list.readUint16()) })
    }
  }
  body.finish()

  const has = type => extensions.some(extension => extension.type === type)
  const protocols = extensions.find(extension => extension.type === EXTENSION.APPLICATION_LAYER_PROTOCOL_NEGOTIATION)
  return {
    random,
    alpn: protocols && parseAlpn(protocols.data),
    extendedMasterSecret: has(EXTENSION.EXTENDED_MASTER_SECRET),
    sessionTicket: has(EXTENSION.SESSION_TICKET),
    statusRequest: has(EXTENSION.STATUS_REQUEST),
  }
}

// `transcript` holds the two messages as sent. `unread` reads the rest of the ServerHello's record, which may hold
// further messages.
export async function exchangeHello(transport, serverName, alpn) {
  const clientRandom = crypto.getRandomValues(new Uint8Array(32))
  const clientHello = encodeClientHello({ host: serverName, alpn, random: clientRandom })
  // the ClientHello's record carries TLS 1.0, for old servers (RFC 5246, appendix E.1)
  await transport.startHandshake(encodeRecord(RECORD_TYPE.HANDSHAKE, clientHello, TLS_VERSION.TLS_1_0))

  const unread = new ByteReader(expectType(await readRecord(transport), RECORD_TYPE.HANDSHAKE).payload)
  const message = readHandshakeMessage(unread)
  return { clientRandom, serverHello: parseServerHello(message), transcript: [ clientHello, message.raw ], unread }
}