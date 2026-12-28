import { encodeClientHello, exchangeHello, parseServerHello } from '../../src/tls/hello'
import { transportWith } from '../helpers/transport'

const RANDOM = Array.from({ length: 32 }, (unused, index) => index)

// A ServerHello message: TLS 1.2, RANDOM, the session ID, a cipher suite, no compression, then `rest`.
const serverHello = (sessionId, ...rest) => ({
  type: 0x02,
  body: Uint8Array.from([ 0x03, 0x03, ...RANDOM, sessionId.length, ...sessionId, 0xc0, 0x2b, 0x00, ...rest ]),
})

// The expected ClientHello for example.test. `alpn` is the whole ALPN extension, if any.
function clientHello(greases, alpn = [], random = RANDOM) {
  const [ suite, first, group, last ] = greases.map(value => [ value >> 8, value & 0xff ])
  const extensions = [
    ...first, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x11, 0x00, 0x0f, 0x00, 0x00, 0x0c, ...Buffer.from('example.test'), // server_name
    ...alpn,
    0x00, 0x17, 0x00, 0x00, // extended_master_secret
    0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info, empty
    0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, ...group, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, // x25519, secp256r1, secp384r1
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // uncompressed points
    0x00, 0x23, 0x00, 0x00, // session_ticket
    0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, // status_request, OCSP
    0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
    0x00, 0x12, 0x00, 0x00, // signed_certificate_timestamp
    ...last, 0x00, 0x01, 0x00,
  ]
  const body = [
    0x03, 0x03, ...random,
    0x00, // empty session ID
    0x00, 0x06, ...suite, 0xc0, 0x2b, 0xc0, 0x2f,
    0x01, 0x00, // no compression
    0x00, extensions.length, ...extensions,
  ]
  return Uint8Array.from([ 0x01, 0x00, 0x00, body.length, ...body ])
}

describe('encodeClientHello', () => {
  const GREASES = [ 0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a ]

  afterEach(() => jest.restoreAllMocks())

  test('should encode the TLS 1.2 ClientHello for the host, random and GREASE values it is given', () => {
    const hello = encodeClientHello({ host: 'example.test', random: Uint8Array.from(RANDOM), greases: GREASES })

    expect(hello).toEqual(clientHello(GREASES))
    expect(hello).toHaveLength(4 + 0x91)
  })

  test('should add the ALPN extension after the server name', () => {
    const hello = encodeClientHello({ host: 'example.test', alpn: 'h2', random: Uint8Array.from(RANDOM), greases: GREASES })

    // a list of one protocol name: list length, name length, name
    expect(hello).toEqual(clientHello(GREASES, [ 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x32 ]))
    expect(hello).toHaveLength(4 + 0x9a)
  })

  test('should pick four distinct GREASE values by default', () => {
    const hello = encodeClientHello({ host: 'example.test', random: Uint8Array.from(RANDOM) })

    // the offsets of the four values in a ClientHello for example.test without ALPN
    const greases = [ 41, 51, 91, 144 ].map(at => hello[ at ] * 256 + hello[ at + 1 ])
    expect(hello).toEqual(clientHello(greases))
    expect(new Set(greases).size).toBe(4)
    for (const value of greases) expect(value.toString(16).padStart(4, '0')).toMatch(/^([0-9a-f])a\1a$/)
  })

  test('should draw 0xfafa, the last GREASE value, from the highest random number', () => {
    jest.spyOn(Math, 'random').mockReturnValueOnce(0.99)
    const hello = encodeClientHello({ host: 'example.test', random: Uint8Array.from(RANDOM) })

    expect(hello[ 41 ] * 256 + hello[ 42 ]).toBe(0xfafa)
  })
})

const NO_EXTENSIONS = { random: Uint8Array.from(RANDOM), alpn: undefined, extendedMasterSecret: false, sessionTicket: false, statusRequest: false }

describe('parseServerHello', () => {
  test('should parse a ServerHello without an extensions field', () => {
    expect(parseServerHello(serverHello([]))).toEqual(NO_EXTENSIONS)
  })

  test('should parse a ServerHello with an empty extensions list', () => {
    expect(parseServerHello(serverHello([], 0x00, 0x00))).toEqual(NO_EXTENSIONS)
  })

  test('should report which offered extensions the server accepted', () => {
    const extensions = [
      0x00, 0x17, 0x00, 0x00, // extended_master_secret
      0x00, 0x23, 0x00, 0x00, // session_ticket
      0x00, 0x05, 0x00, 0x00, // status_request
    ]

    expect(parseServerHello(serverHello([ 0xaa, 0xbb ], 0x00, extensions.length, ...extensions))).toEqual({
      ...NO_EXTENSIONS,
      extendedMasterSecret: true,
      sessionTicket: true,
      statusRequest: true,
    })
  })

  test('should return the ALPN protocol the server selected', () => {
    // a list of one protocol name, h2: list length, name length, name
    const extensions = [ 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x32 ]

    expect(parseServerHello(serverHello([], 0x00, extensions.length, ...extensions))).toEqual({ ...NO_EXTENSIONS, alpn: 'h2' })
  })

  test.each([
    [ 'a message of another type', { ...serverHello([]), type: 0x01 }, 'expected type 2, got 1' ],
    [ 'bytes after the extensions', serverHello([], 0x00, 0x04, 0x00, 0x17, 0x00, 0x00, 0xff), 'trailing bytes (1)' ],
    [ 'a list of extensions longer than the message', serverHello([], 0x00, 0x05, 0x00, 0x17, 0x00, 0x00), 'requested 5, remaining 4' ],
    [ 'an extension longer than the list', serverHello([], 0x00, 0x04, 0x00, 0x17, 0x00, 0x01), 'requested 1, remaining 0' ],
    [ 'a message that ends in its random', { type: 0x02, body: Uint8Array.from([ 0x03, 0x03, ...RANDOM.slice(1) ]) }, 'requested 32, remaining 31' ],
    [ 'TLS 1.1 as the version', { type: 0x02, body: Uint8Array.from([ 0x03, 0x02, ...RANDOM, 0x00, 0xc0, 0x2b, 0x00 ]) }, 'unsupported TLS version 0x0302' ],
    [ 'a cipher suite the client did not offer', { type: 0x02, body: Uint8Array.from([ 0x03, 0x03, ...RANDOM, 0x00, 0xc0, 0x30, 0x00 ]) }, 'unsupported cipher suite 0xc030' ],
    [ 'a compression method', { type: 0x02, body: Uint8Array.from([ 0x03, 0x03, ...RANDOM, 0x00, 0xc0, 0x2b, 0x01 ]) }, 'unsupported compression method 1' ],
    // the ALPN extension: type, length, list length, then each name after its length
    [ 'two ALPN protocols', serverHello([], 0x00, 0x0c, 0x00, 0x10, 0x00, 0x08, 0x00, 0x06, 0x02, 0x68, 0x32, 0x02, 0x68, 0x33), 'trailing bytes (3)' ],
    [ 'an ALPN protocol name longer than its list', serverHello([], 0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x03, 0x68, 0x32), 'requested 3, remaining 2' ],
    [ 'an ALPN list longer than its extension', serverHello([], 0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x04, 0x02, 0x68, 0x32), 'requested 4, remaining 3' ],
    [ 'bytes after the ALPN list', serverHello([], 0x00, 0x0a, 0x00, 0x10, 0x00, 0x06, 0x00, 0x03, 0x02, 0x68, 0x32, 0xff), 'trailing bytes (1)' ],
  ])('should refuse %s', (title, given, reason) => {
    expect(() => parseServerHello(given)).toThrow(reason)
  })
})

describe('exchangeHello', () => {
  const HELLO = [ 0x02, 0x00, 0x00, 0x26, ...serverHello([]).body ]
  const DONE = [ 0x0e, 0x00, 0x00, 0x00 ]

  const record = (...messages) => [ 0x16, 0x03, 0x03, 0x00, messages.flat().length, ...messages.flat() ]

  function answering(...records) {
    const sent = []
    return { ...transportWith(...records), sent, startHandshake: async bytes => sent.push(bytes) }
  }

  test('should send the ClientHello for the server name in a record that carries TLS 1.0', async () => {
    const transport = answering(record(HELLO))

    const { clientRandom, transcript } = await exchangeHello(transport, 'example.test')

    const [ sent ] = transcript
    const greases = [ 41, 51, 91, 144 ].map(at => sent[ at ] * 256 + sent[ at + 1 ])
    expect(sent).toEqual(clientHello(greases, [], clientRandom))
    expect(transport.sent).toEqual([ Uint8Array.from([ 0x16, 0x03, 0x01, 0x00, sent.length, ...sent ]) ])
  })

  test('should offer the ALPN protocol it is given', async () => {
    const transport = answering(record(HELLO))

    const { transcript } = await exchangeHello(transport, 'example.test', 'h2')

    expect(transcript[ 0 ]).toHaveLength(4 + 0x9a)
  })

  test('should return the ServerHello, both messages as sent and the rest of the record', async () => {
    const transport = answering(record(HELLO, DONE))

    const { serverHello: parsed, transcript, unread } = await exchangeHello(transport, 'example.test')

    expect(parsed).toEqual(NO_EXTENSIONS)
    expect(transcript).toHaveLength(2)
    expect(transcript[ 1 ]).toEqual(Uint8Array.from(HELLO))
    expect(unread.readBytes(unread.remaining)).toEqual(Uint8Array.from(DONE))
  })

  test('should report an alert sent in place of the ServerHello', async () => {
    const transport = answering([ 0x15, 0x03, 0x03, 0x00, 0x02, 2, 40 ])

    await expect(exchangeHello(transport, 'example.test')).rejects.toThrow(new Error('the server sent a fatal alert: handshake failure (40)'))
  })
})