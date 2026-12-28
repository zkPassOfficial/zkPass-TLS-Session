import {
  encodeClientKeyExchange,
  encodeFinished,
  parseCertificate,
  parseCertificateStatus,
  parseServerKeyExchange,
  parseServerHelloDone,
  parseNewSessionTicket,
  parseFinished,
} from '../../../src/tls/tls12/messages'
import { bytes } from '../../helpers/bytes'

const message = (type, ...body) => ({ type, body: bytes(...body) })

describe('encodeClientKeyExchange', () => {
  test('should prefix the public key with its length', () => {
    expect(encodeClientKeyExchange(bytes(1, 2, 3))).toEqual(bytes(0x10, 0x00, 0x00, 0x04, 0x03, 1, 2, 3))
  })
})

describe('encodeFinished', () => {
  test('should write the 12 bytes as the body', () => {
    const verifyData = [ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 ]

    expect(encodeFinished(bytes(...verifyData))).toEqual(bytes(0x14, 0x00, 0x00, 0x0c, ...verifyData))
  })
})

describe('parseCertificate', () => {
  test('should return the certificates in the order sent', () => {
    const body = [ 0x00, 0x00, 0x09, 0x00, 0x00, 0x01, 0xaa, 0x00, 0x00, 0x02, 0xbb, 0xcc ]

    expect(parseCertificate(message(0x0b, ...body))).toEqual([ bytes(0xaa), bytes(0xbb, 0xcc) ])
  })

  test('should return no certificate for an empty list', () => {
    expect(parseCertificate(message(0x0b, 0x00, 0x00, 0x00))).toEqual([])
  })

  test.each([
    [ 'a message of another type', message(0x0c, 0x00, 0x00, 0x00), 'expected type 11, got 12' ],
    [ 'bytes after the list', message(0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x01, 0xaa, 0xff), 'trailing bytes (1)' ],
    [ 'a list longer than the message', message(0x0b, 0x00, 0x00, 0x05, 0x00, 0x00, 0x01, 0xaa), 'requested 5, remaining 4' ],
    [ 'a certificate longer than the list', message(0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x02, 0xaa), 'requested 2, remaining 1' ],
  ])('should refuse %s', (title, given, reason) => {
    expect(() => parseCertificate(given)).toThrow(reason)
  })
})

describe('parseCertificateStatus', () => {
  test('should accept a status that matches its declared length', () => {
    expect(() => parseCertificateStatus(message(0x16, 0x01, 0x00, 0x00, 0x02, 0xaa, 0xbb))).not.toThrow()
  })

  test.each([
    [ 'a message of another type', message(0x0b, 0x01, 0x00, 0x00, 0x00), 'expected type 22, got 11' ],
    [ 'bytes after the status', message(0x16, 0x01, 0x00, 0x00, 0x01, 0xaa, 0xff), 'trailing bytes (1)' ],
    [ 'a status longer than the message', message(0x16, 0x01, 0x00, 0x00, 0x02, 0xaa), 'requested 2, remaining 1' ],
  ])('should refuse %s', (title, given, reason) => {
    expect(() => parseCertificateStatus(given)).toThrow(reason)
  })
})

describe('parseServerKeyExchange', () => {
  // a layout sample, not real sizes: named curve x25519, a 2-byte key, ecdsa_secp256r1_sha256, a 3-byte signature
  const params = [ 0x03, 0x00, 0x1d, 0x02, 0xaa, 0xbb ]
  const signed = [ 0x04, 0x03, 0x00, 0x03, 1, 2, 3 ]

  test('should return the curve, the key, the signature and the signed bytes', () => {
    expect(parseServerKeyExchange(message(0x0c, ...params, ...signed))).toEqual({
      namedCurve: 0x001d,
      publicKey: bytes(0xaa, 0xbb),
      params: bytes(...params),
      signatureAlgorithm: 0x0403,
      signature: bytes(1, 2, 3),
    })
  })

  test.each([
    [ 'a message of another type', message(0x0b, ...params, ...signed), 'expected type 12, got 11' ],
    [ 'bytes after the signature', message(0x0c, ...params, ...signed, 0xff), 'trailing bytes (1)' ],
    [ 'a signature longer than the message', message(0x0c, ...params, 0x04, 0x03, 0x00, 0x04, 1, 2, 3), 'requested 4, remaining 3' ],
  ])('should refuse %s', (title, given, reason) => {
    expect(() => parseServerKeyExchange(given)).toThrow(reason)
  })
})

describe('parseServerHelloDone', () => {
  test('should accept a message without a body', () => {
    expect(() => parseServerHelloDone(message(0x0e))).not.toThrow()
  })

  test.each([
    [ 'a message of another type', message(0x0c), 'expected type 14, got 12' ],
    [ 'a message with a body', message(0x0e, 0x00), 'trailing bytes (1)' ],
  ])('should refuse %s', (title, given, reason) => {
    expect(() => parseServerHelloDone(given)).toThrow(reason)
  })
})

describe('parseNewSessionTicket', () => {
  test.each([
    [ 'a ticket of the length it names', message(0x04, 0x00, 0x00, 0x1c, 0x20, 0x00, 0x02, 0xaa, 0xbb) ],
    [ 'an empty ticket', message(0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00) ],
  ])('should accept %s', (title, given) => {
    expect(() => parseNewSessionTicket(given)).not.toThrow()
  })

  test.each([
    [ 'a message of another type', message(0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), 'expected type 4, got 14' ],
    [ 'bytes after the ticket', message(0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xaa, 0xff), 'trailing bytes (1)' ],
    [ 'a ticket longer than the message', message(0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xaa), 'requested 2, remaining 1' ],
  ])('should refuse %s', (title, given, reason) => {
    expect(() => parseNewSessionTicket(given)).toThrow(reason)
  })
})

describe('parseFinished', () => {
  const verifyData = [ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 ]

  test('should return the 12 bytes of verify_data', () => {
    expect(parseFinished(message(0x14, ...verifyData))).toEqual(bytes(...verifyData))
  })

  test.each([
    [ 'a message of another type', message(0x04, ...verifyData), 'expected type 20, got 4' ],
    [ 'a message of more bytes', message(0x14, ...verifyData, 13), 'trailing bytes (1)' ],
    [ 'a message of fewer bytes', message(0x14, ...verifyData.slice(1)), 'requested 12, remaining 11' ],
  ])('should refuse %s', (title, given, reason) => {
    expect(() => parseFinished(given)).toThrow(reason)
  })
})