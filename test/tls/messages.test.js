import { ByteReader } from '../../src/utils/bytes'
import { HANDSHAKE_TYPE, encodeHandshakeMessage, readHandshakeMessage, bodyOf } from '../../src/tls/messages'
import { bytes } from '../helpers/bytes'

const message = (type, ...body) => ({ type, body: bytes(...body) })

describe('encodeHandshakeMessage', () => {
  test('should write a one-byte type and a three-byte length before the body', () => {
    expect(encodeHandshakeMessage(0x0b, bytes(1, 2, 3))).toEqual(bytes(0x0b, 0x00, 0x00, 0x03, 1, 2, 3))
  })

  test('should write a message without a body', () => {
    expect(encodeHandshakeMessage(0x0e, bytes())).toEqual(bytes(0x0e, 0x00, 0x00, 0x00))
  })
})

describe('readHandshakeMessage', () => {
  test('should read consecutive messages of a record, each with its raw bytes', () => {
    const hello = [ 0x02, 0x00, 0x00, 0x01, 0xaa ]
    const done = [ 0x0e, 0x00, 0x00, 0x00 ]
    const record = new ByteReader(bytes(...hello, ...done))

    expect(readHandshakeMessage(record)).toEqual({ type: 0x02, body: bytes(0xaa), raw: bytes(...hello) })
    expect(readHandshakeMessage(record)).toEqual({ type: 0x0e, body: bytes(), raw: bytes(...done) })
    expect(record.remaining).toBe(0)
  })

  test('should read a message from a record that is a view of other bytes', () => {
    const record = new ByteReader(bytes(0xff, 0x0b, 0x00, 0x00, 0x02, 1, 2, 0xff).subarray(1, 7))

    expect(readHandshakeMessage(record)).toEqual({ type: 0x0b, body: bytes(1, 2), raw: bytes(0x0b, 0x00, 0x00, 0x02, 1, 2) })
  })

  test('should refuse a message longer than the rest of its record', () => {
    const record = new ByteReader(bytes(0x0b, 0x00, 0x00, 0x03, 1, 2))

    expect(() => readHandshakeMessage(record)).toThrow(new Error('fragmented handshake messages are not supported (length 3, remaining 2)'))
  })
})

describe('bodyOf', () => {
  test('should return a reader of the body for the expected type', () => {
    expect(bodyOf(message(0x0b, 1, 2), HANDSHAKE_TYPE.CERTIFICATE).readUint16()).toBe(0x0102)
  })

  test('should refuse a message of another type', () => {
    expect(() => bodyOf(message(0x0c), HANDSHAKE_TYPE.CERTIFICATE)).toThrow(new Error('unexpected handshake message (expected type 11, got 12)'))
  })
})