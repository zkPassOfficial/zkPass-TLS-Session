import { RECORD_TYPE, TLS_VERSION, encodeRecord, expectType, readRecord } from '../../src/tls/record'
import { bytes } from '../helpers/bytes'
import { transportWith } from '../helpers/transport'

describe('encodeRecord', () => {
  test('should put the type, the version and the length before the payload', () => {
    expect(encodeRecord(RECORD_TYPE.HANDSHAKE, bytes(1, 2, 3))).toEqual(bytes(0x16, 0x03, 0x03, 0x00, 0x03, 1, 2, 3))
  })

  test('should use the record version it is given', () => {
    expect(encodeRecord(RECORD_TYPE.HANDSHAKE, bytes(1), TLS_VERSION.TLS_1_0)).toEqual(bytes(0x16, 0x03, 0x01, 0x00, 0x01, 1))
  })
})

describe('readRecord', () => {
  test('should read one record after the other, each by the length in its header', async () => {
    const transport = transportWith([ 0x16, 0x03, 0x03, 0x00, 0x02, 1, 2 ], [ 0x14, 0x03, 0x03, 0x00, 0x01, 1 ])

    expect(await readRecord(transport)).toEqual({ type: RECORD_TYPE.HANDSHAKE, payload: bytes(1, 2) })
    expect(await readRecord(transport)).toEqual({ type: RECORD_TYPE.CHANGE_CIPHER_SPEC, payload: bytes(1) })
  })
})

describe('expectType', () => {
  test('should return a record of the expected type', () => {
    const record = { type: RECORD_TYPE.HANDSHAKE, payload: bytes(1) }

    expect(expectType(record, RECORD_TYPE.HANDSHAKE)).toBe(record)
  })

  test('should refuse a record of another type', () => {
    const record = { type: RECORD_TYPE.APPLICATION_DATA, payload: bytes(1) }

    expect(() => expectType(record, RECORD_TYPE.HANDSHAKE)).toThrow(new Error('unexpected record (expected type 22, got 23)'))
  })

  test.each([
    [ 'a fatal alert', [ 2, 40 ], 'the server sent a fatal alert: handshake failure (40)' ],
    [ 'a warning', [ 1, 90 ], 'the server sent a warning alert: user canceled (90)' ],
    [ 'a level and a description without a name', [ 3, 200 ], 'the server sent a level 3 alert: unknown (200)' ],
    [ 'the alert that closes the connection', [ 1, 0 ], 'the server closed the connection' ],
  ])('should report %s as an error', (title, alert, message) => {
    const record = { type: RECORD_TYPE.ALERT, payload: bytes(...alert) }

    expect(() => expectType(record, RECORD_TYPE.HANDSHAKE)).toThrow(new Error(message))
  })
})