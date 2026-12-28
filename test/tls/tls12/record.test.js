import nodeCrypto from 'node:crypto'

import { concat } from '../../../src/utils/bytes'
import { RECORD_TYPE } from '../../../src/tls/record'
import {
  encodeChangeCipherSpec,
  readEncryptedRecord,
  readChangeCipherSpec,
  seal,
  sendApplicationRecord,
  readApplicationRecord,
} from '../../../src/tls/tls12/record'
import { bytes } from '../../helpers/bytes'
import { transportWith } from '../../helpers/transport'

const KEY = Uint8Array.from({ length: 16 }, (unused, index) => index)
const IV = bytes(0xa0, 0xa1, 0xa2, 0xa3)
const EXPLICIT = bytes(8, 7, 6, 5, 4, 3, 2, 1)

const keys = sequence => ({ key: KEY, iv: IV, sequence })

// The additional authenticated data of a TLS 1.2 record: sequence number, type, version and plaintext length.
const authenticated = (sequence, type, length) => Buffer.from([ 0, 0, 0, 0, 0, 0, 0, sequence, type, 0x03, 0x03, length >> 8, length & 0xff ])

// A record as a server encrypts it, built independently with Node's AES-GCM.
function protectedRecord(sequence, type, plaintext) {
  const cipher = nodeCrypto.createCipheriv('aes-128-gcm', KEY, concat(IV, EXPLICIT))
  cipher.setAAD(authenticated(sequence, type, plaintext.length))
  const cipherData = concat(cipher.update(plaintext), cipher.final(), cipher.getAuthTag())
  return { cipherData, record: concat([ type, 0x03, 0x03, 0x00, 8 + cipherData.length ], EXPLICIT, cipherData) }
}

describe('encodeChangeCipherSpec', () => {
  test('should encode a record of its own type with the single byte 1', () => {
    expect(encodeChangeCipherSpec()).toEqual(bytes(0x14, 0x03, 0x03, 0x00, 0x01, 1))
  })
})

describe('readEncryptedRecord', () => {
  test('should decrypt a record and increment the sequence number', async () => {
    const plaintext = bytes(1, 2, 3)
    const { record, cipherData } = protectedRecord(5, RECORD_TYPE.APPLICATION_DATA, plaintext)
    const server = keys(5)

    expect(await readEncryptedRecord(transportWith(record), RECORD_TYPE.APPLICATION_DATA, server)).toEqual({
      type: RECORD_TYPE.APPLICATION_DATA,
      payload: plaintext,
      nonce: concat(IV, EXPLICIT),
      cipherData,
    })
    expect(server.sequence).toBe(6)
  })

  test.each([
    [ 'under another sequence number', protectedRecord(4, RECORD_TYPE.APPLICATION_DATA, bytes(1)).record ],
    [ 'under a type other than the one in its header', concat([ RECORD_TYPE.HANDSHAKE ], protectedRecord(5, RECORD_TYPE.APPLICATION_DATA, bytes(1)).record.subarray(1)) ],
  ])('should refuse a record encrypted %s, and not increment the sequence number', async (title, record) => {
    const server = keys(5)

    const error = await readEncryptedRecord(transportWith(record), RECORD_TYPE.APPLICATION_DATA, server).catch(error => error)

    expect(error).toEqual(new Error('failed to decrypt server record'))
    expect(error.cause.name).toBe('OperationError')
    expect(server.sequence).toBe(5)
  })

  test('should refuse an encrypted record too short for its nonce and tag', async () => {
    const record = bytes(0x17, 0x03, 0x03, 0x00, 23, ...new Uint8Array(23))

    await expect(readEncryptedRecord(transportWith(record), RECORD_TYPE.APPLICATION_DATA, keys(5))).rejects.toThrow(new Error('encrypted record is too short (length 23)'))
  })

  test.each([
    [ 'an encrypted fatal alert', [ 2, 20 ], 'the server sent a fatal alert: bad record MAC (20)' ],
    [ 'an encrypted close_notify', [ 1, 0 ], 'the server closed the connection' ],
  ])('should report %s and increment the sequence number', async (title, alert, message) => {
    const server = keys(1)
    const { record } = protectedRecord(1, RECORD_TYPE.ALERT, bytes(...alert))

    await expect(readEncryptedRecord(transportWith(record), RECORD_TYPE.APPLICATION_DATA, server)).rejects.toThrow(new Error(message))
    expect(server.sequence).toBe(2)
  })
})

describe('readChangeCipherSpec', () => {
  test('should accept the record with the single byte 1', async () => {
    await expect(readChangeCipherSpec(transportWith([ 0x14, 0x03, 0x03, 0x00, 0x01, 1 ]))).resolves.toBeUndefined()
  })

  test.each([
    [ 'a record of another byte', [ 0x14, 0x03, 0x03, 0x00, 0x01, 2 ], 'malformed ChangeCipherSpec' ],
    [ 'a record of more bytes', [ 0x14, 0x03, 0x03, 0x00, 0x02, 1, 1 ], 'malformed ChangeCipherSpec' ],
    [ 'an empty record', [ 0x14, 0x03, 0x03, 0x00, 0x00 ], 'malformed ChangeCipherSpec' ],
    [ 'a record of another type', [ 0x16, 0x03, 0x03, 0x00, 0x01, 1 ], 'unexpected record (expected type 20, got 22)' ],
  ])('should refuse %s', async (title, record, message) => {
    await expect(readChangeCipherSpec(transportWith(record))).rejects.toThrow(new Error(message))
  })
})

describe('seal', () => {
  test('should encrypt a record under the key, the IV plus 8 explicit bytes, and the sequence number', async () => {
    const plaintext = bytes(1, 2, 3)

    const { record, nonce, cipherData } = await seal(keys(3), RECORD_TYPE.APPLICATION_DATA, plaintext)

    // header, 8-byte explicit nonce, ciphertext and tag
    expect(record.subarray(0, 5)).toEqual(bytes(0x17, 0x03, 0x03, 0x00, 8 + 3 + 16))
    expect(nonce).toEqual(concat(IV, record.subarray(5, 13)))
    expect(cipherData).toEqual(record.subarray(13))
    const decipher = nodeCrypto.createDecipheriv('aes-128-gcm', KEY, nonce)
    decipher.setAAD(authenticated(3, RECORD_TYPE.APPLICATION_DATA, plaintext.length))
    decipher.setAuthTag(cipherData.subarray(-16))
    expect(concat(decipher.update(cipherData.subarray(0, -16)), decipher.final())).toEqual(plaintext)
  })

  test('should use a fresh nonce for every record', async () => {
    const one = await seal(keys(0), RECORD_TYPE.APPLICATION_DATA, bytes(1))
    const other = await seal(keys(0), RECORD_TYPE.APPLICATION_DATA, bytes(1))

    expect(one.nonce).not.toEqual(other.nonce)
  })
})

describe('sendApplicationRecord', () => {
  test('should send one application data record, then increment the sequence number', async () => {
    const session = { client: keys(1) }
    const sent = []
    const transport = {
      sendApplication: async record => {
        sent.push({ record, sequence: session.client.sequence })
      },
    }

    const { nonce, cipherData } = await sendApplicationRecord(transport, session, bytes(1, 2, 3))

    expect(sent).toEqual([ { record: concat([ 0x17, 0x03, 0x03, 0x00, 8 + 3 + 16 ], nonce.subarray(4), cipherData), sequence: 1 } ])
    expect(session.client.sequence).toBe(2)
  })

  test('should not increment the sequence number when sending the record fails', async () => {
    const session = { client: keys(1) }
    const lost = new Error('fetch failed')
    const transport = { sendApplication: () => Promise.reject(lost) }

    await expect(sendApplicationRecord(transport, session, bytes(1))).rejects.toBe(lost)
    expect(session.client.sequence).toBe(1)
  })
})

describe('readApplicationRecord', () => {
  test('should return the plaintext of the next record with its nonce and ciphertext', async () => {
    const { record, cipherData } = protectedRecord(1, RECORD_TYPE.APPLICATION_DATA, bytes(1, 2, 3))

    expect(await readApplicationRecord(transportWith(record), { server: keys(1) })).toEqual({ nonce: concat(IV, EXPLICIT), data: bytes(1, 2, 3), cipherData })
  })

  test('should refuse a record that is not application data', async () => {
    const { record } = protectedRecord(1, RECORD_TYPE.HANDSHAKE, bytes(0, 0, 0, 0))

    await expect(readApplicationRecord(transportWith(record), { server: keys(1) })).rejects.toThrow('unexpected record (expected type 23, got 22)')
  })
})