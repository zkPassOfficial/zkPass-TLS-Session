import { ByteReader, concat, uint8, vector24 } from '../utils/bytes.js'

export const HANDSHAKE_TYPE = {
  CLIENT_HELLO: 0x01,
  SERVER_HELLO: 0x02,
  NEW_SESSION_TICKET: 0x04,
  CERTIFICATE: 0x0b,
  SERVER_KEY_EXCHANGE: 0x0c,
  SERVER_HELLO_DONE: 0x0e,
  CLIENT_KEY_EXCHANGE: 0x10,
  FINISHED: 0x14,
  CERTIFICATE_STATUS: 0x16,
}

export function encodeHandshakeMessage(type, body) {
  return concat(uint8(type), vector24(body))
}

// `record` reads the payload of a handshake record. `raw` is the whole message, header included, for the transcript.
export function readHandshakeMessage(record) {
  const start = record.offset
  const type = record.readUint8()
  const length = record.readUint24()
  if (length > record.remaining) {
    throw new Error(`fragmented handshake messages are not supported (length ${length}, remaining ${record.remaining})`)
  }
  const body = record.readBytes(length)
  return { type, body, raw: record.bytes.subarray(start, record.offset) }
}

export function bodyOf(message, type) {
  if (message.type !== type) {
    throw new Error(`unexpected handshake message (expected type ${type}, got ${message.type})`)
  }
  return new ByteReader(message.body)
}