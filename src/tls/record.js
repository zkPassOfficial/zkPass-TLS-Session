import { ByteReader, concat, uint8, uint16, vector16 } from '../utils/bytes.js'

export const TLS_VERSION = {
  TLS_1_0: 0x0301,
  TLS_1_2: 0x0303,
}

export const RECORD_TYPE = {
  CHANGE_CIPHER_SPEC: 0x14,
  ALERT: 0x15,
  HANDSHAKE: 0x16,
  APPLICATION_DATA: 0x17,
}

const RECORD_HEADER_SIZE = 5

const LEVELS = {
  1: 'warning',
  2: 'fatal',
}

const DESCRIPTIONS = {
  10: 'unexpected message',
  20: 'bad record MAC',
  21: 'decryption failed',
  22: 'record overflow',
  30: 'decompression failure',
  40: 'handshake failure',
  42: 'bad certificate',
  43: 'unsupported certificate',
  44: 'revoked certificate',
  45: 'expired certificate',
  46: 'unknown certificate',
  47: 'illegal parameter',
  48: 'unknown certificate authority',
  49: 'access denied',
  50: 'error decoding message',
  51: 'error decrypting message',
  60: 'export restriction',
  70: 'protocol version not supported',
  71: 'insufficient security level',
  80: 'internal error',
  86: 'inappropriate fallback',
  90: 'user canceled',
  100: 'no renegotiation',
  109: 'missing extension',
  110: 'unsupported extension',
  111: 'certificate unobtainable',
  112: 'unrecognized name',
  113: 'bad certificate status response',
  114: 'bad certificate hash value',
  115: 'unknown PSK identity',
  116: 'certificate required',
  120: 'no application protocol',
  121: 'encrypted client hello required',
}

function alertText(level, description) {
  if (description === 0) {
    return 'the server closed the connection'
  }
  const levelName = LEVELS[ level ] ?? `level ${level}`
  const descriptionName = DESCRIPTIONS[ description ] ?? 'unknown'
  return `the server sent a ${levelName} alert: ${descriptionName} (${description})`
}

export function encodeRecord(type, payload, version = TLS_VERSION.TLS_1_2) {
  return concat(uint8(type), uint16(version), vector16(payload))
}

export async function readRecord(transport) {
  const header = new ByteReader(await transport.readExactly(RECORD_HEADER_SIZE))
  const type = header.readUint8()
  header.readUint16() // version, not checked
  return { type, payload: await transport.readExactly(header.readUint16()) }
}

export function expectType(record, type) {
  if (record.type === RECORD_TYPE.ALERT) {
    throw new Error(alertText(...record.payload))
  }
  if (record.type !== type) {
    throw new Error(`unexpected record (expected type ${type}, got ${record.type})`)
  }
  return record
}