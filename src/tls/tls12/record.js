import { concat, uint8, uint16, uint64 } from '../../utils/bytes.js'
import { RECORD_TYPE, TLS_VERSION, encodeRecord, expectType, readRecord } from '../record.js'

// AES-GCM in TLS 1.2 (RFC 5288, section 3): the nonce is the 4-byte write IV and 8 explicit bytes, which are sent
// before the ciphertext. A 16-byte tag follows the ciphertext.
const EXPLICIT_NONCE_SIZE = 8
const TAG_SIZE = 16

// Everything a side sends after its ChangeCipherSpec is encrypted.
export function encodeChangeCipherSpec() {
  return encodeRecord(RECORD_TYPE.CHANGE_CIPHER_SPEC, [ 1 ])
}

// RFC 5246, section 6.2.3.3
function additionalData(sequence, type, length) {
  return concat(uint64(sequence), uint8(type), uint16(TLS_VERSION.TLS_1_2), uint16(length))
}

const aesKey = (key, usage) => crypto.subtle.importKey('raw', key, 'AES-GCM', false, [ usage ])

// The caller increments the sequence number once the node has accepted the record. `cipherData` is the ciphertext
// followed by the tag.
export async function seal({ key, iv, sequence }, type, plaintext) {
  const explicitNonce = crypto.getRandomValues(new Uint8Array(EXPLICIT_NONCE_SIZE))
  const nonce = concat(iv, explicitNonce)
  const cipherData = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: additionalData(sequence, type, plaintext.length) },
    await aesKey(key, 'encrypt'),
    plaintext
  ))
  return { record: encodeRecord(type, concat(explicitNonce, cipherData)), nonce, cipherData }
}

// A successful decryption increments the sequence number in `keys`.
async function open(keys, { type, payload }) {
  if (payload.length < EXPLICIT_NONCE_SIZE + TAG_SIZE) {
    throw new Error(`encrypted record is too short (length ${payload.length})`)
  }
  const nonce = concat(keys.iv, payload.subarray(0, EXPLICIT_NONCE_SIZE))
  const cipherData = payload.slice(EXPLICIT_NONCE_SIZE)
  const key = await aesKey(keys.key, 'decrypt')
  let plaintext
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: additionalData(keys.sequence, type, cipherData.length - TAG_SIZE) },
      key,
      cipherData
    ))
  } catch (cause) {
    // WebCrypto reports a failed tag check only as a generic OperationError
    throw new Error('failed to decrypt server record', { cause })
  }
  keys.sequence++
  return { type, payload: plaintext, nonce, cipherData }
}

export async function readEncryptedRecord(transport, type, keys) {
  // after ChangeCipherSpec alerts are encrypted too, so decrypt before reading an alert
  return expectType(await open(keys, await readRecord(transport)), type)
}

export async function readChangeCipherSpec(transport) {
  const { payload } = expectType(await readRecord(transport), RECORD_TYPE.CHANGE_CIPHER_SPEC)
  if (payload.length !== 1 || payload[ 0 ] !== 1) {
    throw new Error('malformed ChangeCipherSpec')
  }
}

export async function sendApplicationRecord(transport, session, plaintext) {
  const { record, nonce, cipherData } = await seal(session.client, RECORD_TYPE.APPLICATION_DATA, plaintext)
  await transport.sendApplication(record)
  session.client.sequence++
  return { nonce, cipherData }
}

export async function readApplicationRecord(transport, session) {
  const record = await readEncryptedRecord(transport, RECORD_TYPE.APPLICATION_DATA, session.server)
  return { nonce: record.nonce, data: record.payload, cipherData: record.cipherData }
}