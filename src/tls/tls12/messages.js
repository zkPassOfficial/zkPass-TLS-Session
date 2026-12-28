import { ByteReader, vector8 } from '../../utils/bytes.js'
import { HANDSHAKE_TYPE, bodyOf, encodeHandshakeMessage } from '../messages.js'

export function encodeClientKeyExchange(publicKey) {
  return encodeHandshakeMessage(HANDSHAKE_TYPE.CLIENT_KEY_EXCHANGE, vector8(publicKey))
}

export function encodeFinished(verifyData) {
  return encodeHandshakeMessage(HANDSHAKE_TYPE.FINISHED, verifyData)
}

// Returns the certificate list in DER, the server's own certificate first.
export function parseCertificate(message) {
  const body = bodyOf(message, HANDSHAKE_TYPE.CERTIFICATE)
  const list = new ByteReader(body.readBytes(body.readUint24()))
  body.finish()

  const certificates = []
  while (list.remaining > 0) {
    certificates.push(list.readBytes(list.readUint24()))
  }
  return certificates
}

// Only the structure is checked: the OCSP response is not validated.
export function parseCertificateStatus(message) {
  const body = bodyOf(message, HANDSHAKE_TYPE.CERTIFICATE_STATUS)
  body.readUint8() // status type
  body.readBytes(body.readUint24())
  body.finish()
}

// `params` is the ServerECDHParams as sent: the part of the message that the signature covers.
export function parseServerKeyExchange(message) {
  const body = bodyOf(message, HANDSHAKE_TYPE.SERVER_KEY_EXCHANGE)
  body.readUint8() // curve type
  const namedCurve = body.readUint16()
  const publicKey = body.readBytes(body.readUint8())
  const params = message.body.subarray(0, body.offset)
  const signatureAlgorithm = body.readUint16()
  const signature = body.readBytes(body.readUint16())
  body.finish()
  return { namedCurve, publicKey, params, signatureAlgorithm, signature }
}

export function parseServerHelloDone(message) {
  bodyOf(message, HANDSHAKE_TYPE.SERVER_HELLO_DONE).finish()
}

// Only the structure is checked: the ticket is dropped, as no session is resumed.
export function parseNewSessionTicket(message) {
  const body = bodyOf(message, HANDSHAKE_TYPE.NEW_SESSION_TICKET)
  body.readUint32() // ticket lifetime hint
  body.readBytes(body.readUint16())
  body.finish()
}

export function parseFinished(message) {
  const body = bodyOf(message, HANDSHAKE_TYPE.FINISHED)
  const verifyData = body.readBytes(12)
  body.finish()
  return verifyData
}