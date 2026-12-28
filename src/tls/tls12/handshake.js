import { sha256 } from '@noble/hashes/sha2'

import { ByteReader, concat } from '../../utils/bytes.js'
import { dnsName, verifyCertificateChain } from '../certificate.js'
import { generateKeyPair, sharedSecret } from '../ecdhe.js'
import { exchangeHello } from '../hello.js'
import { HANDSHAKE_TYPE, readHandshakeMessage } from '../messages.js'
import { RECORD_TYPE, encodeRecord, expectType, readRecord } from '../record.js'
import { verifySignature } from '../signature.js'
import { deriveMasterSecret, deriveExtendedMasterSecret, deriveSessionKeys, deriveVerifyData } from './keys.js'
import {
  encodeClientKeyExchange,
  encodeFinished,
  parseCertificate,
  parseCertificateStatus,
  parseServerKeyExchange,
  parseServerHelloDone,
  parseNewSessionTicket,
  parseFinished,
} from './messages.js'
import { encodeChangeCipherSpec, readChangeCipherSpec, readEncryptedRecord, seal } from './record.js'

/*
 * The TLS 1.2 full handshake (RFC 5246, section 7.3). A server may omit the messages marked *.
 *
 * Client                                               Server
 *
 * ClientHello                  -------->
 *                                                 ServerHello
 *                                                 Certificate
 *                                           CertificateStatus*
 *                                           ServerKeyExchange
 *                              <--------      ServerHelloDone
 * ClientKeyExchange
 * ChangeCipherSpec
 * Finished                     -------->
 *                                            NewSessionTicket*
 *                                            ChangeCipherSpec
 *                              <--------             Finished
 */

// Returns the session keys. Each side used sequence number 0 for its Finished, so application data starts at 1.
// With `alpn`, the server must select that protocol.
export async function handshake(transport, host, alpn) {
  const serverName = dnsName(host)
  const hello = await exchangeHello(transport, serverName, alpn)

  // `transcript` is every handshake message of both sides in order, without record headers
  const { clientRandom, serverHello, transcript } = hello
  const transcriptHash = () => sha256(concat(...transcript))

  // the rest of the last handshake record: a record may hold several messages
  let { unread } = hello

  async function nextMessage() {
    if (unread.remaining === 0) {
      const { payload } = expectType(await readRecord(transport), RECORD_TYPE.HANDSHAKE)
      unread = new ByteReader(payload)
    }
    const message = readHandshakeMessage(unread)
    transcript.push(message.raw)
    return message
  }

  if (alpn && serverHello.alpn !== alpn) {
    throw new Error(`unexpected ALPN protocol (expected ${alpn}, got ${serverHello.alpn ?? 'none'})`)
  }

  const certificate = await verifyCertificateChain(parseCertificate(await nextMessage()), serverName)

  let message = await nextMessage()
  // a server that agreed to status_request may still omit CertificateStatus (RFC 6066, section 8)
  if (serverHello.statusRequest && message.type === HANDSHAKE_TYPE.CERTIFICATE_STATUS) {
    parseCertificateStatus(message)
    message = await nextMessage()
  }

  // the signature covers both randoms and the ServerECDHParams (RFC 8422, section 5.4)
  const keyExchange = parseServerKeyExchange(message)
  const signed = concat(clientRandom, serverHello.random, keyExchange.params)
  if (!await verifySignature(certificate, keyExchange.signature, signed, keyExchange.signatureAlgorithm)) {
    throw new Error('invalid ServerKeyExchange signature')
  }

  parseServerHelloDone(await nextMessage())
  // the server's flight ends with this message, so its record must end here too; likewise before ChangeCipherSpec
  unread.finish()

  const { privateKey, publicKey } = generateKeyPair(keyExchange.namedCurve)
  const premasterSecret = sharedSecret(keyExchange.namedCurve, privateKey, keyExchange.publicKey)
  const clientKeyExchange = encodeClientKeyExchange(publicKey)
  transcript.push(clientKeyExchange)

  const masterSecret = serverHello.extendedMasterSecret
    ? await deriveExtendedMasterSecret(premasterSecret, transcriptHash())
    : await deriveMasterSecret(premasterSecret, clientRandom, serverHello.random)
  const session = await deriveSessionKeys(masterSecret, clientRandom, serverHello.random)

  // the client's Finished covers the messages through ClientKeyExchange (RFC 5246, section 7.4.9)
  const finished = encodeFinished(await deriveVerifyData(masterSecret, 'client finished', transcriptHash()))
  transcript.push(finished)

  const sealed = await seal(session.client, RECORD_TYPE.HANDSHAKE, finished)
  await transport.finishHandshake(concat(
    encodeRecord(RECORD_TYPE.HANDSHAKE, clientKeyExchange),
    encodeChangeCipherSpec(),
    sealed.record
  ))
  session.client.sequence++

  if (serverHello.sessionTicket) {
    parseNewSessionTicket(await nextMessage())
  }
  unread.finish()

  await readChangeCipherSpec(transport)

  const { payload } = await readEncryptedRecord(transport, RECORD_TYPE.HANDSHAKE, session.server)
  const last = new ByteReader(payload)
  const verifyData = parseFinished(readHandshakeMessage(last))
  last.finish()

  // the server's Finished also covers the client's Finished and any NewSessionTicket
  const expected = await deriveVerifyData(masterSecret, 'server finished', transcriptHash())
  if (!verifyData.every((byte, at) => byte === expected[ at ])) {
    throw new Error('server Finished does not match the handshake transcript')
  }

  return session
}