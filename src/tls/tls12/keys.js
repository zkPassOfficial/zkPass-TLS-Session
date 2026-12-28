import { ascii, concat } from '../../utils/bytes.js'

async function hmac(key, data) {
  const hmacKey = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, [ 'sign' ])
  return new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, data))
}

// The TLS 1.2 PRF with SHA-256 (RFC 5246, section 5), truncated to `length` bytes. Each round yields 32 bytes.
async function prf(secret, label, seed, length) {
  const labelled = concat(ascii(label), seed)
  const rounds = []
  let a = labelled
  while (rounds.length * 32 < length) {
    a = await hmac(secret, a)
    rounds.push(await hmac(secret, concat(a, labelled)))
  }
  return concat(...rounds).slice(0, length)
}

// RFC 5246, section 8.1
export async function deriveMasterSecret(premasterSecret, clientRandom, serverRandom) {
  return await prf(premasterSecret, 'master secret', concat(clientRandom, serverRandom), 48)
}

// RFC 7627, section 4. `sessionHash` is the transcript hash through ClientKeyExchange.
export async function deriveExtendedMasterSecret(premasterSecret, sessionHash) {
  return await prf(premasterSecret, 'extended master secret', sessionHash, 48)
}

// RFC 5246, section 6.3: the seed has the server random first. For AES-128-GCM the key block is the client key,
// the server key, the client IV and the server IV (RFC 5288, section 3).
export async function deriveSessionKeys(masterSecret, clientRandom, serverRandom) {
  const keyBlock = await prf(masterSecret, 'key expansion', concat(serverRandom, clientRandom), 40)
  return {
    client: { key: keyBlock.slice(0, 16), iv: keyBlock.slice(32, 36), sequence: 0 },
    server: { key: keyBlock.slice(16, 32), iv: keyBlock.slice(36, 40), sequence: 0 },
  }
}

// The verify_data of a Finished (RFC 5246, section 7.4.9). `label` is 'client finished' or 'server finished';
// `handshakeHash` is the transcript hash up to that Finished.
export async function deriveVerifyData(masterSecret, label, handshakeHash) {
  return await prf(masterSecret, label, handshakeHash, 12)
}