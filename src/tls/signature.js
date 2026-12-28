import * as asn1js from 'asn1js'
import * as pkijs from 'pkijs'

import { hex } from '../utils/bytes.js'

// The signature algorithms the ClientHello offers, in order of preference, each with its WebCrypto parameters.
export const SIGNATURE_ALGORITHMS = new Map([
  [ 0x0403, { name: 'ECDSA', hash: 'SHA-256' } ], // ecdsa_secp256r1_sha256
  [ 0x0804, { name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 } ], // rsa_pss_rsae_sha256
  [ 0x0401, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } ], // rsa_pkcs1_sha256
  [ 0x0503, { name: 'ECDSA', hash: 'SHA-384' } ], // ecdsa_secp384r1_sha384
  [ 0x0805, { name: 'RSA-PSS', hash: 'SHA-384', saltLength: 48 } ], // rsa_pss_rsae_sha384
  [ 0x0501, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' } ], // rsa_pkcs1_sha384
  [ 0x0806, { name: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 } ], // rsa_pss_rsae_sha512
  [ 0x0601, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' } ], // rsa_pkcs1_sha512
])

// importKey and verify get the same algorithm object; each reads only the members it needs.
async function verify(algorithm, publicKey, signature, content) {
  const key = await crypto.subtle.importKey('spki', publicKey, algorithm, false, [ 'verify' ])
  return await crypto.subtle.verify(algorithm, key, signature, content)
}

// Verifies `signature` over `content` with the public key of `certificate`, which the caller has already
// validated. `code` is the two-byte signature algorithm the server sent with the signature.
export async function verifySignature(certificate, signature, content, code) {
  const algorithm = SIGNATURE_ALGORITHMS.get(code)
  if (!algorithm) {
    throw new Error(`server selected unsupported signature algorithm ${hex(code)}`)
  }
  const { subjectPublicKeyInfo } = certificate
  const publicKey = subjectPublicKeyInfo.toSchema().toBER()

  if (algorithm.name !== 'ECDSA') {
    return await verify(algorithm, publicKey, signature, content)
  }

  // in TLS 1.2 the algorithm names only the hash, so the curve comes from the certificate's key
  const namedCurve = subjectPublicKeyInfo.parsedKey?.namedCurve
  const coordinateBytes = { 'P-256': 32, 'P-384': 48 }[ namedCurve ]
  if (!coordinateBytes) {
    throw new Error('ECDSA requires a certificate key on P-256 or P-384')
  }

  // TLS sends r and s as a DER sequence and WebCrypto expects them at fixed width, r then s; a signature that is
  // not such a sequence converts to no bytes, which verify rejects
  let rawSignature
  try {
    rawSignature = pkijs.createECDSASignatureFromCMS(asn1js.fromBER(signature).result, coordinateBytes)
  } catch {
    // r or s is longer than a coordinate
    return false
  }
  return await verify({ ...algorithm, namedCurve }, publicKey, rawSignature, content)
}