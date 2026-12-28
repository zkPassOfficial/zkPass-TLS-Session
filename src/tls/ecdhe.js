import { x25519 } from '@noble/curves/ed25519'
import { p256 } from '@noble/curves/p256'
import { p384 } from '@noble/curves/p384'

import { hex } from '../utils/bytes.js'

const X25519 = 0x001d
const NIST_CURVES = new Map([
  [ 0x0017, p256 ], // secp256r1
  [ 0x0018, p384 ], // secp384r1
])

// The supported groups, in the order the ClientHello offers them.
export const NAMED_CURVES = [ X25519, ...NIST_CURVES.keys() ]

function nistCurve(namedCurve) {
  const curve = NIST_CURVES.get(namedCurve)
  if (!curve) {
    throw new Error(`server selected unsupported named curve ${hex(namedCurve)}`)
  }
  return curve
}

export function generateKeyPair(namedCurve) {
  if (namedCurve === X25519) {
    const privateKey = x25519.utils.randomPrivateKey()
    return { privateKey, publicKey: x25519.getPublicKey(privateKey) }
  }

  const curve = nistCurve(namedCurve)
  const privateKey = curve.utils.randomPrivateKey()
  // the uncompressed point (RFC 8422, section 5.4.1)
  return { privateKey, publicKey: curve.getPublicKey(privateKey, false) }
}

export function sharedSecret(namedCurve, privateKey, peerPublicKey) {
  if (namedCurve === X25519) {
    return x25519.getSharedSecret(privateKey, peerPublicKey)
  }
  // the x coordinate of the shared point (RFC 8422, section 5.10): noble returns the compressed point, whose
  // first byte is a prefix
  return nistCurve(namedCurve).getSharedSecret(privateKey, peerPublicKey).slice(1)
}