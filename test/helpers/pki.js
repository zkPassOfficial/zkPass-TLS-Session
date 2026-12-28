import * as asn1js from 'asn1js'
import * as pkijs from 'pkijs'

const engine = new pkijs.CryptoEngine({ name: 'webcrypto', crypto: globalThis.crypto })

export const DAY = 24 * 60 * 60 * 1000
const P256 = { name: 'ECDSA', namedCurve: 'P-256' }
export const RSA = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', modulusLength: 2048, publicExponent: new Uint8Array([ 1, 0, 1 ]) }

// KeyUsage bits.
export const DIGITAL_SIGNATURE = 0x80
export const KEY_CERT_SIGN = 0x04

let serial = 0

export function keyPair(algorithm = P256) {
  return crypto.subtle.generateKey(algorithm, true, [ 'sign', 'verify' ])
}

function distinguishedName(commonName) {
  const value = new asn1js.Utf8String({ value: commonName })
  return new pkijs.RelativeDistinguishedNames({ typesAndValues: [ new pkijs.AttributeTypeAndValue({ type: '2.5.4.3', value }) ] })
}

export function extension(extnID, value, critical = false) {
  return new pkijs.Extension({ extnID, critical, extnValue: value.toBER() })
}

export function ca(pathLenConstraint) {
  const constraints = pathLenConstraint === undefined ? { cA: true } : { cA: true, pathLenConstraint }
  return extension(pkijs.id_BasicConstraints, new pkijs.BasicConstraints(constraints).toSchema(), true)
}

export function keyUsage(bits) {
  const unusedBits = Math.log2(bits & -bits)
  return extension(pkijs.id_KeyUsage, new asn1js.BitString({ valueHex: new Uint8Array([ bits ]).buffer, unusedBits }), true)
}

export function altNames(...names) {
  const general = names.map(value => new pkijs.GeneralName({ type: 2, value }))
  return extension(pkijs.id_SubjectAltName, new pkijs.GeneralNames({ names: general }).toSchema())
}

export function purposes(...keyPurposes) {
  return extension(pkijs.id_ExtKeyUsage, new pkijs.ExtKeyUsage({ keyPurposes }).toSchema())
}

// nameConstraints that permit one DNS subtree.
export function nameConstraints(critical) {
  const base = new pkijs.GeneralName({ type: 2, value: 'example.test' })
  const permittedSubtrees = [ new pkijs.GeneralSubtree({ base }) ]
  return extension(pkijs.id_NameConstraints, new pkijs.NameConstraints({ permittedSubtrees }).toSchema(), critical)
}

export function pem(label, der) {
  return `-----BEGIN ${label}-----\n${Buffer.from(der).toString('base64')}\n-----END ${label}-----\n`
}

/**
 * issuer: what issue() returned for the CA that signs the certificate; without one it signs itself.
 * keys: the subject's key pair, to reuse the key of another certificate.
 * tamper: runs after signing and before DER encoding.
 */
export async function issue({
  name,
  issuer,
  keys,
  algorithm,
  hash = 'SHA-256',
  notBefore = new Date(Date.now() - DAY),
  notAfter = new Date(Date.now() + DAY),
  extensions = [],
  tamper,
}) {
  keys ??= await keyPair(algorithm)

  const certificate = new pkijs.Certificate({
    version: 2,
    serialNumber: new asn1js.Integer({ value: ++serial }),
    subject: distinguishedName(name),
    issuer: distinguishedName(issuer?.name ?? name),
    notBefore: new pkijs.Time({ value: notBefore }),
    notAfter: new pkijs.Time({ value: notAfter }),
  })
  if (extensions.length > 0) {
    certificate.extensions = extensions
  }

  await certificate.subjectPublicKeyInfo.importKey(keys.publicKey, engine)
  await certificate.sign((issuer?.keys ?? keys).privateKey, hash, engine)
  tamper?.(certificate)

  return { name, keys, der: new Uint8Array(certificate.toSchema().toBER()) }
}