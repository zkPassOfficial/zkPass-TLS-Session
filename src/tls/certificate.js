import * as asn1js from 'asn1js'
import * as pkijs from 'pkijs'

import { TRUST_STORE } from './trustStore.js'

// The limits Go puts on one chain search (crypto/x509) and on a Certificate message (crypto/tls).
const MAX_SIGNATURE_CHECKS = 100
const MAX_LIST_BYTES = 262144

const SERVER_AUTH = '1.3.6.1.5.5.7.3.1' // id-kp-serverAuth
const ANY_PURPOSE = '2.5.29.37.0' // anyExtendedKeyUsage

// The extensions the rules below enforce. Any other critical extension is rejected.
const ENFORCED = new Set([
  pkijs.id_SubjectAltName,
  pkijs.id_BasicConstraints,
  pkijs.id_KeyUsage,
  pkijs.id_ExtKeyUsage,
])

const SIGNATURES = new Set([
  '1.2.840.113549.1.1.11', // sha256WithRSAEncryption
  '1.2.840.113549.1.1.12', // sha384WithRSAEncryption
  '1.2.840.113549.1.1.13', // sha512WithRSAEncryption
  '1.2.840.10045.4.3.2', // ecdsa-with-SHA256
  '1.2.840.10045.4.3.3', // ecdsa-with-SHA384
  '1.2.840.10045.4.3.4', // ecdsa-with-SHA512
])

// KeyUsage is a BIT STRING: digitalSignature is bit 0 (0x80), keyCertSign is bit 5 (0x04).
const DIGITAL_SIGNATURE = 0x80
const KEY_CERT_SIGN = 0x04

const decodeBase64 = text => Uint8Array.from(atob(text), character => character.charCodeAt(0))

// The built-in roots, parsed on first use.
let cachedRoots
function trustedRoots() {
  cachedRoots ??= TRUST_STORE
    .split(/-----(?:BEGIN|END) CERTIFICATE-----/)
    .filter(block => block.trim())
    .map(block => parse(decodeBase64(block)))
  return cachedRoots
}

// A well-formed certificate: one ASN.1 value with nothing after it, no extension twice (RFC 5280, section 4.2), the
// signature algorithm written the same inside and outside the signed part (section 4.1.1.2), and a signature of
// whole bytes.
function parse(der) {
  const asn1 = asn1js.fromBER(der)
  if (asn1.offset !== der.byteLength) {
    throw new Error('malformed certificate')
  }
  const certificate = new pkijs.Certificate({ schema: asn1.result })
  const ids = (certificate.extensions ?? []).map(entry => entry.extnID)
  if (new Set(ids).size !== ids.length || !certificate.signature.isEqual(certificate.signatureAlgorithm)
    || certificate.signatureValue.valueBlock.unusedBits !== 0) {
    throw new Error('malformed certificate')
  }
  return certificate
}

const lower = text => text.replace(/[A-Z]/g, letter => letter.toLowerCase())
const validAt = (certificate, now) => certificate.notBefore.value <= now && now <= certificate.notAfter.value

function extension(certificate, id) {
  const found = certificate.extensions?.find(entry => entry.extnID === id)
  if (!found) {
    return undefined
  }
  const value = found.parsedValue
  if (!value || value.parsingError) {
    throw new Error(`malformed certificate extension ${id}`)
  }
  return value
}

const allows = (usage, bit) => usage.idBlock.tagClass === 1 && usage.idBlock.tagNumber === 3
  && !usage.idBlock.isConstructed && (usage.valueBlock.valueHexView[ 0 ] & bit) !== 0

const LABEL = '[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?'
const DNS_NAME = new RegExp(`^(?=.{1,253}$)${LABEL}(\\.${LABEL})*$`)

// An ASCII DNS name, as URL.hostname gives it. No port, no IP address.
export function dnsName(host) {
  const name = lower(host).replace(/\.$/, '')
  if (!DNS_NAME.test(name) || /^[\d.]+$/.test(name)) {
    throw new Error(`unsupported host name ${JSON.stringify(host)}`)
  }
  return name
}

// RFC 9525: subjectAltName only. A wildcard is the whole leftmost label, stands for exactly one label, and needs at
// least two labels after it.
function matchesHost(leaf, name) {
  const dot = name.indexOf('.')
  const accepted = [ name, name.indexOf('.', dot + 1) > 0 ? `*${name.slice(dot)}` : name ]
  const names = extension(leaf, pkijs.id_SubjectAltName)?.altNames ?? []
  return names.some(altName => altName.type === 2 && accepted.includes(lower(altName.value)))
}

// True if `ca` is named as the issuer of `certificate`, is valid now, and signed it. Names are compared as encoded,
// byte for byte. An issuer outside its validity period is skipped, so that another route can be found.
async function issued(ca, certificate, search) {
  if (!ca.subject.isEqual(certificate.issuer.valueBeforeDecode) || !validAt(ca, search.now)) {
    return false
  }
  if (!SIGNATURES.has(certificate.signatureAlgorithm.algorithmId)) {
    return false
  }
  if (++search.checks > MAX_SIGNATURE_CHECKS) {
    throw new Error('too many candidate issuers in the certificate list')
  }
  return certificate.verify(ca, new pkijs.CryptoEngine({ name: 'webcrypto', crypto })).catch(() => false)
}

// Depth-first search for a chain from `certificate` to a trusted root: trusted roots first, then the certificates
// the server sent, each followed at most once.
async function chainFrom(certificate, search) {
  for (const root of search.roots) {
    if (await issued(root, certificate, search)) {
      return [ certificate, root ]
    }
  }
  for (const ca of search.offered) {
    if (search.followed.has(ca) || !(await issued(ca, certificate, search))) {
      continue
    }
    search.followed.add(ca)
    const rest = await chainFrom(ca, search)
    if (rest) {
      return [ certificate, ...rest ]
    }
  }
  return null
}

// `depth` 0 is the server's own certificate; everything above it is a CA.
function check(certificate, depth) {
  for (const entry of certificate.extensions ?? []) {
    if (entry.critical && !ENFORCED.has(entry.extnID)) {
      throw new Error(`unsupported critical extension ${entry.extnID}`)
    }
  }
  const purposes = extension(certificate, pkijs.id_ExtKeyUsage)?.keyPurposes
  if (purposes && !purposes.some(purpose => purpose === SERVER_AUTH || purpose === ANY_PURPOSE)) {
    throw new Error('certificate is not issued for server authentication')
  }
  const usage = extension(certificate, pkijs.id_KeyUsage)
  if (depth === 0) {
    // every cipher suite the client offers is ECDHE, so the server signs with this key (RFC 5246, section 7.4.2)
    if (usage && !allows(usage, DIGITAL_SIGNATURE)) {
      throw new Error('certificate key may not be used for signing')
    }
    return
  }
  const constraints = extension(certificate, pkijs.id_BasicConstraints)
  if (!constraints?.cA) {
    throw new Error('issuer is not a CA certificate')
  }
  if (usage && !allows(usage, KEY_CERT_SIGN)) {
    throw new Error('issuer may not sign certificates')
  }
  // negated so that a limit too large for a number, which pkijs returns as an object, fails too
  if (!(depth - 1 <= (constraints.pathLenConstraint ?? Infinity))) {
    throw new Error('path length constraint violated')
  }
  if (extension(certificate, pkijs.id_NameConstraints)) {
    throw new Error('name-constrained issuers are not supported')
  }
}

// `certificates` are DER, in the order the server sent them: the first is the server's own. `name` is the
// server's name as `dnsName` returns it.
export async function verifyCertificateChain(certificates, name, { roots = trustedRoots(), now = new Date() } = {}) {
  if (certificates.length === 0) {
    throw new Error('certificate list is empty')
  }
  if (certificates.reduce((size, der) => size + der.length, 0) > MAX_LIST_BYTES) {
    throw new Error('certificate list is too large')
  }
  const [ leaf, ...offered ] = certificates.map(parse)
  if (!validAt(leaf, now)) {
    throw new Error('certificate is expired or not yet valid')
  }
  const chain = await chainFrom(leaf, { roots, offered, now, checks: 0, followed: new Set() })
  if (!chain) {
    throw new Error('no path from the server certificate to a trusted root')
  }
  chain.forEach(check)
  if (!matchesHost(leaf, name)) {
    throw new Error(`certificate is not valid for ${name}`)
  }
  return leaf
}