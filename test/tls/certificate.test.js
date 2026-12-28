import nodeCrypto from 'node:crypto'
import tls from 'node:tls'
import * as asn1js from 'asn1js'
import * as pkijs from 'pkijs'

import { TRUST_STORE } from '../../src/tls/trustStore'
import { dnsName, verifyCertificateChain } from '../../src/tls/certificate'
import {
  issue, keyPair, extension, ca, keyUsage, altNames, purposes, nameConstraints,
  DAY, RSA, DIGITAL_SIGNATURE, KEY_CERT_SIGN,
} from '../helpers/pki'

const HOST = 'example.test'

const SERVER_AUTH = '1.3.6.1.5.5.7.3.1'
const CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'
const EMAIL_PROTECTION = '1.3.6.1.5.5.7.3.4'
const ANY_PURPOSE = '2.5.29.37.0'

const NO_PATH = 'no path from the server certificate to a trusted root'
const MALFORMED = 'malformed certificate'

const authority = (name, issuer, options) => issue({ name, issuer, extensions: [ ca() ], ...options })
const server = (issuer, options) => issue({ name: 'leaf', issuer, extensions: [ altNames(HOST) ], ...options })

const trusted = (...authorities) => authorities.map(issued => pkijs.Certificate.fromBER(issued.der))

const c = {}
let roots

const verify = (list, options) => verifyCertificateChain(list.map(issued => issued.der), HOST, { roots, ...options })

beforeAll(async () => {
  c.root = await issue({ name: 'root', extensions: [ ca(), keyUsage(KEY_CERT_SIGN) ] })
  c.int = await issue({ name: 'int', issuer: c.root, extensions: [ ca(), keyUsage(KEY_CERT_SIGN) ] })
  c.leaf = await server(c.int, { extensions: [ altNames(HOST), keyUsage(DIGITAL_SIGNATURE), purposes(SERVER_AUTH) ] })
  c.direct = await server(c.root)

  c.untrustedRoot = await authority('other')
  c.untrustedLeaf = await server(c.untrustedRoot)
  c.strayInt = await authority('int', c.untrustedRoot, { keys: c.int.keys })

  const past = { notBefore: new Date(Date.now() - 3 * DAY), notAfter: new Date(Date.now() - 2 * DAY) }
  c.expiredInt = await authority('int', c.root, { keys: c.int.keys, ...past })

  // a trusted root that has expired, whose key the valid root has signed too
  c.oldRoot = await authority('old root', undefined, past)
  c.oldInt = await authority('old int', c.oldRoot)
  c.oldLeaf = await server(c.oldInt)
  c.cross = await authority('old root', c.root, { keys: c.oldRoot.keys })

  // two certificates that issued each other, the first with the name and key of `int`
  const loop = { name: 'loop', keys: await keyPair() }
  c.loopA = await authority('int', loop, { keys: c.int.keys })
  c.loopB = await authority('loop', c.int, { keys: loop.keys })

  // certificates with the name of `int` and another key
  const decoyKeys = await keyPair()
  c.decoys = await Promise.all(Array.from({ length: 110 }, () => authority('int', undefined, { keys: decoyKeys })))

  c.rsaRoot = await authority('rsa root', undefined, { algorithm: RSA })
  c.rsaLeaf = await server(c.rsaRoot, { algorithm: RSA })
  c.p384Root = await authority('p384 root', undefined, { algorithm: { name: 'ECDSA', namedCurve: 'P-384' }, hash: 'SHA-384' })
  c.p384Leaf = await server(c.p384Root, { hash: 'SHA-384' })
  c.pssRoot = await authority('pss root', undefined, { algorithm: { ...RSA, name: 'RSA-PSS' } })
  c.pssLeaf = await server(c.pssRoot)
  c.sha1Leaf = await server(c.int, { hash: 'SHA-1' })

  c.garbage = { der: new Uint8Array([ 1, 2, 3 ]) }
  c.oversize = { der: new Uint8Array(262144) }
  c.trailingInt = { der: new Uint8Array([ ...c.int.der, 0 ]) }
  c.twiceLeaf = await server(c.int, { extensions: [ altNames(HOST), altNames(HOST) ] })
  c.mismatchedLeaf = await server(c.int, {
    tamper: certificate => {
      const { algorithmId } = certificate.signatureAlgorithm
      certificate.signatureAlgorithm = new pkijs.AlgorithmIdentifier({ algorithmId, algorithmParams: new asn1js.Null() })
    },
  })
  c.oddBitsLeaf = await server(c.int, {
    tamper: certificate => {
      const { valueHexView } = certificate.signatureValue.valueBlock
      certificate.signatureValue = new asn1js.BitString({ valueHex: valueHexView, unusedBits: 1 })
    },
  })
  c.forgedLeaf = await server(c.int, {
    tamper: certificate => {
      const signature = certificate.signatureValue.valueBlock.valueHexView.slice()
      signature[signature.length - 1] ^= 1
      certificate.signatureValue = new asn1js.BitString({ valueHex: signature })
    },
  })
  // the issuer's name with a zero width space after it
  c.lookalikeLeaf = await server({ name: 'int' + String.fromCharCode(0x200b), keys: c.int.keys })

  c.underLeaf = await server(c.leaf)
  c.noSignInt = await issue({ name: 'no sign', issuer: c.root, extensions: [ ca(), keyUsage(DIGITAL_SIGNATURE) ] })
  c.noSignLeaf = await server(c.noSignInt)
  const octets = new asn1js.OctetString({ valueHex: new Uint8Array([ KEY_CERT_SIGN ]) })
  c.oddUsageInt = await issue({ name: 'odd usage', issuer: c.root, extensions: [ ca(), extension(pkijs.id_KeyUsage, octets, true) ] })
  c.oddUsageLeaf = await server(c.oddUsageInt)
  c.encryptOnlyLeaf = await server(c.int, { extensions: [ altNames(HOST), keyUsage(0x20) ] })

  c.clientLeaf = await server(c.int, { extensions: [ altNames(HOST), purposes(CLIENT_AUTH) ] })
  c.anyPurposeLeaf = await server(c.int, { extensions: [ altNames(HOST), purposes(ANY_PURPOSE) ] })
  c.emailInt = await issue({ name: 'email', issuer: c.root, extensions: [ ca(), purposes(EMAIL_PROTECTION) ] })
  c.emailLeaf = await server(c.emailInt)
  c.oddPurposeLeaf = await server(c.int, {
    extensions: [ altNames(HOST), extension(pkijs.id_ExtKeyUsage, new asn1js.Integer({ value: 1 })) ],
  })
  const cutShort = new pkijs.Extension({ extnID: pkijs.id_ExtKeyUsage, extnValue: new Uint8Array([ 0x30, 0x05, 0x01 ]).buffer })
  c.cutPurposeLeaf = await server(c.int, { extensions: [ altNames(HOST), cutShort ] })

  // root -> a CA that allows `pathLen` CAs below it -> one more CA -> leaf
  for (const pathLen of [ 0, 1 ]) {
    const upper = await issue({ name: `upper ${pathLen}`, issuer: c.root, extensions: [ ca(pathLen) ] })
    const lower = await authority(`lower ${pathLen}`, upper)
    c[`path${pathLen}`] = [ await server(lower), lower, upper ]
  }

  c.nonCriticalLeaf = await server(c.int, { extensions: [ altNames(HOST), extension('1.2.3.4', new asn1js.Null()) ] })
  c.criticalLeaf = await server(c.int, { extensions: [ altNames(HOST), extension('1.2.3.4', new asn1js.Null(), true) ] })
  c.constrainedInt = await issue({ name: 'constrained', issuer: c.root, extensions: [ ca(), nameConstraints(false) ] })
  c.constrainedLeaf = await server(c.constrainedInt)
  c.criticallyConstrainedInt = await issue({ name: 'constrained', issuer: c.root, extensions: [ ca(), nameConstraints(true) ] })
  c.criticallyConstrainedLeaf = await server(c.criticallyConstrainedInt)
  c.constrainedRoot = await issue({ name: 'constrained root', extensions: [ ca(), nameConstraints(false) ] })
  c.constrainedRootLeaf = await server(c.constrainedRoot)

  roots = trusted(c.root, c.oldRoot, c.rsaRoot, c.p384Root, c.pssRoot, c.constrainedRoot)
})

describe('verifyCertificateChain', () => {
  test.each([
    [ 'the server certificate and its issuer', () => [ c.leaf, c.int ] ],
    [ 'the trusted root sent as well', () => [ c.leaf, c.int, c.root ] ],
    [ 'a server certificate the root issued', () => [ c.direct ] ],
    [ 'the server certificate sent twice', () => [ c.leaf, c.leaf, c.int ] ],
    [ 'an unrelated certificate in the list', () => [ c.leaf, c.untrustedRoot, c.int ] ],
    [ 'the issuers out of order', () => [ c.leaf, c.root, c.int ] ],
    [ 'a second certificate of the issuer that leads nowhere, sent first', () => [ c.leaf, c.strayInt, c.int ] ],
    [ 'a second certificate of the issuer that leads nowhere, sent last', () => [ c.leaf, c.int, c.strayInt ] ],
    [ 'an expired certificate of the issuer beside a valid one', () => [ c.leaf, c.expiredInt, c.int ] ],
    [ 'an expired trusted root whose key a valid root has signed', () => [ c.oldLeaf, c.oldInt, c.cross ] ],
    [ 'two certificates that issued each other, beside a valid chain', () => [ c.leaf, c.loopA, c.loopB, c.int ] ],
    [ '90 certificates with the name of the issuer and another key before it', () => [ c.leaf, ...c.decoys.slice(0, 90), c.int ] ],
    [ 'certificates with RSA keys and PKCS #1 signatures', () => [ c.rsaLeaf ] ],
    [ 'a P-384 root that signs with SHA-384', () => [ c.p384Leaf ] ],
    [ 'as many CAs below a CA as its path length allows', () => c.path1 ],
    [ 'a server certificate for any purpose', () => [ c.anyPurposeLeaf, c.int ] ],
    [ 'an unknown extension that is not critical', () => [ c.nonCriticalLeaf, c.int ] ],
  ])('should accept %s', async (title, list) => {
    const chain = list()
    const certificate = await verify(chain)
    expect(new Uint8Array(certificate.toSchema().toBER())).toEqual(chain[0].der)
  })

  test.each([
    [ 'an empty list', () => [], 'certificate list is empty' ],
    [ 'a list of more than 262,144 bytes', () => [ c.leaf, c.int, c.oversize ], 'certificate list is too large' ],
    [ 'a server certificate without its issuer', () => [ c.leaf ], NO_PATH ],
    [ 'only two certificates that issued each other', () => [ c.leaf, c.loopA, c.loopB ], NO_PATH ],
    [ '110 certificates with the name of the issuer and another key before it', () => [ c.leaf, ...c.decoys, c.int ], 'too many candidate issuers' ],
    [ 'bytes in the list that are not a certificate', () => [ c.leaf, c.int, c.garbage ], MALFORMED ],
    [ 'a certificate with a byte after it', () => [ c.leaf, c.trailingInt ], MALFORMED ],
    [ 'an extension that appears twice', () => [ c.twiceLeaf, c.int ], MALFORMED ],
    [ 'a signature algorithm written differently inside and outside the signed part', () => [ c.mismatchedLeaf, c.int ], MALFORMED ],
    [ 'a signature that is not a whole number of bytes', () => [ c.oddBitsLeaf, c.int ], MALFORMED ],
    [ 'an issuer name that differs from the CA by an invisible character', () => [ c.lookalikeLeaf, c.int ], NO_PATH ],
    [ 'an expired issuer', () => [ c.leaf, c.expiredInt ], NO_PATH ],
    [ 'an expired trusted root', () => [ c.oldLeaf, c.oldInt ], NO_PATH ],
    [ 'a changed signature', () => [ c.forgedLeaf, c.int ], NO_PATH ],
    [ 'a SHA-1 signature', () => [ c.sha1Leaf, c.int ], NO_PATH ],
    [ 'an RSA-PSS signature', () => [ c.pssLeaf ], NO_PATH ],
    [ 'a certificate from an untrusted CA', () => [ c.untrustedLeaf ], NO_PATH ],
    [ 'a certificate from an untrusted CA, sent before a valid chain', () => [ c.untrustedLeaf, c.leaf, c.int ], NO_PATH ],
    [ 'an issuer that is not a CA', () => [ c.underLeaf, c.leaf, c.int ], 'issuer is not a CA certificate' ],
    [ 'a CA whose key usage leaves out certificate signing', () => [ c.noSignLeaf, c.noSignInt ], 'issuer may not sign certificates' ],
    [ 'a CA whose key usage is not a bit string', () => [ c.oddUsageLeaf, c.oddUsageInt ], 'issuer may not sign certificates' ],
    [ 'a server key usage that leaves out signing', () => [ c.encryptOnlyLeaf, c.int ], 'certificate key may not be used for signing' ],
    [ 'a server certificate for client authentication only', () => [ c.clientLeaf, c.int ], 'not issued for server authentication' ],
    [ 'a CA for email protection only', () => [ c.emailLeaf, c.emailInt ], 'not issued for server authentication' ],
    [ 'an extended key usage that cannot be read', () => [ c.oddPurposeLeaf, c.int ], 'malformed certificate extension' ],
    [ 'an extended key usage that is cut short', () => [ c.cutPurposeLeaf, c.int ], 'malformed certificate extension' ],
    [ 'more CAs below a CA than its path length allows', () => c.path0, 'path length constraint violated' ],
    [ 'an unknown critical extension', () => [ c.criticalLeaf, c.int ], 'unsupported critical extension 1.2.3.4' ],
    [ 'a CA with critical name constraints', () => [ c.criticallyConstrainedLeaf, c.criticallyConstrainedInt ], 'unsupported critical extension' ],
    [ 'a CA with name constraints', () => [ c.constrainedLeaf, c.constrainedInt ], 'name-constrained issuers are not supported' ],
    [ 'a trusted root with name constraints', () => [ c.constrainedRootLeaf ], 'name-constrained issuers are not supported' ],
  ])('should refuse %s', async (title, list, message) => {
    await expect(verify(list())).rejects.toThrow(message)
  })

  test.each([
    [ 'after it has expired', 2 * DAY ],
    [ 'before it is valid', -2 * DAY ],
  ])('should refuse a server certificate %s', async (title, offset) => {
    const now = new Date(Date.now() + offset)
    await expect(verify([ c.leaf, c.int ], { now })).rejects.toThrow('certificate is expired or not yet valid')
  })
})

describe('verifyCertificateChain and the host name', () => {
  const named = (...names) => issue({ name: 'leaf', issuer: c.root, extensions: [ altNames(...names) ] })
  const matches = (certificate, host) => verifyCertificateChain([ certificate.der ], dnsName(host), { roots }).then(() => true, (error) => {
    expect(error.message).toContain('certificate is not valid for')
    return false
  })

  // Rows where Node's own host name check gives the same answer.
  test.each([
    [ 'example.test', 'example.test', true ],
    [ 'example.test', 'EXAMPLE.test', true ],
    [ 'Example.Test', 'example.test', true ],
    [ 'example.test', 'example.test.', true ],
    [ 'example.test', 'other.test', false ],
    [ 'example.test', 'www.example.test', false ],
    [ '*.example.test', 'www.example.test', true ],
    [ '*.example.test', 'a.www.example.test', false ],
    [ '*.example.test', 'example.test', false ],
    [ '*.test', 'example.test', false ],
  ])('should answer as Node does for a certificate for %s and the host %s: %s', async (name, host, expected) => {
    const certificate = await named(name)
    expect(await matches(certificate, host)).toBe(expected)
    const node = tls.checkServerIdentity(host, new nodeCrypto.X509Certificate(certificate.der).toLegacyObject())
    expect(node === undefined).toBe(expected)
  })

  test('should not let a wildcard stand for a part of a label', async () => {
    expect(await matches(await named('w*.example.test'), 'www.example.test')).toBe(false)
  })

  test('should read DNS names only', async () => {
    const uri = new pkijs.GeneralNames({ names: [ new pkijs.GeneralName({ type: 6, value: HOST }) ] })
    const certificate = await issue({ name: 'leaf', issuer: c.root, extensions: [ extension(pkijs.id_SubjectAltName, uri.toSchema()) ] })
    expect(await matches(certificate, HOST)).toBe(false)
  })

  test('should not read the common name', async () => {
    const certificate = await issue({ name: HOST, issuer: c.root })
    expect(await matches(certificate, HOST)).toBe(false)
  })
})

describe('dnsName', () => {
  test.each([
    'example.test:443',
    '127.0.0.1',
    '[::1]',
    `b${String.fromCharCode(0xfc)}cher.test`,
    '*.example.test',
    '',
  ])('should refuse the host %j', (host) => {
    expect(() => dnsName(host)).toThrow('unsupported host name')
  })
})

describe('the built-in roots', () => {
  const builtIn = TRUST_STORE.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g)
    .map(block => pkijs.Certificate.fromBER(Buffer.from(block.replace(/-----[^-]+-----/g, ''), 'base64')))

  test('should all be well-formed', async () => {
    await expect(verifyCertificateChain([ c.untrustedLeaf.der ], HOST)).rejects.toThrow(NO_PATH)
  })

  // A built-in root cannot sign a test certificate, so a test root with its extensions stands in for it.
  test('should all pass the rules for a CA', async () => {
    const refused = []
    for (const root of builtIn) {
      const copy = await issue({ name: 'copy', extensions: root.extensions })
      const leaf = await server(copy)
      await verifyCertificateChain([ leaf.der ], HOST, { roots: trusted(copy) })
        .catch(error => refused.push(`${root.subject.typesAndValues.at(-1).value.valueBlock.value}: ${error.message}`))
    }
    expect(refused).toEqual([])
  })
})