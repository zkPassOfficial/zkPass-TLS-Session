import nodeCrypto from 'node:crypto'
import * as asn1js from 'asn1js'
import * as pkijs from 'pkijs'

import { verifySignature } from '../../src/tls/signature'

const ECDSA_SHA256 = 0x0403
const ECDSA_SHA384 = 0x0503

const content = new TextEncoder().encode('the signed part of a ServerKeyExchange')

function certificateOf(der) {
  return new pkijs.Certificate({ subjectPublicKeyInfo: new pkijs.PublicKeyInfo({ schema: asn1js.fromBER(der).result }) })
}

function keyPair(type, options) {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync(type, options)
  return { privateKey, certificate: certificateOf(publicKey.export({ type: 'spki', format: 'der' })) }
}

const p256 = keyPair('ec', { namedCurve: 'P-256' })
const p384 = keyPair('ec', { namedCurve: 'P-384' })
const p521 = keyPair('ec', { namedCurve: 'P-521' })
const rsa = keyPair('rsa', { modulusLength: 2048 })

const sign = (hash, key) => new Uint8Array(nodeCrypto.sign(hash, content, key))

const fromHex = text => new Uint8Array(Buffer.from(text, 'hex'))

// Signatures whose r or s is shorter than a coordinate. Test vectors from Project Wycheproof
// (github.com/C2SP/wycheproof at 878e536, testvectors_v1/), each marked valid in its file.
const SHORT_R = {
  // ecdsa_secp256r1_sha256_test.json, tcId 365: r is the two bytes 01 00
  key: '3059301306072a8648ce3d020106082a8648ce3d03010703420004d0f73792203716afd4be4329faa48d269f15313ebbba379d7783c9'
    + '7bf3e890d9971f4a3206605bec21782bf5e275c714417e8f566549e6bc68690d2363c89cc1',
  message: '313233343030',
  signature: '3027020201000221008f1e3c7862c58b16bb76eddbb76eddbb516af4f63f2d74d76e0d28c9bb75ea88',
}
const SHORT_S = {
  // ecdsa_secp384r1_sha384_test.json, tcId 357: s is written in 47 bytes
  key: '3076301006072a8648ce3d020106052b81040022036200042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4'
    + 'bdb2f20f47ff888274389772d98cc5752138aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0'
    + 'd6091f9e4d88f014274406174f',
  message: '32393332303032353932',
  signature: '30630230447539941dc350767fc841083d25d9247a0807e1e22e0bb9d94f504f721981b413d521efbd75e4fe831ee26338cf'
    + '3de3022f395ab27ea782cee4be53e06c7616bbd41d6926b18d219d75d5979f13cba2f52101019b0ec0a41ffdbf29ef73ddba70',
}

describe('verifySignature with ECDSA', () => {
  test.each([
    [ 'P-256', 'SHA-256', p256, 'sha256', ECDSA_SHA256 ],
    [ 'P-384', 'SHA-384', p384, 'sha384', ECDSA_SHA384 ],
    [ 'P-384', 'SHA-256', p384, 'sha256', ECDSA_SHA256 ],
    [ 'P-256', 'SHA-384', p256, 'sha384', ECDSA_SHA384 ],
  ])('should accept a signature by a %s key with %s', async (curve, hashing, { privateKey, certificate }, hash, algorithm) => {
    expect(await verifySignature(certificate, sign(hash, privateKey), content, algorithm)).toBe(true)
  })

  test.each([
    [ 'P-256', 'r', SHORT_R, ECDSA_SHA256 ],
    [ 'P-384', 's', SHORT_S, ECDSA_SHA384 ],
  ])('should accept a %s signature with a short %s', async (curve, part, { key, message, signature }, algorithm) => {
    expect(await verifySignature(certificateOf(fromHex(key)), fromHex(signature), fromHex(message), algorithm)).toBe(true)
  })

  test('should not accept a signature over other content', async () => {
    const signature = sign('sha256', p256.privateKey)
    expect(await verifySignature(p256.certificate, signature, content.slice(1), ECDSA_SHA256)).toBe(false)
  })

  test('should not accept a signature from another key', async () => {
    const signature = sign('sha256', keyPair('ec', { namedCurve: 'P-256' }).privateKey)
    expect(await verifySignature(p256.certificate, signature, content, ECDSA_SHA256)).toBe(false)
  })

  test('should not accept a signature whose r and s are longer than the curve', async () => {
    const signature = sign('sha256', p384.privateKey)
    expect(await verifySignature(p256.certificate, signature, content, ECDSA_SHA256)).toBe(false)
  })

  test('should not accept a signature that is not a DER pair of integers', async () => {
    expect(await verifySignature(p256.certificate, new Uint8Array([ 1, 2, 3 ]), content, ECDSA_SHA256)).toBe(false)
  })

  test.each([
    [ 'a certificate key on another curve', p521 ],
    [ 'an RSA certificate', rsa ],
  ])('should throw an error for %s', async (title, { certificate, privateKey }) => {
    await expect(verifySignature(certificate, sign('sha256', privateKey), content, ECDSA_SHA256))
      .rejects.toThrow(new Error('ECDSA requires a certificate key on P-256 or P-384'))
  })
})

describe('verifySignature with RSA', () => {
  const pss = saltLength => ({ key: rsa.privateKey, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING, saltLength })

  test.each([
    [ 'PKCS #1 with SHA-256', 0x0401, 'sha256', rsa.privateKey ],
    [ 'PKCS #1 with SHA-384', 0x0501, 'sha384', rsa.privateKey ],
    [ 'PKCS #1 with SHA-512', 0x0601, 'sha512', rsa.privateKey ],
    [ 'PSS with SHA-256 and a salt of 32 bytes', 0x0804, 'sha256', pss(32) ],
    [ 'PSS with SHA-384 and a salt of 48 bytes', 0x0805, 'sha384', pss(48) ],
    [ 'PSS with SHA-512 and a salt of 64 bytes', 0x0806, 'sha512', pss(64) ],
  ])('should accept %s', async (title, algorithm, hash, key) => {
    expect(await verifySignature(rsa.certificate, sign(hash, key), content, algorithm)).toBe(true)
  })

  test.each([
    [ 'PKCS #1 where PSS is named', 0x0804, 'sha256', rsa.privateKey ],
    [ 'PSS where PKCS #1 is named', 0x0401, 'sha256', pss(32) ],
    [ 'SHA-384 where SHA-256 is named', 0x0401, 'sha384', rsa.privateKey ],
    [ 'PSS with a salt of another length', 0x0805, 'sha384', pss(32) ],
  ])('should not accept %s', async (title, algorithm, hash, key) => {
    expect(await verifySignature(rsa.certificate, sign(hash, key), content, algorithm)).toBe(false)
  })

  test('should throw for an EC key under an RSA algorithm', async () => {
    const signature = sign('sha256', p256.privateKey)
    await expect(verifySignature(p256.certificate, signature, content, 0x0804)).rejects.toMatchObject({ name: 'DataError' })
  })
})

describe('verifySignature', () => {
  // rsa_pkcs1_sha1 and ed25519, which the ClientHello does not offer
  test.each([
    [ '0x0201', 0x0201 ],
    [ '0x0807', 0x0807 ],
  ])('should throw for the unsupported algorithm %s', async (written, algorithm) => {
    const signature = sign('sha256', rsa.privateKey)
    await expect(verifySignature(rsa.certificate, signature, content, algorithm))
      .rejects.toThrow(new Error(`server selected unsupported signature algorithm ${written}`))
  })
})