import { generateKeyPair, sharedSecret } from '../../src/tls/ecdhe'

describe('generateKeyPair and sharedSecret', () => {
  test.each([
    [ 'X25519', 0x001d, 32, 32 ],
    [ 'secp256r1', 0x0017, 65, 32 ],
    [ 'secp384r1', 0x0018, 97, 48 ],
  ])('should give both sides the same secret on %s', (name, namedCurve, publicKeyLength, secretLength) => {
    const one = generateKeyPair(namedCurve)
    const other = generateKeyPair(namedCurve)

    const secret = sharedSecret(namedCurve, one.privateKey, other.publicKey)

    expect(one.publicKey).toHaveLength(publicKeyLength)
    expect(secret).toHaveLength(secretLength)
    expect(sharedSecret(namedCurve, other.privateKey, one.publicKey)).toEqual(secret)
  })

  test('should refuse a curve the ClientHello does not offer', () => {
    const refusal = new Error('server selected unsupported named curve 0x0019')

    // secp521r1
    expect(() => generateKeyPair(0x0019)).toThrow(refusal)
    expect(() => sharedSecret(0x0019, new Uint8Array(66), new Uint8Array(133))).toThrow(refusal)
  })
})