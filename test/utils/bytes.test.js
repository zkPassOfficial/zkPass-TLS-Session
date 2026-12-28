import { ByteReader, ascii, concat, hex, uint8, uint16, uint64, vector8, vector16, vector24 } from '../../src/utils/bytes'
import { bytes } from '../helpers/bytes'

describe('fixed-width integers', () => {
  test.each([
    [ 'uint8', 0, [ 0 ], uint8 ],
    [ 'uint8', 0xff, [ 0xff ], uint8 ],
    [ 'uint16', 0, [ 0, 0 ], uint16 ],
    [ 'uint16', 0x0102, [ 1, 2 ], uint16 ],
    [ 'uint16', 0xffff, [ 0xff, 0xff ], uint16 ],
    [ 'uint64', 0, [ 0, 0, 0, 0, 0, 0, 0, 0 ], uint64 ],
    [ 'uint64', 2 ** 32 + 0x11, [ 0, 0, 0, 1, 0, 0, 0, 0x11 ], uint64 ],
    [ 'uint64', Number.MAX_SAFE_INTEGER, [ 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff ], uint64 ],
  ])('%s should encode %i as %j', (name, number, written, write) => {
    expect(write(number)).toEqual(Uint8Array.from(written))
  })

  test.each([
    [ 'uint8', uint8, 0x100 ],
    [ 'uint16', uint16, 0x10000 ],
    [ 'uint64', uint64, Number.MAX_SAFE_INTEGER + 1 ],
  ])('%s should refuse a number too large to encode', (name, write, number) => {
    expect(() => write(number)).toThrow(RangeError)
  })

  test.each([ -1, 1.5, NaN, '1' ])('uint16 should refuse %p', value => {
    expect(() => uint16(value)).toThrow(RangeError)
  })
})

describe('concat', () => {
  test('should concatenate typed and plain arrays in order', () => {
    expect(concat(bytes(1, 2), [ 3 ], bytes(), bytes(4))).toEqual(bytes(1, 2, 3, 4))
  })

  test('should copy only the bytes a view covers', () => {
    const around = bytes(0xaa, 1, 2, 0xbb)

    expect(concat(around.subarray(1, 3), bytes(3))).toEqual(bytes(1, 2, 3))
  })
})

describe('hex', () => {
  test('should write a 16-bit code in four digits', () => {
    expect(hex(0x17)).toBe('0x0017')
    expect(hex(0xc02b)).toBe('0xc02b')
  })
})

describe('ascii', () => {
  test('should encode ASCII text as one byte per character', () => {
    expect(ascii('h2 ~')).toEqual(bytes(0x68, 0x32, 0x20, 0x7e))
    expect(ascii('')).toEqual(bytes())
  })
})

describe('a vector', () => {
  test.each([
    [ 'vector8', [ 2, 0xaa, 0xbb ], vector8 ],
    [ 'vector16', [ 0, 2, 0xaa, 0xbb ], vector16 ],
    [ 'vector24', [ 0, 0, 2, 0xaa, 0xbb ], vector24 ],
  ])('%s should encode the length and the parts as %j', (name, written, vector) => {
    expect(vector(bytes(0xaa), [ 0xbb ])).toEqual(Uint8Array.from(written))
  })

  test('should encode an empty vector as a zero length', () => {
    expect(vector16()).toEqual(bytes(0, 0))
  })

  test('should refuse parts longer than its length field can express', () => {
    expect(() => vector8(new Uint8Array(256))).toThrow(new RangeError('cannot encode 256 as uint8'))
    expect(vector8(new Uint8Array(255))).toHaveLength(256)
  })
})

describe('ByteReader', () => {
  test.each([
    [ 'readUint8', 0, [ 0 ] ],
    [ 'readUint8', 0xff, [ 0xff ] ],
    [ 'readUint16', 0, [ 0, 0 ] ],
    [ 'readUint16', 0x0102, [ 1, 2 ] ],
    [ 'readUint16', 0xffff, [ 0xff, 0xff ] ],
    [ 'readUint24', 0, [ 0, 0, 0 ] ],
    [ 'readUint24', 0x010203, [ 1, 2, 3 ] ],
    [ 'readUint24', 0xffffff, [ 0xff, 0xff, 0xff ] ],
    [ 'readUint32', 0, [ 0, 0, 0, 0 ] ],
    [ 'readUint32', 0x01020304, [ 1, 2, 3, 4 ] ],
    [ 'readUint32', 0xffffffff, [ 0xff, 0xff, 0xff, 0xff ] ],
  ])('%s should read %i from %j and leave the next byte unread', (read, number, written) => {
    const reader = new ByteReader(bytes(...written, 0x99))

    expect(reader[ read ]()).toBe(number)
    expect(reader.readBytes(reader.remaining)).toEqual(bytes(0x99))
  })

  test.each([
    [ 'readUint8', [] ],
    [ 'readUint16', [ 1 ] ],
    [ 'readUint24', [ 1, 2 ] ],
    [ 'readUint32', [ 1, 2, 3 ] ],
  ])('%s should fail on a short read and consume nothing', (read, left) => {
    const reader = new ByteReader(bytes(...left))

    expect(() => reader[ read ]()).toThrow(RangeError)
    expect(reader.remaining).toBe(left.length)
  })

  test('readBytes should read consecutive runs and consume nothing on a short read', () => {
    const reader = new ByteReader(bytes(1, 2, 3, 4, 5))

    expect(reader.readBytes(2)).toEqual(bytes(1, 2))
    expect(reader.offset).toBe(2)
    expect(() => reader.readBytes(4)).toThrow(new RangeError('short read (requested 4, remaining 3)'))
    expect(reader.readBytes(3)).toEqual(bytes(3, 4, 5))
    expect(reader.remaining).toBe(0)
  })

  test('finish should refuse unread bytes', () => {
    const reader = new ByteReader(bytes(1, 2, 3))

    reader.readUint8()
    expect(() => reader.finish()).toThrow(new Error('unexpected trailing bytes (2)'))
    reader.readUint16()
    expect(() => reader.finish()).not.toThrow()
  })

  test('should read a view from its first byte to its last', () => {
    const around = bytes(0xaa, 1, 2, 3, 0xbb)
    const reader = new ByteReader(around.subarray(1, 4))

    expect(reader.readUint16()).toBe(0x0102)
    expect(reader.remaining).toBe(1)
    expect(() => reader.readUint16()).toThrow(RangeError)
    expect(reader.readUint8()).toBe(3)
  })
})