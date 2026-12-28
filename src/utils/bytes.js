// Integers are unsigned and big-endian, as TLS encodes them.

function uint(value, width) {
  if (!Number.isSafeInteger(value) || value < 0 || value >= 2 ** (8 * width)) {
    throw new RangeError(`cannot encode ${value} as uint${8 * width}`)
  }

  const bytes = new Uint8Array(width)
  // division, not shifts: JavaScript's bitwise operators truncate to 32 bits and a sequence number has 64
  for (let at = width - 1; at >= 0; at--) {
    bytes[ at ] = value % 256
    value = Math.floor(value / 256)
  }
  return bytes
}

export const uint8 = value => uint(value, 1)
export const uint16 = value => uint(value, 2)
export const uint64 = value => uint(value, 8)

// A 16-bit code as the RFCs write it, for error messages.
export const hex = value => `0x${value.toString(16).padStart(4, '0')}`

// One byte per character. The text must be ASCII, which is not checked.
export function ascii(text) {
  return Uint8Array.from(text, character => character.charCodeAt(0))
}

// A part is a Uint8Array or a plain array of byte values.
export function concat(...parts) {
  const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let at = 0
  for (const part of parts) {
    bytes.set(part, at)
    at += part.length
  }
  return bytes
}

// A TLS vector: a length prefix of `width` bytes, then the bytes (RFC 5246, section 4.3).
function vector(width, parts) {
  const bytes = concat(...parts)
  return concat(uint(bytes.length, width), bytes)
}

export const vector8 = (...parts) => vector(1, parts)
export const vector16 = (...parts) => vector(2, parts)
export const vector24 = (...parts) => vector(3, parts)

// A cursor over bytes. A read past the end throws and consumes nothing.
export class ByteReader {
  constructor(bytes) {
    this.bytes = bytes
    this.offset = 0
  }

  get remaining() {
    return this.bytes.length - this.offset
  }

  // Returns a view of the reader's bytes, not a copy.
  readBytes(length) {
    if (length > this.remaining) {
      throw new RangeError(`short read (requested ${length}, remaining ${this.remaining})`)
    }
    this.offset += length
    return this.bytes.subarray(this.offset - length, this.offset)
  }

  finish() {
    if (this.remaining > 0) {
      throw new Error(`unexpected trailing bytes (${this.remaining})`)
    }
  }

  readUint8() {
    return this.readUint(1)
  }

  readUint16() {
    return this.readUint(2)
  }

  readUint24() {
    return this.readUint(3)
  }

  readUint32() {
    return this.readUint(4)
  }

  readUint(width) {
    let value = 0
    for (const byte of this.readBytes(width)) {
      value = value * 256 + byte
    }
    return value
  }
}