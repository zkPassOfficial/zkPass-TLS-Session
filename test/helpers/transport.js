import { ByteReader, concat } from '../../src/utils/bytes'

export function transportWith(...records) {
  const reader = new ByteReader(concat(...records))
  return { readExactly: async length => reader.readBytes(length) }
}