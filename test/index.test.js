import { altNames } from './helpers/pki'
import { serverCertificate, exchange, callsTo, failRoute, rejectRoute, useLocalServers } from './helpers/localServer'

jest.mock('../src/tls/trustStore.js', () => ({ TRUST_STORE: '' }))
useLocalServers(jest.requireMock('../src/tls/trustStore.js'))

function stopAfter(count) {
  let seen = 0
  return () => ++seen < count
}

// Decrypts with the additional data built here, independently of the client's record code.
async function open(key, nonce, sequence, cipherData) {
  const additionalData = Uint8Array.from([ 0, 0, 0, 0, 0, 0, 0, sequence, 0x17, 0x03, 0x03, 0, cipherData.length - 16 ])
  const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, [ 'decrypt' ])
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData }, aes, cipherData))
}

describe('sendRequest', () => {
  test('should send a request of 16,384 bytes, the most a record holds', async () => {
    const request = new Uint8Array(16384).fill(0x61)
    const { result, received } = await exchange({ request })

    expect(received).toEqual([ ...request ])
    expect(result.request.cipherData).toHaveLength(16384 + 16)
  })

  test('should refuse a request of 16,385 bytes before it calls the node', async () => {
    const { error, calls } = await exchange({ request: new Uint8Array(16385) })

    expect(error).toEqual(new Error('request exceeds the single-record limit (16385 > 16384 bytes)'))
    expect(calls).toEqual([])
  })

  test.each([
    [ 'a version it does not support', '1.3', 'unsupported TLS version "1.3"' ],
    [ 'the version as a number', 1.2, 'unsupported TLS version 1.2' ],
  ])('should refuse %s before it calls the node', async (title, version, message) => {
    const { error, calls } = await exchange({ version })

    expect(error).toEqual(new Error(message))
    expect(calls).toEqual([])
  })

  test('should pass each response record to onRecord until it returns false, and return the records read', async () => {
    const seen = []
    const onRecord = plaintext => {
      seen.push(plaintext)
      return seen.length < 2
    }
    const { result, calls } = await exchange({ answer: [ [ 1, 2, 3 ], [ 4 ], [ 5, 6 ] ], onRecord })

    expect(seen).toEqual([ Uint8Array.of(1, 2, 3), Uint8Array.of(4) ])
    expect(result).toEqual({
      records: seen.map(data => ({ nonce: expect.any(Uint8Array), data, cipherData: expect.any(Uint8Array) })),
      serverKey: expect.any(Uint8Array),
      clientKey: expect.any(Uint8Array),
      request: { nonce: expect.any(Uint8Array), cipherData: expect.any(Uint8Array) },
    })
    result.records.forEach((record, index) => expect(record.data).toBe(seen[ index ]))
    expect(callsTo('/app/data/end', calls)).toHaveLength(1)
  })

  test('should keep reading until onRecord returns false, whatever else it returns', async () => {
    const returned = [ undefined, 0, false ]
    const { result } = await exchange({ answer: [ [ 1 ], [ 2 ], [ 3 ] ], onRecord: () => returned.shift() })

    expect(result.records.map(record => [ ...record.data ])).toEqual([ [ 1 ], [ 2 ], [ 3 ] ])
  })

  test('should send a binary request unchanged and return the keys and nonces that decrypt each record', async () => {
    const request = Uint8Array.from([ 0x00, 0xff, 0x80, 0x0d, 0x0a ])
    const answer = [ [ 1, 2, 3 ], [ 4 ] ]
    const { result, received } = await exchange({ request, answer, onRecord: stopAfter(2) })

    expect(received).toEqual([ ...request ])
    expect(result.records).toHaveLength(answer.length)
    expect(result.clientKey).toHaveLength(16)
    expect(result.serverKey).toHaveLength(16)
    expect(result.request.nonce).toHaveLength(12)
    // each side's Finished had sequence number 0
    expect(await open(result.clientKey, result.request.nonce, 1, result.request.cipherData)).toEqual(request)
    for (const [ index, { nonce, data, cipherData } ] of result.records.entries()) {
      expect(nonce).toHaveLength(12)
      expect(data).toEqual(Uint8Array.from(answer[ index ]))
      expect(await open(result.serverKey, nonce, 1 + index, cipherData)).toEqual(data)
    }
  })

  test('should call the node\'s routes in order', async () => {
    const { result, calls } = await exchange({ answer: [ [ 1 ], [ 2 ] ], onRecord: stopAfter(2) })
    const batches = callsTo('/app/data/recv', calls)

    expect(calls.map(call => call.path)).toEqual([
      '/handshake/hello',
      '/handshake/client/finish',
      '/app/data/send',
      ...batches.map(() => '/app/data/recv'),
      '/app/data/end',
    ])
    for (const { tid } of calls) expect(tid).toBe('task')
    // the ClientHello as one record: the record carries TLS 1.0, the message TLS 1.2
    const hello = calls[ 0 ].body
    expect(hello.slice(0, 5)).toEqual([ 0x16, 0x03, 0x01, (hello.length - 5) >> 8, (hello.length - 5) & 0xff ])
    expect(hello.slice(5, 11)).toEqual([ 0x01, 0x00, (hello.length - 9) >> 8, (hello.length - 9) & 0xff, 0x03, 0x03 ])
    // the request as one record: header, 8-byte explicit nonce, ciphertext and tag
    expect(calls[ 2 ].body).toEqual([
      0x17, 0x03, 0x03, 0x00, 8 + result.request.cipherData.length,
      ...result.request.nonce.slice(4),
      ...result.request.cipherData,
    ])
    expect(batches.map(call => call.body)).toEqual(batches.map((call, index) => [ index ]))
  })

  test('should retry the same batch after a lost response', async () => {
    let lost = false
    // fetch fails after the node has served the first batch that holds a record
    const wrapFetch = fetch => async (url, init) => {
      const response = await fetch(url, init)
      if (lost || !url.endsWith('/app/data/recv') || (await response.clone().arrayBuffer()).byteLength === 0) return response
      lost = true
      throw new TypeError('fetch failed')
    }
    const { result } = await exchange({ answer: [ [ 1, 2, 3 ] ], wrapFetch })

    expect(lost).toBe(true)
    expect(result.records.map(record => [ ...record.data ])).toEqual([ [ 1, 2, 3 ] ])
  })

  test('should end the request and rethrow the onRecord error', async () => {
    const callbackError = new Error('not an answer')
    const { error, calls } = await exchange({
      onRecord: () => {
        throw callbackError
      },
    })

    expect(error).toBe(callbackError)
    expect(callsTo('/app/data/end', calls)).toHaveLength(1)
  })

  test('should rethrow the onRecord error unchanged when ending the request fails too', async () => {
    // frozen: an attempt to change the error on its way out, such as setting a cause, would throw
    const callbackError = Object.freeze(new Error('not an answer'))
    const { error } = await exchange({
      onRecord: () => {
        throw callbackError
      },
      wrapFetch: failRoute('/app/data/end'),
    })

    expect(error).toBe(callbackError)
  })

  test('should report that the server closed the connection when ending the request fails too', async () => {
    const { error } = await exchange({ answer: [], wrapFetch: failRoute('/app/data/end') })

    expect(error).toEqual(new Error('the server closed the connection'))
  })

  test('should reject if the node does not respond to /app/data/end', async () => {
    const { error, result } = await exchange({ wrapFetch: failRoute('/app/data/end') })

    expect(error).toEqual(new Error('the node did not respond to /app/data/end'))
    expect(result).toBeUndefined()
  })

  test('should reject if the node refuses /app/data/end', async () => {
    const { error, result } = await exchange({ wrapFetch: rejectRoute('/app/data/end') })

    expect(error).toEqual(new Error('the node responded to /app/data/end with status 400: wrong step'))
    expect(result).toBeUndefined()
  })

  test('should make no further call to the node if it refuses the request', async () => {
    const onRecord = jest.fn()
    const { error, calls } = await exchange({ onRecord, wrapFetch: rejectRoute('/app/data/send') })

    expect(error).toEqual(new Error('the node responded to /app/data/send with status 400: wrong step'))
    expect(onRecord).not.toHaveBeenCalled()
    expect(calls.map(call => call.path)).toEqual([ '/handshake/hello', '/handshake/client/finish' ])
  })

  test('should end the request at the node when the server closes the connection, and report the close', async () => {
    const onRecord = jest.fn()
    const { error, calls } = await exchange({ answer: [], onRecord })

    expect(error).toEqual(new Error('the server closed the connection'))
    expect(onRecord).not.toHaveBeenCalled()
    expect(callsTo('/app/data/end', calls)).toHaveLength(1)
  })

  test('should end the request at the node and report its reason when the node has no more records', async () => {
    let asked = 0
    const wrapFetch = fetch => async (url, init) => {
      if (!url.endsWith('/app/data/recv')) return await fetch(url, init)
      asked++
      return new Response('{"error":"upstream closed, no more records"}', { status: 400 })
    }
    const { error, calls } = await exchange({ wrapFetch })

    expect(error).toEqual(new Error('the node responded to /app/data/recv with status 400: upstream closed, no more records'))
    expect(asked).toBe(1)
    expect(callsTo('/app/data/end', calls)).toHaveLength(1)
  })

  test('should not end the request after a failed handshake', async () => {
    const certificate = await serverCertificate({ extensions: [ altNames('other.test') ] })
    const { error, calls } = await exchange({ certificate })

    expect(error?.message).toBe('certificate is not valid for example.test')
    expect(calls.map(call => call.path)).toEqual([ '/handshake/hello' ])
  })

  test('should not end the request if sending it fails', async () => {
    const onRecord = jest.fn()
    const { error, calls } = await exchange({ onRecord, wrapFetch: failRoute('/app/data/send') })

    expect(error).toEqual(new Error('the node did not respond to /app/data/send'))
    expect(error.cause).toEqual(new TypeError('fetch failed'))
    expect(onRecord).not.toHaveBeenCalled()
    expect(calls.map(call => call.path)).toEqual([ '/handshake/hello', '/handshake/client/finish' ])
  })

  test('should proceed when the server selects the protocol alpn asks for', async () => {
    const { error, protocol } = await exchange({ alpn: 'h2' }, { ALPNProtocols: [ 'h2' ] })

    expect(protocol).toBe('h2')
    expect(error).toBeUndefined()
  })

  test('should offer no ALPN protocol without alpn', async () => {
    const { protocol } = await exchange({}, { ALPNProtocols: [ 'h2' ] })

    // Node reports false when the client offered none
    expect(protocol).toBe(false)
  })
})