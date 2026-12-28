import NodeTransport from '../src/nodeTransport'
import { bytes } from './helpers/bytes'

const NODE = { domain: 'node.test', taskId: 'task' }
const BASE = 'https://node.test/tls/3p/v1'

// Each outcome is the bytes of a 200 response, an Error for fetch to throw, or a Response to return as it is.
function stubFetch(...outcomes) {
  const calls = []
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (url, { method, headers, body }) => {
    const sent = new Uint8Array(await new Response(body).arrayBuffer())
    calls.push({ path: url.replace(BASE, ''), method, headers, body: [ ...sent ] })
    const outcome = outcomes.shift()
    if (outcome instanceof Error) throw outcome
    return outcome instanceof Response ? outcome : new Response(Uint8Array.from(outcome))
  })
  return calls
}

const ACK = [ 1 ]
const routes = calls => calls.map(call => [ call.path, call.body ])

beforeEach(() => {
  jest.spyOn(globalThis, 'setTimeout').mockImplementation(callback => callback())
})

afterEach(() => jest.restoreAllMocks())

describe('NodeTransport', () => {
  test('should post each call to its route, with the task id', async () => {
    const calls = stubFetch([ 1 ], [ 2 ], ACK, ACK)
    const transport = new NodeTransport(NODE)

    await transport.startHandshake(bytes(9, 8))
    await transport.finishHandshake(bytes(7))
    await transport.sendApplication(bytes(6))
    await transport.endRequest()

    expect(routes(calls)).toEqual([
      [ '/handshake/hello', [ 9, 8 ] ],
      [ '/handshake/client/finish', [ 7 ] ],
      [ '/app/data/send', [ 6 ] ],
      [ '/app/data/end', [] ],
    ])
    for (const call of calls) {
      expect(call.method).toBe('POST')
      expect(call.headers).toEqual({ 'Content-Type': 'text/plain', 'Cache-Control': 'no-cache', tid: 'task' })
    }
  })

  test('should send only the bytes a view covers', async () => {
    const calls = stubFetch([])
    const around = bytes(0xaa, 1, 2, 0xbb)

    await new NodeTransport(NODE).startHandshake(around.subarray(1, 3))

    expect(calls[ 0 ].body).toEqual([ 1, 2 ])
  })

  test('should make the handshake responses readable as one stream', async () => {
    stubFetch([ 1, 2, 3, 4, 5 ], [ 6 ])
    const transport = new NodeTransport(NODE)

    await transport.startHandshake(bytes(9))
    expect(await transport.readExactly(2)).toEqual(bytes(1, 2))
    await transport.finishHandshake(bytes(7))

    expect(await transport.readExactly(4)).toEqual(bytes(3, 4, 5, 6))
  })

  test('should fail a read beyond the handshake responses without calling the node', async () => {
    const calls = stubFetch([ 1, 2 ])
    const transport = new NodeTransport(NODE)
    await transport.startHandshake(bytes(9))

    await expect(transport.readExactly(3)).rejects.toThrow(new Error('incomplete handshake response from the node (requested 3, available 2)'))
    expect(calls).toHaveLength(1)
  })

  test('should poll for the next batch only when a read needs more bytes', async () => {
    const calls = stubFetch(ACK, [], [ 13, 14, 15 ], [ 16, 17 ])
    const transport = new NodeTransport(NODE)

    await transport.sendApplication(bytes(9))
    // the ack of the request is not server data, and a batch may be empty
    expect(await transport.readExactly(1)).toEqual(bytes(13))
    expect(await transport.readExactly(1)).toEqual(bytes(14))
    expect(calls).toHaveLength(3)
    expect(await transport.readExactly(2)).toEqual(bytes(15, 16))

    expect(routes(calls)).toEqual([
      [ '/app/data/send', [ 9 ] ],
      [ '/app/data/recv', [ 0 ] ],
      [ '/app/data/recv', [ 1 ] ],
      [ '/app/data/recv', [ 2 ] ],
    ])
  })

  test('should count batches in one byte, wrapping after 255', async () => {
    const calls = stubFetch(ACK, ...Array.from({ length: 258 }, () => [ 7 ]))
    const transport = new NodeTransport(NODE)

    await transport.sendApplication(bytes(9))
    for (let read = 0; read < 258; read++) await transport.readExactly(1)

    expect(calls.slice(-3).map(call => call.body)).toEqual([ [ 255 ], [ 0 ], [ 1 ] ])
  })

  test('should time out after 100 empty batches, polled 200 ms apart', async () => {
    const calls = stubFetch(ACK, ...Array.from({ length: 100 }, () => []), [ 7, 8 ])
    const transport = new NodeTransport(NODE)
    await transport.sendApplication(bytes(9))

    await expect(transport.readExactly(2))
      .rejects.toThrow(new Error('timed out waiting for the server\'s response (requested 2, available 0)'))
    expect(calls).toHaveLength(101)
    expect(setTimeout.mock.calls.map(([ , pause ]) => pause)).toEqual(Array.from({ length: 100 }, () => 200))
  })

  test('should complete a read with the bytes of the hundredth batch', async () => {
    const calls = stubFetch(ACK, ...Array.from({ length: 99 }, () => []), [ 7, 8 ])
    const transport = new NodeTransport(NODE)
    await transport.sendApplication(bytes(9))

    expect(await transport.readExactly(2)).toEqual(bytes(7, 8))
    expect(calls).toHaveLength(101)
  })

  test('should retry a failed poll with the same batch index', async () => {
    const calls = stubFetch(ACK, new TypeError('fetch failed'), [ 5 ])
    const transport = new NodeTransport(NODE)

    await transport.sendApplication(bytes(9))
    expect(await transport.readExactly(1)).toEqual(bytes(5))

    expect(routes(calls.slice(1))).toEqual([ [ '/app/data/recv', [ 0 ] ], [ '/app/data/recv', [ 0 ] ] ])
  })

  test('should give up on a call after five attempts, with the last failure as the cause', async () => {
    const failures = Array.from({ length: 6 }, (unused, index) => new TypeError(`fetch failed, try ${index + 1}`))
    const calls = stubFetch(...failures)

    const error = await new NodeTransport(NODE).startHandshake(bytes(9)).catch(error => error)

    expect(error).toEqual(new Error('the node did not respond to /handshake/hello'))
    expect(error.cause).toBe(failures[ 4 ])
    expect(calls).toHaveLength(5)
  })

  // The node refuses a call with a status and a JSON reason; a gateway in front of it may respond with plain text.
  test.each([
    [ 'with the reason the node gives', 400, '{"error":"upstream closed, no more records"}', 'the node responded to /app/data/recv with status 400: upstream closed, no more records' ],
    [ 'alone when the body is not JSON', 500, 'internal error', 'the node responded to /app/data/recv with status 500' ],
    [ 'alone when the JSON names no reason', 404, 'null', 'the node responded to /app/data/recv with status 404' ],
    [ 'alone when the body is empty', 204, null, 'the node responded to /app/data/recv with status 204' ],
  ])('should report a non-200 status %s', async (title, status, body, message) => {
    const calls = stubFetch(ACK, new Response(body, { status }), [ 5 ])
    const transport = new NodeTransport(NODE)
    await transport.sendApplication(bytes(9))

    await expect(transport.readExactly(1)).rejects.toThrow(new Error(message))
    // one send and one receive: no retry
    expect(calls).toHaveLength(2)
  })

  test('should not retry when a response body fails to download', async () => {
    const failure = new TypeError('terminated')
    const broken = new Response(new ReadableStream({ start: controller => controller.error(failure) }))
    const calls = stubFetch(ACK, broken, [ 5 ])
    const transport = new NodeTransport(NODE)
    await transport.sendApplication(bytes(9))

    const error = await transport.readExactly(1).catch(error => error)

    expect(error).toEqual(new Error('failed to read the node\'s response to /app/data/recv'))
    expect(error.cause).toBe(failure)
    expect(calls).toHaveLength(2)
  })

  test('should keep the bytes and the batch indexes of two tasks apart', async () => {
    const calls = stubFetch(ACK, ACK, [ 10, 11 ], [ 20 ])
    const one = new NodeTransport({ domain: 'node.test', taskId: 'one' })
    const other = new NodeTransport({ domain: 'node.test', taskId: 'other' })

    await one.sendApplication(bytes(1))
    await other.sendApplication(bytes(2))
    expect(await one.readExactly(1)).toEqual(bytes(10))
    expect(await other.readExactly(1)).toEqual(bytes(20))
    expect(await one.readExactly(1)).toEqual(bytes(11))

    expect(calls.slice(2).map(call => [ call.headers.tid, call.path, call.body ])).toEqual([
      [ 'one', '/app/data/recv', [ 0 ] ],
      [ 'other', '/app/data/recv', [ 0 ] ],
    ])
  })
})