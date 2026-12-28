import net from 'node:net'

const CHANGE_CIPHER_SPEC = 20
const HANDSHAKE = 22
const SERVER_HELLO_DONE = 14
const RECORD_HEADER_SIZE = 5
const ACK = Uint8Array.from([ 1 ])

// The server's first flight ends with ServerHelloDone, a handshake message in the unencrypted records.
function endsFirstFlight(records) {
  const messages = Buffer.concat(records
    .filter(record => record[ 0 ] === HANDSHAKE)
    .map(record => record.subarray(RECORD_HEADER_SIZE)))
  for (let at = 0; at + 4 <= messages.length; at += 4 + messages.readUIntBE(at + 1, 3)) {
    if (messages[ at ] === SERVER_HELLO_DONE) return true
  }
  return false
}

// The server's second flight ends with its Finished, the handshake record that follows the ChangeCipherSpec.
function endsSecondFlight(records) {
  const change = records.findIndex(record => record[ 0 ] === CHANGE_CIPHER_SPEC)
  return change !== -1 && records.slice(change + 1).some(record => record[ 0 ] === HANDSHAKE)
}

// A stand-in for the proxy node in front of the TLS server at `address` and `port`, serving one task. Like the
// node, it returns only complete records.
export function proxyNode({ port, address }) {
  const socket = net.connect(port, address)
  const requests = []
  let unread = Buffer.alloc(0)
  let ended = false
  let arrived = () => {}
  let receiveIndex = 0
  let last

  socket.on('data', bytes => {
    unread = Buffer.concat([ unread, bytes ])
    arrived()
  })
  for (const event of [ 'end', 'error' ]) {
    socket.on(event, () => {
      ended = true
      arrived()
    })
  }

  function takeRecords() {
    const records = []
    while (unread.length >= RECORD_HEADER_SIZE) {
      const size = RECORD_HEADER_SIZE + unread.readUInt16BE(3)
      if (unread.length < size) break
      records.push(unread.subarray(0, size))
      unread = unread.subarray(size)
    }
    return records
  }

  // Returns undefined when the server closes the connection before the flight is complete.
  async function readFlight(complete) {
    const records = []
    for (;;) {
      records.push(...takeRecords())
      if (complete(records)) return Buffer.concat(records)
      if (ended) return undefined
      await new Promise(resolve => arrived = resolve)
    }
  }

  // The response to a call: bytes, or the reason the node refuses it. When the server closes the connection in a
  // flight, the node names the message it was reading; this stand-in always names the first of the flight.
  async function serve(path, body) {
    switch (path) {
      case '/handshake/hello':
        socket.write(body)
        return await readFlight(endsFirstFlight) ?? 'read ServerHello: upstream closed, no more records'
      case '/handshake/client/finish':
        socket.write(body)
        return await readFlight(endsSecondFlight) ?? 'read ChangeCipherSpec: upstream closed, no more records'
      case '/app/data/send':
        socket.write(body)
        return ACK
      case '/app/data/recv': {
        if (body[ 0 ] !== receiveIndex % 256) return 'receive idx and count idx mismatch'
        const records = takeRecords()
        if (records.length === 0 && ended) return 'upstream closed, no more records'
        receiveIndex++
        return Buffer.concat(records)
      }
      case '/app/data/end':
        socket.destroy()
        return ACK
      default:
        return 'no such route'
    }
  }

  async function fetch(url, { headers, body }) {
    const path = new URL(url).pathname.replace('/tls/3p/v1', '')
    const bytes = Buffer.from(body ?? [])
    requests.push({ url, tid: headers.tid, body: [ ...bytes ] })

    // only the last successful response is replayed, and a repeated receive must carry the index of that batch
    const repeated = last?.url === url && (path !== '/app/data/recv' || bytes[ 0 ] === (receiveIndex - 1) % 256)
    if (repeated) return new Response(last.answer)

    const answer = await serve(path, bytes)
    if (typeof answer === 'string') {
      last = undefined
      return new Response(JSON.stringify({ error: answer }), { status: 400 })
    }
    last = { url, answer }
    return new Response(answer)
  }

  return { fetch, requests, close: () => socket.destroy() }
}