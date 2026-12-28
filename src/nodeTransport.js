import { concat } from './utils/bytes.js'

// The proxy node's API for one request.
export default class NodeTransport {
  constructor({ domain, taskId }) {
    this.url = `https://${domain}/tls/3p/v1`
    this.taskId = taskId
    this.unread = new Uint8Array()
    this.receiving = false
    this.receiveIndex = 0
  }

  async startHandshake(bytes) {
    this.keep(await this.post('/handshake/hello', bytes))
  }

  async finishHandshake(bytes) {
    this.keep(await this.post('/handshake/client/finish', bytes))
  }

  async sendApplication(bytes) {
    await this.post('/app/data/send', bytes)
    this.receiving = true
  }

  async endRequest() {
    await this.post('/app/data/end', new Uint8Array())
  }

  // Handshake responses arrive in full. Application data arrives in batches of complete records, and an empty
  // batch means keep polling.
  async readExactly(length) {
    if (this.unread.length < length && !this.receiving) {
      throw new Error(
        `incomplete handshake response from the node (requested ${length}, available ${this.unread.length})`
      )
    }

    for (let polls = 0; this.unread.length < length && polls < 100; polls++) {
      this.keep(await this.post('/app/data/recv', Uint8Array.of(this.receiveIndex)))
      this.receiveIndex = (this.receiveIndex + 1) % 256
      await new Promise(resolve => setTimeout(resolve, 200))
    }
    if (this.unread.length < length) {
      throw new Error(
        `timed out waiting for the server's response (requested ${length}, available ${this.unread.length})`
      )
    }

    const bytes = this.unread.slice(0, length)
    this.unread = this.unread.subarray(length)
    return bytes
  }

  keep(bytes) {
    this.unread = concat(this.unread, bytes)
  }

  // A call is retried only when fetch rejects, because the node replays its response to a call it has already
  // handled. Any response is final, whatever its status.
  async post(path, bytes) {
    let response
    let failure
    for (let tries = 0; tries < 5 && !response; tries++) {
      try {
        response = await fetch(`${this.url}${path}`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-cache', tid: this.taskId },
          body: bytes,
        })
      } catch (error) {
        failure = error
      }
    }
    if (!response) {
      throw new Error(`the node did not respond to ${path}`, { cause: failure })
    }
    if (response.status !== 200) {
      const reason = await response.json().then(body => body.error).catch(() => undefined)
      throw new Error(`the node responded to ${path} with status ${response.status}${reason ? `: ${reason}` : ''}`)
    }
    try {
      return new Uint8Array(await response.arrayBuffer())
    } catch (cause) {
      throw new Error(`failed to read the node's response to ${path}`, { cause })
    }
  }
}