import tls from 'node:tls'
import { once } from 'node:events'

import { sendRequest } from '../../src/index'
import { issue, ca, altNames, pem } from './pki'
import { proxyNode } from './proxyNode'

export const HOST = 'example.test'
export const NODE = { domain: 'node.test', taskId: 'task' }
const NODE_URL = 'https://node.test/tls/3p/v1'
export const TLS_1_2 = { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }
export const LOOPBACK = '127.0.0.1'

// The root CA of every test server, created once per test file.
let issued
export const root = () => issued ??= issue({ name: 'root', extensions: [ ca() ] })

// `trustStore` is the test file's mock of the trust store module: the test root replaces the built-in roots.
export function useLocalServers(trustStore) {
  beforeAll(async () => {
    trustStore.TRUST_STORE = pem('CERTIFICATE', (await root()).der)
  })

  let printed
  beforeEach(() => {
    printed = [ 'debug', 'log', 'info', 'warn', 'error' ]
      .map(method => jest.spyOn(console, method).mockImplementation(() => {}))
  })
  afterEach(() => {
    // the client must stay silent, even on failure
    try {
      for (const print of printed) expect(print).not.toHaveBeenCalled()
    } finally {
      jest.restoreAllMocks()
    }
  })
}

export const serverCertificate = async options =>
  issue({ name: 'leaf', issuer: await root(), extensions: [ altNames(HOST) ], ...options })

// `status` is the CertificateStatus body sent to a client that asks for one.
export async function listen(certificate, { status, ...options } = {}) {
  const key = pem('PRIVATE KEY', await crypto.subtle.exportKey('pkcs8', certificate.keys.privateKey))
  const listener = tls.createServer({ ...TLS_1_2, key, cert: pem('CERTIFICATE', certificate.der), ...options })
  if (status) listener.on('OCSPRequest', (leaf, issuer, respond) => respond(null, Buffer.from(status)))
  await once(listener.listen(0, LOOPBACK), 'listening')
  return listener
}

export function attachNode(listener, wrapFetch = fetch => fetch) {
  const node = proxyNode(listener.address())
  jest.spyOn(globalThis, 'fetch').mockImplementation(wrapFetch(node.fetch))
  return node
}

// Two values for `wrapFetch`: on calls to `path`, fetch fails, or the node refuses the call.
export const failRoute = path => fetch => async (url, init) => {
  if (url.endsWith(path)) throw new TypeError('fetch failed')
  return await fetch(url, init)
}

export const rejectRoute = path => fetch => async (url, init) =>
  url.endsWith(path) ? new Response('{"error":"wrong step"}', { status: 400 }) : await fetch(url, init)

export async function exchange({
  request = Uint8Array.from([ 1 ]),
  answer = [ [ 1 ] ],
  onRecord = () => false,
  alpn,
  version,
  certificate,
  wrapFetch,
} = {}, options) {
  const listener = await listen(certificate ?? await serverCertificate(), options)
  const received = []
  let protocol
  listener.on('secureConnection', socket => {
    protocol = socket.alpnProtocol
    // the node closes the connection as soon as the client ends the request, possibly while the server is still
    // writing; that reset is expected, any other socket error fails the running test
    socket.on('error', error => {
      if (error.code !== 'ECONNRESET' && error.code !== 'EPIPE') throw error
    })
    // each entry of `answer` is written separately, so that it arrives as one TLS record
    const write = index => {
      if (index === answer.length) {
        socket.end()
        return
      }
      socket.write(Uint8Array.from(answer[ index ]), () => write(index + 1))
    }
    socket.once('data', () => write(0))
    socket.on('data', bytes => received.push(...bytes))
  })
  const node = attachNode(listener, wrapFetch)
  const outcome = await sendRequest({ host: HOST, request, alpn, version, onRecord }, NODE)
    .then(result => ({ result }), error => ({ error }))
  node.close()
  listener.close()
  const calls = node.requests.map(({ url, ...call }) => ({ ...call, path: url.replace(NODE_URL, '') }))
  return { ...outcome, received, protocol, calls }
}

export const callsTo = (path, calls) => calls.filter(call => call.path === path)