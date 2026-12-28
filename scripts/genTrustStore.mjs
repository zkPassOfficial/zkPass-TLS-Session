// Writes src/tls/trustStore.js from a dated archive of curl's CA bundle, which holds Mozilla's root certificates.
// Usage: yarn truststore <archive date as YYYY-MM-DD> <archive SHA-256, from https://curl.se/docs/caextract.html>
import { createHash } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const [ date, sha256 ] = process.argv.slice(2)
const url = `https://curl.se/ca/cacert-${date}.pem`

const response = await fetch(url)
if (!response.ok) {
  throw new Error(`${url} responded with status ${response.status}`)
}
const archive = Buffer.from(await response.arrayBuffer())

const found = createHash('sha256').update(archive).digest('hex')
if (found !== sha256) {
  throw new Error(`${url} has SHA-256 ${found}, expected ${sha256}`)
}

const certificates = archive.toString().match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g)

// The `/*!` form asks a minifier to keep the notice with the certificates in a consumer's bundle.
writeFileSync(new URL('../src/tls/trustStore.js', import.meta.url), `/*!
 * The trusted root certificates: curl's CA bundle dated ${date}, taken from Mozilla's root program.
 * Source ${url}
 * SHA-256 ${sha256}, ${certificates.length} certificates.
 * This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was
 * not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
// Written by \`yarn truststore\`; change scripts/genTrustStore.mjs, not this file.
export const TRUST_STORE = \`
${certificates.join('\n')}
\``)

console.log(`src/tls/trustStore.js: ${certificates.length} certificates from ${url}`)