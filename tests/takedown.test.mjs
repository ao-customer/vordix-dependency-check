// AO-2984: a pin with a malware report whose package the registry took down stays malware, also when a large
// answer cuts the reason to 60 characters.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { TAKEN_DOWN, check, label, npmLock, reply } from './helpers.mjs'

const deny = (reason) => (packages, res) => reply(res, packages.map((p) => ({ package: label(p), verdict: 'do_not_install', reason })))

describe('a malware pin that the registry took down', () => {
  for (const [name, reason] of Object.entries(TAKEN_DOWN)) {
    it(`action: ${name}`, async () => {
      const { result, outputs, summary } = await check({ head: { 'package-lock.json': npmLock({ demo: '1.0.0' }) } }, {}, deny(reason))
      const said = JSON.stringify({ result, outputs, summary })
      assert.match(said, /1 package with malware/)
      assert.match(said, /treat that computer and its passwords as stolen/)
      assert.doesNotMatch(said, /that the registry blocked/)
    })
  }
})
