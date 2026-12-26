// Shared by the tests of the action: a git repository per test, a local stub of the service, lockfile texts.
import { after } from 'node:test'
import { execFileSync } from 'node:child_process'
import { createServer } from 'node:http'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { run } from '../check.mjs'

export const HERE = dirname(fileURLToPath(import.meta.url))
export const fixture = (name) => readFileSync(join(HERE, 'fixtures', name), 'utf8')
const temp = []
after(() => temp.forEach((d) => (typeof d === 'string' ? rmSync(d, { recursive: true, force: true }) : d.close())))

export const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'pipe' }).toString().trim()

/** A repository: `root` files, then `main` files on the base branch, then `head` files on a branch from root. A file is a text, { link } or null (deleted). */
export function repo({ root = {}, main = null, head = {}, event = 'pull_request' }) {
  const dir = mkdtempSync(join(tmpdir(), 'vdc-'))
  temp.push(dir)
  git(dir, 'init', '-q', '-b', 'main')
  const commit = (files, message) => {
    for (const [path, text] of Object.entries(files)) {
      rmSync(join(dir, path), { force: true })
      if (text === null) { git(dir, 'rm', '-q', '--cached', path); continue }
      mkdirSync(dirname(join(dir, path)), { recursive: true })
      if (typeof text === 'object' && !Buffer.isBuffer(text)) symlinkSync(text.link, join(dir, path))
      else writeFileSync(join(dir, path), text)
    }
    git(dir, 'add', '-A')
    git(dir, 'commit', '-q', '--allow-empty', '-m', message)
    return git(dir, 'rev-parse', 'HEAD')
  }
  const rootSha = commit({ 'README.md': 'x', ...root }, 'root')
  let baseSha = rootSha
  if (main) baseSha = commit(main, 'main moves on')
  git(dir, 'checkout', '-q', '-b', 'pr', rootSha)
  const headSha = commit(head, 'pr')
  const eventPath = `${dir}-event.json`
  writeFileSync(eventPath, JSON.stringify(event === 'merge_group' ? { merge_group: { base_sha: baseSha, head_sha: headSha } } : { pull_request: { base: { sha: baseSha }, head: { sha: headSha } } }))
  temp.push(eventPath)
  return { dir, headSha, env: { GITHUB_EVENT_NAME: event, GITHUB_EVENT_PATH: eventPath, GITHUB_WORKSPACE: dir } }
}

/** A local stub of the service; `seen` holds the packages of each request. */
export async function stub(handler) {
  const seen = []
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', (c) => { body += c })
    req.on('end', () => {
      const packages = JSON.parse(body).params.arguments.packages
      seen.push(packages)
      handler(packages, res, seen.length)
    })
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  temp.push({ close: () => server.close() })
  return { url: `http://127.0.0.1:${server.address().port}`, seen, server }
}

export const label = (p) => `${p.ecosystem === 'go' ? 'golang' : p.ecosystem}/${p.name} ${p.version}`.slice(0, 120) // the service cuts here
export const reply = (res, verdicts, more = {}) => {
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: JSON.stringify({ verdicts, ...more }) }] } }))
}
/** Names with "malware", "ghost" and "vuln" in them get those verdicts; all others have no known problem. */
export const smart = (packages, res) => reply(res, packages.map((p) => {
  if (p.name.includes('malware')) return { package: label(p), verdict: 'do_not_install', reason: 'malware (MAL-1), malware: remove it' }
  if (p.name.includes('ghost')) return { package: label(p), verdict: 'does_not_exist', reason: 'does not exist in the registry' }
  if (p.name.includes('vuln')) return { package: label(p), verdict: 'use_instead', reason: '2 known vulnerabilities, worst high', use: '9.9.9' }
  return { package: label(p), verdict: 'no_known_problem', reason: 'no known vulnerability in our sources (not proof of safety)' }
}))

export const npmUrl = (name, version) => `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`
/** A package-lock.json, version 3. A package is a version, or the fields of its entry. */
export const npmLock = (packages) => JSON.stringify({ lockfileVersion: 3, packages: { '': {}, ...Object.fromEntries(Object.entries(packages)
  .map(([n, v]) => [`node_modules/${n}`, typeof v === 'string' ? { version: v, resolved: npmUrl(n, v) } : v])) } }, null, 2)
export const uvPackage = (name, version, more = '') => `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = { registry = "https://pypi.org/simple" }\n${more}\n`
export const wheel = (host, file) => `wheels = [\n    { url = "https://${host}/packages/aa/${file}", hash = "sha256:aa", size = 1 },\n]`
export const pnpm9 = (body) => `lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\npackages:\n\n  ok-one@1.0.0:\n    resolution: {integrity: sha512-AA}\n\n${body}`
export const sent = (s) => s.seen.flat().map((p) => `${p.ecosystem}:${p.name}@${p.version}`).sort()

/** The summary without escapes, as a person reads it. */
export const plainText = (summary) => summary.replace(/\\(.)/g, '$1').replace(/<span>([@$])<\/span>/g, '$1')

/** Runs the action on a new repository with a new stub. Returns the result, what was sent, and the summary without escapes. */
export async function check(files, env = {}, handler = smart) {
  const s = await stub(handler)
  const r = repo(files)
  const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url, ...env }, { cwd: r.dir })
  return { ...out, sent: sent(s), get gaps() { return this.text.split('### ❔ Not checked')[1]?.split('<details>')[0] ?? '' }, text: plainText(out.summary).replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&') }
}

/** What the service says about a malware pin that the registry took down; the last one is cut as in a large answer. */
export const TAKEN_DOWN = {
  'a report of the pinned version, npm has its placeholder': 'malware (MAL-2026-1), malware in this version',
  'a quarantine with a report': 'quarantined by PyPI: reported as malware (MAL-2026-123456). PyPI holds the project as generally unsafe for use',
  'the same, cut': 'quarantined by PyPI: reported as malware (MAL-2026-123456). PyPI holds'.slice(0, 60),
}
