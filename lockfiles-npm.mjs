/**
 * The lockfile parsers for npm, pnpm and yarn, of the action "Vordix dependency check". The rules for all
 * parsers are at the top of lockfiles.mjs.
 */
import { posix } from 'node:path'
import { LINE_BREAK, LOCAL, NotReadable, ODD_ENTRY, ValueReader, badLine, hostOf, indentOf, isTable, more, odd, result, shown, table, urlOf } from './lockfiles-python-go.mjs'

/** The hosts of the public npm registry. */
export const PUBLIC_NPM = new Set(['registry.npmjs.org', 'registry.yarnpkg.com'])
const ADDRESS = /^[a-z][\w+.-]*:/i // git+ssh:, file:, https:, workspace:

// ---------------------------------------------------------------------------------------------- npm: package-lock.json

/** Where an npm address leads: nothing to add ({}), not the public registry ({ skip }), or another package ({ wrong }). */
function npmSource(name, version, address) {
  if (address === undefined || address === '') return { open: true }
  if (typeof address !== 'string') return { skip: ODD_ENTRY }
  const url = urlOf(address) // also resolves /../ and %2e%2e
  if (!url || !/^https?:$/.test(url.protocol)) return { skip: LOCAL }
  let path = ''
  try { path = decodeURIComponent(url.pathname) } catch { /* stays '': no package has this address */ }
  if (!PUBLIC_NPM.has(url.host)) return { skip: `another registry (${url.host})`, scoped: path.includes(`/${name}/`) }
  const file = `-${version.split('+')[0]}.tgz`
  const right = [`/${name}/-/${name.split('/').pop()}${file}`, `/${name}/-/${name}${file}`]
  return right.includes(path) && !url.search ? {} : { wrong: url.host + (path || url.pathname) }
}

const npmEntry = (name, version, address, hash) => ({ eco: 'npm', name, version, sig: JSON.stringify([address, hash]), ...npmSource(name, version, address) })
const localEntry = (eco, name, path) => ({ eco, name, version: path, sig: '', skip: 'workspace or local package' })
const sameAs = (e) => JSON.stringify([e.name, e.version, e.sig])

const folderName = (key) => { const at = key.lastIndexOf('node_modules/'); return at < 0 ? posix.basename(key) : key.slice(at + 13) }

function npmPackage(key, e) {
  const at = key.lastIndexOf('node_modules/')
  const name = typeof e.name === 'string' ? e.name : folderName(key)
  if (![undefined, true, false].includes(e.link) || !['undefined', 'string'].includes(typeof e.name)) return { eco: 'npm', name, version: '', sig: JSON.stringify(e), skip: ODD_ENTRY }
  if (e.link === true) return localEntry('npm', name, String(e.resolved ?? key))
  if (at < 0 && e.resolved === undefined) return localEntry('npm', name, key)
  return npmEntry(name, typeof e.version === 'string' ? e.version : '', e.resolved, e.integrity)
}

/** The nested `dependencies` list: all of lockfile version 1; in version 2 a copy for npm 6, where only a difference counts. */
function npmDependencies(list, out, known, sources) {
  const stack = [list]
  while (stack.length) {
    for (const [key, e] of Object.entries(stack.pop())) {
      if (!isTable(e)) { odd(out, `${key}: ${String(e)}`); continue }
      if (e.dependencies !== undefined) { if (isTable(e.dependencies)) stack.push(e.dependencies); else odd(out, `dependencies of ${key}`) }
      const version = typeof e.version === 'string' ? e.version : ''
      if (!version.startsWith('npm:') && ADDRESS.test(version) && sources.has(JSON.stringify([key, version.replace(/^file:/, '')]))) continue // listed above
      const at = version.startsWith('npm:') ? version.lastIndexOf('@') : -1 // npm:real-name@1.0.0
      const entry = at > 4 ? npmEntry(version.slice(4, at), version.slice(at + 1), e.resolved, e.integrity) : npmEntry(key, version, e.resolved, e.integrity)
      if (ADDRESS.test(entry.version)) { entry.skip = LOCAL; entry.wrong = undefined }
      if (!known.has(sameAs(entry))) out.entries.push(entry)
    }
  }
}

export function parseNpmLock(text) {
  const lock = JSON.parse(text)
  const out = result()
  if (!isTable(lock) || !(isTable(lock.packages) || isTable(lock.dependencies))) throw new NotReadable('no package list found in the file')
  if (lock.packages !== undefined && !isTable(lock.packages)) odd(out, 'packages')
  const sources = new Set()
  for (const [key, e] of Object.entries(isTable(lock.packages) ? lock.packages : {})) {
    if (key === '') continue // the project itself
    if (!isTable(e)) { odd(out, `${key}: ${String(e)}`); continue }
    out.entries.push(npmPackage(key, e))
    if (typeof e.resolved === 'string') sources.add(JSON.stringify([folderName(key), e.resolved.replace(/^file:/, '')]))
  }
  if (lock.dependencies !== undefined && !isTable(lock.dependencies)) odd(out, 'dependencies')
  else npmDependencies(lock.dependencies ?? {}, out, new Set(out.entries.map(sameAs)), sources)
  return out
}

// ---------------------------------------------------------------------------------------------- pnpm-lock.yaml

const PNPM_LISTS = new Set(['packages', 'snapshots'])
const PNPM_OTHER = new Set(['lockfileVersion', 'lockfileMinorVersion', 'settings', 'importers', 'projects', 'overrides', 'catalogs', 'time',
  'packageExtensionsChecksum', 'pnpmfileChecksum', 'ignoredOptionalDependencies', 'onlyBuiltDependencies',
  'neverBuiltDependencies', 'specifiers', 'dependencies', 'devDependencies', 'optionalDependencies'])
const PNPM_PATCHES = 'patchedDependencies'
const PNPM_FIELDS = new Set(['engines', 'cpu', 'os', 'libc', 'deprecated', 'hasBin', 'prepare', 'requiresBuild', 'dependencies', 'optionalDependencies',
  'peerDependencies', 'peerDependenciesMeta', 'transitivePeerDependencies', 'bundledDependencies', 'bundleDependencies', 'dev', 'optional', 'patched', 'id'])
/** The fields of a snapshot. pnpm merges a snapshot into its package, so any other field there can change what is installed. */
const PNPM_SNAPSHOT = new Set(['dependencies', 'optionalDependencies', 'transitivePeerDependencies', 'peerDependencies', 'optional'])
const oddSnapshot = (s) => !isTable(s) || Object.keys(s).some((k) => !PNPM_SNAPSHOT.has(k))
const SEMVER = /^\d+\.\d+\.\d+/

function pnpmKey(key) {
  const noPeers = (key.startsWith('/') ? key.slice(1) : key).split('(')[0]
  const old = key.startsWith('/') && /^((?:@[^/@]+\/)?[^/@]+)\/(\d+\.\d+\.\d+[^/_]*)(?:_.*)?$/.exec(noPeers) // pnpm 5: /name/1.2.3_peers
  if (old) return [old[1], old[2]]
  let at = noPeers.indexOf('@', 1)
  if (noPeers[at - 1] === '/') at = noPeers.indexOf('@', at + 1) // host/@scope/name@1.2.3
  return at > 0 ? [noPeers.slice(0, at), noPeers.slice(at + 1)] : [noPeers, '']
}

/** Where a pnpm entry leads, as npmSource says it. `source` is its resolution. */
function pnpmSource(name, version, fields, source) {
  if (SEMVER.test(version) && ((fields.name ?? name) !== name || (fields.version ?? version) !== version)) return { wrong: `${fields.name ?? name}@${fields.version ?? version}` }
  if (Object.keys(source).some((k) => k !== 'integrity' && k !== 'tarball')) return { skip: LOCAL }
  if (source.tarball !== undefined) return npmSource(name, version, source.tarball)
  if (/^[\w-]+:\d/.test(version)) return { skip: 'another registry (by its short name)' }
  return version.includes(':') ? { skip: LOCAL } : { open: true }
}

function pnpmEntry(key, fields) {
  const [name, keyVersion] = pnpmKey(key)
  const entry = { eco: 'npm', name, version: keyVersion, sig: JSON.stringify(fields) }
  if (!isTable(fields)) return { ...entry, skip: ODD_ENTRY }
  const { resolution, integrity, tarball, name: ownName, version: ownVersion, snapshots = [], ...rest } = fields
  const direct = integrity !== undefined || tarball !== undefined // pnpm 13 has no `resolution`, its fields are here
  const unknown = Object.keys(rest).some((k) => !PNPM_FIELDS.has(k)) || !Array.isArray(snapshots) || snapshots.some(oddSnapshot)
  const noSource = resolution === undefined && !direct && SEMVER.test(keyVersion)
  if (unknown || noSource || (resolution !== undefined && (direct || !isTable(resolution)))) return { ...entry, skip: ODD_ENTRY }
  entry.sig = JSON.stringify([resolution, integrity, tarball, ownName, ownVersion])
  const source = { ...(resolution ?? (tarball === undefined ? {} : { tarball })) }
  if (/^https?:/.test(keyVersion)) { // name@https://...: the version is in a field
    source.tarball ??= keyVersion
    entry.version = String(ownVersion ?? '')
  }
  const found = { ...entry, ...pnpmSource(name, entry.version, fields, source) }
  return fields.id === undefined || found.skip ? found : { ...found, skip: ODD_ENTRY } // `id` replaces the name that the store uses
}

/** The key of a YAML line `key:`, or null when the line is anything else (a value, a comment, an anchor, a tag). */
function yamlKey(text) {
  const key = text.endsWith(': {}') ? text.slice(0, -4) : text.endsWith(':') ? text.slice(0, -1) : ''
  if (/^'[^']+'$/.test(key) || /^"[^"\\]+"$/.test(key)) return key.slice(1, -1)
  return /^[\w/][^\s'"#]*$/.test(key) ? key : null
}

/** Whether the value of a YAML line ends on this line. An open quote or bracket would make the next lines, also `importers:`, a part of the value. */
function isWhole(text) {
  const m = /^(?:- +)?(?:(?:"[^"\\]*"|'[^']*'|[^\s"'][^\s]*):(?: +|$))?(.*)$/.exec(text)
  if (!m || /^(?:[&!*?|>%@`]|- )/.test(m[1])) return false
  if (!/^["'[{]/.test(m[1])) return !/:(?: |$)/.test(m[1])
  const r = new ValueReader(m[1], ':')
  try { r.value(); r.gap() } catch { return false }
  return r.i >= r.text.length
}

const isTextBlock = (text) => /: +[|>][-+\d]*$/.test(text) // the lines below are only text

function pnpmField(fields, text) {
  if (!isTextBlock(text) && !isWhole(text)) return false
  if (text.startsWith('- ')) return true
  const m = /^([A-Za-z]\w*):(?: +(.*))?$/.exec(text)
  if (!m || m[1] in fields) return false
  let value = m[2] ?? ''
  if (m[1] === 'resolution') {
    const r = new ValueReader(value, ':')
    try { value = r.value() } catch { return false }
    if (r.i < r.text.length || !isTable(value)) return false
  } else if (['name', 'version', 'tarball', 'integrity'].includes(m[1])) value = value.replace(/^(['"])([^'"\\]*)\1$/, '$2')
  fields[m[1]] = value
  return true
}

/** The block form of YAML, only in the exact layout that pnpm writes: two spaces for a key, four for its fields, more below a field without a value. */
class PnpmLines {
  constructor(out) { Object.assign(this, { out, lists: { packages: table(), snapshots: table(), [PNPM_PATCHES]: table() }, section: undefined, cur: undefined, long: false, block: false, broken: false }) }

  odd(raw) { // after an open quote or bracket a section below may be no section: from here on each line is named
    odd(this.out, raw)
    this.broken ||= !isWhole(raw.trim())
  }

  line(raw) {
    const text = raw.trimEnd()
    const indent = indentOf(text)
    if (badLine(raw)) { this.odd(raw); this.cur = undefined; if (!indent) this.section = null; return }
    if (!text || text.trimStart().startsWith('#')) return
    if (!indent) this.top(raw, text)
    else if (this.section == null) this.odd(raw) // below a line that was not understood, or no section yet
    else if (PNPM_LISTS.has(this.section)) this.entry(raw, text, indent)
    else if (this.section === PNPM_PATCHES) this.patch(text, indent)
    else if (this.broken) this.odd(raw)
  }

  top(raw, text) {
    const m = /^(["']?)([A-Za-z]\w*)\1:(?:\s+(.*))?$/.exec(text)
    const list = m && (PNPM_LISTS.has(m[2]) || m[2] === PNPM_PATCHES)
    const publicAddress = m?.[2] === 'registry' && PUBLIC_NPM.has(hostOf((m[3] ?? '').replace(/["']/g, '')))
    this.cur = undefined
    this.section = m && (list ? !m[3] || m[3] === '{}' : publicAddress || PNPM_OTHER.has(m[2])) ? m[2] : null
    if (!this.section) this.odd(raw)
  }

  patch(text, indent) { // two spaces: a package; more: the hash and the path of its patch
    if (indent === 2 || !this.cur) this.cur = this.lists[PNPM_PATCHES][text.trim()] = []
    else this.cur.push(text)
  }

  entry(raw, text, indent) {
    const list = this.lists[this.section]
    const long = this.section === 'snapshots' && text.startsWith('  ? ') // YAML writes keys over 1024 characters like this
    if (this.cur && this.long && /^ {2}:(?: |$)/.test(text)) { // the value of such a key, with its first field
      this.long = false
      if (!/^ {2}:(?: \{\})?$/.test(text)) this.entry(raw, `    ${text.slice(4)}`, 4)
      return
    }
    if (indent === 2) {
      const key = yamlKey(long ? text.slice(4) + ':' : text.slice(2))
      if (key === null || key in list) { this.odd(raw); this.cur = null; return }
      this.cur = list[key] = table()
      this.long = long
      this.block = false
    } else if (this.cur === null) more(this.out, raw)
    else if (this.cur === undefined || indent === 1 || indent === 3) this.odd(raw)
    else if (indent > 4 ? !(this.block === 'text' || (this.block && isWhole(text.trimStart()))) : !pnpmField(this.cur, text.slice(4))) this.oddField(raw, text)
    else if (indent === 4) this.block = isTextBlock(text) ? 'text' : /^ {4}- |:$/.test(text) // the field goes on below
  }

  oddField(raw, text) {
    this.odd(raw)
    this.cur[`? ${text}`] = '' // a field that nobody knows: the entry counts as not understood too
  }
}

function pnpmDocument(text, out) {
  if (text.trimStart().startsWith('{')) { // pnpm 13: one JSON value, with commas after the last item
    const r = new ValueReader(text, ':')
    r.gap()
    const doc = r.value()
    r.gap()
    if (r.i < text.length) r.fail()
    for (const k of Object.keys(doc)) if (!(PNPM_LISTS.has(k) || k === PNPM_PATCHES ? isTable(doc[k]) : PNPM_OTHER.has(k))) odd(out, `${k}: ${JSON.stringify(doc[k])}`)
    return doc
  }
  const reader = new PnpmLines(out)
  for (const raw of text.split(LINE_BREAK)) reader.line(raw)
  return reader.lists
}

export function parsePnpm(text) {
  const out = result()
  for (const part of text.split(/(?:^|[\r\n])---[ \t]*(?=[\r\n]|$)/)) {
    const doc = pnpmDocument(part, out)
    const all = { ...doc.packages } // the packages, and what is installed but not in that list
    const oddFields = table()
    for (const [key, fields] of Object.entries(isTable(doc.snapshots) ? doc.snapshots : {})) {
      const id = key.split('(')[0]
      if (!Object.hasOwn(all, id)) all[key] = { resolution: {} }
      if (oddSnapshot(fields)) oddFields[Object.hasOwn(all, id) ? id : key] = JSON.stringify([oddFields[id], fields])
    }
    for (const [key, fields] of Object.entries(all)) {
      const entry = pnpmEntry(key, fields)
      if (key in oddFields) Object.assign(entry, { sig: entry.sig + oddFields[key], skip: ODD_ENTRY })
      out.entries.push(entry)
    }
    const patches = { ...doc[PNPM_PATCHES], ...(isTable(doc.settings) ? doc.settings[PNPM_PATCHES] : {}) } // pnpm 13 has them in `settings`
    for (const [key, how] of Object.entries(patches)) {
      const [name, version] = pnpmKey(key.replace(/^["']|["']?:(?: .*)?$/g, ''))
      out.entries.push({ eco: 'npm', name, version, sig: JSON.stringify([key, how]), skip: 'changed by a patch file of the repository' })
    }
  }
  return out
}

// ---------------------------------------------------------------------------------------------- yarn.lock

const YARN_NEEDED = new Set(['version', 'resolved', 'resolution'])
const YARN_BLOCKS = ['dependencies', 'optionalDependencies']
/** The known fields of an entry, for yarn 1 and for Berry. `true`: the field has lines below it instead of a value. */
const yarnFields = (values, blocks) => new Map([...values.map((k) => [k, false]), ...blocks.map((k) => [k, true])])
const YARN_1 = yarnFields(['version', 'resolved', 'integrity', 'name', 'uid'], YARN_BLOCKS)
const YARN_BERRY = yarnFields(['version', 'resolution', 'checksum', 'conditions', 'languageName', 'linkType'], [...YARN_BLOCKS, 'peerDependencies', 'dependenciesMeta', 'peerDependenciesMeta', 'bin'])

/** The patterns of a header line such as `a@^1, "b@npm:c@^2":`, or null. */
function yarnPatterns(text, berry) {
  if (!text.endsWith(':')) return null
  const body = text.slice(0, -1)
  if (berry) return /^"[^"\\]+"$/.test(body) ? body.slice(1, -1).split(/, ?/) : /^[^\s"#]+$/.test(body) ? [body] : null
  const found = []
  const item = /(?:"([^"\\]+)"|([^\s",#]+))(?:, |$)/y
  while (item.lastIndex < body.length) {
    const m = item.exec(body)
    if (!m) return null
    found.push(m[1] ?? m[2])
  }
  return found
}

/** What a pattern of yarn 1 installs: { name, range, local }. `b@npm:c@^2` installs c; `b@owner/repo` and an address are local, that is not from the registry. */
function yarnName(pattern) {
  const at = ADDRESS.test(pattern) ? -1 : pattern.indexOf('@', 1)
  const range = pattern.slice(at + 1)
  const alias = /^(?:npm|yarn):(@?[^@]+)(?:@(.*))?$/i.exec(range)
  if (alias && !/^[\^~<>=\s]*v?\d+(?:\.|\s|$)/.test(alias[1])) return { name: alias[1], range: alias[2] ?? '' }
  if (at < 0) return /^@[^/]+\/[^/:]+$|^[^/:]+$/.test(pattern) ? { name: pattern, range: '' } : { name: '', range: pattern, local: true }
  return { name: pattern.slice(0, at), range, local: !alias && /[:/]/.test(range) }
}

function yarnBerry(e, base) {
  const m = /^(@?[^@]+)@npm:([^:]+)(?:::__archiveUrl=(.+))?$/.exec(e.resolution)
  if (m) {
    let address
    try { address = m[3] && decodeURIComponent(m[3]) } catch { address = 'not an address' }
    return [{ ...base, name: m[1], version: m[2], ...npmSource(m[1], m[2], address) }]
  }
  const at = e.resolution.indexOf('@', 1)
  return [{ ...base, name: at < 0 ? e.resolution : e.resolution.slice(0, at), version: at < 0 ? '' : shown(e.resolution.slice(at + 1)), skip: 'git, path, patch or workspace source' }]
}

const NO_ADDRESS = 'no address in the entry, yarn picks the package at install'

/** yarn 1 installs what is at `resolved`. Without it yarn asks the registry again for the pattern, and `version` means nothing. */
function yarnClassic(e, base) {
  const names = e.patterns.map(yarnName)
  if (!e.resolved) return names.map((n) => ({ ...base, name: n.name || shown(n.range), version: n.name && shown(n.range), sig: JSON.stringify([base.sig, e.patterns]), skip: n.local ? LOCAL : NO_ADDRESS }))
  const found = new Map(names.map((n) => (n.local ? { ...n, name: e.name ?? n.name } : n)).map((n) => [JSON.stringify([n.name, n.local === true]), n]))
  if (e.name && ![...found.values()].some((n) => n.name === e.name)) found.set('', { name: e.name })
  const entries = [...found.values()].map(({ name, local }) => {
    const source = npmSource(name, base.version, e.resolved)
    if (!source.wrong && !source.skip && (local || e.uid !== undefined)) source.skip = local ? LOCAL : ODD_ENTRY
    return { ...base, name: name || base.name, ...source }
  })
  // `resolutions` puts an alias beside the pattern that it replaces: `a@^1, "a@npm:b@1"` installs b. b is checked, a gets a row.
  const real = entries.find((x) => !x.wrong && !x.skip)
  if (!real || (e.name && e.name !== real.name)) return entries
  return entries.map(({ wrong, ...x }) => (wrong ? { ...x, skip: `yarn installs ${shown(real.name)} in its place (an alias, for example from resolutions)` } : x))
}

function yarnEntries(e, berry) {
  const base = { eco: 'npm', name: yarnName(e.patterns[0]).name || shown(e.patterns[0]), version: e.version ?? '', sig: JSON.stringify([e.resolved, e.resolution, e.integrity, e.checksum]) }
  if (e.odd || (berry ? !e.resolution : !e.version)) return [{ ...base, sig: base.sig + e.raw, skip: ODD_ENTRY }]
  return berry ? yarnBerry(e, base) : yarnClassic(e, base)
}

/** Reads one field into the entry. Returns whether lines may follow below it. */
function yarnField(e, text, berry) {
  const m = /^([A-Za-z]\w*)(:?)(?: (.*))?$/.exec(text)
  const value = m?.[3] ?? ''
  const plain = /^"[^"\\]*"$/.test(value) ? value.slice(1, -1) : /^[^\s"]*$/.test(value) ? value : null
  const block = (berry ? YARN_BERRY : YARN_1).get(m?.[1])
  if (block === undefined || block !== (value === '') || (berry && !m[2]) || m[1] in e || (plain === null && (!berry || YARN_NEEDED.has(m[1])))) e.odd = true
  else e[m[1]] = plain ?? value
  return block === true
}

/** Reads yarn.lock line by line. `cur` is the entry of the line; undefined: none yet; null: below a part that was not understood. */
class YarnLines {
  constructor(out, berry) { Object.assign(this, { out, berry, found: [], cur: undefined, block: false, over: false }) }

  line(raw) {
    const line = raw.trimEnd()
    const indent = indentOf(line)
    if (badLine(raw)) { odd(this.out, raw); this.cur = null; return }
    if (!line || line.trimStart().startsWith('#')) { this.over = !this.berry; return } // yarn 1 ends an entry here: a field below does not count
    if (!indent) this.header(raw, line)
    else if (this.cur === null) more(this.out, raw)
    else if (this.cur === undefined) odd(this.out, raw)
    else if (this.cur.meta) { if (!/^ {2}\w+: [\w.]+$/.test(line)) odd(this.out, raw) } else this.field(raw, line, indent)
  }

  header(raw, line) {
    if (this.berry && line === ':' && this.cur) return // the second line of a key over 1024 characters
    if (this.berry && line === '__metadata:') { this.cur = { meta: true }; return }
    const patterns = yarnPatterns(this.berry && line.startsWith('? ') ? line.slice(2) + ':' : line, this.berry)
    this.block = this.over = false
    this.cur = patterns && Object.assign(table(), { patterns, odd: false, raw: '' })
    if (this.cur) this.found.push(this.cur)
    else odd(this.out, raw)
  }

  field(raw, line, indent) {
    if (this.over) this.cur.odd = true
    if (indent === 2) this.block = yarnField(this.cur, line.slice(2), this.berry)
    else if (indent < 4) { this.cur.odd = true; odd(this.out, raw) } else if (!this.block) this.cur.odd = true
    if (this.cur.odd) this.cur.raw += line
  }
}

export function parseYarn(text) {
  const reader = new YarnLines(result(), /^__metadata:[ \t]*$/m.test(text))
  for (const raw of text.split(LINE_BREAK)) reader.line(raw)
  for (const e of reader.found) reader.out.entries.push(...yarnEntries(e, reader.berry))
  return reader.out
}
