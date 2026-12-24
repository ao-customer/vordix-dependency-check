/**
 * Parsers for Python and Go lockfiles (uv.lock, poetry.lock, pylock.toml, go.mod), and the small helpers that all parsers
 * share: safe texts, the list of unread parts, a reader for TOML, JSON and YAML values. The rules for all parsers are at
 * the top of lockfiles.mjs.
 */
import { withoutSecrets } from './report.mjs'

export const MAX_LINE = 100_000
export const PUBLIC_PYPI = new Set(['pypi.org', 'files.pythonhosted.org'])
export const LOCAL = 'git, path or URL source'
export const ODD_ENTRY = 'entry not understood'
export const LINE_BREAK = /\r\n|\r|\n/
const CONTROL = /[\0-\x08\v\f\x0e-\x1f\x85\u2028\u2029]/ // some readers see a line break here, others do not

/** An error whose text is safe and useful in the report. */
export class NotReadable extends Error {}

export const isTable = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)
export const table = () => Object.create(null) // a key such as __proto__ is then a key like any other
/** The parts of an address, or null. JavaScript repairs a backslash, a space or a line end in an address, other tools do not: such an address is none. */
export const urlOf = (text) => { try { return /^[\x21-\x5b\x5d-\x7e]+$/.test(text) ? new URL(text) : null } catch { return null } }

/**
 * The host of a URL.
 * @param {string} url the URL
 * @returns {string} host and port, or '' when it is no URL
 */
export const hostOf = (url) => urlOf(url)?.host ?? ''

/** A short text of a line for the report. Of an address only scheme and host stay, because it can hold a password. */
export function shown(line) {
  const text = withoutSecrets(line).trim()
  return text.length > 300 ? `${text.slice(0, 300)} ... (${line.length} characters)` : text
}

export const result = () => ({ entries: [], unread: [] })
export const odd = (out, line) => { out.unread.push({ name: shown(line), raw: line }) }
export const more = (out, line) => { out.unread.at(-1).raw += '\n' + line } // belongs to the unread part before it
export const indentOf = (line) => { let n = 0; while (line[n] === ' ') n++; return n }
export const badLine = (line) => line.length > MAX_LINE || CONTROL.test(line)

// ---------------------------------------------------------------------------------------------- values of TOML, JSON and YAML

const isBlank = (c) => c === ' ' || c === '\t' || c === '\n' || c === '\r'

/** Reads one value, inline table or list. `assign` is '=' for TOML, ':' for JSON and for the inline form of YAML. */
export class ValueReader {
  constructor(text, assign) { Object.assign(this, { text, assign, i: 0 }) }

  fail() { throw new NotReadable('the text does not follow the format') }

  take(pattern) { // a sticky pattern
    pattern.lastIndex = this.i
    const m = pattern.exec(this.text)
    if (m) this.i = pattern.lastIndex
    return m
  }

  gap() { // spaces, line ends, comments
    for (;;) {
      while (isBlank(this.text[this.i])) this.i++
      if (!this.comment()) return
    }
  }

  comment() {
    if (this.text[this.i] !== '#') return false
    const [line] = this.take(/[^\n]*/y)
    if (badLine(line) || line.trimEnd().includes('\r')) this.fail() // an entry could hide behind it
    return true
  }

  quoted() {
    let m = this.take(/"""((?:[^"\\]|\\[^]|"(?!""))*)"""/y) ?? this.take(/'''((?:[^']|'(?!''))*)'''/y)
    if (m) return m[1] // escapes stay as they are: no package name has a backslash
    m = this.take(/"[^"\\\n]*(?:\\.[^"\\\n]*)*"/y)
    if (m) try { return JSON.parse(m[0].replaceAll('\t', '\\t')) } catch { this.fail() }
    m = this.take(this.assign === '=' ? /'([^'\n]*)'/y : /'([^'\n]*(?:''[^'\n]*)*)'/y)
    return m ? m[1].replaceAll("''", "'") : this.fail()
  }

  key() {
    if (/["']/.test(this.text[this.i] ?? '')) return this.quoted()
    return (this.take(this.assign === '=' ? /[\w-]+/y : /[\w./@+-]+/y) ?? this.fail())[0]
  }

  put(target, key, value) {
    if (key in target) this.fail() // a key twice: readers differ on which one counts
    target[key] = value
  }

  value() {
    const c = this.text[this.i]
    if (c === '"' || c === "'") return this.quoted()
    if (c === '[' || c === '{') return this.list(c === '[' ? ']' : '}')
    const bare = (this.take(/[^,[\]{}\n]+/y) ?? this.fail())[0]
    const plain = bare.split(/[ \t]#/)[0].trim() || this.fail()
    this.i -= bare.length - bare.split(/[ \t]#/)[0].length
    return this.assign === '=' ? { bare: plain } : plain // TOML has no bare texts: a number or a date is no name
  }

  list(end) {
    const out = end === ']' ? [] : table()
    this.i++
    for (;;) {
      this.gap()
      if (this.text[this.i] === end) { this.i++; return out }
      if (end === ']') out.push(this.value())
      else {
        const key = this.path()
        this.gap()
        if (this.text[this.i++] !== this.assign) this.fail()
        this.gap()
        this.put(key.length > 1 ? this.inner(out, key.slice(0, -1)) : out, key.at(-1), this.value())
      }
      this.gap()
      if (this.text[this.i] === ',') this.i++
      else if (this.text[this.i] !== end) this.fail()
    }
  }

  path() { // TOML: a.b."c"
    const keys = [this.key()]
    while (this.assign === '=' && this.take(/[ \t]*\.[ \t]*/y)) keys.push(this.key())
    return keys
  }

  inner(target, keys) {
    let t = target
    for (const k of keys) {
      if (!(k in t)) t[k] = table()
      t = Array.isArray(t[k]) ? t[k].at(-1) : t[k]
      if (!isTable(t)) this.fail()
    }
    return t
  }
}

function readToml(text) {
  const r = new ValueReader(text, '=')
  const root = table()
  let now = root
  for (;;) {
    r.gap()
    if (r.i >= text.length) return root
    const head = r.take(/\[\[?[ \t]*/y)
    if (head) {
      const keys = r.path()
      const last = keys.pop()
      const parent = r.inner(root, keys)
      const many = head[0].startsWith('[[')
      if (!r.take(many ? /[ \t]*\]\]/y : /[ \t]*\]/y)) r.fail()
      if (many) {
        if (!(last in parent)) parent[last] = []
        if (!Array.isArray(parent[last])) r.fail()
        parent[last].push(now = table())
      } else now = r.inner(parent, [last])
    } else {
      const keys = r.path()
      if (!r.take(/[ \t]*=[ \t]*/y)) r.fail()
      r.put(r.inner(now, keys.slice(0, -1)), keys.at(-1), r.value())
    }
    r.take(/[ \t]*/y)
    if (!r.comment() && !r.take(/\r?\n|$/y)) r.fail()
  }
}

// ---------------------------------------------------------------------------------------------- uv.lock, poetry.lock, pylock.toml

const pyName = (name) => name.toLowerCase().replace(/[-_.]+/g, '-')
const PY_WORD = { alpha: 'a', beta: 'b', c: 'rc', pre: 'rc', preview: 'rc' }
const PY_VERSION = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?(?:[-_](\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/

/** Whether a text is one exact version by the rules of Python (PEP 440). */
export const isPyVersion = (text) => text.length <= 200 && PY_VERSION.test(text.toLowerCase())

/** A version in one spelling, by the rules of Python (PEP 440): 1.0-BETA.01 and 1.0b1 are the same, 2.32.3 and 2-32.3 are not. */
function pyVersion(version) {
  const m = PY_VERSION.exec(version.toLowerCase())
  if (!m) return version.toLowerCase().replaceAll('_', '-')
  const [, epoch, release, pre, preN, postOnly, post, postN, dev, devN, local] = m
  const n = (digits) => String(BigInt(digits || 0))
  const numbers = release.split('.').map(n)
  while (numbers.length > 1 && numbers.at(-1) === '0') numbers.pop()
  return JSON.stringify([n(epoch), numbers, pre ? (PY_WORD[pre] ?? pre) + n(preN) : '', postOnly || post ? `post${n(postOnly ?? postN)}` : '', dev ? `dev${n(devN)}` : '',
    (local ?? '').split(/[-_.]/).map((p) => (/^\d+$/.test(p) ? n(p) : p))])
}

/** Whether a file name such as `foo_bar-1.0-py3-none-any.whl` belongs to this name and version. */
function pyFileFits(file, name, version) {
  if (file.length > 500 || name.length > 200 || version.length > 100) return false
  const start = new RegExp(`^${pyName(name).split('-').map((p) => p.replace(/\W/g, '\\$&')).join('[-_.]+')}-`, 'i').exec(file)
  if (!start) return false
  const rest = file.slice(start[0].length)
  const found = rest.endsWith('.whl') ? rest.split('-')[0] : rest.replace(/\.(?:zip|tgz|tar\.\w+)$/, '')
  return pyVersion(found) === pyVersion(version)
}

/** Where the files of a Python entry come from: all must be on the public host and carry the name and version. */
function pyFiles(e, name, version) {
  const listed = Array.isArray(e.files) ? e.files.filter((f) => isTable(f) && 'url' in f) : [] // poetry writes only names here
  const files = [e.sdist, e.archive, ...(Array.isArray(e.wheels) ? e.wheels : [e.wheels]), ...listed].filter((f) => f !== undefined)
  let skip
  for (const f of files) {
    const url = isTable(f) && typeof f.url === 'string' ? urlOf(f.url) : null
    if (!url || 'path' in f) { skip ??= 'a file without a readable address'; continue }
    if (!PUBLIC_PYPI.has(url.host)) { skip ??= `files on another host (${url.host || 'unreadable'})`; continue }
    let file = ''
    try { file = decodeURIComponent(url.pathname.split('/').pop()) } catch { /* stays '': fits no package */ }
    if (!pyFileFits(file, name, version)) return { wrong: url.host + url.pathname }
  }
  return skip ? { skip } : {}
}

function pySource(e) {
  const s = e.source
  if (s === undefined) return ['vcs', 'directory', 'git', 'url', 'path'].some((k) => k in e) ? { skip: LOCAL } : indexSource(e.index)
  if (!isTable(s)) return { skip: ODD_ENTRY }
  if (typeof s.registry === 'string') return Object.keys(s).length === 1 ? indexSource(s.registry) : { skip: ODD_ENTRY }
  if (s.type === 'legacy') return indexSource(s.url ?? '') // poetry
  const local = s.virtual ?? s.editable ?? s.directory
  return typeof local === 'string' ? { skip: 'workspace or local package', path: local } : { skip: LOCAL }
}

function indexSource(index) {
  if (index === undefined) return { open: true }
  const host = typeof index === 'string' ? hostOf(index) : ''
  return PUBLIC_PYPI.has(host) ? {} : { skip: `another index (${host || 'unreadable'})` }
}

export function parseToml(text) {
  const out = result()
  const doc = readToml(text)
  const lists = [doc.package, doc.packages].filter(Array.isArray) // `packages` is pylock.toml; both: readers differ, so take both
  if (!lists.length) throw new NotReadable('no package list found in the file')
  for (const k of Object.keys(doc)) if (k !== 'package' && k !== 'packages' && Array.isArray(doc[k]) && doc[k].some(isTable)) odd(out, `${k}: ${JSON.stringify(doc[k])}`)
  for (const e of lists.flat()) {
    if (!isTable(e) || typeof e.name !== 'string') { odd(out, JSON.stringify(e)); continue }
    const { path, ...source } = pySource(e)
    const version = path ?? (typeof e.version === 'string' ? e.version : '')
    const hashes = isTable(doc.metadata?.files) ? doc.metadata.files[e.name] : undefined // poetry before 1.4
    const sig = path === undefined ? JSON.stringify([e.source, e.index, e.sdist, e.wheels, e.archive, e.files, hashes]) : ''
    out.entries.push({ eco: 'pypi', name: e.name, version, sig, ...source, ...(source.skip ? {} : pyFiles(e, e.name, version)) })
  }
  return out
}

// ---------------------------------------------------------------------------------------------- go.mod

const GO_OTHER = new Set(['module', 'go', 'toolchain', 'godebug', 'exclude', 'retract', 'tool', 'ignore'])

function goTokens(line) {
  const tokens = []
  const next = /[ \t]*(?:\/\/.*|"([^"\\]*)"|`([^`]*)`|(=>|[()[\],])|((?:(?!\/\/|=>)[^\s"`()[\],])+))/y
  while (line.slice(next.lastIndex, next.lastIndex + 1)) {
    const m = next.exec(line)
    if (!m) return null
    const word = m[1] ?? m[2] ?? m[3] ?? m[4]
    if (word === undefined) break // a comment
    tokens.push(word)
  }
  return tokens
}

function goReplace(words, replaces) {
  const at = words.indexOf('=>')
  const to = words.slice(at + 1)
  if (at < 1 || at > 2 || to.length < 1 || to.length > 2) return false
  replaces.set(words.slice(0, at).join('@'), { to, used: false })
  return true
}

function goEntry(path, version, replace) {
  if (!replace) return { eco: 'go', name: path, version, sig: '' }
  replace.used = true
  const [name, to] = replace.to
  return to === undefined ? { eco: 'go', name: path, version, sig: name, skip: 'local path (replace)' } : { eco: 'go', name, version: to, sig: '' }
}

export function parseGoMod(text) {
  const out = result()
  const reqs = []
  const replaces = new Map()
  const statement = (kw, words) => (kw === 'require' ? words.length === 2 && reqs.push(words) : kw === 'replace' ? goReplace(words, replaces) : GO_OTHER.has(kw))
  let block = ''
  for (const raw of text.split(LINE_BREAK)) {
    const words = badLine(raw) ? null : goTokens(raw.trimEnd())
    if (words?.length === 0) continue
    if (!words) odd(out, raw)
    else if (block) { if (words[0] === ')' && words.length === 1) block = ''; else if (!statement(block, words)) odd(out, raw) }
    else if (words[1] === '(' && words.length === 2) block = words[0]
    else if (!statement(words[0], words.slice(1))) odd(out, raw)
  }
  for (const [path, version] of reqs) out.entries.push(goEntry(path, version, replaces.get(`${path}@${version}`) ?? replaces.get(path)))
  for (const [from, r] of replaces) if (!r.used) out.entries.push(goEntry(from, '', r)) // for a module that go.mod does not list
  return out
}
