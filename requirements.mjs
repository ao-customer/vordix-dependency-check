/**
 * The parser for requirements and constraints files of the action "Vordix dependency check". It splits and joins
 * lines, cuts comments and reads options as pip does (pip/_internal/req/req_file.py). A line gives no row only when each
 * word of it is an option that installs nothing and names no other index. The rules for all parsers are in lockfiles.mjs.
 */
import { posix } from 'node:path'
import { MAX_LINE, NotReadable, PUBLIC_PYPI, hostOf, isPyVersion, result, shown } from './lockfiles-python-go.mjs'

const SPACE = '[\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]' // \s of Python; that of JavaScript differs
const COMMENT = new RegExp(`(?:^|${SPACE})#[^]*$`)
const ONLY_COMMENT = new RegExp(`^${SPACE}*#`)
const ONE_SPACE = new RegExp(SPACE)
const LINE_END = /\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/ // splitlines() of Python
const FOLLOWED = 'an option or a line that is not followed'

/** What the options of pip mean here. `choice` and `flag` install nothing and name no index. */
const OPTIONS = new Map(Object.entries({
  index: ['-i', '--index-url', '--pypi-url', '--extra-index-url', '-f', '--find-links'], noIndex: ['--no-index'],
  file: ['-r', '--requirement', '-c', '--constraint'], other: ['-e', '--editable', '--trusted-host', '--use-feature'],
  choice: ['--no-binary', '--only-binary', '--all-releases', '--only-final'],
  flag: ['--require-hashes', '--no-require-hashes', '--prefer-binary', '--pre'],
}).flatMap(([kind, names]) => names.map((name) => [name, kind])))

const noBackslash = (line) => {
  let [start, end] = [0, line.length]
  while (line[end - 1] === '\\') end--
  while (start < end && line[start] === '\\') start++
  return line.slice(start, end)
}

/** strip() of Python. */
const strip = (line) => {
  let [start, end] = [0, line.length]
  while (start < end && ONE_SPACE.test(line[end - 1])) end--
  while (start < end && ONE_SPACE.test(line[start])) start++
  return line.slice(start, end)
}

/**
 * The lines as pip reads them: a backslash joins the next line, but not from a line that is a comment. A comment that a
 * backslash carries on to the next line stays in the text, because other tools end it at the line: it then fits no rule.
 */
function pipLines(text) {
  for (const line of text.split('\n', 2)) { // pip looks for this in the bytes, so only a line feed ends a line here
    const coding = line.startsWith('#') && /coding[:=]\s*([-\w.]+)/.exec(line)
    if (coding && !/^utf[-_]?8$/i.test(coding[1])) throw new NotReadable('the file names a text encoding other than UTF-8')
  }
  const out = []
  let open = []
  let carried = false
  const close = () => { const line = open.join(''); out.push(carried ? line : line.replace(COMMENT, '')); open = []; carried = false }
  for (const line of text.split(LINE_END)) {
    const comment = ONLY_COMMENT.test(line)
    const goesOn = line.endsWith('\\') && !comment
    if (goesOn && COMMENT.test(line)) carried = true
    open.push(goesOn ? noBackslash(line) : comment ? ` ${line}` : line)
    if (!goesOn) close()
  }
  close()
  return out.map(strip).filter(Boolean)
}

/** The options of a line as { kind, value }, or null when a part of the line is not a known option. */
function pipOptions(line) {
  if (line.length > MAX_LINE || /[^\t\x20-\x7e]/.test(line)) return null
  const words = []
  const next = /[ \t]*((?:[^\s"'\\]|"[^"\\]*"|'[^'\\]*')+)(?=[ \t]|$)/y
  while (next.lastIndex < line.length) {
    const word = next.exec(line)
    if (!word) return null
    words.push(word[1].replace(/["']/g, ''))
  }
  const options = []
  for (let i = 0; i < words.length; i++) {
    const m = /^(--[a-z-]+)(?:=(.*))?$/.exec(words[i]) ?? /^(-[a-z])(.+)?$/.exec(words[i])
    const kind = OPTIONS.get(m?.[1])
    const alone = kind === 'flag' || kind === 'noIndex'
    if (!kind || (alone && m[2] !== undefined)) return null
    const value = alone ? '' : m[2] ?? words[++i]
    if (value === undefined || (kind === 'choice' && !/^[\w:.][\w:.,-]*$/.test(value))) return null
    options.push({ kind, value })
  }
  return options
}

const isPublic = (o) => o.kind === 'index' && PUBLIC_PYPI.has(hostOf(o.value))

/**
 * The option lines of a requirements file, for indexAbove.
 * @param {string} text the text of the file
 * @returns {{lines: string[], files: string[]}} the lines, and the files that they include as written there
 */
export function requirementsOptions(text) {
  const lines = pipLines(text).filter((l) => l.startsWith('-'))
  return { lines, files: lines.flatMap((l) => pipOptions(l) ?? []).filter((o) => o.kind === 'file' && !/^\w+:|\$|^\//.test(o.value)).map((o) => o.value) }
}

/**
 * Why the packages of a file may come from another place than PyPI, from the files that include it: pip uses one list of
 * indexes for all files of a run, so `-r base.txt` beside a private index makes the names in base.txt private too.
 */
function indexAbove(path, read, others) {
  const from = new Map() // file to the files that include it
  for (const [other, { files }] of others) for (const f of files) { const to = posix.join(posix.dirname(other), f); from.set(to, [...(from.get(to) ?? []), other]) }
  const above = new Set([path])
  for (const file of above) for (const other of from.get(file) ?? []) above.add(other) // a Set also visits what is added on the way
  above.delete(path)
  for (const other of above) {
    const why = otherIndex(others.get(other).lines, other, read)
    if (why) return `${why}, in ${shown(other)} that includes this file`
  }
  return ''
}

/** Why the packages may come from another place than PyPI, from these lines and from the files they include; '' when nothing says so. */
function otherIndex(lines, path, read, seen = new Set()) {
  for (const line of lines) {
    if (!line.startsWith('-')) continue
    const options = pipOptions(line)
    if (!options) return 'the file has an option line that is not understood, it may name another index'
    for (const o of options) {
      if (o.kind === 'noIndex') return 'the file names another index (no index)'
      if (o.kind === 'index' && !isPublic(o)) return `the file names another index (${hostOf(o.value) || 'another source'})`
      const why = o.kind === 'file' ? includedIndex(o.value, path, read, seen) : ''
      if (why) return why
    }
  }
  return ''
}

function includedIndex(name, path, read, seen) {
  const unknown = 'an included file could not be read, it may name another index'
  if (/^\w+:|\$|^\//.test(name)) return unknown
  const target = posix.join(posix.dirname(path), name)
  if (seen.has(target)) return ''
  if (seen.add(target).size > 20) return unknown
  try {
    const text = read(target)
    return text === null ? '' : otherIndex(pipLines(text), target, read, seen)
  } catch { return unknown }
}

const PIN = /^([A-Za-z0-9][\w.-]*) ?(?:\[[\w., -]*\])? ?={2,3} ?([\w.!+-]+) ?(?:;[\x20-\x22\x24-\x7e]*)?$/ // no # in the condition: there a comment starts
const PIN_OPTIONS = /^(?: ?--(?:hash|global-option|config-settings?)[= ](?:"[^"\\]*"|'[^'\\]*'|[^\s"'\\-][^\s"'\\]*)(?= |$))*$/

/** One requirement as an entry. pip takes everything before the first word with a dash as the requirement. */
function requirement(line, index) {
  const plain = line.length <= MAX_LINE ? line.replace(/[ \t]+/g, ' ') : ''
  const dash = plain.indexOf(' -')
  const pin = PIN.exec(dash < 0 ? plain : plain.slice(0, dash))
  if (pin && isPyVersion(pin[2]) && (dash < 0 || PIN_OPTIONS.test(plain.slice(dash)))) return { name: pin[1], version: pin[2], skip: index }
  const m = /^([A-Za-z0-9][\w.-]*)(?=[ \t[<>=!~;@(,+]|$)/.exec(line)
  if (m) return { name: m[1], version: shown(line.slice(m[1].length)), skip: 'no exact pin (a range or a URL)' }
  return { name: shown(line), version: '', skip: FOLLOWED }
}

/**
 * Parses a requirements or constraints file.
 * @param {string} text the text of the file
 * @param {string} path its path in the repository
 * @param {(path: string) => string|null} read reads a file that this one includes; null when it is not there, throws when it cannot be read
 * @param {Map<string, {lines: string[], files: string[]}>} [others] requirementsOptions of the requirements files of the commit; one that includes this file can name the index
 * @returns {{entries: object[], unread: object[]}} the entries: exact pins, and a named entry for each other line
 */
export function parseRequirements(text, path, read, others = new Map()) {
  const out = result()
  const lines = pipLines(text)
  const index = otherIndex(lines, path, read) || indexAbove(path, read, others)
  for (const line of lines) {
    if (line.startsWith('-') && pipOptions(line)?.every((o) => o.kind === 'flag' || o.kind === 'choice' || isPublic(o))) continue
    out.entries.push({ eco: 'pypi', sig: line, ...(line.startsWith('-') ? { name: shown(line), version: '', skip: FOLLOWED } : requirement(line, index)) })
  }
  return out
}
