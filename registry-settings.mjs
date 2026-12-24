/**
 * Reads from .npmrc, .yarnrc, .yarnrc.yml and pnpm-workspace.yaml which npm packages come from a private registry, for the
 * action "Vordix dependency check". Text in, scopes out. Tokens are never kept.
 *
 * The rule: each file is read as its own tool reads it, and a line that could name a registry and is not understood means
 * that every npm package may be private. Then no name is sent. A private name that leaves cannot be taken back.
 */
import { LINE_BREAK, NotReadable, ValueReader, badLine, hostOf, indentOf, isTable, table } from './lockfiles-python-go.mjs'
import { PUBLIC_NPM } from './lockfiles-npm.mjs'

const REGISTRY_KEY = /^(?:(@[^\s:]+):)?registry$/i
const AUTH_KEY = /^\/\/[\w./:@%~+${}-]+:(?:_auth\w*|username|_password|email|always-auth|token-?helper|certfile|keyfile|cafile|ca|cert|key)$/i
const HARMLESS_KEY = /^(?:replace-registry-host|registry-supports-time-field|npmPublishRegistry|npmRegistries)$/
const SOUNDS_LIKE = /regist|npmrc|userconfig|globalconfig/i // a setting that names a registry, or a file that can do it

/** What one file says. `line` is the first line that was not understood. */
class Settings {
  constructor() { Object.assign(this, { scopes: new Set(), all: false, line: 0 }) }

  address(scope, value) {
    if (typeof value === 'string' && PUBLIC_NPM.has(hostOf(value))) return
    if (scope) this.scopes.add(scope.toLowerCase())
    else this.all = true
  }

  odd(line) { this.all = true; this.line ||= line }

  /** A setting `key value` of .npmrc or .yarnrc. */
  setting(key, value, line) {
    const m = REGISTRY_KEY.exec(key)
    if (m) this.address(m[1], value)
    else if (!AUTH_KEY.test(key) && !HARMLESS_KEY.test(key) && (!/^[\w./:@-]+$/.test(key) || SOUNDS_LIKE.test(key))) this.odd(line)
  }
}

/** A key or value as npm reads it: in quotes, or up to a comment. With a backslash it stays as it is and fits nothing. */
function iniText(raw) {
  const text = raw.trim()
  const quote = /^["']/.exec(text)?.[0]
  if (!quote || !text.endsWith(quote)) return text.includes('\\') ? text : text.split(/[;#]/, 1)[0].trim()
  const inner = quote === "'" ? text.slice(1, -1) : text
  try { return String(JSON.parse(inner)) } catch { return inner }
}

function readNpmrc(text, found) {
  text.split(LINE_BREAK).forEach((raw, i) => {
    if (/^\s*(?:[;#]|$)/.test(raw)) return
    const at = raw.indexOf('=')
    found.setting(iniText(at < 0 ? raw : raw.slice(0, at)).replace(/\[\]$/, ''), at < 0 ? '' : iniText(raw.slice(at + 1)), i + 1)
  })
}

/** The settings file of yarn 1: `key "value"`, one on a line. */
function readYarnrc(text, found) {
  text.split(LINE_BREAK).forEach((raw, i) => {
    if (/^\s*(?:#|$)/.test(raw)) return
    const m = /^(?:"([^"\\]*)"|([^\s"',#=:]+)):?[ \t]+(?:"([^"\\]*)"|((?:https?:)?[^\s"',#:]+))(?:[ \t]+#.*|[ \t]*)$/.exec(raw)
    if (m && !badLine(raw)) found.setting(m[1] ?? m[2], m[3] ?? m[4], i + 1)
    else found.odd(i + 1)
  })
}

const YAML_KEY = /^(?:"([^"\\]*)"|'([^']*)'|([^\s"'#&*!|>%`{}[\],?-][^\s#"']*)):(?:[ \t]+(.*))?$/

/** The value of a YAML line without its comment: a text, a list or a table. Throws on anchors, tags and texts over several lines. */
function yamlValue(rest = '') {
  if (/^(?:#|$)/.test(rest)) return ''
  if (/^[&*!|>%@`]/.test(rest)) throw new NotReadable('')
  const r = new ValueReader(rest, ':')
  const value = /^["'[{]/.test(rest) ? r.value() : rest.split(/[ \t]#/, 1)[0].trim()
  if (/^["'[{]/.test(rest)) { r.gap(); if (r.i < rest.length) r.fail() }
  return value
}

/** The block below one key of a YAML file as nested tables. The items of a list are under the key '- '. Throws on all other forms. */
function yamlTree(lines) {
  const open = [{ at: undefined, node: table() }]
  for (const { text } of lines) {
    const indent = indentOf(text)
    const line = text.slice(indent).trimEnd()
    const item = /^-[ \t]+(.*)$/.exec(line)
    while (open.length > 1 && (open.at(-1).at === undefined ? indent < open.at(-2).at + (item ? 0 : 1) : indent < open.at(-1).at)) open.pop()
    const here = open.at(-1)
    here.at ??= indent
    const m = item ? null : YAML_KEY.exec(line)
    if (here.at !== indent || !(item || m)) throw new NotReadable('')
    if (item) { (here.node['- '] ??= []).push(yamlValue(item[1])); continue }
    const key = m[1] ?? m[2] ?? m[3]
    const value = yamlValue(m[4])
    if (key in here.node) throw new NotReadable('')
    here.node[key] = value === '' ? table() : value
    if (value === '') open.push({ at: undefined, node: here.node[key] })
  }
  return open[0].node
}

function npmScopes(tree, found) { // .yarnrc.yml
  for (const [scope, settings] of Object.entries(tree)) {
    if (!isTable(settings)) throw new NotReadable('')
    if (settings.npmRegistryServer !== undefined) found.address(`@${scope.replace(/^@/, '')}`, settings.npmRegistryServer)
  }
}

function registries(tree, found) { // pnpm-workspace.yaml: `scope: address`, or `scopes: [...]` below an address
  for (const [key, value] of Object.entries(tree)) {
    if (key === 'default' || key.startsWith('@')) { found.address(key === 'default' ? '' : key, value); continue }
    if (!/^\w+:\/\//.test(key) || !isTable(value)) throw new NotReadable('')
    const scopes = isTable(value.scopes) ? value.scopes['- '] : value.scopes
    if (PUBLIC_NPM.has(hostOf(key))) continue
    if (!Array.isArray(scopes) || Object.keys(value).some((k) => k !== 'scopes' && k !== 'serverType')) throw new NotReadable('')
    for (const s of scopes) found.address(typeof s === 'string' && s.startsWith('@') ? s : '', key)
  }
}

const YAML_BLOCKS = { npmScopes, registries }
const YAML_VALUES = new Set(['npmRegistryServer', 'registry'])

/** One top-level key of a YAML file with all lines below it. */
function readBlock({ key, rest, line, below }, found) {
  const inner = below.filter(({ text }) => !/^\s*(?:#|$)/.test(text))
  try {
    if (key in YAML_BLOCKS) {
      if (yamlValue(rest) !== '' || inner.some(({ text }) => text.includes('\t'))) throw new NotReadable('')
      YAML_BLOCKS[key](yamlTree(inner), found)
    } else if (YAML_VALUES.has(key)) {
      if (inner.length) throw new NotReadable('')
      found.address('', yamlValue(rest))
    } else if (SOUNDS_LIKE.test(key) && !HARMLESS_KEY.test(key)) found.odd(line)
  } catch { found.odd(line) }
}

function readYaml(text, found) {
  const blocks = []
  text.split(LINE_BREAK).forEach((raw, i) => {
    const block = blocks.at(-1)
    if (/^\s*(?:#|$)/.test(raw) || (raw.trimEnd() === '---' && !block)) return
    const m = /^(?:"([\w-]+)"|'([\w-]+)'|([A-Za-z_][\w-]*)):(?:[ \t]+(.*))?$/.exec(raw)
    if (badLine(raw) || (!m && !(block && /^(?: |-(?: |$))/.test(raw)))) found.odd(i + 1)
    else if (m) blocks.push({ key: m[1] ?? m[2] ?? m[3], rest: m[4], line: i + 1, below: [] })
    else block.below.push({ text: raw })
  })
  for (const b of blocks) readBlock(b, found)
}

const READERS = { '.npmrc': readNpmrc, '.yarnrc': readYarnrc, '.yarnrc.yml': readYaml, 'pnpm-workspace.yaml': readYaml }

/** The names of the settings files. */
export const SETTINGS_FILES = Object.keys(READERS)

/**
 * Reads which scopes go to another registry.
 * @param {string} name the name of the file, one of SETTINGS_FILES
 * @param {string} text the text of the file
 * @returns {{scopes: Set<string>, all: boolean, line: number}} the private scopes (lower case, with @), whether every package may be private, and the number of the first line that was not understood (0: none)
 */
export function parseSettings(name, text) {
  const found = new Settings()
  READERS[name](text, found)
  return found
}
