/**
 * The choice of the lockfile parser for the action "Vordix dependency check". Text in, packages out: no file, git
 * or network. The parsers: lockfiles-npm.mjs, lockfiles-python-go.mjs, requirements.mjs.
 *
 * The rule for every parser: the author of the file is hostile, so nothing is left out in silence. Each part of a file is
 * either an entry, or a part that is known to hold no package, or it goes to `unread` and the report names it.
 *
 * An entry is { eco, name, version, sig, skip?, wrong?, open? }: `sig` is its source and hash, so that a changed address
 * counts as a changed package; `skip` says why it is not sent; `wrong` is an address that belongs to another package;
 * `open` marks an entry whose source the file does not name. Every regular expression here runs in linear time.
 */
import { posix } from 'node:path'
import { parseNpmLock, parsePnpm, parseYarn } from './lockfiles-npm.mjs'
import { NotReadable, parseGoMod, parseToml } from './lockfiles-python-go.mjs'
import { parseRequirements, requirementsOptions } from './requirements.mjs'

export { NotReadable, requirementsOptions }

const PARSERS = [
  [/^(?:package-lock|npm-shrinkwrap)\.json$/, parseNpmLock],
  [/^pnpm-lock(?:\.[^/]+)?\.yaml$/, parsePnpm],
  [/^yarn\.lock$/, parseYarn],
  [/^(?:uv|poetry)\.lock$|^pylock(?:\.[^/]+)?\.toml$/, parseToml],
  [/^go\.mod$/, parseGoMod],
  [/^[^/]*(?:requirements|constraints)[^/]*\.txt$/, parseRequirements],
]

/** The git patterns of all files that the report names: the supported ones first, then those that it cannot read. */
export const FILE_PATTERNS = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock*.yaml', 'yarn.lock', 'uv.lock', 'poetry.lock', 'pylock*.toml', 'go.mod',
  '*requirements*.txt', '*constraints*.txt', 'requirements/**/*.txt', 'constraints/**/*.txt',
  'pdm.lock', 'Pipfile.lock', 'conda-lock.yml', 'pixi.lock', 'bun.lock', 'bun.lockb', 'deno.lock', 'go.work', 'Cargo.lock', 'Gemfile.lock', 'gems.locked',
  'composer.lock', 'pubspec.lock', 'mix.lock', 'packages.lock.json', 'gradle.lockfile', 'pom.xml', 'Package.resolved', 'Podfile.lock', 'conan.lock']

function parserOf(path) {
  if (/(?:^|\/)(?:requirements|constraints)\/(?:.*\/)?[^/]+\.txt$/.test(path)) return parseRequirements
  return PARSERS.find(([name]) => name.test(posix.basename(path)))?.[1]
}

/**
 * Whether the action can read this kind of file.
 * @param {string} path the path in the repository
 * @returns {boolean} true when there is a parser for it
 */
export const isSupported = (path) => parserOf(path) !== undefined

/**
 * Whether a path is a requirements or constraints file.
 * @param {string} path the path in the repository
 * @returns {boolean} true when parseRequirements reads it
 */
export const isRequirements = (path) => parserOf(path) === parseRequirements

const LOCKFILE_NAME = new RegExp(`(?:^|/)(?:${FILE_PATTERNS.map((p) => p.replaceAll('.', '\\.').replaceAll('**/', '\0').replaceAll('*', '[^/]*').replaceAll('\0', '(?:.*/)?')).join('|')})$`)

/**
 * Whether a path has a name that FILE_PATTERNS finds.
 * @param {string} path the path in the repository
 * @returns {boolean} true for a lockfile, also for one without a parser
 */
export const isLockfileName = (path) => LOCKFILE_NAME.test(path)

/** npm entries without an address whose scope has a private address elsewhere in the same file are private too. */
function markPrivateScopes(entries) {
  const scopeOf = (e) => (e.name.startsWith('@') ? e.name.split('/')[0].toLowerCase() : '')
  const scopes = new Set(entries.filter((e) => e.scoped).map(scopeOf))
  scopes.delete('')
  for (const e of entries) if (e.open && !e.skip && scopes.has(scopeOf(e))) e.skip = 'this file has the scope on another registry'
}

/**
 * Parses one lockfile.
 * @param {string} path the path in the repository; it picks the parser
 * @param {string} text the file's text
 * @param {(path: string) => string|null} [read] reads another file of the same commit (the files that `-r` includes); null when it is not there
 * @param {Map<string, object>} [others] requirementsOptions of the requirements files of the same commit
 * @returns {{entries: object[], unread: {name: string, raw: string}[]}} the entries, and the parts that were not understood
 */
export function parseLockfile(path, text, read = () => null, others = new Map()) {
  const parser = parserOf(path)
  if (!parser) throw new NotReadable('format not supported')
  const out = parser(text.replace(/^\ufeff/, ''), path, read, others)
  markPrivateScopes(out.entries.filter((e) => e.eco === 'npm'))
  return out
}
