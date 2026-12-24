/**
 * What the action "Vordix dependency check" reads from git: the lockfiles that a pull request changes, also those
 * that a symbolic link leads to, and single files of a commit. Nothing is read from the working tree and nothing is run.
 *
 * Paths come from the pull request. In the list of files (`tree`) they are kept byte by byte (as latin1 text), so that two
 * names that are not UTF-8 stay two names. `toText` and `toBytes` change between that form and normal text.
 */
import { execFileSync } from 'node:child_process'
import { posix } from 'node:path'
import { FILE_PATTERNS, NotReadable, isLockfileName, isRequirements } from './lockfiles.mjs'

const MAX_FILE_BYTES = 10_000_000
const MAX_OUTPUT = 500_000_000
const MAX_LINK = 4096 // the longest path of Linux
const MAX_REQUIREMENTS = 500 // requirements files read to find those that include a changed one
const FOLDER = '040000'
const LINK = '120000'
const SUBMODULE = '160000'

const toText = (path) => Buffer.from(path, 'latin1').toString('utf8')
const toBytes = (path) => Buffer.from(path, 'utf8').toString('latin1')

/** The files of a repository, read with git. */
export class Repository {
  /** @param {string} cwd the folder of the checkout */
  constructor(cwd) { Object.assign(this, { cwd, trees: new Map(), links: new Map() }) }

  /** Runs git without a shell. Returns its output as bytes. */
  git(args, input = '') {
    return execFileSync('git', args, { cwd: this.cwd, input, maxBuffer: MAX_OUTPUT, stdio: ['pipe', 'pipe', 'ignore'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' } })
  }

  hasCommit(sha) { try { this.git(['cat-file', '-e', `${sha}^{commit}`]); return true } catch { return false } }

  /**
   * Whether a commit has a folder.
   * @param {string} commit the commit
   * @param {string} dir the path as normal text; `.` for the top
   * @returns {boolean} true when it is there and no link
   */
  hasFolder(commit, dir) { return dir === '.' || this.tree(commit).get(toBytes(dir))?.mode === FOLDER }

  /**
   * The commit where the pull request left the base branch.
   * @param {{baseSha: string, headSha: string}} range the two commits of the event
   * @returns {string} the commit id
   */
  mergeBase({ baseSha, headSha }) {
    const missing = [baseSha, headSha].find((s) => !this.hasCommit(s))
    const hint = 'Check out with actions/checkout and fetch-depth: 0, so that the history of the pull request is there.'
    if (missing) throw new Error(`The commit ${missing.slice(0, 10)} of the pull request is not in the checkout. ${hint}`)
    try { return this.git(['merge-base', baseSha, headSha]).toString().trim() } catch { throw new Error(`No merge base of the pull request was found. ${hint}`) }
  }

  /**
   * The text of a file by its object id, so that no odd path can hide it.
   * @param {string} sha the object id
   * @returns {string} the text. Throws when git does not have it, when it is too large, or when it is no UTF-8 text
   */
  text(sha) {
    if (Number(this.git(['cat-file', '-s', sha]).toString().trim()) > MAX_FILE_BYTES) throw new NotReadable(`file over ${MAX_FILE_BYTES / 1e6} MB`)
    try { return new TextDecoder('utf-8', { fatal: true }).decode(this.git(['cat-file', 'blob', sha])) } catch (err) { throw err instanceof TypeError ? new NotReadable('the file is not UTF-8 text') : err }
  }

  /** All files, links and folders of a commit: path (bytes) to { mode, sha, path }. */
  tree(commit) {
    if (!this.trees.has(commit)) {
      const lines = this.git(['ls-tree', '-r', '-t', '-z', '--full-tree', commit]).toString('latin1').split('\0').filter(Boolean)
      this.trees.set(commit, new Map(lines.map((l) => { const path = l.slice(l.indexOf('\t') + 1); return [path, { mode: l.slice(0, 6), sha: l.split('\t', 1)[0].split(' ')[2], path }] })))
    }
    return this.trees.get(commit)
  }

  /** Where the links of a commit lead: object id to target (bytes). All are read in one call. */
  targets(commit) {
    if (!this.links.has(commit)) {
      const ids = [...new Set([...this.tree(commit).values()].filter((e) => e.mode === LINK).map((e) => e.sha))]
      const out = this.git(['cat-file', '--batch'], ids.join('\n') + '\n').toString('latin1')
      const found = new Map()
      for (let at = 0; at < out.length;) {
        const end = out.indexOf('\n', at)
        const [sha, , size] = out.slice(at, end).split(' ')
        if (size !== undefined) found.set(sha, out.slice(end + 1, end + 1 + Number(size)))
        at = end + 1 + (size === undefined ? 0 : Number(size) + 1)
      }
      this.links.set(commit, found)
    }
    return this.links.get(commit)
  }

  /**
   * Follows a path as the file system does: each part can be a link.
   * @param {string} commit the commit
   * @param {string} path the path (bytes)
   * @returns {{mode: string, sha: string, path: string}|null} the real file or folder, or null when there is none. Throws when a link leaves the repository, goes in a circle or cannot be read
   */
  resolve(commit, path) {
    const tree = this.tree(commit)
    let rest = path.split('/')
    let at = ''
    for (let hops = 0; rest.length;) {
      const part = rest.shift()
      if (part === '' || part === '.') continue
      if (part === '..') {
        if (!at) throw new NotReadable('a path that leads out of the repository')
        at = at.includes('/') ? posix.dirname(at) : ''
        continue
      }
      const entry = tree.get(at ? `${at}/${part}` : part)
      if (!entry) return null
      if (entry.mode === LINK) {
        const target = this.targets(commit).get(entry.sha)
        if (target === undefined || target.length > MAX_LINK || target.startsWith('/') || ++hops > 40) throw new NotReadable('a link that cannot be followed')
        rest = [...target.split('/'), ...rest]
      } else if (entry.mode === SUBMODULE && rest.length) return { ...entry, sha: `${entry.sha}/${rest.join('/')}` }
      else if (entry.mode !== FOLDER && rest.length) return null
      else at = entry.path
    }
    return at ? tree.get(at) : { mode: FOLDER, sha: commit, path: '' }
  }

  /**
   * The text of a file by its path, through links.
   * @param {string} commit the commit
   * @param {string} path the path as normal text
   * @returns {string|null} the text, or null when there is no such file. Throws when the file is there and cannot be read
   */
  read(commit, path) {
    const file = this.resolve(commit, toBytes(path))
    if (!file) return null
    if (file.mode === FOLDER || file.mode === SUBMODULE) throw new NotReadable('not a file')
    return this.text(file.sha)
  }

  /**
   * The requirements files of a commit that can include others: at most 500, those near the top first.
   * @param {string} commit the commit
   * @returns {string[]} the paths as normal text
   */
  requirementsFiles(commit) {
    const found = [...this.tree(commit).values()].filter((e) => e.mode !== FOLDER && e.mode !== SUBMODULE).map((e) => toText(e.path)).filter(isRequirements)
    return found.sort((a, b) => a.split('/').length - b.split('/').length).slice(0, MAX_REQUIREMENTS)
  }

  /**
   * One entry of a commit, without following links.
   * @param {string} commit the commit
   * @param {string} path the path as normal text
   * @returns {{link: boolean, sha: string}|null} the entry, or null
   */
  entry(commit, path) {
    const e = this.tree(commit).get(toBytes(path))
    return e ? { link: e.mode === LINK, sha: e.sha } : null
  }

  /**
   * The lockfiles that differ between two commits. A change between file and link counts as new.
   * @param {string} base the first commit
   * @param {string} head the second commit
   * @param {string} dir only below this folder; `.` for all
   * @returns {{path: string, sha: string, link: boolean, oldSha?: string, oldPath?: string}[]} the files
   */
  changedFiles(base, head, dir) {
    const spec = FILE_PATTERNS.map((n) => `:(top,glob)${dir === '.' ? '' : `${dir}/`}**/${n}`)
    const out = this.git(['diff', '--raw', '-z', '-M', '--no-abbrev', '--diff-filter=AMRT', base, head, '--', ...spec]).toString('utf8').split('\0')
    const files = []
    for (let i = 0; i < out.length; i++) {
      if (!out[i].startsWith(':')) continue
      const [, mode, oldSha, sha, status] = out[i].split(' ')
      const renamed = status.startsWith('R')
      const old = status === 'A' || status === 'T' ? null : { oldSha, oldPath: out[i + 1] }
      files.push({ path: out[i + (renamed ? 2 : 1)], sha, link: mode === LINK, ...old })
      i += renamed ? 2 : 1
    }
    return files
  }

  /**
   * Lockfiles that differ between two commits because a link on their path leads to something else, or to something changed.
   * @param {string} base the first commit
   * @param {string} head the second commit
   * @param {string} dir only below this folder; `.` for all
   * @param {Set<string>} known paths that the caller has already (normal text)
   * @returns {{path: string, why?: string}[]} the paths, and a reason when the link itself is the problem
   */
  changedByLinks(base, head, dir, known) {
    const inside = (path) => dir === '.' || path.startsWith(`${toBytes(dir)}/`)
    const found = []
    for (const link of this.tree(head).values()) {
      if (link.mode !== LINK || !inside(link.path)) continue
      const named = isLockfileName(link.path)
      let now
      try { now = this.resolve(head, link.path) } catch {
        if (named || this.tree(base).get(link.path)?.sha !== link.sha) found.push({ path: link.path, why: 'a symbolic link that leads out of the repository or cannot be followed' })
        continue
      }
      const before = this.tryResolve(base, link.path)
      if (!now || now.sha === before?.sha) continue
      if (named) found.push({ path: link.path })
      else if (now.mode === FOLDER) found.push(...this.changedBelow(base, head, { link, now, before }).filter((f) => !(inside(f.real) && known.has(toText(f.real)))))
      else if (now.mode === SUBMODULE) found.push({ path: link.path, why: 'a symbolic link into a submodule, not read' })
    }
    return found.map(({ path, why }) => ({ path: toText(path), why })).filter((f) => !known.has(f.path))
  }

  tryResolve(commit, path) { try { return this.resolve(commit, path) } catch { return null } }

  /** The lockfiles below a linked folder that are not the same as before: { path (through the link), real }. */
  changedBelow(base, head, { link, now, before }) {
    const top = now.path && `${now.path}/`
    const oldTop = before && (before.path && `${before.path}/`)
    const files = [...this.tree(head).values()].filter((e) => e.mode !== FOLDER && e.path.startsWith(top))
    return files.map((e) => ({ sha: e.sha, real: e.path, path: `${link.path}/${e.path.slice(top.length)}` }))
      .filter((f) => isLockfileName(f.path) && (oldTop === null || this.tree(base).get(oldTop + f.real.slice(top.length))?.sha !== f.sha))
  }
}
