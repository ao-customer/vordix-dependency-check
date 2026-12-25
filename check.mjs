#!/usr/bin/env node
/**
 * GitHub Action "Vordix dependency check": asks security.vordix.ai about the packages that a pull request
 * adds or changes in its lockfiles, and writes the answer to the job summary.
 *
 * Flow: the merge base and the head are read from the event, each changed lockfile is read from git (never from the
 * working tree, never executed), the packages that are new or whose source or hash changed are sent to the MCP tool
 * `check_packages` in batches, and the verdicts are reported. Sent: ecosystem, name, version. Not sent: file names, paths,
 * URLs, tokens, anything else. No token or write permission is needed.
 *
 * The author of the pull request is taken as hostile. Nothing here starts a shell or runs repository code, sizes are
 * bounded, every parser reads in linear time, and everything that is not checked gets a row in the report.
 *
 * Node 24 built-ins only, no dependencies, no build step. The other files: repository.mjs (git), lockfiles.mjs with
 * lockfiles-npm.mjs, lockfiles-python-go.mjs and requirements.mjs (the parsers), registry-settings.mjs (.npmrc and similar
 * files), report.mjs (the findings and the result), summary.mjs (the job summary).
 */
import { appendFileSync, readFileSync } from 'node:fs'
import { posix } from 'node:path'
import { pathToFileURL } from 'node:url'
import { NotReadable, isRequirements, isSupported, parseLockfile, requirementsOptions } from './lockfiles.mjs'
import { SETTINGS_FILES, parseSettings } from './registry-settings.mjs'
import { clean, decide, factsOf, gap, newReport } from './report.mjs'
import { resultLine, summaryOf } from './summary.mjs'
import { Repository } from './repository.mjs'

const MAX_PACKAGES = 600 // sent per run; 40 requests of 15
const BATCH = 15 // the service looks up at most 15 unknown pinned packages per call
const REQUEST_MS = 30_000
const TOTAL_MS = 300_000 // all waiting and asking together
const MAX_RESPONSE = 1_000_000
const MAX_LABEL = 120 // the service cuts the label of a package here
const FAIL_ON = new Set(['malware', 'not-existing', 'vulnerable', 'none'])
const NAME = { npm: /^(@[\w.~-]+\/)?[\w.~-]+$/, pypi: /^[\w.-]+$/, go: /^[\w.~/+-]+$/ }

// ---------------------------------------------------------------------------------------------- private packages

/** True when `pattern` (a Go glob list entry such as `*.corp.example.com/x`) matches a prefix of the module path. */
function goGlob(pattern, path) {
  const want = pattern.split('/')
  const have = path.split('/')
  if (want.length > have.length) return false
  return want.every((w, i) => new RegExp('^' + w.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]') + '$').test(have[i]))
}

const pyName = (name) => name.replace(/[-_.]+/g, '-')

function skipMatches(rule, e) {
  const plain = (s) => (e.eco === 'pypi' ? pyName(s.toLowerCase()) : s.toLowerCase())
  const r = plain(rule)
  const n = plain(e.name)
  if (r.endsWith('*')) return n.startsWith(r.slice(0, -1))
  if (r.startsWith('@') && !r.includes('/')) return n === r || n.startsWith(r + '/')
  if (/[/:._-]$/.test(r)) return n.startsWith(r)
  return n === r || n.startsWith(r + '/')
}

/** Why an entry is not sent, or '' when it is. Order: `skip`, the parser's reason, the npm settings, GOPRIVATE, invalid name or version. */
function notSent(e, rules, npm) {
  if (rules.skip.some((r) => skipMatches(r, e))) return `listed in the skip input${e.skip ? `; ${e.skip}` : ''}`
  if (e.skip) return e.skip
  if (e.eco === 'npm' && (npm.all || npm.scopes.has(e.name.split('/')[0].toLowerCase()))) return npm.why
  if (e.eco === 'go' && rules.goPrivate.some((g) => goGlob(g, e.name))) return 'listed in GOPRIVATE'
  const okName = e.name.length <= 300 && NAME[e.eco].test(e.name)
  const okVersion = e.version.length <= 100 && /^[\w.!+~-]+$/.test(e.version)
  return okName && okVersion ? '' : 'no exact version or unusual name'
}

/** The registry settings above a lockfile, from its folder to the top of the repository (read from the head commit). */
function npmSettings(ctx, path) {
  const dir = posix.dirname(path)
  if (!ctx.npm.has(dir)) ctx.npm.set(dir, readNpmSettings(ctx, dir))
  return ctx.npm.get(dir)
}

function readNpmSettings({ files, head }, dir) {
  const maybe = (why) => ({ scopes: new Set(), all: true, why: `${why}, so the name may be private` })
  const unreadable = maybe('the registry settings (.npmrc or similar) could not be read')
  if (dir.includes('\ufffd')) return unreadable // a folder name that is not UTF-8: its files cannot be asked for by name
  const found = { scopes: new Set(), all: false, names: new Set() }
  for (let d = dir; ; d = posix.dirname(d)) {
    for (const name of SETTINGS_FILES) {
      const entry = files.entry(head, posix.join(d, name))
      if (!entry) continue
      if (entry.link) return unreadable
      let one
      try { one = parseSettings(name, files.text(entry.sha)) } catch { return unreadable }
      if (one.line) return maybe(`line ${one.line} of ${name} was not understood`)
      one.scopes.forEach((x) => found.scopes.add(x))
      found.all ||= one.all
      if (one.all || one.scopes.size) found.names.add(name)
    }
    if (d === '.') return { ...found, why: `registry set in ${[...found.names].join(', ')}` }
  }
}

// ---------------------------------------------------------------------------------------------- service

const retrySeconds = (value) => { const n = Number(value); return value && Number.isFinite(n) ? Math.min(Math.max(n, 1), 60) : 5 }

async function readBounded(resp) {
  const reader = resp.body.getReader()
  const chunks = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > MAX_RESPONSE) { await reader.cancel(); throw new Error('unreadable answer') }
    chunks.push(value)
  }
  return Buffer.concat(chunks).toString('utf8')
}

function verdictsOf(body) {
  const data = body.trimStart().startsWith('{') ? body : body.split('\n').find((l) => l.startsWith('data:'))?.slice(5) ?? ''
  const result = JSON.parse(data)?.result
  const text = result?.content?.[0]?.text
  if (typeof text !== 'string') throw new Error('unreadable answer')
  if (result.isError) return { error: clean(text, 200) }
  const verdicts = JSON.parse(text)?.verdicts
  if (!Array.isArray(verdicts)) throw new Error('unreadable answer')
  return { verdicts }
}

/**
 * Asks the service about one batch. Waits for Retry-After on HTTP 429 and retries a failed call twice, always inside the deadline.
 * @param {{eco: string, name: string, version: string}[]} batch the packages (at most 15)
 * @param {{url: string, fetchImpl: Function, sleep: Function, now: Function, deadline: number}} o the service address, helpers and the end time in ms
 * @returns {Promise<{verdicts?: object[], why?: string}>} the verdicts, or the reason that the batch is not checked
 */
export async function askBatch(batch, o) {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'check_packages',
    arguments: { packages: batch.map((p) => ({ ecosystem: p.eco, name: p.name, version: p.version })) } } })
  let failures = 0
  let why = 'service not reachable'
  for (let tries = 0; tries < 8 && o.now() < o.deadline; tries++) {
    try {
      const resp = await o.fetchImpl(o.url, { method: 'POST', body, signal: AbortSignal.timeout(REQUEST_MS), redirect: 'error',
        headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'user-agent': 'vordix-dependency-check-action' } })
      if (resp.status === 200) {
        const answer = verdictsOf(await readBounded(resp))
        return answer.error ? { why: `service refused the request: ${answer.error}` } : answer
      }
      if (resp.status === 429) {
        const wait = retrySeconds(resp.headers.get('retry-after'))
        why = 'rate limited (HTTP 429)'
        if (o.now() + wait * 1000 > o.deadline) return { why: `${why}, Retry-After ${wait} s is beyond the time limit` }
        await o.sleep(wait * 1000)
        continue
      }
      why = `service answered HTTP ${resp.status}`
      if (resp.status < 500) return { why }
    } catch (err) {
      why = err?.name === 'TimeoutError' ? `no answer in ${REQUEST_MS / 1000} seconds` : err?.message === 'unreadable answer' || err instanceof SyntaxError ? 'unreadable answer' : 'service not reachable'
    }
    if (++failures >= 3) return { why }
    await o.sleep(2000)
  }
  return { why: o.now() >= o.deadline ? `${why}; time limit of ${TOTAL_MS / 1000} s reached` : `${why}; gave up` }
}

/** A label in one spelling: the service may change the case and, for Python, the marks in a name. */
const plainLabel = (text) => text.toLowerCase().replace(/[-_.]+/g, '-')

/** Whether a verdict of the answer is about this package. The service cuts long labels, and leaves out a version that is part of the name. */
function isAbout(verdict, e) {
  const label = String(verdict?.package ?? '')
  const name = `${e.eco === 'go' ? 'golang' : e.eco}/${e.name}`
  const full = plainLabel(`${name} ${e.version}`)
  if (label.length >= MAX_LABEL) return full.startsWith(plainLabel(label))
  return plainLabel(label) === full || (name.includes(e.version) && plainLabel(label) === plainLabel(name))
}

const KINDS = { do_not_install: 'malware', does_not_exist: 'missing', use_instead: 'vulnerable', vulnerable: 'vulnerable' }
const WORST_FIRST = ['malware', 'missing', 'vulnerable']

const withNote = (e, notes) => `${e.name}@${e.version}${notes.length ? ` (${notes.join('; ')})` : ''}`

/** Puts the verdicts into the report. When several packages share a label, the worst verdict counts for all of them. */
function applyVerdicts(report, sent, verdicts) {
  const used = new Set()
  for (const e of sent) {
    const mine = verdicts.filter((v) => isAbout(v, e))
    mine.forEach((v) => used.add(v))
    const kind = WORST_FIRST.find((k) => mine.some((v) => KINDS[v.verdict] === k))
    const sharing = sent.filter((x) => mine.some((v) => isAbout(v, x))).length
    const open = mine.find((v) => v.verdict !== 'no_known_problem')
    if (kind) {
      report[kind].push({ ...e, ...factsOf(mine.find((x) => KINDS[x.verdict] === kind), mine) })
    } else if (mine.length < sharing || !mine.length) gap(report, 'service', 'no verdict in the answer', `${e.name}@${e.version}`)
    else if (open) gap(report, 'service', `${open.verdict === 'not_known' ? 'not known to the service' : 'not checked'}: ${clean(factsOf(open).reason, 120)}`, withNote(e, factsOf(open, mine).notes))
    else {
      report.clean++
      const facts = factsOf(mine[0], mine)
      if (facts.notes.length) report.noted.push({ ...e, ...facts })
    }
  }
  for (const v of verdicts) if (v?.verdict === 'do_not_install' && !used.has(v)) report.malware.push({ name: String(v.package), version: '?', reason: `${factsOf(v).reason} (this name matches no package that was sent)` })
}

async function askAll(report, toCheck, o) {
  const list = [...toCheck.values()]
  for (const e of list.slice(MAX_PACKAGES)) gap(report, 'service', `more than ${MAX_PACKAGES} new packages in one run`, `${e.name}@${e.version}`)
  const sent = list.slice(0, MAX_PACKAGES)
  let down = 0
  for (let i = 0; i < sent.length; i += BATCH) {
    const batch = sent.slice(i, i + BATCH)
    if (down < 2) report.sent += batch.length
    const answer = down >= 2 ? { why: 'service not answering, not asked again in this run' } : await askBatch(batch, o)
    if (answer.verdicts) { down = 0; applyVerdicts(report, batch, answer.verdicts); continue }
    down++
    for (const e of batch) gap(report, 'service', answer.why, `${e.name}@${e.version}`)
  }
}

// ---------------------------------------------------------------------------------------------- the run

function readConfig(env) {
  const failOn = new Set((env['INPUT_FAIL-ON'] || 'malware,not-existing').split(/[,\s]+/).filter(Boolean))
  const bad = [...failOn].filter((v) => !FAIL_ON.has(v))
  if (bad.length) throw new Error(`fail-on: unknown value ${clean(bad[0], 40)}. Use malware, not-existing, vulnerable or none.`)
  const failClosed = (env['INPUT_FAIL-CLOSED'] || 'false').trim().toLowerCase()
  if (failClosed !== 'true' && failClosed !== 'false') throw new Error(`fail-closed: unknown value ${clean(failClosed, 40)}. Use true or false.`)
  const dir = posix.normalize((env['INPUT_WORKING-DIRECTORY'] || '.').trim() || '.').replace(/\/$/, '') || '.'
  if (dir.startsWith('/') || dir.split('/').includes('..') || !/^[\w./ @+-]+$/.test(dir)) throw new Error('working-directory must be a plain relative path inside the repository')
  return { failOn, failClosed: failClosed === 'true', dir,
    skip: (env.INPUT_SKIP || '').split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
    goPrivate: [env.GOPRIVATE, env.GONOPROXY, env.GONOSUMDB].join(',').split(',').map((s) => s.trim()).filter(Boolean) }
}

/** The two commits to compare: of a pull request, or of a group in the merge queue. */
function readEvent(env) {
  const name = env.GITHUB_EVENT_NAME
  if (name === 'push') throw new Error('This action compares a pull request with its base. A push has no pull request, and the change is already merged. Remove push from "on:", or give this step "if: github.event_name != \'push\'".')
  if (name !== 'pull_request' && name !== 'merge_group') throw new Error(`This action runs on the events pull_request and merge_group only (this run: ${clean(name ?? 'none', 40)}). It never runs on pull_request_target.`)
  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'))
  const [baseSha, headSha] = name === 'merge_group' ? [event.merge_group?.base_sha, event.merge_group?.head_sha] : [event.pull_request?.base?.sha, event.pull_request?.head?.sha]
  const sha = /^[0-9a-f]{40,64}$/
  if (!sha.test(baseSha ?? '') || !sha.test(headSha ?? '')) throw new Error('The event holds no base and head commit.')
  return { baseSha, headSha }
}

/** The options of all requirements files of a commit, read once; undefined for a file of another format. */
function requirementsOf({ files, requirements }, commit, path) {
  if (!isRequirements(path)) return undefined
  if (!requirements.has(commit)) {
    const found = new Map()
    for (const file of files.requirementsFiles(commit)) try { found.set(file, requirementsOptions(files.read(commit, file) ?? '')) } catch { /* it cannot be read, so pip cannot use it either */ }
    requirements.set(commit, found)
  }
  return requirements.get(commit)
}

/** The packages of the file before the change, and the words for the report. */
function readBefore(f, ctx) {
  const { files, base } = ctx
  if (!f.oldSha) return { entries: [], unread: [], words: 'nothing, the file is new' }
  try {
    return { ...parseLockfile(f.path, files.text(f.oldSha), (path) => files.read(base, path), requirementsOf(ctx, base, f.oldPath)), words: f.oldPath === f.path ? 'the merge base' : `the merge base: ${f.oldPath}` }
  } catch { return { entries: [], unread: [], words: 'nothing, the old version could not be read' } }
}

const entryKey = (e) => JSON.stringify([e.eco, e.name, e.version, e.skip, e.wrong, e.sig])

/** Reads and compares one changed file: the new packages go to `toCheck`, everything else that changed to the report. */
function readChanged(f, ctx) {
  const { files, report, toCheck, rules, head } = ctx
  if (rules.skip.includes(f.path)) return gap(report, f.path, 'file listed in the skip input', '', true)
  if (f.link) return gap(report, f.path, f.why ?? 'a symbolic link, not read')
  if (!isSupported(f.path)) return gap(report, f.path, 'format not supported, changed but not checked')
  let now
  try { now = parseLockfile(f.path, files.text(f.sha), (path) => files.read(head, path), requirementsOf(ctx, head, f.path)) } catch (err) {
    return gap(report, f.path, err instanceof SyntaxError ? 'not valid JSON' : err instanceof NotReadable ? err.message : 'could not be read')
  }
  const before = readBefore(f, ctx)
  const rawOf = (part) => part.unread.map((u) => u.raw).join('\n')
  if (rawOf(now) !== rawOf(before)) for (const u of now.unread) gap(report, f.path, 'a part of the file was not understood', u.name)
  const seen = new Set(before.entries.map(entryKey))
  const old = seen.size
  for (const e of now.entries) {
    if (seen.has(entryKey(e))) continue
    seen.add(entryKey(e))
    const why = e.wrong ? '' : notSent(e, rules, e.eco === 'npm' ? npmSettings(ctx, f.path) : null)
    if (e.wrong) report.wrong.push({ ...e, path: f.path })
    else if (why) gap(report, f.path, why, e.version ? `${e.name}@${e.version}` : e.name, why.startsWith('listed in the skip input'))
    else toCheck.set(`${e.eco}/${e.eco === 'pypi' ? pyName(e.name.toLowerCase()) : e.name}@${e.version}`, e)
  }
  report.files.push({ path: f.path, entries: now.entries.length, fresh: seen.size - old, before: before.words })
  return undefined
}

/**
 * Runs the whole check.
 * @param {Record<string, string|undefined>} env the environment (GITHUB_*, INPUT_*, GOPRIVATE, VORDIX_SECURITY_URL)
 * @param {{fetchImpl?: Function, sleep?: Function, now?: Function, cwd?: string}} [io] test hooks: fetch, sleep, clock, repository folder
 * @returns {Promise<{code: number, summary: string, notChecked: number}>} the exit code (1 = failed), the Markdown summary, and how many things were not checked
 */
export async function run(env, io = {}) {
  const config = readConfig(env)
  const cwd = io.cwd ?? env.GITHUB_WORKSPACE ?? process.cwd()
  const range = readEvent(env)
  const files = new Repository(cwd)
  const base = files.mergeBase(range)
  const head = range.headSha
  if (![head, base].some((c) => files.hasFolder(c, config.dir))) throw new Error(`working-directory: the folder ${clean(config.dir, 80)} is not in the repository`)
  const report = newReport()
  const toCheck = new Map()
  const ctx = { files, report, toCheck, rules: config, base, head, npm: new Map(), requirements: new Map() }
  const changed = files.changedFiles(base, head, config.dir)
  for (const f of changed) readChanged(f, ctx)
  for (const f of files.changedByLinks(base, head, config.dir, new Set(changed.map((x) => x.path)))) readChanged({ ...f, link: true }, ctx)
  const now = io.now ?? Date.now
  await askAll(report, toCheck, { url: (env.VORDIX_SECURITY_URL || 'https://security.vordix.ai') + '/mcp', fetchImpl: io.fetchImpl ?? fetch,
    sleep: io.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))), now, deadline: now() + TOTAL_MS })
  const outcome = decide(report, config)
  return { code: outcome.failed ? 1 : 0, summary: summaryOf(report, config, outcome), line: resultLine(report, outcome), notChecked: report.notChecked }
}

async function main() {
  try {
    const { code, summary, line, notChecked } = await run(process.env)
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + '\n')
    else console.log(summary)
    console.log(clean(line, 300))
    if (code) console.log('::error title=Vordix dependency check::The check failed. The job summary names the packages.')
    else if (notChecked) console.log(`::warning title=Vordix dependency check::Passed, but ${notChecked} not checked. The job summary names them.`)
    process.exitCode = code
  } catch (err) {
    console.log(`::error title=Vordix dependency check::${clean(err.message, 400).replace(/%/g, '%25')}`)
    process.exitCode = 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main()
