/**
 * The report of the action "Vordix dependency check": it collects what was found and what was not checked, and decides
 * whether the job fails. Every text of a file or of the service is cleaned (control characters, workflow commands) and
 * escaped (Markdown, HTML) here. summary.mjs writes the job summary.
 */
const MAX_NAMES = 200 // names per place and reason in the table "Not checked"

/**
 * Takes passwords and tokens out of a text. Of an address with `://` only scheme and host stay (and the package name in
 * `#egg=`), because a token can also be in its path. Of `name:password@host/...` and `//token@host` the part before the host goes.
 * @param {string} text any text
 * @returns {string} the text without them
 */
export function withoutSecrets(text) {
  const parts = text.replace(/\b([a-z][\w+.-]{0,20}):\/\/[^\s"]*/gi, (address, scheme) => {
    let host = ''
    try { host = address.includes('\\') ? '' : new URL(address).host } catch { /* no address that can be read: nothing of it stays */ }
    return `${scheme}://${host}${/[#&]egg=[\w.-]+/.exec(address)?.[0].replace('&', '#') ?? ''}`
  }).split('@')
  return parts.map((part, i) => {
    if (i === parts.length - 1) return part
    const from = Math.max(...[' ', '\t', '/', '"', "'", ','].map((c) => part.lastIndexOf(c))) + 1
    const login = part.slice(from)
    const isLogin = part.slice(0, from).endsWith('//') || (login.includes(':') && /^[\w.-]{1,255}[:/]/.test(parts[i + 1]) && !/^(?:npm|yarn|patch|workspace|virtual):[^:]*$/.test(login))
    return isLogin ? part.slice(0, from) : `${part}@`
  }).join('')
}

/**
 * Makes a text from a file or from the service safe for a log line and a table cell.
 * @param {unknown} text the value; anything is turned into a string
 * @param {number} max the most characters kept
 * @returns {string} one line without control or invisible characters, without `::` and `##[` (workflow commands), and without passwords
 */
export function clean(text, max = 200) {
  const line = withoutSecrets(String(text)).replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, ' ').replace(/\s+/g, ' ').trim()
  const cut = line.length > max ? line.slice(0, max) + '...' : line
  return cut.replaceAll('::', ': :').replaceAll('##[', '# #[')
}

/**
 * Escapes a text for Markdown and HTML in the job summary: each ASCII punctuation mark gets a backslash, `<`, `>` and
 * `&` become entities, and `@` and `$` get their own tag, because GitHub makes mail links, mentions and formulas also of
 * escaped ones. So nothing renders as a link, a tag, an image, a mention, a formula or a table break.
 * @param {unknown} text the value
 * @param {number} max the most characters kept
 * @returns {string} the escaped text
 */
export function md(text, max = 200) {
  return clean(text, max).replace(/[!-/:-@[-`{-~]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '@': '<span>@</span>', $: '<span>$</span>' })[c] ?? '\\' + c)
}

/**
 * Makes an empty report. `dataGaps`: what the service says of records that are missing or outdated in its own data; it
 * fails no job, because no package was left unchecked for it.
 * @returns {object} the lists and counts of one run
 */
export function newReport() {
  return { malware: [], wrong: [], missing: [], vulnerable: [], noted: [], clean: 0, gaps: new Map(), notChecked: 0, notAccepted: 0, files: [], sent: 0, dataGaps: new Set() }
}

/**
 * Notes one thing that was not checked.
 * @param {object} report the report
 * @param {string} group where: the path of the file, or "service"
 * @param {string} why the reason
 * @param {string} [name] the package or the part of the file
 * @param {boolean} [accepted] true when the `skip` input names it: `fail-closed` does not count it
 */
export function gap(report, group, why, name = '', accepted = false) {
  const key = `${group}\0${why}`
  const row = report.gaps.get(key) ?? { group, why, count: 0, names: [] }
  row.count++
  if (name && row.names.length < MAX_NAMES) row.names.push(name)
  report.gaps.set(key, row)
  report.notChecked++
  if (!accepted) report.notAccepted++
}

/** A text or a number of the service as text; nothing for any other value, because such a value has no meaning here. */
const plain = (value) => (typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '')

const noteText = (value) => plain(value).replace(/\.$/, '')

/** The notes of one verdict: what to know about the proposed version, how young a version is, and the warnings of the service. */
function notesOf(verdict) {
  const [use, why, open] = [plain(verdict.use), noteText(verdict.use_note), Number(plain(verdict.still_open_there))]
  const target = use ? [why, !why && open > 0 && `${use} still has ${open} known ${open === 1 ? 'vulnerability' : 'vulnerabilities'}`,
    verdict.major_jump === true && `${use} is a new major version: it can break your code`,
    verdict.check_that_it_exists === true && `check that ${use} exists before you use it`] : [why]
  return [...target, noteText(verdict.age_note), ...(Array.isArray(verdict.warnings) ? verdict.warnings : []).map(noteText)].filter(Boolean)
}

/** The notes without repeats: a note that is part of another one says nothing new. */
const withoutRepeats = (notes) => [...new Set(notes)].filter((n, i, all) => !all.some((other) => other !== n && other.includes(n)))

/**
 * Takes the facts for the report out of the verdicts on one package.
 * @param {object} verdict the verdict that counts; any field can be missing or odd
 * @param {object[]} all all verdicts that can be about this package: their notes are joined, so none is lost
 * @returns {{reason: string, age: string, use: string, useAge: string, young: string, notes: string[]}} the facts, empty when not known; `young` is the one of the notes that says how new the version is
 */
export function factsOf(verdict, all = [verdict]) {
  const pinned = Array.isArray(verdict.version_facts) ? verdict.version_facts.find((f) => f?.role === 'pinned') : undefined
  return { reason: plain(verdict.reason), age: plain(pinned?.age), use: plain(verdict.use), useAge: plain(verdict.use_age),
    young: noteText(verdict.age_note), notes: withoutRepeats([verdict, ...all].flatMap(notesOf)) }
}

const counted = (list, one, many) => (list.length ? [`${list.length} ${list.length === 1 ? one : many}`] : [])

const split = (list, is) => [list.filter(is), list.filter((p) => !is(p))]

/**
 * Whether the registry took a package down or into quarantine and no malware report names it: that is not called malware.
 * @param {{reason?: string}} p a package with the verdict do_not_install
 * @returns {boolean} true for npm's placeholder and PyPI's quarantine without a report
 */
export const isBlocked = (p) => /^the registry's answer: placeholder\b/.test(p.reason) || (isQuarantined(p) && !/ reported as malware \(/.test(p.reason))

/**
 * Whether PyPI holds a project in quarantine.
 * @param {{reason?: string}} p a package with the verdict do_not_install
 * @returns {boolean} true for the service's sentence on a quarantine
 */
export const isQuarantined = (p) => /^quarantined by PyPI\b/.test(p.reason)

/**
 * Whether the registry had a package or version and removed it: no typing error.
 * @param {{reason?: string}} p a package with the verdict does_not_exist
 * @returns {boolean} true for the service's sentence on a removal
 */
export const isRemoved = (p) => /^removed from (npm|PyPI)\b/.test(p.reason)

/**
 * Names the findings that nobody should merge.
 * @param {object} report the report
 * @returns {string[]} one text per kind that was found, such as "1 package with malware"
 */
export function serious(report) {
  const [blocked, malware] = split(report.malware, isBlocked)
  const [removed, missing] = split(report.missing, isRemoved)
  return [...counted(malware, 'package with malware', 'packages with malware'),
    ...counted(blocked, 'package that the registry blocked', 'packages that the registry blocked'),
    ...counted(report.wrong, 'lockfile entry that points to another package', 'lockfile entries that point to another package'),
    ...counted(removed, 'package that was removed from the registry', 'packages that were removed from the registry'),
    ...counted(missing, 'package that does not exist', 'packages that do not exist')]
}

/**
 * Decides whether the job fails.
 * @param {object} report the report
 * @param {{failOn: Set<string>, failClosed: boolean}} config the settings
 * @returns {{failed: boolean, why: string[], count: number, also: string[]}} the result, its reasons, how many things fail the job, and the serious findings that `fail-on` does not count
 */
export function decide(report, config) {
  const has = (key) => config.failOn.has(key)
  const only = (malware, missing) => serious({ malware: malware ? report.malware : [], wrong: malware ? report.wrong : [], missing: missing ? report.missing : [] })
  const why = only(has('malware'), has('not-existing'))
  if (has('vulnerable')) why.push(...counted(report.vulnerable, 'package with known vulnerabilities', 'packages with known vulnerabilities'))
  if (config.failClosed && report.notAccepted) why.push(`${report.notAccepted} not checked${report.notAccepted < report.notChecked ? ' that skip does not accept' : ''}`)
  return { failed: why.length > 0, why, count: why.reduce((sum, text) => sum + parseInt(text, 10), 0), also: only(!has('malware'), !has('not-existing')) }
}
