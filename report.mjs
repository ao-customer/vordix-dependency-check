/**
 * The report of the action "Vordix dependency check": it collects what was found and what was not checked,
 * decides whether the job fails, and writes the job summary. Every text of a file or of the service is cleaned (control
 * characters, workflow commands) and escaped (Markdown, HTML) here.
 */
const MAX_SUMMARY = 900_000 // GitHub refuses a job summary over 1 MiB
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
 * `&` become entities, so nothing renders as a link, a tag, an image, a mention or a table break.
 * @param {unknown} text the value
 * @param {number} max the most characters kept
 * @returns {string} the escaped text
 */
export function md(text, max = 200) {
  return clean(text, max).replace(/[!-/:-@[-`{-~]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' })[c] ?? '\\' + c)
}

/**
 * Makes an empty report.
 * @returns {object} the lists and counts of one run
 */
export function newReport() {
  return { malware: [], wrong: [], missing: [], vulnerable: [], noted: [], clean: 0, gaps: new Map(), notChecked: 0, notAccepted: 0, files: [], sent: 0 }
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

/** The notes of one verdict: why a version is proposed, how young a version is, and the warnings of the service. */
function notesOf(verdict) {
  const none = verdict.verdict === 'vulnerable' ? 'the service names no version to use instead' : ''
  return [none, verdict.use_note, verdict.age_note, ...(Array.isArray(verdict.warnings) ? verdict.warnings : [])].map((n) => plain(n).replace(/\.$/, '')).filter(Boolean)
}

/**
 * Takes the facts for the report out of the verdicts on one package.
 * @param {object} verdict the verdict that counts; any field can be missing or odd
 * @param {object[]} all all verdicts that can be about this package: their notes are joined, so none is lost
 * @returns {{reason: string, age: string, use: string, useAge: string, note: string}} the facts, empty when not known
 */
export function factsOf(verdict, all = [verdict]) {
  const pinned = Array.isArray(verdict.version_facts) ? verdict.version_facts.find((f) => f?.role === 'pinned') : undefined
  return { reason: plain(verdict.reason), age: plain(pinned?.age), use: plain(verdict.use), useAge: plain(verdict.use_age), note: [...new Set([verdict, ...all].flatMap(notesOf))].join('; ') }
}

/** The findings that `fail-on` does not count, as text: "2 vulnerable". */
function notCounted(report, { failOn }) {
  return [[report.malware, 'malware', 'malware'], [report.wrong, 'malware', 'pointing to another package'], [report.missing, 'not-existing', 'not existing'], [report.vulnerable, 'vulnerable', 'vulnerable']]
    .filter(([list, key]) => list.length && !failOn.has(key)).map(([list, , word]) => `${list.length} ${word}`).join(', ')
}

/** The first line of the summary, also the line in the log. It never calls a run without a verdict a good result. */
function headline(report, config, outcome) {
  const open = report.notChecked ? `, ${report.notChecked} not checked` : ''
  const others = notCounted(report, config)
  if (outcome.failed) return `**Failed${open}.** ${outcome.why.join('; ')}.${others ? ` Also listed, but \`fail-on\` does not count it: ${others}.` : ''}`
  if (others) return `**Passed${open}.** Listed below, but \`fail-on\` does not fail the job for it: ${others}.`
  if (report.clean) return `**Passed${open}.** No known problem in what was checked${report.noted.length ? `, ${report.noted.length} with a note` : ''}.`
  if (report.notChecked) return `**Passed${open}.** Nothing was checked.`
  return report.files.length ? '**Passed.** No new package to check.' : '**Passed.** No supported lockfile changed, nothing was checked.'
}

/**
 * Decides whether the job fails.
 * @param {object} report the report
 * @param {{failOn: Set<string>, failClosed: boolean}} config the settings
 * @returns {{failed: boolean, why: string[]}} the result and its reasons
 */
export function decide(report, config) {
  const why = []
  const count = (list, one, many, key) => { if (list.length && config.failOn.has(key)) why.push(`${list.length} ${list.length === 1 ? one : many}`) }
  count(report.malware, 'package with malware', 'packages with malware', 'malware')
  count(report.wrong, 'lockfile entry that points to another package', 'lockfile entries that point to another package', 'malware')
  count(report.missing, 'package that does not exist', 'packages that do not exist', 'not-existing')
  count(report.vulnerable, 'vulnerable package', 'vulnerable packages', 'vulnerable')
  if (config.failClosed && report.notAccepted) why.push(`${report.notAccepted} not checked and fail-closed is set`)
  return { failed: why.length > 0, why }
}

/** Adds a heading and a table to `out`. Rows that do not fit into the summary are counted, never dropped in silence. */
function table(out, title, list, head, cells) {
  if (!list.length) return
  out.push(`### ${title}`, '', `| ${head.join(' | ')} |`, `|${'---|'.repeat(head.length)}`)
  let shown = 0
  for (const item of list) {
    const row = `| ${cells(item).join(' | ')} |`
    if (out.size + row.length > MAX_SUMMARY) break
    out.size += Buffer.byteLength(row)
    out.push(row)
    shown++
  }
  if (shown < list.length) out.push(`| **and ${list.length - shown} more rows: the summary is full** |${' |'.repeat(head.length - 1)}`)
  out.push('')
}

function gapCells(g) {
  const rest = g.names.length && g.count - g.names.length
  return [md(g.group), md(g.why), g.count, g.names.map((n) => md(n, 320)).join(', ') + (rest ? ` **and ${rest} more**` : '')]
}

const many = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`

/**
 * Builds the job summary in Markdown. Every text that comes from a file or the service goes through `md`.
 * @param {object} report the counts and lists of the run
 * @param {{failOn: Set<string>, failClosed: boolean}} config the settings
 * @param {{failed: boolean, why: string[]}} outcome the result and its reasons
 * @returns {string} the Markdown text
 */
export function summaryOf(report, config, outcome) {
  const out = Object.assign(['## Vordix Security: dependency check', ''], { size: 5000 })
  out.push(headline(report, config, outcome), '')
  out.push(`Looked at ${many(report.files.length, 'changed lockfile')}; sent ${many(report.sent, 'new or changed package')} (ecosystem, name and version only) to security.vordix.ai. `
    + `\`fail-on\`: ${md([...config.failOn].join(', '))}. \`fail-closed\`: ${config.failClosed}.`, '')
  if (!report.files.length) out.push(report.notChecked ? 'No changed lockfile could be read. The table "Not checked" says why.' : 'The README lists the supported lockfiles.', '')
  const cells = (p) => [md(p.name, 320), md(p.version), md(p.reason ?? '')]
  table(out, `Malware (${report.malware.length})`, report.malware, ['Package', 'Version', 'Reason'], cells)
  table(out, `The lockfile entry points to another package (${report.wrong.length})`, report.wrong, ['File', 'Entry', 'Version', 'Points to'], (p) => [md(p.path), md(p.name, 320), md(p.version), md(p.wrong, 320)])
  if (report.missing.length) table(out, `Does not exist (${report.missing.length})`, report.missing, ['Package', 'Version', 'Reason. Private package? Add it to `skip`'], cells)
  table(out, `Vulnerable (${report.vulnerable.length})`, report.vulnerable, ['Package', 'Version', 'Age', 'Reason', 'Proposed version', 'Age of that version', 'Note'],
    (p) => [md(p.name, 320), md(p.version), md(p.age || '-'), md(p.reason ?? ''), md(p.use || '-'), md(p.useAge || '-'), md(p.note || '-', 600)])
  table(out, `No known problem, but note (${report.noted.length})`, report.noted, ['Package', 'Version', 'Age', 'Note'], (p) => [md(p.name, 320), md(p.version), md(p.age || '-'), md(p.note, 600)])
  table(out, `Not checked (${report.notChecked})`, [...report.gaps.values()], ['Where', 'Why', 'Count', 'Names'], gapCells)
  table(out, 'Changed lockfiles', report.files, ['File', 'Entries', 'New or changed', 'Compared with'], (f) => [md(f.path), f.entries, f.fresh, md(f.before)])
  out.push(`${many(report.clean, 'package')} with no known problem. That means our sources list nothing. It is not proof of safety.`, '')
  return out.join('\n')
}
