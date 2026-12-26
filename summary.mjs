/**
 * The job summary of the action "Vordix dependency check", written for a person who reads it once: the result, what to
 * fix, what to update, what was not checked. Technical details are folded. Every text of a file or of the service goes
 * through `md`; the only links go to our own site.
 */
import { isBlocked, isQuarantined, isRemoved, md, serious } from './report.mjs'

const SITE = 'https://security.vordix.ai'
const MAX_SUMMARY = 900_000 // GitHub refuses a job summary over 1 MiB
const COLOUR = new Map([['critical', '🔴 '], ['high', '🟠 '], ['medium', '🟡 '], ['low', '🟡 ']])
const RANK = ['critical', 'high', 'medium', 'low']

const many = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`
const sentence = (text) => (text ? text[0].toUpperCase() + text.slice(1) : '')
const name = (p) => `**${md(p.name, 320)}**`
const worst = (p) => /\bworst (\w+)/.exec(p.reason ?? '')?.[1] ?? ''

/** A link to the page of a package on our site; only the text when the name could break an address. */
function linked(text, p) {
  return p.eco && /^[@\w./-]+$/.test(p.name) && !p.name.split('/').some((part) => /^\.*$/.test(part)) ? `[${text}](${SITE}/packages/${p.eco}/${p.name.split('/').map(encodeURIComponent).join('/')})` : text
}

/** A version and its age in one cell. */
const aged = (version, age, strong = false) => `${strong ? `**${md(version)}**` : md(version)}${age ? `<br>${md(age)} old` : ''}`

/** Adds rows until the summary is full. Rows that do not fit are counted, never dropped in silence. */
function rows(out, list, row, full) {
  let shown = 0
  for (const item of list) {
    const text = row(item)
    const size = Buffer.byteLength(text)
    if (out.size + size > MAX_SUMMARY) break
    out.size += size
    out.push(text)
    shown++
  }
  if (shown < list.length) out.push(full(`**and ${list.length - shown} more: the summary is full**`))
  out.push('')
}

function table(out, head, list, cells) {
  out.push(`| ${head.join(' | ')} |`, `|${'---|'.repeat(head.length)}`)
  rows(out, list, (item) => `| ${cells(item).join(' | ')} |`, (text) => `| ${text} |${' |'.repeat(head.length - 1)}`)
}

/** How much was not checked, in the same number everywhere, and how much of it the input `skip` accepts. */
function openWords(report) {
  const accepted = report.notChecked - report.notAccepted
  const words = accepted === report.notChecked ? 'accepted by skip' : `${accepted} of them accepted by skip`
  return report.notChecked ? `${report.notChecked} not checked${accepted ? ` (${words})` : ''}` : ''
}

/**
 * The result in one sentence. It never calls a run without an answer a good result.
 * @param {object} report the counts and lists of the run
 * @param {{failed: boolean, why: string[], count: number, also: string[]}} outcome the result and its reasons
 * @param {boolean} short true for the title of the summary: the sections below name the problems
 * @returns {string} the sentence
 */
export function resultLine(report, outcome, short = false) {
  const open = openWords(report)
  if (outcome.failed) {
    const also = outcome.also.length ? `. Also found: ${outcome.also.join(', ')}` : ''
    return `❌ Failed: ${short && outcome.why.length > 1 ? `${outcome.count} problems to solve` : outcome.why.join(', ')}${also}`
  }
  const found = [...outcome.also, ...(report.vulnerable.length ? [`${many(report.vulnerable.length, 'package')} with known vulnerabilities`] : [])]
  if (found.length) return `⚠️ Passed, but ${[...found, open].filter(Boolean).join(', ')}`
  if (!report.clean) return report.notChecked ? `⚠️ Nothing was checked: ${open}` : `⚪ Nothing to check: ${report.files.length ? 'no new or changed package' : 'no supported lockfile changed'}`
  return report.notAccepted ? `⚠️ Passed, but ${open}` : `✅ Passed: no known problem in ${many(report.clean, 'package')}${open ? `, ${open}` : ''}`
}

/** The second line: the counts that are not zero, in the order of the sections. */
function glance(report) {
  const urgent = report.malware.length + report.wrong.length + report.missing.length
  return [[urgent, '🛑', 'to fix before you merge'], [report.vulnerable.length, '⚠️', 'with known vulnerabilities'], [report.noted.length, '👀', 'to look at'],
    [report.notChecked, '❔', 'not checked'], [report.clean, '✅', 'with no known problem']].filter(([n]) => n).map(([n, icon, words]) => `${icon} **${n}** ${words}`).join(' &nbsp;·&nbsp; ')
}

/** The usual long notes of the service in short words. A note that we do not know stays as it is. */
const SHORTER = [
  [/^(\S+) clears the known vulnerability of \S+$/, '$1 fixes it'],
  [/^(\S+) clears all (\d+) known vulnerabilities of \S+$/, '$1 fixes all $2'],
  [/^other versions of this package are reported as malware \(([^)]+)\); this version is not: .*$/, 'Other versions of this package were malware ($1), this version is not reported. Check who publishes it'],
  [/^version \S+ is deprecated in the (\S+) registry: it still installs; every version of the package is deprecated$/, 'Deprecated in the $1 registry, like every version of this package'],
  [/^version \S+ is deprecated in the (\S+) registry: it still installs, but its maintainers advise another version$/, 'Deprecated in the $1 registry: its maintainers advise another version'],
]
const hint = (note) => md(sentence(SHORTER.reduce((text, [long, short]) => text.replace(long, short), note)), 320)

/** The last sentence of the service's note on a version under 3 days old: here it stands once, above the list. */
const WHY_YOUNG = 'In the 8 big package attacks of 2026 the first report in our sources came 2 to 20 hours after the release'

const STOLEN = 'If somebody installed it, treat that computer and its passwords as stolen.'

const NO_CACHE = 'Do not install it from a cache or another source.'

/** A project that PyPI holds in quarantine: malware only when a report says so. */
function quarantineWords(p) {
  const ids = / reported as malware \(([^)]+)\)/.exec(p.reason)?.[1]
  const held = 'PyPI put this project in quarantine: PyPI calls it generally unsafe for use and offers no file of it.'
  return [held + (ids ? ` Versions of this package are reported as malware (${md(ids)}).` : ''), [`Remove it. ${NO_CACHE}${ids ? ` ${STOLEN}` : ''}`, ...(p.notes ?? []).map(hint)].join('<br>')]
}

/** Malware in the words of a person: the problem and what to do. A sentence of the service that we do not know stays as it is. */
function malwareWords(p) {
  if (isQuarantined(p)) return quarantineWords(p)
  const [, ids, scope] = /^malware \(([^)]+)\), (malware: remove it|malware in this version)$/.exec(p.reason) ?? []
  const placeholder = isBlocked(p)
  const problem = placeholder ? 'The registry took this package down. Only an empty placeholder is left.'
    : ids ? `${scope === 'malware: remove it' ? 'Every version of this package' : 'This version'} is malware (${md(ids)}).`
      : /^malware\b/i.test(p.reason) ? md(sentence(p.reason), 320) : `Malware: ${md(p.reason, 320)}`
  const action = p.use ? `Change to ${aged(p.use, '', true)}${p.useAge ? ` (${md(p.useAge)} old)` : ''}.` : 'Remove it.'
  const notes = (p.notes ?? []).filter((n) => !/^\S+ is a later version that no malware report names$/.test(n)).map(hint)
  return [problem, [placeholder ? action : `${action} ${STOLEN}`, ...notes].join('<br>')]
}

function missingWords(p) {
  const text = p.reason.startsWith(`${p.eco}/${p.name} `) ? p.reason.slice(p.eco.length + p.name.length + 2) : p.reason
  return md(sentence(text.replace(' (possible hallucination or slopsquatting)', ': maybe a typing error, or a name that an AI tool invented')), 320)
}

function urgentSection(out, report) {
  const list = [
    ...report.malware.map((p) => [linked(name(p), p) + ` ${md(p.version)}`, ...malwareWords(p)]),
    ...report.wrong.map((p) => [`${name(p)} ${md(p.version)}`, `The lockfile downloads something else: ${md(p.wrong, 320)}`, `Ask the author why. Then create the entry again in ${md(p.path)}.`]),
    ...report.missing.map((p) => [`${name(p)} ${md(p.version)}`, [missingWords(p), ...p.notes.map(hint)].join('<br>'), isRemoved(p) ? 'Do not install it, also not from a cache or another source. Change to another version or package.' : 'Check the name and the version. Is it your private package? Add it to the input `skip`.']),
  ]
  if (!list.length) return
  out.push(`### 🛑 Fix before you merge (${list.length})`, '')
  table(out, ['Package', 'Problem', 'What to do'], list, (cells) => cells)
}

/** Why a vulnerable package should change: one sentence per line. */
const why = (p) => [`${COLOUR.get(worst(p)) ?? ''}${linked(md(p.reason), p)}`, ...p.notes.map(hint)].join('<br>')

function vulnerableSection(out, report, config) {
  if (!report.vulnerable.length) return
  const rank = (p) => (RANK.indexOf(worst(p)) + RANK.length + 1) % (RANK.length + 1) // a level we do not know comes last
  out.push(`### ⚠️ Known vulnerabilities (${report.vulnerable.length})`, '')
  if (!config.failOn.has('vulnerable')) out.push('These do not fail the job. Update them soon.', '')
  table(out, ['Package', 'Your version', 'Change to', 'Why'], [...report.vulnerable].sort((a, b) => rank(a) - rank(b)),
    (p) => [name(p), aged(p.version, p.age), p.use ? aged(p.use, p.useAge, true) : 'No version to propose', why(p)])
}

function notedSection(out, report) {
  if (!report.noted.length) return
  const young = report.noted.filter((p) => p.young)
  const others = report.noted.filter((p) => p.notes.some((n) => n !== p.young))
  const full = (text) => `- ${text}`
  out.push(`### 👀 No known problem, but look at these (${report.noted.length})`, '')
  if (young.length) {
    out.push(`**Very new versions.** ${WHY_YOUNG}.`, '')
    rows(out, young, (p) => `- ${name(p)} ${md(p.version)}: ${hint(p.young.replace(`. ${WHY_YOUNG}`, ''))}`, full)
  }
  if (others.length) {
    if (young.length) out.push('**Other hints**', '')
    rows(out, others, (p) => `- ${name(p)} ${md(p.version)}: ${p.notes.filter((n) => n !== p.young).map(hint).join('. ')}`, full)
  }
}

function gapsSection(out, report) {
  if (!report.notChecked) return
  out.push(`### ❔ Not checked (${report.notChecked})`, '', 'We have no answer for these. Look at them yourself before you merge.', '')
  table(out, ['Where', 'Why', 'How many', 'Which'], [...report.gaps.values()], (g) => {
    const rest = g.names.length && g.count - g.names.length
    return [g.group === 'service' ? 'our service' : md(g.group), md(g.why), g.count, g.names.map((n) => md(n, 320)).join(', ') + (rest ? ` **and ${rest} more**` : '')]
  })
}

/** What the service says of a gap in its own data, each sentence once. */
function dataGapSection(out, report) {
  if (!report.dataGaps.size) return
  out.push('### ℹ️ Our data has a gap', '', 'We know that some records are missing or outdated in our data, so the result can be incomplete. Run the check again later.', '')
  rows(out, [...report.dataGaps], (text) => `- ${md(text, 400)}`, (text) => `- ${text}`)
}

function detailsSection(out, report, config) {
  out.push('<details><summary>Details of this run</summary>', '')
  if (report.files.length) {
    out.push('**Changed lockfiles**', '')
    table(out, ['File', 'Packages', 'New or changed', 'Compared with'], report.files, (f) => [md(f.path), f.entries, f.fresh, md(f.before)])
  } else out.push('No changed lockfile was read. The README of the action lists the supported files.', '')
  out.push(`- Sent to [security.vordix.ai](${SITE}): ecosystem, name and version of ${many(report.sent, 'package')}. Nothing else.`,
    `- The job fails for (\`fail-on\`): ${md([...config.failOn].join(', '))}.`,
    `- The job fails when something was not checked (\`fail-closed\`): ${config.failClosed ? 'yes' : 'no'}.`, '', '</details>', '')
}

/**
 * Builds the job summary in Markdown.
 * @param {object} report the counts and lists of the run
 * @param {{failOn: Set<string>, failClosed: boolean}} config the settings
 * @param {{failed: boolean, why: string[], count: number, also: string[]}} outcome the result and its reasons
 * @returns {string} the Markdown text; its first line is the result in one sentence
 */
export function summaryOf(report, config, outcome) {
  const out = Object.assign([`## ${resultLine(report, outcome, true)}`, ''], { size: 5000 })
  const counts = glance(report)
  if (counts) out.push(counts, '')
  urgentSection(out, report)
  vulnerableSection(out, report, config)
  notedSection(out, report)
  gapsSection(out, report)
  dataGapSection(out, report)
  if (report.clean) out.push(`"No known problem" means: our sources list nothing about ${report.clean === 1 ? 'this package' : `these ${report.clean} packages`}. It is not proof of safety.`, '')
  detailsSection(out, report, config)
  return out.join('\n')
}
