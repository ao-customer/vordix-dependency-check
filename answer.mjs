/**
 * The answer of the service to one batch: its verdicts, one per package. A long answer names packages with the same
 * verdict in a group, or gives young versions a short mark and says once what it means. Any field can be missing or odd.
 */
import { clean } from './report.mjs'

const texts = (list) => (Array.isArray(list) ? list.filter((text) => typeof text === 'string') : [])

const groupsOf = (list) => (Array.isArray(list) ? list.filter((group) => typeof group?.verdict === 'string' || typeof group?.note === 'string') : [])

/** The packages of a group; some are named by the start they share (`by_prefix`). */
const namesOf = (group) => [...texts(group.packages), ...Object.entries(group.by_prefix ?? {}).flatMap(([start, rest]) => texts(rest).map((name) => start + name))]

/** One verdict per package: the rows, and the packages of `too_new_to_judge` and `verdict_groups`. */
function verdictsOf(answer) {
  const young = groupsOf(answer.too_new_to_judge)
  const marks = new Map(young.filter((group) => group.age_note).map((group) => [group.age_note, group.note]))
  return [
    ...answer.verdicts.map((v) => (marks.has(v?.age_note) ? { ...v, age_note: marks.get(v.age_note) } : v)),
    ...young.flatMap((group) => namesOf(group).map((name) => ({ package: name, verdict: 'no_known_problem', age_note: group.note }))),
    ...groupsOf(answer.verdict_groups).filter((group) => typeof group.verdict === 'string')
      .flatMap(({ verdict, reason, warnings, ...group }) => namesOf(group).map((name) => ({ package: name, verdict, reason, warnings }))),
  ]
}

/**
 * Reads the body of an answer.
 * @param {string} body the body of HTTP 200, JSON or one server-sent event; any other text throws
 * @returns {{verdicts?: object[], dataGap?: string, error?: string}} the verdicts with the service's sentence on a gap in its data, or why it refused the request
 */
export function readAnswer(body) {
  const data = body.trimStart().startsWith('{') ? body : body.split('\n').find((l) => l.startsWith('data:'))?.slice(5) ?? ''
  const result = JSON.parse(data)?.result
  const text = result?.content?.[0]?.text
  if (typeof text !== 'string') throw new Error('unreadable answer')
  if (result.isError) return { error: clean(text, 200) }
  const answer = JSON.parse(text)
  if (!Array.isArray(answer?.verdicts)) throw new Error('unreadable answer')
  return { verdicts: verdictsOf(answer), dataGap: typeof answer.data_gap === 'string' ? answer.data_gap : '' }
}
