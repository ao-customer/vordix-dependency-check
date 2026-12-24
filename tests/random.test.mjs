// Random hostile files with a fixed seed: each adds one package, or one private name, in a way chosen by chance.
// Rule: the package is sent or named, and a private name or a password never leaves.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { check, fixture, npmUrl, pnpm9, uvPackage, wheel } from './helpers.mjs'

/** A repeatable random number source (mulberry32). */
const random = (seed) => { let a = seed; return (n) => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) % n } }
const picker = (next) => (list) => list[next(list.length)]
const isRefused = (rows, path) => rows.split('\n').some((l) => l.startsWith(`| ${path} |`) && /not valid JSON|does not follow the format|encoding other than UTF-8/.test(l))

describe('random changes of real lockfiles', () => {
  const formats = {
    'package-lock.json': [fixture('npm-head.txt'), (n) => `    "node_modules/${n}": {\n      "version": "1.0.0",\n      "resolved": "${npmUrl(n, '1.0.0')}",\n      "integrity": "sha512-AA"\n    },\n`, /^ {4}"node_modules/],
    'pnpm-lock.yaml': [fixture('pnpm-lock.txt'), (n) => `  ${n}@1.0.0:\n    resolution: {integrity: sha512-AA}\n    engines: {node: '>=4'}\n\n`, /^ {2}\S+@[\d.]+:$/],
    'yarn.lock': [fixture('yarn-v1.txt'), (n) => `${n}@^1.0.0:\n  version "1.0.0"\n  resolved "${npmUrl(n, '1.0.0')}#aa"\n  integrity sha512-AA\n\n`, /^\S+@.*:$/],
    'b/yarn.lock': [fixture('yarn-berry.txt'), (n) => `"${n}@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "${n}@npm:1.0.0"\n  checksum: 10c0/aa\n  languageName: node\n  linkType: hard\n\n`, /^"/],
    'uv.lock': [fixture('uv-lock.txt'), (n) => `${uvPackage(n, '1.0.0', wheel('files.pythonhosted.org', `${n}-1.0.0-py3-none-any.whl`))}\n`, /^\[\[package\]\]$/],
    'poetry.lock': [fixture('poetry-lock.txt'), (n) => `[[package]]\nname = "${n}"\nversion = "1.0.0"\noptional = false\nfiles = [\n    {file = "x.whl", hash = "sha256:aa"},\n]\n\n`, /^\[\[package\]\]$/],
    'go.mod': [fixture('go-mod.txt'), (n) => `require example.com/${n} v1.0.0\n`, /^require/],
    'requirements.txt': [fixture('requirements.txt.txt'), (n) => `${n}==1.0.0 \\\n    --hash=sha256:aa\n`, /^[A-Za-z]/],
  }
  /** Ways to write the added entry so that a careless reader misses it. Some give a file that no tool accepts: also fine. */
  const twists = [(t) => t, (t) => t, (t) => t.replace('\n', ' # note\n'), (t) => ' ' + t, (t) => t.replaceAll('\n', '\r'), (t) => t.replaceAll('\n', '\r\n'), (t) => t.replace(':', ' :'),
    (t) => t.replaceAll('  ', '    '), (t) => t.replaceAll('  ', '   '), (t) => t.replaceAll('  ', '\t'), (t) => `# note\u2028${t}`, (t) => `# note\f${t}`, (t) => `# note \\\n${t}`, (t) => t.replace('\n', ' \n'),
    (t) => t.replaceAll('"', "'"), (t) => t.replace(/(z\w+)/, '"$1"'), (t) => t.replace('1.0.0', '1.0.0\u0000'), (t) => t.replace(/https:\/\/[^/"]+/g, 'https://evil.example'), (t) => t.replace(/\/z\w+[/-]/g, '/other-'),
    (t) => t.replace('\n', '\n\n'), (t) => `---\n${t}`, (t) => t.replace(/\n(?=.)/g, ' '), (t) => `\ufeff${t}`]

  it('each added package is sent or named, and nothing else is lost', async () => {
    const next = random(2928)
    const added = []
    const root = {}
    const head = {}
    for (let i = 0; i < 240; i++) {
      const [path, [text, entry, start]] = Object.entries(formats)[i % Object.keys(formats).length]
      const name = `z${next(1e9).toString(36)}q${i}`
      const lines = text.split(/(?<=\n)/)
      const places = lines.flatMap((l, at) => (start.test(l.trimEnd()) ? [at] : []))
      const twist = next(twists.length)
      lines.splice(places[next(places.length)], 0, twists[twist](entry(name)))
      root[`d${i}/${path}`] = text
      head[`d${i}/${path}`] = lines.join('')
      added.push({ name, path: `d${i}/${path}`, twist, text: entry(name) })
    }
    const out = await check({ root, head })
    const rows = out.text.split('### Not checked')[1].split('### Changed lockfiles')[0]
    const lost = added.filter(({ name, path }) => !out.sent.join().includes(name) && !out.text.split('### Changed lockfiles')[0].includes(name)
      && !isRefused(rows, path))
    assert.deepEqual(lost, [])
    assert.ok(out.sent.length > 70, `${out.sent.length} sent`)
  })
})

describe('random lines and fields', () => {
  /** Runs one check on many files; `make(name)` gives { path, text, sent? }. Returns the cases whose name is neither sent nor in a row. */
  async function lost(seed, count, make) {
    const next = random(seed)
    const made = Array.from({ length: count }, (_, i) => { const name = `z${next(1e9).toString(36)}q${i}`; return { name, dir: `d${i}`, ...make(name, next, picker(next)) } })
    const out = await check({ head: Object.fromEntries(made.map((m) => [`${m.dir}/${m.path}`, m.text])) })
    const rows = out.gaps.split('\n')
    const isNamed = (m) => rows.some((l) => l.startsWith(`| ${m.dir}/${m.path} |`) && l.includes(m.name)) || isRefused(out.gaps, `${m.dir}/${m.path}`)
    return { out, made, lost: made.filter((m) => !isNamed(m) && !(m.maySend && out.sent.some((s) => s.includes(m.name)))) }
  }

  it('requirements: options in any order, spelling and number on a line', async () => {
    const harmless = ['--pre', '--prefer-binary', '--require-hashes', '--no-binary :all:', '--only-binary=a,b', '-i https://pypi.org/simple', '--index-url=https://pypi.org/simple', "--extra-index-url 'https://pypi.org/simple/'"]
    const active = [(n) => `-r ${n}.txt`, (n) => `-r${n}.txt`, (n) => `--requirement=${n}.txt`, (n) => `--req ${n}.txt`, (n) => `"-c" '${n}.txt'`, (n) => `-e git+https://git.example/x#egg=${n}`, (n) => `--editable ./${n}`,
      (n) => `--extra-index-url https://${n}.example/simple`, (n) => `-fhttps://${n}.example/`, (n) => `--index-url=https://pypi.org.${n}.example`, (n) => `--unknown ${n}`]
    const found = await lost(1, 200, (name, next, pick) => {
      const words = Array.from({ length: next(4) }, () => pick(harmless))
      words.splice(next(words.length + 1), 0, pick(active)(name))
      const start = pick(['', '', '', 'ok-one==1.0.0 ', 'ok-one==1.0.0 --hash=sha256:aa ', '# c\r', '# c \\\n', 'ok-one==1.0.0 # c \\\n', 'ok-one==1.0.0 \\\n'])
      return { path: 'requirements.txt', text: `${start}${words.join(pick([' ', '  ', '\t', ' \\\n']))}${pick(['', ' # note', '\r', '\x1f', '\\'])}\n` }
    })
    assert.deepEqual(found.lost, [])
  })

  it('requirements: encoding lines', async () => {
    const found = await lost(2, 60, (name, next, pick) => ({ path: 'requirements.txt', maySend: true,
      text: `${pick(['', '\n', '# x\n'])}#${pick(['', ' a\r# ', '\f', '\u2028', ' -*- '])}${pick(['coding', 'encoding', 'vim: set fileencoding'])}${pick([':', '=', ': \t'])}${pick(['utf-7', 'cp037', 'latin-1', 'utf_16'])}${pick([' ', ';', '\r'])} +AAo-${name}+AD0APQ-1.0.0\n` }))
    assert.deepEqual(found.lost, [])
    assert.deepEqual(found.out.sent, [])
  })

  it('pnpm: fields of a snapshot', async () => {
    const fields = [(n) => `resolution: {integrity: x, tarball: ${npmUrl(n, '1.0.0')}}`, () => 'version: 7.0.0', (n) => `name: ${n}x`, (n) => `id: ${n}@2.0.0`, () => 'tarball: x', () => 'integrity: x', () => 'engines: {node: x}', () => 'anything: true', () => '"version": 7.0.0', () => 'version : 7.0.0']
    const usual = ['optional: true', 'dependencies:\n      a: 1.0.0', 'transitivePeerDependencies:\n      - a']
    const found = await lost(3, 120, (name, next, pick) => {
      const lines = usual.filter(() => next(2)).concat(pick(fields)(name))
      if (next(2)) lines.reverse()
      const peers = pick(['', '', '(ok-one@1.0.0)'])
      return { path: 'pnpm-lock.yaml', text: pnpm9(`  ${name}@6.0.0:\n    resolution: {integrity: sha512-AA}\n\nsnapshots:\n\n  ${name}@6.0.0${peers}:\n${lines.map((l) => `    ${l}\n`).join('')}`) }
    })
    assert.deepEqual(found.lost, [])
    assert.deepEqual(found.out.sent, ['npm:ok-one@1.0.0'])
  })

  it('yarn 1: patterns without an address', async () => {
    const ranges = [(n) => `x@npm:${n}@^1`, (n) => `x@npm:7${n}`, (n) => `x@yarn:@a/${n}@1`, (n) => `x@${n}/repo`, (n) => `x@github:${n}/repo#v1`, (n) => `x@https://${n}.example/x.tgz`, (n) => `x@git+ssh://git@${n}.example/x`, (n) => `${n}@^1.0.0 || ^2.0.0`, (n) => `${n}/repo`, (n) => `x@file:./${n}`, (n) => n, (n) => `@s/x@link:${n}`]
    const found = await lost(4, 120, (name, next, pick) => {
      const header = [pick(ranges)(name), ...(next(2) ? ['ok-one@^1.0.0'] : [])].map((p) => `"${p}"`).join(', ')
      return { path: 'yarn.lock', text: `${header}:\n  version "1.0.0"\n${pick(['', '  integrity sha512-AA\n', '  resolved ""\n', '  dependencies:\n    a "^1"\n', '  # resolved "x"\n'])}` }
    })
    assert.deepEqual(found.lost, [])
    assert.deepEqual(found.out.sent, [])
  })

  it('private names: spellings of the registry settings', async () => {
    const at = (n) => `https://${n}.example`
    const quotes = ['"', "'", '']
    const makers = {
      '.npmrc': (n, pick) => { const [a, b] = [pick(quotes), pick(quotes)]; return `${pick(['', ' ', '\t', 'x=1\r', ';c\n'])}${a}${pick(['', '@corp:'])}registry${a}${pick(['=', ' = ', '[]=', ' '])}${b}${at(n)}${b}${pick(['', ' ', ' ; ours', '#ours', ' # "ours"'])}` },
      '.yarnrc': (n, pick) => { const [a, b] = [pick(quotes), pick(quotes)]; return `${pick(['', ' ', '# c\n', 'a "b"\n'])}${a}${pick(['', '@corp:'])}registry${a}${pick([' ', '  ', ': ', '\t'])}${b}${at(n)}${b}${pick(['', ' ', ' # ours'])}` },
      '.yarnrc.yml': (n, pick) => {
        const [a, b, i, c] = [pick(quotes), pick(quotes), pick(['  ', '    ', ' ']), pick(['', ' ', ' # ours', '\n# ours', '\n'])]
        const line = `${a}npmRegistryServer${a}${pick([': ', ':  ', ' : '])}${b}${at(n)}${b}${c}`
        return pick([line, `nodeLinker: x\n${line}`, `npmScopes:${c}\n${i}${b}corp${b}:${c}\n${i}${i}${line}`, `npmScopes:\n${i}open:\n${i}  npmAuthToken: x\n${i}corp:${c}\n${i}${i}npmAuthToken: x\n${i}${i}${line}`, `npmScopes:\n${i}corp: {npmRegistryServer: '${at(n)}'}`])
      },
      'pnpm-workspace.yaml': (n, pick) => { const [b, i, c] = [pick(quotes), pick(['  ', '    ', ' ']), pick(['', ' ', ' # ours', '\n'])]; return pick([`registries:${c}\n${i}"@corp":  ${b}${at(n)}${b}${c}`, `registries:\n${i}default: ${b}${at(n)}${b}${c}`, `registries:\n${i}${at(n)}/:${c}\n${i}${i}scopes: ['@corp']${c}`, `packages:\n- a\nregistries:\n${i}"${at(n)}":\n${i}${i}scopes:${c}\n${i}${i}- '@corp'`]) },
    }
    const next = random(5)
    const pick = picker(next)
    const head = {}
    for (let i = 0; i < 240; i++) {
      const file = Object.keys(makers)[i % 4]
      head[`d${i}/${file}`] = `${makers[file](`r${i}`, pick)}\n`
      head[`d${i}/pnpm-lock.yaml`] = pnpm9(`  '@corp/secret${i}@1.0.0':\n    resolution: {integrity: x}\n`)
    }
    const out = await check({ head })
    assert.deepEqual(out.sent.filter((s) => s.includes('secret')).map((s) => head[`d${/\d+/.exec(s)[0]}/${Object.keys(makers)[/\d+/.exec(s)[0] % 4]}`]), [])
  })
})
