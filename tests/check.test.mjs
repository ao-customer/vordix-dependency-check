// Tests of the action: real lockfile excerpts, a git repository made in each test, a local stub of the service.
// hostile.test.mjs has the cases where the pull request tries to hide a package.
// Run: node --test tests/   (in this folder; the PR gate runs it through 15-security/web `npm test`).
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { askBatch, run } from '../check.mjs'
import { parseLockfile } from '../lockfiles.mjs'
import { parseSettings } from '../registry-settings.mjs'
import { clean, md } from '../report.mjs'
import { HERE, check, fixture, git, label, npmLock, plainText, reply, repo, sent, smart, stub } from './helpers.mjs'

const SCRIPT = join(HERE, '..', 'check.mjs')
const noSleep = { sleep: async () => {} }

/** The summary without the tags and links that we write ourselves, the folded part only once: nothing else in it may render. */
const ours = (text) => ['<details>', '</details>', '<summary>', '</summary>'].reduce((t, tag) => t.replace(tag, ''), text)
  .replace(/<br>|<span>[@$]<\/span>|\]\(https:\/\/security\.vordix\.ai[\w/@%.-]*\)/g, '')

describe('action.yml', () => {
  const yml = readFileSync(join(HERE, '..', 'action.yml'), 'utf8')
  it('runs this script on Node 24 and has the four inputs the script reads', () => {
    assert.match(yml, /^ {2}using: node24$/m)
    assert.match(yml, /^ {2}main: check\.mjs$/m)
    const inputs = [...yml.matchAll(/^ {2}([a-z-]+):$/gm)].map((m) => m[1]).filter((n) => !['using', 'main'].includes(n))
    assert.deepEqual(inputs, ['fail-on', 'fail-closed', 'skip', 'working-directory'])
    assert.match(yml, /fail-on:[\s\S]*?default: malware,not-existing/)
  })
})

describe('text safety', () => {
  it('cleans control characters and workflow commands', () => {
    assert.equal(clean('::error::pwn\nline2\u202e\u0000'), ': :error: :pwn line2')
    assert.equal(clean('##[error]x'), '# #[error]x')
    assert.ok(clean('a'.repeat(500)).length < 210)
  })
  it('escapes Markdown and HTML', () => {
    const full = md('<img src=x onerror=1> [a](http://x) `c` | @team $x$ *b* & ![i]')
    assert.ok(full.includes('<span>@</span>team') && full.includes('<span>$</span>x<span>$</span>'), full)
    const out = full.replace(/<span>[@$]<\/span>/g, '')
    assert.ok(!/[<>]/.test(out) && out.includes('\\|'), out)
    assert.ok(!/(^|[^\\])[[\]()`*|@]/.test(out.replace(/&[a-z]+;/g, '')), out)
  })
})

const names = (r) => r.entries.filter((e) => !e.skip).map((e) => `${e.name}@${e.version}`)
const skipped = (r) => Object.fromEntries(r.entries.filter((e) => e.skip).map((e) => [e.name, e.skip]))

describe('parsers on real lockfile excerpts: npm, pnpm, yarn', () => {
  it('npm lock v3: registry, other registry, link, git', () => {
    const r = parseLockfile('package-lock.json', fixture('npm-head.txt'))
    assert.deepEqual(names(r).sort(), ['@scoped/dep@1.0.0', 'is-number@6.0.0', 'is-odd@3.0.1', 'left-pad@1.3.0'])
    assert.match(skipped(r)['@corp/tool'], /another registry \(npm\.corp\.example\)/)
    assert.equal(skipped(r).app, 'workspace or local package')
    assert.equal(skipped(r)['from-git'], 'git, path or URL source')
  })
  it('npm lock v1: nested, alias, git, bundled', () => {
    const v1 = { lockfileVersion: 1, dependencies: {
      a: { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', dependencies: { b: { version: '2.0.0', bundled: true } } },
      c: { version: 'npm:@real/c@3.0.0', resolved: 'https://registry.npmjs.org/@real/c/-/c-3.0.0.tgz' },
      d: { version: 'git+ssh://git@github.com/example/d.git#abc', from: 'd@example/d' } } }
    const r = parseLockfile('package-lock.json', JSON.stringify(v1))
    assert.deepEqual(names(r).sort(), ['@real/c@3.0.0', 'a@1.0.0', 'b@2.0.0'])
    assert.equal(skipped(r).d, 'git, path or URL source')
  })
  it('npm lock v2: the copy for npm 6 gives no second entry', () => {
    const entry = { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity: 'sha512-A' }
    const lock = { lockfileVersion: 2, packages: { '': {}, 'node_modules/a': entry }, dependencies: { a: entry } }
    assert.deepEqual(names(parseLockfile('package-lock.json', JSON.stringify(lock))), ['a@1.0.0'])
  })
  it('a file without a package list is refused with a reason', () => {
    assert.throws(() => parseLockfile('package-lock.json', '{"lockfileVersion":3}'), /no package list/)
    assert.throws(() => parseLockfile('uv.lock', 'version = 1\n'), /no package list/)
  })
  it('pnpm v9', () => {
    const r = parseLockfile('pnpm-lock.yaml', fixture('pnpm-lock.txt'))
    assert.deepEqual(names(r), ['is-number@6.0.0', 'is-odd@3.0.1', 'react-dom@18.3.1'])
    assert.match(skipped(r)['@corp/internal'], /another registry/)
    assert.match(skipped(r).foo, /another registry \(codeload\.github\.com\)/)
  })
  it('pnpm v5 and v6 keys', () => {
    const v5 = parseLockfile('pnpm-lock.yaml', "lockfileVersion: 5.4\n\npackages:\n\n  /@babel/core/7.0.0_@babel+x@1.0.0:\n    resolution: {integrity: x}\n  /left-pad/1.3.0:\n    resolution: {integrity: y}\n")
    assert.deepEqual(names(v5), ['@babel/core@7.0.0', 'left-pad@1.3.0'])
    const v6 = parseLockfile('pnpm-lock.yaml', "lockfileVersion: '6.0'\n\npackages:\n\n  /react-dom@18.3.1(react@18.3.1):\n    resolution: {integrity: y}\n")
    assert.deepEqual(names(v6), ['react-dom@18.3.1'])
    const digit = parseLockfile('pnpm-lock.yaml', "lockfileVersion: '6.0'\n\npackages:\n\n  /@a/7zip@1.0.0:\n    resolution: {integrity: y}\n")
    assert.deepEqual(names(digit), ['@a/7zip@1.0.0'])
  })
  it('pnpm 13: two documents, the second one is JSON with commas after the last item', () => {
    const r = parseLockfile('pnpm-lock.yaml', fixture('pnpm-13.txt'))
    assert.deepEqual(names(r), ['@pnpm/exe.linux-x64@12.30.1', 'js-tokens@4.0.0', 'picocolors@1.1.1'])
    assert.equal(skipped(r)['local-dep'], 'git, path or URL source')
    assert.deepEqual(r.unread, [])
  })
  it('pnpm: a package that depends on "type", "repo" or "directory" is a normal package', () => {
    const r = parseLockfile('pnpm-lock.yaml', "lockfileVersion: 5.4\n\npackages:\n\n  /a/1.0.0:\n    resolution: {integrity: x}\n    dependencies:\n      type: 1.2.0\n      repo: 1.0.0\n      directory: 1.0.0\n")
    assert.deepEqual(names(r), ['a@1.0.0'])
  })
})

describe('parsers on real lockfile excerpts: Python and Go', () => {
  it('uv.lock: own project, other index, git', () => {
    const r = parseLockfile('uv.lock', fixture('uv-lock.txt'))
    assert.deepEqual(names(r), ['certifi@2024.8.30', 'requests@2.32.3'])
    assert.match(skipped(r)['internal-lib'], /another index \(pypi\.corp\.example\)/)
    assert.equal(skipped(r).demo, 'workspace or local package')
    assert.equal(skipped(r)['from-git'], 'git, path or URL source')
  })
  it('poetry.lock: private source', () => {
    const r = parseLockfile('poetry.lock', fixture('poetry-lock.txt'))
    assert.deepEqual(names(r), ['certifi@2024.8.30', 'requests@2.32.3'])
    assert.equal(skipped(r)['corp-lib'], 'another index (pypi.corp.example)')
  })
  it('pylock.toml', () => {
    const r = parseLockfile('pylock.toml', 'lock-version = "1.0"\n[[packages]]\nname = "attrs"\nversion = "25.1.0"\nwheels = [{ url = "https://files.pythonhosted.org/packages/aa/attrs-25.1.0-py3-none-any.whl", hashes = {sha256 = "aa"}}]\n[[packages]]\nname = "corp"\nversion = "1.0"\nindex = "https://pypi.corp.example/simple"\n')
    assert.deepEqual(names(r), ['attrs@25.1.0'])
    assert.match(skipped(r).corp, /another index/)
  })
  it('yarn v1 aliases: the real name', () => {
    const r = parseLockfile('yarn.lock', '"cliui8@npm:cliui@^8.0.0", cliui@^8.0.0:\n  version "8.0.1"\n  resolved "https://registry.yarnpkg.com/cliui/-/cliui-8.0.1.tgz#aa"\n')
    assert.deepEqual(names(r), ['cliui@8.0.1'])
  })
  it('yarn v1 and Berry', () => {
    const v1 = parseLockfile('yarn.lock', fixture('yarn-v1.txt'))
    assert.deepEqual(names(v1), ['@babel/code-frame@7.24.7', 'is-odd@3.0.1'])
    assert.match(skipped(v1)['private-lib'], /another registry/)
    const berry = parseLockfile('yarn.lock', fixture('yarn-berry.txt'))
    assert.deepEqual(names(berry), ['is-odd@3.0.1'])
    assert.equal(Object.keys(skipped(berry)).length, 2) // workspace, patch
  })
  it('go.mod: replace to a path and to another module', () => {
    const r = parseLockfile('go.mod', fixture('go-mod.txt'))
    assert.deepEqual(names(r), ['github.com/google/uuid@v1.6.0', 'golang.org/x/text@v0.3.7', 'corp.example.com/internal/lib@v1.0.0', 'example.com/fork@v1.0.1', 'github.com/pkg/errors@v0.9.1'])
    assert.equal(skipped(r)['example.com/local'], 'local path (replace)')
  })
  it('requirements.txt: exact pins only, and a named entry for each other line', () => {
    const r = parseLockfile('requirements.txt', fixture('requirements.txt.txt'))
    assert.deepEqual(names(r), ['requests@2.32.3', 'certifi@2024.8.30', 'Django@4.2.0'])
    assert.deepEqual(Object.keys(skipped(r)), ['flask', 'numpy', '-r other.txt', '-e ./local', 'git']) // the index line names PyPI
    const other = parseLockfile('requirements-dev.txt', '--extra-index-url https://user:secret@pypi.corp.example/simple\nrequests==2.32.3\n')
    assert.match(other.entries[1].skip, /another index \(pypi\.corp\.example\)/)
    assert.ok(other.entries.every((e) => !`${e.name} ${e.version} ${e.skip}`.includes('secret')))
  })
})

describe('registry settings of npm, pnpm and yarn', () => {
  it('.npmrc: scopes and the default registry; tokens are never read', () => {
    const r = parseSettings('.npmrc', '@corp:registry=https://npm.corp.example/\n@pub:registry=https://registry.npmjs.org/\n//npm.corp.example/:_authToken=abc\n')
    assert.deepEqual([...r.scopes], ['@corp'])
    assert.equal(parseSettings('.npmrc', 'registry=https://npm.corp.example/').all, true)
  })
  it('.yarnrc.yml, .yarnrc and pnpm-workspace.yaml name private scopes too', () => {
    const scopes = (name, text) => { const r = parseSettings(name, text); return [r.all, ...r.scopes] }
    assert.deepEqual(scopes('.yarnrc.yml', 'nodeLinker: node-modules\nnpmScopes:\n  corp:\n    npmRegistryServer: "https://npm.corp.example"\n  open:\n    npmRegistryServer: "https://registry.yarnpkg.com"\n'), [false, '@corp'])
    assert.deepEqual(scopes('.yarnrc.yml', 'npmRegistryServer: "https://npm.corp.example"\n'), [true])
    assert.deepEqual(scopes('.yarnrc', '"@corp:registry" "https://npm.corp.example"\n'), [false, '@corp'])
    assert.deepEqual(scopes('pnpm-workspace.yaml', 'packages:\n  - app\nregistries:\n  default: https://registry.npmjs.org/\n  "@corp": https://npm.corp.example/\n'), [false, '@corp'])
    assert.deepEqual(scopes('pnpm-workspace.yaml', 'registries:\n  https://npm.corp.example/:\n    serverType: artifactory\n    scopes: ["@corp", "@team"]\n  https://registry.npmjs.org/:\n    scopes: ["@open"]\n'), [false, '@corp', '@team'])
    assert.deepEqual(scopes('.yarnrc.yml', 'npmScopes: {corp: {npmRegistryServer: "https://npm.corp.example"}}\n'), [true])
  })
})

describe('the check of a pull request', () => {
  it('sends only the new public packages and reports the rest as not checked', async () => {
    const s = await stub(smart)
    const r = repo({ root: { 'package-lock.json': fixture('npm-base.txt') }, head: { 'package-lock.json': fixture('npm-head.txt'), '.npmrc': '@scoped:registry=https://npm.corp.example/\n' } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.equal(out.code, 0)
    assert.deepEqual(sent(s), ['npm:left-pad@1.3.0']) // is-odd, is-number: not new; @scoped: .npmrc; @corp: other registry
    assert.match(out.summary, /Passed/)
    assert.match(out.summary, /another registry \\\(npm\\.corp\\.example\\\)/)
    assert.match(out.summary, /registry set in \\.npmrc/)
    assert.match(out.summary, /not proof of safety/)
    assert.ok(!/\bsafe\b/i.test(out.summary.replace(/not proof of safety/g, '')))
  })

  it('fails on malware and on a package that does not exist; lists vulnerable ones and passes', async () => {
    const s = await stub(smart)
    const r = repo({ head: { 'package-lock.json': npmLock({ 'evil-malware': '1.0.0', ghost: '1.0.0', 'vuln-lib': '2.0.0' }) } })
    const env = { ...r.env, VORDIX_SECURITY_URL: s.url }
    const out = await run(env, { cwd: r.dir })
    assert.equal(out.code, 1)
    assert.match(out.line, /Failed: 1 package with malware, 1 package that does not exist$/)
    assert.match(out.summary, /^## ❌ Failed: 2 problems to solve\n/)
    assert.match(out.summary, /### ⚠️ Known vulnerabilities \(1\)/)
    assert.match(out.summary, /9\\\.9\\\.9/)
    assert.equal((await run({ ...env, 'INPUT_FAIL-ON': 'malware' }, { cwd: r.dir })).code, 1)
    assert.equal((await run({ ...env, 'INPUT_FAIL-ON': 'not-existing,vulnerable' }, { cwd: r.dir })).code, 1)
    assert.equal((await run({ ...env, 'INPUT_FAIL-ON': 'none' }, { cwd: r.dir })).code, 0)
  })

  it('fails on vulnerable only when asked', async () => {
    const s = await stub(smart)
    const r = repo({ head: { 'go.mod': 'module x\n\ngo 1.22\n\nrequire example.com/vuln-lib v1.0.0\n' } })
    const env = { ...r.env, VORDIX_SECURITY_URL: s.url }
    assert.equal((await run(env, { cwd: r.dir })).code, 0)
    assert.equal((await run({ ...env, 'INPUT_FAIL-ON': 'vulnerable' }, { cwd: r.dir })).code, 1)
  })

  it('works for a new lockfile, a renamed lockfile, and ignores what the base branch added since', async () => {
    const s = await stub(smart)
    const r = repo({
      root: { 'old/package-lock.json': npmLock({ a: '1.0.0', c: '1.0.0', d: '1.0.0', e: '1.0.0', f: '1.0.0', g: '1.0.0' }) },
      main: { 'package-lock.json': npmLock({ 'added-on-main': '1.0.0' }) },
      head: { 'old/package-lock.json': null, 'new/package-lock.json': npmLock({ a: '1.0.0', b: '2.0.0', c: '1.0.0', d: '1.0.0', e: '1.0.0', f: '1.0.0', g: '1.0.0' }), 'uv.lock': fixture('uv-lock.txt') },
    })
    await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.deepEqual(sent(s), ['npm:b@2.0.0', 'pypi:certifi@2024.8.30', 'pypi:requests@2.32.3'])
  })

  it('batches 15 at a time and sends no duplicate', async () => {
    const s = await stub(smart)
    const many = Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`pkg-${i}`, '1.0.0']))
    const r = repo({ head: { 'package-lock.json': npmLock(many), 'a/package-lock.json': npmLock({ 'pkg-0': '1.0.0' }) } })
    await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.deepEqual(s.seen.map((b) => b.length), [15, 15, 10])
    assert.equal(new Set(sent(s)).size, 40)
  })

})

describe('settings and other files', () => {
  it('skip input, GOPRIVATE and working-directory', async () => {
    const s = await stub(smart)
    const r = repo({ head: {
      'go.mod': 'module x\n\ngo 1.22\n\nrequire (\n\tcorp.example.com/a v1.0.0\n\tgithub.com/pkg/errors v0.9.1\n\tgithub.com/skipme/x v1.0.0\n)\n',
      'sub/package-lock.json': npmLock({ 'in-sub': '1.0.0' }),
    } })
    const env = { ...r.env, VORDIX_SECURITY_URL: s.url, GOPRIVATE: '*.example.com', INPUT_SKIP: 'github.com/skipme' }
    const out = await run(env, { cwd: r.dir })
    assert.deepEqual(sent(s), ['go:github.com/pkg/errors@v0.9.1', 'npm:in-sub@1.0.0'])
    assert.match(out.summary, /listed in GOPRIVATE/)
    assert.match(out.summary, /listed in the skip input/)
    s.seen.length = 0
    await run({ ...env, 'INPUT_WORKING-DIRECTORY': 'sub' }, { cwd: r.dir })
    assert.deepEqual(sent(s), ['npm:in-sub@1.0.0'])
    await assert.rejects(run({ ...env, 'INPUT_WORKING-DIRECTORY': '../x' }, { cwd: r.dir }), /plain relative path/)
  })

  it('names other changed lockfiles as not checked, and a broken file', async () => {
    const s = await stub(smart)
    const r = repo({ head: { 'Cargo.lock': 'x', 'package-lock.json': '{ nope', 'yarn.lock': fixture('yarn-v1.txt') } })
    const env = { ...r.env, VORDIX_SECURITY_URL: s.url }
    const out = await run(env, { cwd: r.dir })
    assert.equal(out.code, 0)
    assert.match(out.summary, /Cargo\\\.lock/)
    assert.match(out.summary, /format not supported/)
    assert.match(out.summary, /not valid JSON/)
    assert.equal((await run({ ...env, 'INPUT_FAIL-CLOSED': 'true' }, { cwd: r.dir })).code, 1)
  })
})

describe('the service does not help', () => {
  const lock = () => repo({ head: { 'package-lock.json': npmLock({ a: '1.0.0', b: '1.0.0' }) } })

  it('knows of a gap in its own data: a note in the summary once, and never a failed job (AO-2987)', async () => {
    const said = '495 records that OSV lists for npm are missing or outdated here. This answer can be incomplete.'
    const files = { root: { 'package-lock.json': npmLock({ a: '1.0.0' }) }, head: { 'package-lock.json': npmLock({ a: '1.0.0', ...Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`b${i}`, '1.0.0'])) }) } }
    const answer = (gap) => (packages, res) => reply(res, packages.map((p) => ({ package: label(p), verdict: 'no_known_problem' })), { data_gap: gap })
    for (const closed of ['false', 'true']) {
      const out = await check(files, { 'INPUT_FAIL-CLOSED': closed, 'INPUT_FAIL-ON': 'malware,not-existing,vulnerable' }, answer(said))
      assert.equal(out.code, 0)
      assert.equal(out.notChecked, 0)
      assert.equal(out.text.split(said).length, 2) // two requests, one line
      assert.match(out.text, /^## ✅ Passed: no known problem in 20 packages/)
      assert.match(out.text, /### ℹ️ Our data has a gap/)
    }
    const hostile = await check(files, {}, answer('<img src=x> [a](http://x) @team ::error::'))
    assert.doesNotMatch(ours(hostile.summary), /<img|\]\(http|(?<!\\)@team|::error/)
    for (const odd of [undefined, '', 7, { a: 1 }]) assert.doesNotMatch((await check(files, {}, answer(odd))).text, /has a gap/)
  })

  it('names packages in groups in a long answer: each keeps its verdict and its note (AO-2979)', async () => {
    const wait = 'too new to judge, do not install it yet: released less than 3 days ago'
    const clean = { verdict: 'no_known_problem', reason: 'no known vulnerability in our sources (not proof of safety)' }
    const names = ['@scope/a', '@scope/b', 'c', 'evil', 'new1', 'new2', 'open']
    const files = { root: {}, head: { 'package-lock.json': npmLock(Object.fromEntries(names.map((n) => [n, '1.0.0']))) } }
    const evil = { package: 'npm/evil 1.0.0', verdict: 'do_not_install', reason: 'malware (MAL-1), malware: remove it' }
    const groups = [{ ...clean, packages: ['npm/c 1.0.0'], by_prefix: { 'npm/@scope/': ['a 1.0.0', 'b 1.0.0'] } }, { verdict: 'not_checked', reason: 'lookup limit', packages: ['npm/open 1.0.0'] }]
    const standsFor = { package: '1 packages, named in verdict_groups', verdict: 'not_checked', reason: 'lookup limit', count: 1 } // no package of the pull request has this name
    const byName = { verdicts: [evil, standsFor], too_new_to_judge: [{ verdict: 'no_known_problem', note: wait, packages: ['npm/new1 1.0.0', 'npm/new2 1.0.0'] }], verdict_groups: groups }
    const byMark = { too_new_to_judge: [{ age_note: 'too new: wait', note: wait, count: 2 }], verdict_groups: groups,
      verdicts: [evil, ...['new1', 'new2'].map((n) => ({ package: `npm/${n} 1.0.0`, ...clean, age_note: 'too new: wait' }))] }
    for (const { verdicts, ...more } of [byName, byMark]) {
      const out = await check(files, {}, (packages, res) => reply(res, verdicts, more))
      assert.equal(out.line, '❌ Failed: 1 package with malware')
      assert.equal(out.notChecked, 1)
      assert.ok(out.text.includes('open@1.0.0') && out.text.includes('not checked: lookup limit') && !out.text.includes('no verdict in the answer'), out.text)
      for (const n of ['new1', 'new2']) assert.ok(out.text.includes(`- **${n}** 1.0.0: Too new to judge, do not install it yet: released less than 3 days ago`), out.text)
      assert.ok(out.text.includes('**5** with no known problem'), out.text)
    }
    for (const odd of [7, 'x', [null, 7, {}, { verdict: 7, packages: ['npm/c 1.0.0'] }, { ...clean, packages: 'npm/c 1.0.0', by_prefix: 7 }, { ...clean, packages: [7], by_prefix: { a: 7 } }]]) {
      const out = await check(files, {}, (packages, res) => reply(res, [evil], { verdict_groups: odd, too_new_to_judge: odd }))
      assert.equal(out.notChecked, 6) // a package without a verdict is never called checked
    }
  })

  it('is asked with the version of the action: only then it names packages in groups (AO-2979)', async () => {
    const agents = []
    await askBatch([{ eco: 'npm', name: 'a', version: '1.0.0' }], { url: 'http://x', now: () => 0, deadline: 1, sleep: async () => {},
      fetchImpl: async (_, { headers }) => { agents.push(headers['user-agent']); return new Response('{}', { status: 400 }) } })
    assert.match(agents.join(), /^vordix-dependency-check-action\/\d+\.\d+\.\d+$/)
  })

  it('is down: not checked, the job passes; fail-closed fails it', async () => {
    const s = await stub(smart)
    await new Promise((r) => s.server.close(r))
    const r = lock()
    const env = { ...r.env, VORDIX_SECURITY_URL: s.url }
    const out = await run(env, { cwd: r.dir, ...noSleep })
    assert.equal(out.code, 0)
    assert.match(out.summary, /### ❔ Not checked \(2\)/)
    assert.match(out.summary, /service not reachable/)
    assert.equal((await run({ ...env, 'INPUT_FAIL-CLOSED': 'true' }, { cwd: r.dir, ...noSleep })).code, 1)
  })

  it('restarts (502 or 503): asks three times, then not checked; fail-closed fails it', async () => {
    for (const status of [502, 503]) {
      const s = await stub((_p, res) => { res.statusCode = status; res.setHeader('retry-after', '5'); res.end('{"error":"unavailable"}') })
      const r = lock()
      const env = { ...r.env, VORDIX_SECURITY_URL: s.url }
      const out = await run(env, { cwd: r.dir, ...noSleep })
      assert.equal(out.code, 0)
      assert.match(out.summary, /### ❔ Not checked \(2\)/)
      assert.match(out.summary, new RegExp(`service answered HTTP ${status}`))
      assert.equal((await run({ ...env, 'INPUT_FAIL-CLOSED': 'true' }, { cwd: r.dir, ...noSleep })).code, 1)
    }
  })

  it('answers 429: waits for Retry-After, then gets the answer', async () => {
    const s = await stub((p, res, n) => { if (n < 3) { res.statusCode = 429; res.setHeader('retry-after', '7'); res.end('{}') } else smart(p, res) })
    const r = lock()
    const waits = []
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir, sleep: async (ms) => { waits.push(ms) } })
    assert.deepEqual(waits, [7000, 7000])
    assert.match(out.summary, /\*\*2\*\* with no known problem/)
  })

  it('answers 429 until the time limit: not checked, the job passes', async () => {
    const s = await stub((p, res) => { res.statusCode = 429; res.setHeader('retry-after', '60'); res.end('{}') })
    const r = lock()
    let clock = 0
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir, now: () => clock, sleep: async (ms) => { clock += ms } })
    assert.equal(out.code, 0)
    assert.match(out.summary, /rate limited \\\(HTTP 429\\\)/)
    assert.match(out.summary, /Not checked \(2\)/)
  })

  it('times out, answers HTTP 500 or sends nonsense', async () => {
    const r = lock()
    const env = { ...r.env, VORDIX_SECURITY_URL: 'http://127.0.0.1:9' }
    const timeout = Object.assign(new Error('x'), { name: 'TimeoutError' })
    assert.match((await run(env, { cwd: r.dir, ...noSleep, fetchImpl: async () => { throw timeout } })).summary, /no answer in 30 seconds/)
    assert.match((await run(env, { cwd: r.dir, ...noSleep, fetchImpl: async () => new Response('x', { status: 500 }) })).summary, /service answered HTTP 500/)
    assert.match((await run(env, { cwd: r.dir, ...noSleep, fetchImpl: async () => new Response('{"result":{"content":[{"text":"[]"}]}}') })).summary, /unreadable answer/)
    const isError = '{"result":{"isError":true,"content":[{"type":"text","text":"::error::bad"}]}}'
    const refused = await run(env, { cwd: r.dir, ...noSleep, fetchImpl: async () => new Response(isError) })
    assert.ok(!/^::/m.test(refused.summary))
    assert.match(refused.summary, /refused the request/)
  })

  it('a verdict missing in the answer is not checked', async () => {
    const s = await stub((p, res) => reply(res, [{ package: label(p[0]), verdict: 'no_known_problem', reason: 'x' }]))
    const r = lock()
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.match(out.summary, /no verdict in the answer/)
  })
})

describe('nothing to check', () => {
  it('says so and passes', async () => {
    const r = repo({ head: { 'docs.md': 'x' } })
    const out = await run({ ...r.env }, { cwd: r.dir })
    assert.equal(out.code, 0)
    assert.match(out.summary, /no supported lockfile changed/)
  })
})

describe('hostile input', () => {
  it('names with Markdown, HTML, workflow commands and control characters are not sent and not rendered', async () => {
    const s = await stub(smart)
    const evil = ['<img src=x onerror=alert(1)>', '::error::owned', 'a|b\nc', '[x](http://evil.example)', '@everyone', 'x'.repeat(400), '</details><details>', '<br><summary>', '$\\text{ok}$ a@b.example']
    const r = repo({ head: { 'package-lock.json': npmLock(Object.fromEntries(evil.map((n) => [n, '1.0.0']))) } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.deepEqual(sent(s), []) // none of these is a valid package name
    assert.ok(!/<[a-z]/i.test(ours(out.summary)))
    assert.ok(!/^::/m.test(out.summary) && !out.summary.includes('::error'))
    assert.ok(!ours(out.summary).includes('](http'))
    assert.ok(!/[@$]/.test(ours(out.summary)), 'GitHub renders an escaped @ or $ too')
  })

  it('text from the service is escaped too', async () => {
    const s = await stub((p, res) => reply(res, p.map((x) => ({ package: label(x), verdict: 'use_instead', reason: '<script>alert(1)</script> ::warning::x [a](http://e.example)', use: '`1.0`|2' }))))
    const r = repo({ head: { 'package-lock.json': npmLock({ one: '1.0.0' }) } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.ok(!out.summary.includes('<script>') && !out.summary.includes('::warning') && !ours(out.summary).includes('](http'))
  })

  it('states the facts: ages, the proposed version, the note; and names a clean package that is very new', async () => {
    const facts = (age) => [{ version: '9.9.9', role: 'target', age: '8 months' }, { version: '1.0.0', role: 'pinned', age }]
    const answers = {
      old: { verdict: 'use_instead', reason: '5 known vulnerabilities, worst critical', use: '9.9.9', use_age: '8 months', use_note: '9.9.9 clears all 5 known vulnerabilities of 1.0.0.', version_facts: facts('7 years') },
      stuck: { verdict: 'vulnerable', reason: '1 known vulnerability, worst medium', warnings: ['version 1.0.0 is deprecated in the npm registry: it still installs, but its maintainers advise another version'] },
      young: { verdict: 'no_known_problem', age_note: 'too new to judge, do not install it yet (1.0.0 is 7 hours old). Take 0.9.0 (9 days old, no known problem), or ask the user first. In the 8 big package attacks of 2026 the first report in our sources came 2 to 20 hours after the release', version_facts: facts('7 hours') },
      plain: { verdict: 'no_known_problem', version_facts: facts('2 years') },
      odd: { verdict: 'no_known_problem', version_facts: 'x', warnings: 'x' },
    }
    const s = await stub((p, res) => reply(res, p.map((x) => ({ package: label(x), ...answers[x.name] }))))
    const r = repo({ head: { 'package-lock.json': npmLock(Object.fromEntries(Object.keys(answers).map((n) => [n, '1.0.0']))) } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    const text = plainText(out.summary)
    assert.equal(out.code, 0)
    assert.match(text, /^## ⚠️ Passed, but 2 packages with known vulnerabilities\n/)
    assert.ok(text.includes('| **old** | 1.0.0<br>7 years old | **9.9.9**<br>8 months old | 🔴 [5 known vulnerabilities, worst critical](https://security.vordix.ai/packages/npm/old)<br>9.9.9 fixes all 5 |'), text)
    assert.ok(text.includes('| **stuck** | 1.0.0 | No version to propose | 🟡 [1 known vulnerability, worst medium](https://security.vordix.ai/packages/npm/stuck)<br>Deprecated in the npm registry: its maintainers advise another version |'), text)
    assert.ok(text.indexOf('**old**') < text.indexOf('**stuck**'), 'the worst comes first')
    assert.ok(text.includes('### 👀 No known problem, but look at these (1)') && text.includes('- **young** 1.0.0: Too new to judge, do not install it yet (1.0.0 is 7 hours old). Take 0.9.0 (9 days old, no known problem), or ask the user first\n'), text)
    assert.equal(text.split('In the 8 big package attacks of 2026').length, 2, 'the reason stands once, above the list')
    assert.ok(text.includes('**3** with no known problem'))
  })

  it('a passed run without a finding says so in the first line', async () => {
    const s = await stub(smart)
    const r = repo({ head: { 'package-lock.json': npmLock({ fine: '1.0.0' }) } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.match(out.summary, /^## ✅ Passed: no known problem in 1 package\n/)
  })

  it('the first line never calls it a good result when nothing was checked', async () => {
    const good = await stub(smart)
    const first = async (o, url = good.url) => { const r = repo(o); return (await run({ ...r.env, VORDIX_SECURITY_URL: url }, { cwd: r.dir, sleep: async () => {} })).line }
    const lock = { 'package-lock.json': npmLock({ one: '1.0.0', 'a-malware': '1.0.0' }) }
    assert.equal(await first({ head: { 'a.txt': 'x' } }), '⚪ Nothing to check: no supported lockfile changed')
    assert.equal(await first({ root: lock, head: { 'package-lock.json': lock['package-lock.json'] + '\n' } }), '⚪ Nothing to check: no new or changed package')
    assert.equal(await first({ head: lock }, 'http://127.0.0.1:1'), '⚠️ Nothing was checked: 2 not checked')
    assert.equal(await first({ head: { 'Cargo.lock': 'x' } }), '⚠️ Nothing was checked: 1 not checked')
  })

  it('says what to do about malware, for each sentence of the service', async () => {
    const answers = {
      'one-version': { reason: 'malware (MAL-1), malware in this version', use: '1.0.1', use_age: '15 months', use_note: '1.0.1 is a later version that no malware report names.' },
      'next-major': { reason: 'malware (PRE-MAL-x), malware in this version', use: '2.0.0', major_jump: true },
      'every-version': { reason: 'malware (MAL-2), malware: remove it' },
      removed: { reason: 'malware (MAL-3) in this package, and the registry no longer has it: no version is one to install' },
      holder: { reason: "the registry's answer: placeholder (npm security-holder for a removed package)" },
    }
    const s = await stub((p, res) => reply(res, p.map((x) => ({ package: label(x), verdict: 'do_not_install', ...answers[x.name] }))))
    const r = repo({ head: { 'package-lock.json': npmLock(Object.fromEntries(Object.keys(answers).map((n) => [n, '1.0.0']))) } })
    const text = plainText((await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })).summary)
    const row = (name) => text.split('\n').find((l) => l.startsWith(`| [**${name}**]`))
    const stolen = 'If somebody installed it, treat that computer and its passwords as stolen.'
    assert.ok(row('one-version').endsWith(`| This version is malware (MAL-1). | Change to **1.0.1** (15 months old). ${stolen} |`), text)
    assert.ok(row('next-major').endsWith(`| Change to **2.0.0**. ${stolen}<br>2.0.0 is a new major version: it can break your code |`), text)
    assert.ok(row('every-version').endsWith(`| Every version of this package is malware (MAL-2). | Remove it. ${stolen} |`), text)
    assert.ok(row('removed').endsWith(`| Malware (MAL-3) in this package, and the registry no longer has it: no version is one to install | Remove it. ${stolen} |`), text)
    assert.ok(row('holder').endsWith('| The registry took this package down. Only an empty placeholder is left. | Remove it. |'), text)
  })

  it('never calls a quarantine or a removal malware without a report (AO-2976)', async () => {
    const why = 'The reason is not known to us: do not install it from a cache or another source'
    const reported = 'Versions of this package are reported as malware (MAL-9): do not install it from a cache or another source'
    const held = 'quarantined by PyPI: PyPI holds the project as generally unsafe for use and offers no file of it. '
    const answers = {
      held: { verdict: 'do_not_install', reason: held + why },
      heldbad: { verdict: 'do_not_install', reason: held + reported },
      holder: { verdict: 'do_not_install', reason: "the registry's answer: placeholder (npm security-holder for a removed package)" },
      gone: { verdict: 'does_not_exist', reason: `removed from npm: version 1.0.0 was published there (2026-12-24) and npm no longer offers it. ${why}` },
      ghost: { verdict: 'does_not_exist', reason: 'version 1.0.0 of ghost is not in the npm registry' },
    }
    const s = await stub((p, res) => reply(res, p.map((x) => ({ package: label(x), ...answers[x.name] }))))
    const go = async (...names) => {
      const r = repo({ head: { 'package-lock.json': npmLock(Object.fromEntries(names.map((n) => [n, '1.0.0']))) } })
      const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
      return { line: out.line, text: plainText(out.summary) }
    }
    const { line, text } = await go('held', 'holder', 'gone', 'ghost')
    assert.equal(line, '❌ Failed: 2 packages that the registry blocked, 1 package that was removed from the registry, 1 package that does not exist')
    assert.ok(!/malware|stolen/i.test(text.replace(/`fail-on`.*/g, '')), text)
    const row = (all, name) => all.split('\n').find((l) => l.startsWith(`| [**${name}**]`) || l.startsWith(`| **${name}**`))
    assert.match(row(text, 'held'), /PyPI put this project in quarantine[^|]*\| Remove it\. Do not install it from a cache or another source\. \|$/)
    assert.match(row(text, 'gone'), /Removed from npm: version 1\.0\.0 was published there[^|]*\| Do not install it[^|]*\|$/)
    assert.ok(!row(text, 'gone').includes('private package') && row(text, 'ghost').includes('private package'))
    const bad = await go('heldbad')
    assert.equal(bad.line, '❌ Failed: 1 package with malware')
    assert.match(row(bad.text, 'heldbad'), /quarantine[^|]*reported as malware \(MAL-9\)[^|]*\|[^|]*passwords as stolen\./)
  })

  it('gives one number of "not checked" in the title, the counts and the log, and says what skip accepts', async () => {
    const s = await stub(smart)
    const lock = npmLock({ fine: '1.0.0', '@corp/a': '1.0.0', '@corp/b': '1.0.0' })
    const go = async (head) => { const r = repo({ head }); return run({ ...r.env, VORDIX_SECURITY_URL: s.url, INPUT_SKIP: '@corp' }, { cwd: r.dir }) }
    const accepted = await go({ 'package-lock.json': lock })
    assert.equal(accepted.line, '✅ Passed: no known problem in 1 package, 2 not checked (accepted by skip)')
    const mixed = await go({ 'package-lock.json': lock, 'Cargo.lock': 'x' })
    assert.equal(mixed.line, '⚠️ Passed, but 3 not checked (2 of them accepted by skip)')
    for (const [out, n] of [[accepted, 2], [mixed, 3]]) assert.ok(out.notChecked === n && out.summary.includes(`❔ **${n}** not checked`))
  })

  it('a link never leaves the package pages', async () => {
    const s = await stub((p, res) => reply(res, p.map((x) => ({ package: label(x), verdict: 'vulnerable', reason: '1 known vulnerability, worst constructor' }))))
    const r = repo({ head: { 'go.mod': 'module x\n\ngo 1.22\n\nrequire (\n\texample.com/ok v1.0.0\n\texample.com/../../../about v1.0.0\n)\n' } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.ok(out.summary.includes('/packages/go/example.com/ok)') && !/\]\([^)]*\.\.\//.test(out.summary) && !out.summary.includes('native code'))
  })

  it('a failed run also names the findings that fail-on does not count', async () => {
    const s = await stub(smart)
    const r = repo({ head: { 'package-lock.json': npmLock({ 'evil-malware': '1.0.0', 'vuln-lib': '1.0.0' }) } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url, 'INPUT_FAIL-ON': 'vulnerable' }, { cwd: r.dir })
    assert.equal(out.line, '❌ Failed: 1 package with known vulnerabilities. Also found: 1 package with malware')
    assert.match(out.summary, /🛑 \*\*1\*\* to fix before you merge[^]*evil\\-malware/)
  })

  it('odd values of the service never stop the run, and the warning of an unchecked package is kept', async () => {
    let deep = []
    for (let i = 0; i < 500; i++) deep = [deep]
    const answers = {
      'a-malware': { verdict: 'do_not_install', reason: { toString: 1 }, warnings: [{ toString: 1 }, deep, null, 'kept'] },
      odd: { verdict: 'no_known_problem', use_note: { toString: 1 }, age_note: deep, version_facts: [null, { role: 'pinned', age: {} }] },
      open: { verdict: 'not_checked', reason: 'registry did not answer', warnings: ['other versions of this package are reported as malware'] },
    }
    const s = await stub((p, res) => reply(res, p.map((x) => ({ package: label(x), ...answers[x.name] }))))
    const r = repo({ head: { 'package-lock.json': npmLock(Object.fromEntries(Object.keys(answers).map((n) => [n, '1.0.0']))) } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    const text = plainText(out.summary)
    assert.equal(out.line, '❌ Failed: 1 package with malware')
    assert.ok(text.includes('stolen.<br>Kept |') && text.includes('open@1.0.0 (other versions of this package are reported as malware)') && !text.includes('No known problem, but look at these'), text)
  })

  it('a symbolic link as lockfile is not followed', async () => {
    const s = await stub(smart)
    const r = repo({ head: { 'package-lock.json': { link: '/etc/hostname' } } })
    const out = await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.match(out.summary, /symbolic link/)
    assert.deepEqual(sent(s), [])
  })

  it('refuses pull_request_target and other events', async () => {
    const r = repo({ head: {}, event: 'pull_request_target' })
    await assert.rejects(run(r.env, { cwd: r.dir }), /never runs on pull_request_target/)
  })

  it('says what to do when the base commit is missing', async () => {
    const r = repo({ head: { 'package-lock.json': npmLock({ a: '1.0.0' }) } })
    writeFileSync(r.env.GITHUB_EVENT_PATH, JSON.stringify({ pull_request: { base: { sha: 'a'.repeat(40) }, head: { sha: git(r.dir, 'rev-parse', 'HEAD') } } }))
    await assert.rejects(run(r.env, { cwd: r.dir }), /fetch-depth: 0/)
  })
})

describe('as a process', () => {
  it('writes the summary file, prints no workflow command but its own, and exits 1 on malware', async () => {
    const s = await stub(smart)
    const r = repo({ head: { 'package-lock.json': npmLock({ 'evil-malware': '1.0.0', '::stop-commands::': '1.0.0' }) } })
    const summary = join(r.dir, 'summary.md')
    const env = { ...process.env, ...r.env, VORDIX_SECURITY_URL: s.url, GITHUB_STEP_SUMMARY: summary }
    const child = spawn(process.execPath, [SCRIPT], { cwd: r.dir, env })
    let stdout = ''
    child.stdout.on('data', (c) => { stdout += c })
    const code = await new Promise((resolve) => child.on('close', resolve))
    assert.equal(code, 1)
    assert.match(readFileSync(summary, 'utf8'), /Every version of this package is malware \(MAL\\-1\)/)
    const commands = stdout.split('\n').filter((l) => l.startsWith('::'))
    assert.deepEqual(commands, ['::error title=Vordix dependency check::The check failed. The job summary names the packages.'])
  })

  it('passes with one warning when something was not checked', async () => {
    const r = repo({ head: { 'Cargo.lock': 'x' } })
    const child = spawn(process.execPath, [SCRIPT], { cwd: r.dir, env: { ...process.env, ...r.env, GITHUB_STEP_SUMMARY: '' } })
    let stdout = ''
    child.stdout.on('data', (c) => { stdout += c })
    assert.equal(await new Promise((resolve) => child.on('close', resolve)), 0)
    assert.deepEqual(stdout.split('\n').filter((l) => l.startsWith('::')), ['::warning title=Vordix dependency check::Passed, but 1 not checked. The job summary names them.'])
  })

  it('exits 1 with one error line for a setup error', async () => {
    const r = repo({ head: {} })
    const child = spawn(process.execPath, [SCRIPT], { cwd: r.dir, env: { ...process.env, ...r.env, 'INPUT_FAIL-ON': 'bogus' } })
    let stdout = ''
    child.stdout.on('data', (c) => { stdout += c })
    assert.equal(await new Promise((resolve) => child.on('close', resolve)), 1)
    assert.match(stdout, /^::error title=Vordix dependency check::fail-on: unknown value bogus/)
  })
})

describe('.npmrc at the top of the repository', () => {
  it('applies to a lockfile in a folder', async () => {
    const s = await stub(smart)
    const r = repo({ head: { '.npmrc': '@corp:registry=https://npm.corp.example/\n', 'app/package-lock.json': npmLock({ '@corp/x': '1.0.0', plain: '1.0.0' }) } })
    await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })
    assert.deepEqual(sent(s), ['npm:plain@1.0.0'])
  })
})
