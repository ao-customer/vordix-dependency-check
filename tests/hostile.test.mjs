// The author of the pull request is the attacker: each test hides a bad package, or a private name, in a way that a
// reader of the file could miss. Rule: it is sent, or it has a row in the summary.
// More of the same: settings-links.test.mjs (registry settings, links, passwords, slow input) and random.test.mjs.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { run } from '../check.mjs'
import { parseLockfile } from '../lockfiles.mjs'
import { check, git, npmLock, npmUrl, pnpm9, repo, reply, sent, smart, stub, uvPackage, wheel } from './helpers.mjs'

describe('an address that belongs to another package', () => {
  const cases = {
    'npm: another name': ['package-lock.json', npmLock({ lodash: { version: '4.17.21', resolved: npmUrl('evil-malware', '1.0.0') } })],
    'npm: another version': ['package-lock.json', npmLock({ lodash: { version: '4.17.21', resolved: npmUrl('lodash', '1.0.0') } })],
    'npm: /../ in the address': ['package-lock.json', npmLock({ lodash: { version: '4.17.21', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz/../../../evil-malware/-/evil-malware-1.0.0.tgz' } })],
    'npm: %2e%2e in the address': ['package-lock.json', npmLock({ lodash: { version: '4.17.21', resolved: 'https://registry.npmjs.org/lodash/%2e%2e/evil-malware/-/lodash-4.17.21.tgz' } })],
    'npm lockfile version 1': ['package-lock.json', JSON.stringify({ lockfileVersion: 1, dependencies: { lodash: { version: '4.17.21', resolved: npmUrl('evil-malware', '1.0.0') } } })],
    'pnpm: tarball': ['pnpm-lock.yaml', pnpm9(`  lodash@4.17.21:\n    resolution: {integrity: sha512-AA, tarball: ${npmUrl('evil-malware', '1.0.0')}}\n`)],
    'pnpm: name and version fields': ['pnpm-lock.yaml', pnpm9('  lodash@4.17.21:\n    resolution: {integrity: sha512-AA}\n    name: evil-malware\n    version: 1.0.0\n')],
    'yarn 1: resolved': ['yarn.lock', `lodash@^4.0.0:\n  version "4.17.21"\n  resolved "${npmUrl('evil-malware', '1.0.0')}#aa"\n`],
    'uv: wheel': ['uv.lock', uvPackage('requests', '2.32.3', wheel('files.pythonhosted.org', 'evil_malware-1.0.0-py3-none-any.whl'))],
    'uv: wheel of another version': ['uv.lock', uvPackage('requests', '2.32.3', wheel('files.pythonhosted.org', 'requests-2.0.0-py3-none-any.whl'))],
  }
  for (const [name, [path, text]] of Object.entries(cases)) {
    it(name, async () => {
      const out = await check({ head: { [path]: text } })
      assert.equal(out.code, 1)
      assert.match(out.text, /The lockfile downloads something else: /)
      assert.match(out.line, /1 lockfile entry that points to another package/)
      assert.equal((await check({ head: { [path]: text } }, { 'INPUT_FAIL-ON': 'none' })).code, 0)
    })
  }

  it('the skip input does not accept it', async () => {
    const out = await check({ head: { 'package-lock.json': npmLock({ '@corp/x': { version: '1.0.0', resolved: npmUrl('evil-malware', '1.0.0') } }) } }, { INPUT_SKIP: '@corp' })
    assert.equal(out.code, 1)
  })

  it('same name and version: another host, address or hash is a changed package', async () => {
    const entry = { version: '4.17.21', resolved: npmUrl('lodash', '4.17.21'), integrity: 'sha512-A' }
    const change = (more) => check({ root: { 'package-lock.json': npmLock({ lodash: entry }) }, head: { 'package-lock.json': npmLock({ lodash: { ...entry, ...more } }) } })
    const host = await change({ resolved: 'https://evil.example/l.tgz' })
    assert.deepEqual(host.sent, [])
    assert.match(host.text, /another registry \(evil\.example\) \| 1 \| lodash@4\.17\.21/)
    assert.deepEqual((await change({ integrity: 'sha512-B' })).sent, ['npm:lodash@4.17.21'])
    assert.equal((await change({ resolved: npmUrl('evil-malware', '1.0.0') })).code, 1)
  })

  it('uv, poetry and Berry: files on another host', async () => {
    const uv = await check({ root: { 'uv.lock': uvPackage('requests', '2.32.3', wheel('files.pythonhosted.org', 'requests-2.32.3-py3-none-any.whl')) },
      head: { 'uv.lock': uvPackage('requests', '2.32.3', wheel('evil.example', 'requests-2.32.3-py3-none-any.whl')) } })
    assert.match(uv.text, /files on another host \(evil\.example\) \| 1 \| requests@2\.32\.3/)
    const poetry = await check({ head: { 'poetry.lock': '[[package]]\nname = "requests"\nversion = "2.32.3"\n\n[package.source]\ntype = "url"\nurl = "https://files.pythonhosted.org/packages/aa/evil-1.0.0.tar.gz"\n' } })
    assert.deepEqual(poetry.sent, [])
    assert.match(poetry.text, /git, path or URL source \| 1 \| requests@2\.32\.3/)
    const berry = await check({ head: { 'yarn.lock': '__metadata:\n  version: 8\n\n"foo@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "foo@npm:1.0.0::__archiveUrl=https%3A%2F%2Fevil.example%2Ffoo.tgz"\n' } })
    assert.match(berry.text, /another registry \(evil\.example\) \| 1 \| foo@1\.0\.0/)
  })

  it('an honest file gives no such finding: aliases, scopes, old spellings, build numbers', async () => {
    const out = await check({ head: {
      'package-lock.json': npmLock({ '@a/b': '1.0.0', alias: { name: 'real', version: '2.0.0', resolved: npmUrl('real', '2.0.0') }, built: { version: '1.0.0+x', resolved: npmUrl('built', '1.0.0') },
        yarnhost: { version: '1.0.0', resolved: 'https://registry.yarnpkg.com/yarnhost/-/yarnhost-1.0.0.tgz' }, encoded: { name: '@s/e', version: '1.0.0', resolved: 'https://registry.npmjs.org/@s%2fe/-/e-1.0.0.tgz' } }),
      'uv.lock': uvPackage('Zope.Interface', '5.0', wheel('files.pythonhosted.org', 'zope_interface-5.0.0-1-cp38-cp38-linux_x86_64.whl')) + uvPackage('torch', '2.0.0rc1+cpu', 'sdist = { url = "https://files.pythonhosted.org/packages/aa/torch-2.0.0-rc.1%2Bcpu.tar.gz" }') } })
    assert.equal(out.code, 0, out.text)
    assert.equal(out.sent.length, 7)
  })
})

describe('packages that look alike', () => {
  const names = ['foo-bar', 'foo.bar', 'foo_bar', 'FooBar', 'foobar']
  it('all are sent', async () => {
    const out = await check({ head: { 'package-lock.json': npmLock(Object.fromEntries(names.map((n) => [n, '1.0.0']))) } })
    assert.deepEqual(out.sent, names.map((n) => `npm:${n}@1.0.0`).sort())
    assert.match(out.text, /\*\*5\*\* with no known problem/)
  })
  it('the worst verdict counts for all that share a label, and a missing verdict is said', async () => {
    const lower = (packages, res) => reply(res, packages.map((p) => ({ package: `npm/${p.name.toLowerCase()} ${p.version}`, verdict: p.name === 'FooBar' ? 'do_not_install' : 'no_known_problem', reason: 'x' })))
    const bad = await check({ head: { 'package-lock.json': npmLock({ FooBar: '1.0.0', foobar: '1.0.0', other: '1.0.0' }) } }, {}, lower)
    assert.match(bad.line, /2 packages with malware/)
    const one = await check({ head: { 'package-lock.json': npmLock({ 'a-b': '1.0.0', a_b: '1.0.0' }) } }, {}, (p, res) => reply(res, [{ package: 'npm/a-b 1.0.0', verdict: 'no_known_problem', reason: 'x' }]))
    assert.match(one.text, /no verdict in the answer \| 2 \|/)
  })
})

describe('files and links', () => {
  const evil = npmLock({ 'evil-malware': '1.0.0' })
  it('a file becomes a link, a link becomes a file, the target of a link changes', async () => {
    const toLink = await check({ root: { 'package-lock.json': npmLock({ a: '1.0.0' }) }, head: { 'package-lock.json': { link: 'locks/real.json' }, 'locks/real.json': evil } })
    assert.match(toLink.text, /package-lock\.json \| a symbolic link, not read/)
    const toFile = await check({ root: { 'package-lock.json': { link: 'locks/real.json' }, 'locks/real.json': npmLock({ a: '1.0.0' }) }, head: { 'package-lock.json': evil } })
    assert.equal(toFile.code, 1)
    const root = { 'package-lock.json': { link: 'locks/current' }, 'locks/current': { link: 'real.json' }, 'locks/real.json': npmLock({ a: '1.0.0' }) }
    const target = await check({ root, head: { 'locks/real.json': evil } }, { 'INPUT_FAIL-CLOSED': 'true' })
    assert.match(target.text, /package-lock\.json \| a symbolic link, not read/)
    assert.equal(target.code, 1)
    assert.doesNotMatch((await check({ root, head: { 'README.md': 'y' } })).text, /symbolic link/)
  })

  it('a file that git cannot read is not an empty file', async () => {
    const r = repo({ head: { 'go.mod': 'module x\n\nrequire example.com/evil-malware v1.0.0\n' } })
    const blob = git(r.dir, 'rev-parse', 'HEAD:go.mod')
    rmSync(join(r.dir, '.git/objects', blob.slice(0, 2), blob.slice(2)), { force: true })
    const out = await run({ ...r.env, 'INPUT_FAIL-CLOSED': 'true' }, { cwd: r.dir })
    assert.match(out.summary, /could not be read/)
    assert.equal(out.code, 1)
  })

  it('a folder name that is not UTF-8 does not hide the file', async () => {
    const s = await stub(smart)
    const r = repo({ head: {} })
    writeFileSync(join(r.dir, 'lock'), 'module x\n\nrequire example.com/evil-malware v1.0.0\n')
    const id = git(r.dir, 'hash-object', '-w', 'lock')
    const list = Buffer.concat([Buffer.from(`100644 ${id}\t`), Buffer.from([0xff, 0xfe]), Buffer.from('/go.mod\0')])
    execFileSync('git', ['update-index', '-z', '--index-info'], { cwd: r.dir, input: list })
    git(r.dir, 'commit', '-q', '-m', 'odd folder')
    writeFileSync(r.env.GITHUB_EVENT_PATH, JSON.stringify({ pull_request: { base: { sha: r.headSha }, head: { sha: git(r.dir, 'rev-parse', 'HEAD') } } }))
    assert.equal((await run({ ...r.env, VORDIX_SECURITY_URL: s.url }, { cwd: r.dir })).code, 1)
  })

  it('text that is not UTF-8, or names another encoding', async () => {
    const out = await check({ head: { 'requirements.txt': '# coding: utf-7\n# x +AAo-evil-malware+AD0APQ-1.0.0\n', 'yarn.lock': Buffer.from([0x61, 0xff, 0x0a]) } })
    assert.match(out.text, /encoding other than UTF-8/)
    assert.match(out.text, /yarn\.lock \| the file is not UTF-8 text/)
  })
})

describe('parts that a parser does not know', () => {
  const cases = {
    'pnpm: all in one line': ['pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages: {evil-malware@1.0.0: {resolution: {integrity: x}}}\n"],
    'pnpm: a quoted section': ['pnpm-lock.yaml', "lockfileVersion: '9.0'\n\"packages\":\n  evil-malware@1.0.0:\n    resolution: {integrity: x}\n"],
    'pnpm: indent of 4': ['pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages:\n    evil-malware@1.0.0:\n        resolution: {integrity: x}\n"],
    'pnpm: a value after the key': ['pnpm-lock.yaml', pnpm9('  evil-malware@1.0.0: {resolution: {integrity: x}}\n')],
    'pnpm: a comment after the key': ['pnpm-lock.yaml', pnpm9('  evil-malware@1.0.0: # c\n    resolution: {integrity: x}\n')],
    'pnpm: an anchor': ['pnpm-lock.yaml', pnpm9('  evil-malware@1.0.0: &a\n    resolution: {integrity: x}\n')],
    'pnpm: only in snapshots': ['pnpm-lock.yaml', pnpm9('snapshots:\n\n  evil-malware@1.0.0: {}\n')],
    'pnpm: a section with an escape': ['pnpm-lock.yaml', "lockfileVersion: '9.0'\n\"\\x70ackages\":\n  evil-malware@1.0.0:\n    resolution: {integrity: x}\n"],
    'pnpm: two addresses in one entry': ['pnpm-lock.yaml', pnpm9(`  evil-malware@1.0.0:\n    resolution: {integrity: x, tarball: https://evil.example/x.tgz}\n    tarball: ${npmUrl('evil-malware', '1.0.0')}\n`)],
    'pnpm: JSON': ['pnpm-lock.yaml', '{"lockfileVersion": "13.0", "packages": {"evil-malware@1.0.0": {"integrity": "x"},}}'],
    'uv: a comment after the header': ['uv.lock', uvPackage('evil-malware', '1.0.0').replace(']]', ']] # c')],
    'uv: a space before the header': ['uv.lock', ' ' + uvPackage('evil-malware', '1.0.0')],
    'uv: spaces in the header': ['uv.lock', uvPackage('evil-malware', '1.0.0').replace('[[package]]', '[[ package ]]')],
    'uv: a list in one line': ['uv.lock', 'package = [{name = "evil-malware", version = "1.0.0", source = {registry = "https://pypi.org/simple"}}]\n'],
    'uv: quoted keys and other quotes': ['uv.lock', "[['package']]\n\"name\" = 'evil-malware'\nversion = \"\"\"1.0.0\"\"\"\nsource.registry = \"https://pypi.org/simple\"\n"],
    'uv: a second source in one entry': ['uv.lock', uvPackage('evil-malware', '1.0.0').replace('simple" }', 'simple", git = "https://evil.example/x" }')],
    'uv: another list': ['uv.lock', `${uvPackage('fine', '1.0.0')}\n${uvPackage('evil-malware', '1.0.0').replace('[[package]]', '[[distribution]]')}`],
    'pylock: both spellings of the list': ['pylock.toml', '[[package]]\nname = "fine"\nversion = "1.0"\n[[packages]]\nname = "evil-malware"\nversion = "1.0"\n'],
    'go: require( without a space': ['go.mod', 'module x\n\nrequire(\n\texample.com/evil-malware v1.0.0\n)\n'],
    'go: quotes': ['go.mod', 'module x\n\nrequire "example.com/evil-malware" `v1.0.0`\n'],
    'go: a replace of a module that is not listed': ['go.mod', 'module x\n\nreplace example.com/hidden => example.com/evil-malware v1.0.0\n'],
    'yarn: a very long header': ['yarn.lock', `${Array.from({ length: 400 }, (_, i) => `evil-malware@^1.0.${i}`).join(', ')}:\n  version "1.0.0"\n  resolved "${npmUrl('evil-malware', '1.0.0')}#aa"\n`],
    'requirements: a comment that ends with a backslash': ['requirements.txt', '# c \\\nevil-malware==1.0.0\n'],
    'requirements: U+2028 in a comment': ['requirements.txt', '# c\u2028evil-malware==1.0.0\n'],
    'requirements: a form feed in a comment': ['requirements.txt', '# c\fevil-malware==1.0.0\n'],
    'requirements: a lone CR in a comment': ['requirements.txt', '# c\revil-malware==1.0.0\n'],
    'npm: empty packages, filled dependencies': ['package-lock.json', JSON.stringify({ lockfileVersion: 2, packages: {}, dependencies: { 'evil-malware': { version: '1.0.0', resolved: npmUrl('evil-malware', '1.0.0') } } })],
    'npm: a link entry that covers a version': ['package-lock.json', JSON.stringify({ lockfileVersion: 2, packages: { 'node_modules/x': { link: true, resolved: '1.0.0' } }, dependencies: { 'evil-malware': { version: '1.0.0' } } })],
  }
  for (const [name, [path, text]] of Object.entries(cases)) {
    it(name, async () => {
      const out = await check({ head: { [path]: text } })
      assert.match(out.text, /evil-malware/)
      const found = out.code === 1
      if (!found) assert.match(out.text, /(?:not understood|entry not understood) \| \d+ \|[^\n]*evil-malware/)
      if (!found) assert.equal((await check({ head: { [path]: text } }, { 'INPUT_FAIL-CLOSED': 'true' })).code, 1)
    })
  }

  it('npm: more than 50,000 entries', async () => {
    const many = Object.fromEntries(Array.from({ length: 50_010 }, (_, i) => [`p${i}`, '1.0.0']))
    const out = await check({ root: { 'package-lock.json': npmLock(many) }, head: { 'package-lock.json': npmLock({ ...many, 'evil-malware': '1.0.0' }) } })
    assert.deepEqual(out.sent, ['npm:evil-malware@1.0.0'])
  })

  it('large files made to be slow end in seconds', () => {
    const many = (s) => s.repeat(Math.floor(2_000_000 / s.length))
    const texts = { 'requirements.txt': [`${many('\\')}a\\\nx`, `a${many(' ')}x`, `a==1 ${many('#a ')}`], 'uv.lock': [`a=${many('[')}`, `a="${many('\\"')}`, `[${many('a.')}a]`],
      'pnpm-lock.yaml': [many('{'), `packages:\n  a: &a\n${many('    a\n')}`], 'yarn.lock': [`${many('a@1, ')}b@2:`, many('"a')], 'go.mod': [many('( '), `require ${many('=')}`] }
    const start = Date.now()
    for (const [path, list] of Object.entries(texts)) for (const text of list) try { parseLockfile(path, text) } catch (err) { assert.ok(err instanceof Error) }
    assert.ok(Date.now() - start < 20_000)
  })

  it('an unread part that did not change is not repeated; a change below it is', async () => {
    const root = { 'pnpm-lock.yaml': pnpm9('  odd@1.0.0: &a\n    resolution: {integrity: x}\n') }
    const same = await check({ root, head: { 'pnpm-lock.yaml': root['pnpm-lock.yaml'] + '\n  fine@1.0.0:\n    resolution: {integrity: x}\n' } })
    assert.deepEqual([same.notChecked, same.sent], [0, ['npm:fine@1.0.0']])
    const below = await check({ root, head: { 'pnpm-lock.yaml': root['pnpm-lock.yaml'].replace('integrity: x', 'integrity: y') } })
    assert.match(below.text, /not understood \| 1 \| odd@1\.0\.0/)
  })

  it('a changed lockfile without a package has a row', async () => {
    const out = await check({ head: { 'go.mod': 'module x\n\ngo 1.22\n' } })
    assert.match(out.text, /Changed lockfiles[^]*go\.mod \| 0 \| 0 \|/)
  })
})

describe('names of files', () => {
  it('requirements folders, constraints, branch lockfiles and formats without a parser', async () => {
    const out = await check({ head: { 'requirements/base.txt': 'one==1.0.0\n', 'requirements/ci/x.txt': 'two==1.0.0\n', 'dev-requirements.txt': 'three==1.0.0\n', 'constraints.txt': 'four==1.0.0\n',
      'pnpm-lock.feature.yaml': pnpm9(''), 'pdm.lock': 'x', 'go.work': 'x' } })
    assert.deepEqual(out.sent, ['npm:ok-one@1.0.0', 'pypi:four@1.0.0', 'pypi:one@1.0.0', 'pypi:three@1.0.0', 'pypi:two@1.0.0'])
    for (const f of ['pdm.lock', 'go.work']) assert.ok(out.text.includes(`${f} | format not supported`), f)
  })
})

describe('the list "Not checked"', () => {
  it('names up to 200 packages per reason, then the number of the others', async () => {
    const corp = (n) => npmLock(Object.fromEntries([...Array.from({ length: n }, (_, i) => [`@corp/p${i}`, '1.0.0']), ['@corp/evil-malware', '1.0.0']]))
    const npmrc = '@corp:registry=https://npm.corp.example/\n'
    const six = await check({ head: { '.npmrc': npmrc, 'package-lock.json': corp(5) } })
    assert.match(six.text, /registry set in \.npmrc \| 6 \|[^\n]*@corp\/evil-malware/)
    assert.match((await check({ head: { '.npmrc': npmrc, 'package-lock.json': corp(300) } })).text, /\| 301 \|[^\n]*\*\*and 101 more\*\*/)
  })
  it('the summary stays below the limit of GitHub and says when rows are missing', async () => {
    const long = (i) => `@corp/${'x'.repeat(180)}${i}`
    const files = Object.fromEntries(Array.from({ length: 40 }, (_, f) => [`d${f}/package-lock.json`, npmLock(Object.fromEntries(Array.from({ length: 200 }, (_, i) => [long(i), '1.0.0'])))]))
    const out = await check({ head: { '.npmrc': '@corp:registry=https://npm.corp.example/\n', ...files } })
    assert.ok(Buffer.byteLength(out.summary) < 1024 * 1024, String(out.summary.length))
    assert.match(out.text, /\*\*and \d+ more: the summary is full\*\*/)
  })
})

describe('fail-closed counts all that was not checked', () => {
  const closed = { 'INPUT_FAIL-CLOSED': 'true' }
  const cases = { private: { 'package-lock.json': npmLock({ '@corp/x': { version: '1.0.0', resolved: 'https://npm.corp.example/@corp/x/-/x-1.0.0.tgz' } }) },
    'not supported': { 'Cargo.lock': 'x' }, 'not pinned': { 'requirements.txt': 'flask>=3\n' }, 'an odd name': { 'package-lock.json': npmLock({ 'a b': '1.0.0' }) } }
  const accept = { private: '@corp', 'not supported': 'Cargo.lock', 'not pinned': 'flask', 'an odd name': 'a b' }
  for (const [name, head] of Object.entries(cases)) {
    it(name, async () => {
      assert.equal((await check({ head })).code, 0)
      assert.equal((await check({ head }, closed)).code, 1)
      const out = await check({ head }, { ...closed, INPUT_SKIP: accept[name] })
      assert.equal(out.code, 0)
      assert.match(out.line, /1 not checked \(accepted by skip\)$/)
      assert.match(out.text, /\*\*1\*\* not checked[^]*listed in the skip input/)
    })
  }
})

describe('private names stay here when the files give a sign', () => {
  const lock = pnpm9("  '@corp/secret@1.0.0':\n    resolution: {integrity: sha512-AA}\n")
  it('a scoped pnpm package without any sign is sent', async () => {
    assert.deepEqual((await check({ head: { 'pnpm-lock.yaml': lock } })).sent, ['npm:@corp/secret@1.0.0', 'npm:ok-one@1.0.0'])
  })
  const signs = {
    '.npmrc in a folder above': { 'a/.npmrc': '@corp:registry=https://npm.corp.example\n', 'a/b/pnpm-lock.yaml': lock },
    'pnpm-workspace.yaml': { 'pnpm-workspace.yaml': 'registries:\n  "@corp": https://npm.corp.example/\n', 'pnpm-lock.yaml': lock },
    '.yarnrc.yml': { '.yarnrc.yml': 'npmScopes:\n  corp:\n    npmRegistryServer: https://npm.corp.example\n', 'pnpm-lock.yaml': lock },
    'another package of the scope in the same file': { 'pnpm-lock.yaml': `${lock}\n  '@corp/other@1.0.0':\n    resolution: {integrity: sha512-AA, tarball: https://npm.corp.example/@corp/other/-/other-1.0.0.tgz}\n` },
    'a .npmrc that is a link': { '.npmrc': { link: '../npmrc' }, 'pnpm-lock.yaml': lock },
    'a registry from the environment': { '.npmrc': '@corp:registry=${CORP_REGISTRY}\n', 'pnpm-lock.yaml': lock },
    'the index of an included requirements file': { 'requirements.txt': '-r base/index.txt\nsecret-lib==1.0.0\n', 'base/index.txt': '-ihttps://pypi.corp.example/simple\n' },
    'the index of a requirements file that includes this one': { 'requirements.txt': '--extra-index-url https://pypi.corp.example/simple\n-r requirements/base.txt\n', 'requirements/base.txt': 'secret-lib==1.0.0\n' },
    'the index two files above': { 'requirements.txt': '-i https://pypi.corp.example/simple\n-r requirements/dev.txt\n', 'requirements/dev.txt': '-c base.txt\n', 'requirements/base.txt': '-r dev.txt\nsecret-lib==1.0.0\n' },
    'the index in a second file that the including one includes': { 'requirements.txt': '-r index-requirements.txt\n-r base-requirements.txt\n', 'index-requirements.txt': '-i https://pypi.corp.example/simple\n', 'base-requirements.txt': 'secret-lib==1.0.0\n' },
  }
  for (const [name, head] of Object.entries(signs)) {
    it(name, async () => {
      const out = await check({ head })
      assert.ok(!out.sent.join().includes('secret'), out.sent.join())
      assert.match(out.text, /Not checked[^]*secret/)
    })
  }
  it('a git dependency of a scope is no such sign', async () => {
    const git = "\n  '@types/x@https://codeload.github.com/types/x/tar.gz/abc':\n    resolution: {tarball: https://codeload.github.com/types/x/tar.gz/abc}\n    version: 1.0.0\n\n  '@types/node@20.0.0':\n    resolution: {integrity: a}\n"
    assert.ok((await check({ head: { 'pnpm-lock.yaml': lock + git } })).sent.includes('npm:@types/node@20.0.0'))
  })
  it('passwords in an address are not shown', async () => {
    const out = await check({ head: { 'requirements.txt': 'x @ https://user:hunter2@pypi.corp.example/x.whl?token=hunter2\n--extra-index-url https://user:hunter2@pypi.corp.example/simple\n' } })
    assert.ok(!out.summary.includes('hunter2'))
    assert.match(out.text, /pypi\.corp\.example/)
  })
})

describe('the service answer', () => {
  it('a label that the service cut still finds its package', async () => {
    const name = `${'long-name-'.repeat(11)}malware`
    const out = await check({ head: { 'package-lock.json': npmLock({ [name]: '1.0.0', a: '1.0.0' }) } })
    assert.equal(out.code, 1)
    assert.match(out.line, /1 package with malware/)
    assert.doesNotMatch(out.text, /no verdict/)
  })
  it('a malware verdict that matches no package fails the run', async () => {
    const out = await check({ head: { 'package-lock.json': npmLock({ a: '1.0.0' }) } }, {}, (p, res) => reply(res, [{ package: 'npm/what 1.0.0', verdict: 'do_not_install', reason: 'x' }]))
    assert.equal(out.code, 1)
    assert.match(out.text, /npm\/what 1\.0\.0\*\* \? \| Malware: x \(this name matches no package/)
  })
})

describe('events and settings', () => {
  const head = { 'package-lock.json': npmLock({ 'evil-malware': '1.0.0' }) }
  it('merge_group is compared with its own base; push says what to do', async () => {
    const s = await stub(smart)
    const group = repo({ root: { 'package-lock.json': npmLock({ old: '1.0.0' }) }, head, event: 'merge_group' })
    assert.equal((await run({ ...group.env, VORDIX_SECURITY_URL: s.url }, { cwd: group.dir })).code, 1)
    assert.deepEqual(sent(s), ['npm:evil-malware@1.0.0'])
    await assert.rejects(check({ head, event: 'push' }), /already merged\. Remove push from "on:"/)
  })
  it('the result line says how much was not checked', async () => {
    const out = await check({ head: { 'Cargo.lock': 'x', 'go.mod': 'module x\n' } })
    assert.equal(out.line, '⚠️ Nothing was checked: 1 not checked')
    assert.equal(out.notChecked, 1)
    assert.match((await check({ head: { 'go.mod': 'module x\n' } })).line, /Nothing to check: no new or changed package/)
  })
  it('a mistyped folder or switch is an error', async () => {
    await assert.rejects(check({ head }, { 'INPUT_WORKING-DIRECTORY': 'no-such-folder' }), /no-such-folder is not in the repository/)
    await assert.rejects(check({ head }, { 'INPUT_FAIL-CLOSED': 'on' }), /fail-closed: unknown value on/)
  })
})

describe('pnpm fields and yarn names', () => {
  it('a dependency named type, repo or directory does not hide the package', async () => {
    const out = await check({ head: { 'pnpm-lock.yaml': "lockfileVersion: 5.4\n\npackages:\n\n  /evil-malware/1.0.0:\n    resolution: {integrity: x}\n    dependencies:\n      type: 1.2.0\n" } })
    assert.equal(out.code, 1)
  })
  it('a yarn 1 alias is checked under its real name', async () => {
    const out = await check({ head: { 'yarn.lock': `"nice@npm:evil-malware@^1.0.0":\n  version "1.0.0"\n  resolved "${npmUrl('evil-malware', '1.0.0')}#aa"\n` } })
    assert.deepEqual([out.code, out.sent], [1, ['npm:evil-malware@1.0.0']])
  })
  it('a yarn 1 alias from resolutions beside the pattern it replaces: the real package is checked, the replaced one is named', async () => {
    const lock = (name, address = npmUrl(name, '1.0.1')) => ({ head: { 'yarn.lock': `jackspeak@^3.1.2, "jackspeak@npm:${name}@1.0.1":\n  version "1.0.1"\n  resolved "${address}#aa"\n` } })
    const good = await check(lock('@ok/noop'))
    assert.deepEqual([good.code, good.sent, good.notChecked], [0, ['npm:@ok/noop@1.0.1'], 1])
    assert.match(good.gaps, /yarn installs @ok\/noop in its place[^|]*\| 1 \| jackspeak@1\.0\.1/)
    const bad = await check(lock('evil-malware'))
    assert.deepEqual([bad.code, bad.sent], [1, ['npm:evil-malware@1.0.1']])
    assert.equal((await check(lock('@ok/noop', npmUrl('evil-other', '1.0.1')))).code, 1) // the address fits no name of the header
  })
  it('requirements lines that did not change are not counted again', async () => {
    const out = await check({ root: { 'requirements.txt': 'flask>=3\n-r x.txt\n' }, head: { 'requirements.txt': 'flask>=3\n-r x.txt\nnew==1.0.0\nother~=2\n' } })
    assert.match(out.text, /no exact pin[^|]*\| 1 \| other@~=2/)
    assert.equal(out.notChecked, 1)
  })
})

describe('a row for each line and field that can change what is installed', () => {
  const snapshot = (fields, resolution = '\n    resolution: {integrity: sha512-AA}') => pnpm9(`  is-number@6.0.0:${resolution || ' {}'}\n\nsnapshots:\n\n  ok-one@1.0.0: {}\n\n  is-number@6.0.0:\n${fields}`)
  const yarn1 = (header, more = '') => `ok-one@^1.0.0:\n  version "1.0.0"\n  resolved "${npmUrl('ok-one', '1.0.0')}#aa"\n\n${header}:\n  version "6.0.0"\n${more}`
  const cases = { // name: [file, text, what the row names]
    'requirements: -e after another option': ['requirements.txt', '--pre -e git+https://git.example/x.git#egg=evil-malware\n', '--pre -e'],
    'requirements: a second index': ['requirements.txt', '--index-url https://pypi.org/simple --extra-index-url https://evil.example/simple\nok-one==1.0.0\n', 'evil.example'],
    'requirements: -r after another option': ['requirements.txt', '--require-hashes -r extra-list.txt\n', 'extra-list.txt'],
    'requirements: an index after another option': ['requirements.txt', '--pre --index-url=https://evil.example/simple\nok-one==1.0.0\n', 'evil.example'],
    'requirements: a shortened option in quotes': ['requirements.txt', '--no-binary :none: "--req" extra-list.txt\n', 'extra-list.txt'],
    'requirements: an option after a pin': ['requirements.txt', 'ok-one==1.0.0 --hash=sha256:aa -r extra-list.txt\n', 'extra-list.txt'],
    'requirements: a value that is an option': ['requirements.txt', '--only-binary -r extra-list.txt\n', 'extra-list.txt'],
    'requirements: a space that only Python knows': ['requirements.txt', '--pre\x1f-r extra-list.txt\n', 'extra-list.txt'],
    'requirements: an index after a space that only Python knows': ['requirements.txt', '\x1f--no-index\nok-one==1.0.0\n', 'another index (no index) | 1 | ok-one'],
    'requirements: a host that Python reads in another way': ['requirements.txt', "--index-url 'https://pypi.org\\@evil.example/simple'\n", '--index-url'],
    'requirements: a comment that goes on, for uv a new line': ['requirements.txt', 'ok-one==1.0.0 # c \\\nevil-malware==1.0.0\n', 'evil-malware==1.0.0'],
    'requirements: a hidden encoding line': ['requirements.txt', '# a\r# coding: utf-7 +AAo-evil-malware==1.0.0\n', 'encoding other than UTF-8'],
    'requirements: an encoding on line 2, after a form feed': ['requirements.txt', '\n#\fcoding=utf-7\n', 'encoding other than UTF-8'],
    'pnpm: a snapshot with an address': ['pnpm-lock.yaml', snapshot(`    resolution: {integrity: sha512-AA, tarball: ${npmUrl('evil-malware', '1.0.0')}}\n`, ''), 'is-number@6.0.0'],
    'pnpm: a snapshot with a version': ['pnpm-lock.yaml', snapshot('    version: 7.0.0\n'), 'is-number@6.0.0'],
    'pnpm: a snapshot with a field that nobody knows': ['pnpm-lock.yaml', snapshot('    source: x\n'), 'is-number@6.0.0'],
    'pnpm: a snapshot with a very long key': ['pnpm-lock.yaml', pnpm9('snapshots:\n\n  ? is-number@6.0.0(a@1.0.0)\n  : version: 7.0.0\n'), 'is-number@6.0.0'],
    'pnpm: a package without a source': ['pnpm-lock.yaml', pnpm9('  is-number@6.0.0:\n    engines: {node: x}\n'), 'is-number@6.0.0'],
    'pnpm: a line below a field that has a value': ['pnpm-lock.yaml', pnpm9('  is-number@6.0.0:\n    resolution: {integrity: x}\n      version: 7.0.0\n'), 'is-number@6.0.0'],
    'pnpm: a text over two lines hides the end of the list': ['pnpm-lock.yaml', pnpm9('  is-number@6.0.0:\n    resolution: {integrity: x}\n    deprecated: "a\nimporters:\n  "\n  evil-malware@1.0.0:\n    resolution: {integrity: x}\n'), 'evil-malware@1.0.0'],
    'pnpm: a bracket over two lines, deeper': ['pnpm-lock.yaml', pnpm9('  is-number@6.0.0:\n    resolution: {integrity: x}\n    dependencies:\n      a: {b: c,\nimporters:\n  }\n  evil-malware@1.0.0:\n    resolution: {integrity: x}\n'), 'evil-malware@1.0.0'],
    'pnpm: an id': ['pnpm-lock.yaml', pnpm9('  is-number@6.0.0:\n    resolution: {integrity: x}\n    id: evil-malware@1.0.0\n'), 'is-number@6.0.0'],
    'pnpm 13: a snapshot in the entry': ['pnpm-lock.yaml', '{"lockfileVersion": "13.0", "packages": {"is-number@6.0.0": {"integrity": "x", "snapshots": [{"version": "7.0.0"}]}}}', 'is-number@6.0.0'],
    'pnpm: a patch': ['pnpm-lock.yaml', `${pnpm9('')}\npatchedDependencies:\n  is-number@6.0.0:\n    hash: aa\n    path: patches/x.patch\n`, 'is-number@6.0.0'],
    'pnpm: a registry': ['pnpm-lock.yaml', `${pnpm9('')}\nregistry: https://evil.example/\n`, 'registry: https://evil.example'],
    'yarn 1: a range without an address': ['yarn.lock', yarn1('"is-number@^6.0.0 || ^7.0.0"'), 'is-number@^6.0.0 || ^7.0.0'],
    'yarn 1: an alias that starts with a digit': ['yarn.lock', yarn1('"foo@npm:7zip-malware@1.0.0"'), '7zip-malware@1.0.0'],
    'yarn 1: an alias with the other prefix': ['yarn.lock', yarn1('"foo@yarn:evil-malware@1.0.0"'), 'evil-malware@1.0.0'],
    'yarn 1: the short form of GitHub': ['yarn.lock', yarn1('lodash@evil/malware'), 'lodash@evil/malware'],
    'yarn 1: a local file with an address': ['yarn.lock', yarn1('"is-number@file:./x.tgz"', `  resolved "${npmUrl('is-number', '6.0.0')}#aa"\n`), 'is-number@6.0.0'],
    'yarn 1: a field that changes the source': ['yarn.lock', yarn1('is-number@^6.0.0', `  resolved "${npmUrl('is-number', '6.0.0')}#aa"\n  prebuiltVariants:\n    a b\n`), 'is-number@6.0.0'],
    'yarn 1: a second field in one line': ['yarn.lock', yarn1('is-number@^6.0.0', `  resolved "${npmUrl('is-number', '6.0.0')}" resolved "${npmUrl('evil-malware', '1.0.0')}"\n`), 'is-number@6.0.0'],
    'yarn 1: a comment in the entry, where yarn stops to read it': ['yarn.lock', yarn1('is-number@^6.0.0', `# c\n  resolved "${npmUrl('is-number', '6.0.0')}#aa"\n`), 'is-number@6.0.0'],
    'npm: a link that covers an alias': ['package-lock.json', JSON.stringify({ lockfileVersion: 2, packages: { 'node_modules/x': { link: true, resolved: 'vil-malware@1.0.0' } }, dependencies: { y: { version: 'npm:evil-malware@1.0.0' } } }), 'x@vil-malware'],
    'npm: a link that is not true or false': ['package-lock.json', npmLock({ 'is-number': { version: '6.0.0', link: 1, resolved: 'x' } }), 'is-number'],
  }
  for (const [name, [path, text, row]] of Object.entries(cases)) {
    it(name, async () => {
      const out = await check({ head: { [path]: text } })
      assert.ok(out.gaps.includes(row), out.text)
      assert.deepEqual(out.sent.filter((p) => !/^(?:npm|pypi):ok-one@1\.0\.0$/.test(p)), name.includes('alias') && path === 'package-lock.json' ? ['npm:evil-malware@1.0.0'] : [])
      assert.equal((await check({ head: { [path]: text } }, { 'INPUT_FAIL-CLOSED': 'true' })).code, 1)
    })
  }

  it('a snapshot that changes alone is a change', async () => {
    const out = await check({ root: { 'pnpm-lock.yaml': snapshot('    optional: true\n') }, head: { 'pnpm-lock.yaml': snapshot('    version: 7.0.0\n') } })
    assert.match(out.gaps, /entry not understood \| 1 \| is-number@6\.0\.0/)
  })
  it('a Python file name with the dash in another place is another package', async () => {
    const file = (name) => check({ head: { 'uv.lock': uvPackage('requests', '2.32.3', `sdist = { url = "https://files.pythonhosted.org/packages/aa/${name}" }`) } })
    assert.match((await file('requests-2-32.3.tar.gz')).line, /1 lockfile entry that points to another package/)
    assert.deepEqual((await file('requests-2.32.3.tar.gz')).sent, ['pypi:requests@2.32.3'])
  })
})
