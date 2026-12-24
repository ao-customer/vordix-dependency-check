// Registry settings in each spelling that npm, yarn and pnpm accept, lockfiles behind linked
// folders, passwords in the output, and input made to be slow.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { parseLockfile } from '../lockfiles.mjs'
import { parseSettings } from '../registry-settings.mjs'
import { withoutSecrets } from '../report.mjs'
import { HERE, check, npmLock, pnpm9, repo } from './helpers.mjs'

const secretLock = pnpm9("  '@corp/secret@1.0.0':\n    resolution: {integrity: sha512-AA}\n")
const at = 'https://npm.corp.example'

describe('a private registry in any spelling keeps the names here', () => {
  const files = {
    '.npmrc': [`registry=${at}/ ; ours`, `registry=${at}/ # ours`, `  registry = "${at}/"`, `registry='${at}/'`, `registry[]=${at}`, `"registry"=${at}`, `registry;x=${at}`, `\uFEFFregistry=${at}`,
      `@corp:registry=${at}/;ours`, `@CORP:registry = ${at}`, `x=1\r@corp:registry=${at}`, '@corp:registry=https://registry.npmjs.org\\@npm.corp.example/', 'registry=${REGISTRY}', '${SCOPE}:registry=x',
      `[a]\nregistry=${at}`, `registry ${at}`, 'userconfig=./other', '//npm.corp.example/:registry=x', 'registry='],
    '.yarnrc': [`registry "${at}" # ours`, `"@corp:registry" "${at}"`, `"@corp:registry": "${at}"`, `registry "https://registry.yarnpkg.com" registry "${at}"`, `  registry "${at}"`, `--install.registry "${at}"`, `env:\n  registry "${at}"`],
    '.yarnrc.yml': [`npmRegistryServer: "${at}" # ours`, `npmRegistryServer: '${at}'`, `"npmRegistryServer": ${at}`, `npmRegistryServer : ${at}`, `npmRegistryServer:\n  ${at}`, `npmRegistryServer: >-\n  ${at}`,
      `npmScopes:\n    corp:\n        npmRegistryServer: "${at}"`, `npmScopes: # ours\n  "corp": # x\n\n    # y\n    npmAuthToken: a\n    npmRegistryServer: ${at} # z`, `npmScopes:\n  corp: {npmRegistryServer: "${at}"}`,
      `npmScopes:\n  open:\n    npmAlwaysAuth: true\n  corp:\n   npmRegistryServer: ${at}`, `x: &a\n  corp: {npmRegistryServer: "${at}"}\nnpmScopes: *a`, `? npmRegistryServer\n: ${at}`, `<<: {npmRegistryServer: "${at}"}`,
      `npmScopes:\n\tcorp:\n\t\tnpmRegistryServer: ${at}`, `{npmRegistryServer: "${at}"}`, `"npmRegistry\\x53erver": "${at}"`, `npmRegistryServer: "\${REGISTRY:-${at}}"`],
    'pnpm-workspace.yaml': [`registries:\n    '@corp': ${at}/ # ours`, `registries:\n  default: "${at}"`, `registry: ${at}`, `registries:\n  ${at}/:\n    scopes:\n    - "@corp"`, `registries:\n  ${at}/:\n    default: true`,
      `packages:\n- app\nregistries:\n  '@corp': ${at}`, `registries: {'@corp': '${at}'}`, 'npmrcAuthFile: ../x'],
  }
  for (const [file, texts] of Object.entries(files)) {
    it(file, async () => {
      for (const text of texts) {
        const out = await check({ head: { [file]: `${text}\n`, 'pnpm-lock.yaml': secretLock } })
        assert.ok(!out.sent.join().includes('secret'), `${text}\n${out.sent}`)
        assert.match(out.gaps, /(?:registry set in|was not understood, so the name may be private)[^\n]*@corp\/secret/, text)
      }
    })
  }
  it('a setting that is not understood is named by its line, without its text', async () => {
    const out = await check({ head: { '.npmrc': 'save-exact=true\nregistry hunter2\n', 'pnpm-lock.yaml': secretLock } })
    assert.match(out.gaps, /line 2 of \.npmrc was not understood, so the name may be private \| 2 \| ok-one@1\.0\.0, @corp\/secret@1\.0\.0/)
    assert.ok(!out.summary.includes('hunter2'))
  })
  it('usual settings of a public project hold nothing back', () => {
    const usual = {
      '.npmrc': 'registry=https://registry.npmjs.org/ ; public\n@open:registry=https://registry.npmjs.org\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nsave-exact=true\nengine-strict = true\npublic-hoist-pattern[]=*types*\nnode-options="--max-old-space-size=4096"\nauto-install-peers\n',
      '.yarnrc': '# yarn\nregistry "https://registry.yarnpkg.com"\nyarn-path ".yarn/releases/yarn-1.22.22.cjs"\n--install.frozen-lockfile true\nnetwork-timeout 600000\n',
      '.yarnrc.yml': 'nodeLinker: node-modules\nnpmRegistryServer: "https://registry.yarnpkg.com" # public\nnpmPublishRegistry: "https://registry.npmjs.org"\nnpmScopes:\n  open:\n    npmPublishRegistry: "https://registry.npmjs.org"\nplugins:\n  - path: .yarn/plugins/x.cjs\n    spec: "@yarnpkg/x"\npackageExtensions:\n  "a@*":\n    dependencies: {b: "*"}\nyarnPath: .yarn/releases/yarn-4.0.0.cjs\n',
      'pnpm-workspace.yaml': '---\npackages:\n- app\n- "!x"\ncatalog:\n  a: ^1.0.0\noverrides: {b: "npm:c@1"}\nregistries:\n  default: https://registry.npmjs.org/\nonlyBuiltDependencies:\n  - esbuild\nx: |\n  registry: text\n',
    }
    for (const [name, text] of Object.entries(usual)) assert.deepEqual({ ...parseSettings(name, text) }, { scopes: new Set(), all: false, line: 0 }, name)
  })
})

describe('lockfiles behind links', () => {
  const [good, evil] = [npmLock({ a: '1.0.0' }), npmLock({ 'evil-malware': '1.0.0' })]
  const row = /package-lock\.json \| a symbolic link, not read/
  const root = { 'package-lock.json': { link: 'cur/real.json' }, cur: { link: 'v1' }, 'v1/real.json': good, 'v2/real.json': evil }
  it('a link through a linked folder: the file changes, or the folder', async () => {
    assert.match((await check({ root, head: { 'v1/real.json': evil } })).gaps, row)
    assert.match((await check({ root, head: { cur: { link: 'v2' } } })).gaps, row)
    assert.doesNotMatch((await check({ root, head: { 'v2/real.json': good } })).text, /symbolic link/)
  })
  it('a folder that is a link and now leads to another lockfile', async () => {
    const app = { app: { link: './a/../v1' }, 'v1/package-lock.json': good, 'v2/package-lock.json': evil, 'a/x': 'x' }
    assert.match((await check({ root: app, head: { app: { link: 'v2' } } })).gaps, /app\/package-lock\.json \| a symbolic link, not read/)
    const direct = await check({ root: app, head: { 'v1/package-lock.json': evil } })
    assert.deepEqual([direct.code, direct.notChecked], [1, 0]) // read under its own name
  })
  it('a folder that gets the name of a requirements folder through a link', async () => {
    const files = { requirements: { link: 'deps' }, 'deps/base.txt': 'a==1.0.0\n' }
    assert.match((await check({ root: files, head: { 'deps/base.txt': 'evil-malware==1.0.0\n' } })).gaps, /requirements\/base\.txt \| a symbolic link/)
  })
  it('only below the working directory, and the target is outside of it', async () => {
    const files = { 'app/lib': { link: '../shared' }, 'shared/package-lock.json': good, 'x/lib': { link: '../shared' } }
    const out = await check({ root: files, head: { 'shared/package-lock.json': evil } }, { 'INPUT_WORKING-DIRECTORY': 'app' })
    assert.match(out.gaps, /app\/lib\/package-lock\.json \| a symbolic link/)
    assert.equal(out.notChecked, 1)
  })
  it('a link that cannot be followed is named: out of the repository, in a circle', async () => {
    const circle = { 'package-lock.json': { link: 'x/y' }, x: { link: 'z' }, z: { link: 'x' }, 'b/yarn.lock': { link: '../../out/yarn.lock' }, 'c/go.mod': { link: '/abs/go.mod' } }
    const out = await check({ root: circle, head: { 'README.md': 'y' } })
    for (const f of ['package-lock.json', 'b/yarn.lock', 'c/go.mod']) assert.ok(out.gaps.includes(`${f} | a symbolic link that leads out of the repository or cannot be followed`), f)
    assert.equal(out.notChecked, 3)
  })
  it('an included requirements file is read through links', async () => {
    const out = await check({ head: { 'requirements.txt': '-r base.txt\nsecret-lib==1.0.0\n', 'base.txt': { link: 'd/real.txt' }, d: { link: 'e' }, 'e/real.txt': '--pre -i https://pypi.corp.example/simple\n' } })
    assert.deepEqual(out.sent, [])
    assert.match(out.gaps, /another index \(pypi\.corp\.example\) \| 1 \| secret-lib/)
  })
})

describe('no password in the log or the summary', () => {
  const login = 'bob:hunter2@host.example'
  const texts = {
    'package-lock.json': [JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: `git+https://${login}/x.git#1` }, b: { version: '1.0.0', resolved: `https://${login}/b.tgz` }, c: { version: `github:${login}/x` }, d: `https://${login}` } }),
      npmLock({ a: { link: true, resolved: `https://hunter2@host.example/x` }, b: { version: '1.0.0', resolved: `https://${login}/?t=hunter2` } })],
    'pnpm-lock.yaml': [pnpm9(`  a@https://${login}/a.tgz:\n    resolution: {tarball: https://${login}/a.tgz}\n    version: 1.0.0\n  b@1.0.0:\n    resolution: {integrity: x}\n    version: https://${login}/b\n  c: https://${login}\n`)],
    'yarn.lock': [`"a@https://${login}/a.tgz":\n  version "1.0.0"\n\n"https://${login}/b.tgz":\n  version "1.0.0"\n  resolved "https://${login}/b.tgz"\n\nx https://${login}/\n`],
    'uv.lock': [`[[package]]\nname = "a"\nversion = "1.0"\nsource = { registry = "https://${login}/simple" }\n[[package]]\nname = "b"\nsource = { editable = "https://${login}/x" }\n[[other]]\nurl = "https://${login}/"\n`],
    'requirements.txt': [`https://${login}/x.whl\n-e git+https://${login}/x.git\n--extra-index-url https://${login}/hunter2/simple\na @ https://${login}/a.whl\n${'y'.repeat(280)} https://hunter2${'z'.repeat(100)}@host.example/\n--pre -i "https://${login}"\n`],
    'go.mod': [`module x\nreplace a => https://${login}/x\nfoo https://${login}/x\n`],
  }
  for (const [path, list] of Object.entries(texts)) {
    it(path, async () => {
      for (const text of list) {
        const out = await check({ head: { [path]: text } })
        assert.ok(!out.summary.includes('hunter2'), out.text)
        assert.ok(out.notChecked > 0)
      }
    })
  }
  it('nor in the output of the process; the host stays, names stay as they are', () => {
    const r = repo({ head: { 'package-lock.json': texts['package-lock.json'][0] } })
    const out = spawnSync(process.execPath, [join(HERE, '..', 'check.mjs')], { cwd: r.dir, env: { ...process.env, ...r.env, GITHUB_STEP_SUMMARY: '', VORDIX_SECURITY_URL: 'http://127.0.0.1:9' }, encoding: 'utf8' })
    assert.ok(!(out.stdout + out.stderr).includes('hunter2'))
    assert.match(out.stdout.replace(/\\/g, ''), /a@git\+https:\/\/host\.example/)
    for (const name of ['foo@npm:@corp/bar@1.0.0', '@a/b@1.0.0', 'git@github.com:a/b.git', 'lodash@patch:lodash@npm%3A4.17.21#~/.yarn/x']) assert.equal(withoutSecrets(name), name)
  })
})

describe('time grows with the length, not with its square', () => {
  it('long lines of each kind in each format', () => {
    const n = 99_000
    const fill = [' ', '\t', '-', '=', '"', "'", '\\', '#', '@', ':', '/', '.', 'a', '0', '[', '{', '(', ' #', '@a:', 'a@', '--', '-- ', ' -', 'a=', '"a" ', ': ', '1.', '=>', ', ', '//', '://', 'a://']
    const lines = fill.flatMap((c) => { const s = c.repeat(n / c.length); return [`foo${s}x`, `foo ${s}`, s, `  foo${s}`, `    ${s}x`, `foo==1${s}x`, `"a${s}`, `-r ${s}x`, `foo@${s}:`] })
    const slow = []
    const time = (name, work) => { const start = performance.now(); try { work() } catch (err) { assert.ok(err instanceof Error) } if (performance.now() - start > 5000) slow.push(name) }
    const starts = { 'requirements.txt': '', 'yarn.lock': 'a@1:\n  version "1"\n', 'pnpm-lock.yaml': 'packages:\n  a@1.0.0:\n', 'go.mod': 'require (\n', 'uv.lock': '[[package]]\nname = "a"\n' }
    for (const [path, start] of Object.entries(starts)) time(path, () => { for (const l of lines) try { parseLockfile(path, `${start}${l}\n`) } catch { /* refused is fine too */ } })
    for (const name of ['.npmrc', '.yarnrc', '.yarnrc.yml', 'pnpm-workspace.yaml']) time(name, () => { for (const l of lines) { parseSettings(name, `${l}\n`); parseSettings(name, `npmScopes:\n  ${l}\nregistries:\n  ${l}\n`) } })
    time('texts', () => lines.forEach(withoutSecrets))
    assert.deepEqual(slow, [])
  })
  it('the line of the review: a name, 99,000 spaces, a letter, 40 times', () => {
    const start = performance.now()
    parseLockfile('requirements.txt', `foo${' '.repeat(99_000)}x\n`.repeat(40))
    assert.ok(performance.now() - start < 5000)
  })
})

describe('an index in a requirements file that includes this one', () => {
  it('an index in an including file does not make unchanged lines new', async () => {
    const root = { 'requirements.txt': '-i https://pypi.corp.example/simple\n-r requirements/base.txt\n', 'requirements/base.txt': 'one==1.0.0\n' }
    const out = await check({ root, head: { 'requirements/base.txt': 'one==1.0.0\ntwo==1.0.0\n' } })
    assert.deepEqual([out.sent, out.notChecked], [[], 1])
    assert.match(out.gaps, /pypi\.corp\.example[^|]*in requirements\.txt that includes this file \| 1 \| two@1\.0\.0/)
  })
  it('an including file that names no other index changes nothing', async () => {
    const out = await check({ head: { 'requirements.txt': '--require-hashes\n-r requirements/base.txt\n', 'requirements/base.txt': 'one==1.0.0\n', 'other/requirements.txt': '-i https://pypi.corp.example/simple\n' } })
    assert.deepEqual(out.sent, ['pypi:one@1.0.0'])
  })
})
