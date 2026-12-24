// Live run of check.mjs against the real service: one harmless lockfile, one with a pinned version that the
// service calls malware. Only the text of a lockfile is written to a temporary git repository; nothing is installed.
// Run: node tests/live.mjs   Exit code 0: the harmless one passed and the bad one failed with malware.
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'pipe' }).toString().trim()

function check(fixture) {
  const dir = mkdtempSync(join(tmpdir(), 'vdc-live-'))
  try {
    git(dir, 'init', '-q', '-b', 'main')
    writeFileSync(join(dir, 'README.md'), 'x')
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', 'base')
    const base = git(dir, 'rev-parse', 'HEAD')
    copyFileSync(join(HERE, 'fixtures', fixture), join(dir, 'package-lock.json'))
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', 'head')
    const event = join(dir, '.git', 'event.json')
    writeFileSync(event, JSON.stringify({ pull_request: { base: { sha: base }, head: { sha: git(dir, 'rev-parse', 'HEAD') } } }))
    const env = { ...process.env, GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event, GITHUB_WORKSPACE: dir }
    delete env.GITHUB_STEP_SUMMARY
    const out = spawnSync(process.execPath, [join(HERE, '..', 'check.mjs')], { cwd: dir, env, encoding: 'utf8' })
    return { code: out.status, text: out.stdout + out.stderr }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const ok = check('live-ok.txt')
const bad = check('live-bad.txt')
console.log(ok.text, '\n----\n', bad.text)
const good = ok.code === 0 && /Passed/.test(ok.text) && bad.code === 1 && /### Malware \(1\)/.test(bad.text)
console.log(good ? 'live run: as expected' : 'live run: NOT as expected')
process.exit(good ? 0 : 1)
