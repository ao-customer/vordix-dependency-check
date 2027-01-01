# Vordix dependency check

A GitHub Action for pull requests. It finds the lockfiles that the pull request changes, takes the packages that are new
or changed, and asks [security.vordix.ai](https://security.vordix.ai) about them. It writes the answer to the job
summary. It is free and needs no token, no secret and no write permission.

| Finding | Default |
|---|---|
| Malware | The job fails |
| The lockfile entry points to another package | The job fails |
| The package or version does not exist (typo, invented name) | The job fails |
| Known vulnerability | Listed in the summary. Fails only with `fail-on: malware,not-existing,vulnerable` |
| Not checked, for any reason | Listed in the summary. Fails only with `fail-closed: true` |

"The lockfile entry points to another package" means: the entry says `lodash` 4.17.21, but its download address on the
public registry belongs to another package or version. The package manager installs what is at the address, not what the
entry says. This finding belongs to the value `malware` of `fail-on`.

"No known problem" means that the sources of the service list nothing. It is not proof that a package is safe.

## Use

```yaml
name: Dependency check
on: pull_request            # not pull_request_target
permissions:
  contents: read
jobs:
  dependencies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full commit sha>
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: ao-customer/vordix-dependency-check@<full commit sha>
```

Pin both actions to a full commit SHA. The [releases](https://github.com/ao-customer/vordix-dependency-check/releases) name the
SHA of each version.

**`fetch-depth: 0` is required.** The action compares the lockfiles of the merge base of the pull request with those of
its head. The default checkout has one commit and no base. Then the action fails and says so.

**Events.** `pull_request`, and `merge_group` for a merge queue: there the action compares the base and the head of the
group. On `push` the action fails with a message: a push has no pull request to compare, the change is already merged, and
a green result would look like a check. On `pull_request_target` it refuses to run, because that event gives a job write
rights and secrets. The action never runs code from the repository and reads the lockfiles through git.

GitHub takes the workflow file from the pull request too. Have changes to `.github/workflows` reviewed.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `fail-on` | `malware,not-existing` | Comma separated: `malware`, `not-existing`, `vulnerable`. `none` fails on no finding. Your value replaces the default: `fail-on: vulnerable` alone no longer fails for malware |
| `fail-closed` | `false` | `true`: the job also fails when anything in the table "Not checked" is not accepted by `skip` |
| `skip` | empty | Package names that are never sent, comma or line separated. `@corp` skips a scope. A text ending in `/`, `-`, `_`, `.`, `:` or `*` skips every name that starts with it. Any other text skips that name and the names below it. The exact path of a lockfile skips that file |
| `working-directory` | `.` | Only lockfiles below this folder are looked at. A folder that does not exist is an error |

`fail-closed: true` counts everything that was not checked: private packages, packages of your own workspace, files and
lines that the action cannot read, versions that are not pinned, and all packages when the service does not answer.
Accept what you expect with `skip`, for example `skip: "@corp, my-app, Cargo.lock"`. It stays visible in the summary.
`skip` never accepts an entry that points to another package.

## Which files

| File | Notes |
|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | Lockfile versions 1, 2 and 3 |
| `pnpm-lock.yaml`, `pnpm-lock.<branch>.yaml` | Lockfile versions 5, 6, 9 and 13 |
| `yarn.lock` | Version 1 and Berry. An alias is checked under its real name. When a version 1 entry replaces a package with an alias (`resolutions`), the replaced name is "not checked" and named. A version 1 entry without `resolved` is "not checked": yarn then picks the package at install |
| `uv.lock`, `poetry.lock`, `pylock.toml` | |
| `go.mod` | Not `go.sum`: it also lists old versions that are not used. A `go.mod` for Go before 1.17 does not list indirect modules. `replace` is applied |
| Requirements and constraints files | `*requirements*.txt`, `*constraints*.txt`, and `.txt` files in a folder `requirements` or `constraints`. Exact pins (`==`, `===`) are checked. Ranges, URLs and options such as `-e` and `-r` are "not checked". No row: options that install nothing (`--pre`, `--require-hashes`, `--no-binary` and similar) and an index that is PyPI. A file named by `-r` is checked when it changed and has such a name |

Other changed lockfiles are "not checked: format not supported": `bun.lock`, `Cargo.lock`, `composer.lock`,
`conan.lock`, `conda-lock.yml`, `deno.lock`, `Gemfile.lock`, `gems.locked`, `go.work`, `gradle.lockfile`, `mix.lock`,
`packages.lock.json`, `Package.resolved`, `pdm.lock`, `Pipfile.lock`, `pixi.lock`, `Podfile.lock`, `pom.xml` and
`pubspec.lock`. A lockfile with any other name is not seen.

An entry counts as new or changed when its name, version, download address or hash is not in the same file at the merge
base. A new lockfile counts in full. A renamed lockfile is compared with its old name. A deleted lockfile is ignored.

A lockfile is not read through a symbolic link. A lockfile that is a link, or that is reached through a linked folder, is "not checked" when
the link changed or when it now leads to another file or content. A link with the name of a lockfile that leads out of the
repository, or that cannot be followed, is "not checked" in each pull request; accept it with its path in `skip`.

A part of a file that the action does not understand is "not checked" and named. It is never left out without a row. An
entry of `patchedDependencies` in `pnpm-lock.yaml` is named too, because the patch changes the package; the package itself
is checked.

## What is sent and what is not

The action sends the ecosystem, the name and the version of each package to `https://security.vordix.ai/mcp`, in groups of
15. It sends no file, no path, no URL and no repository name. The request also names the action and its version. The service
does not store them.

Our server can ask the public registry, for example npm or PyPI, about a package or the packages that it needs. It sends only
the package name and sometimes the version. More: [privacy](https://security.vordix.ai/about/data#privacy).

It does not send, and lists as "not checked":

- packages that the lockfile takes from another registry than the public one (the download address, or the index in
  `uv.lock`, `poetry.lock`, `pylock.toml` and requirements files, also when a requirements file that this one includes, or
  that includes this one with `-r` or `-c`, names the index; an including file is found when it has "requirements" or
  "constraints" in its name or folder),
- npm packages whose scope, or whose default registry, is another registry in `.npmrc`, `.yarnrc`, `.yarnrc.yml` or
  `pnpm-workspace.yaml`, in the folder of the lockfile or a folder above it in the repository,
- all npm packages below a registry setting in these files that the action does not understand, and all pins of a
  requirements file with an option that it does not understand, because the line may name a private registry. The table
  "Not checked" says so, for the npm settings with the number of the line,
- npm packages without an address whose scope has a private address elsewhere in the same lockfile,
- Go modules that match `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB` in the environment of the step, and `replace` to a path,
- git, path, URL, workspace and link packages, and packages that yarn Berry patches,
- names and versions that are not valid for their ecosystem,
- packages that match the `skip` input.

**Private packages: set `skip` when the files do not say that they are private.** `pnpm-lock.yaml`, `yarn.lock` of Berry
and `poetry.lock` do not always name the registry, and the action does not see settings outside of these files, such as
an `.npmrc` in the home folder, `pip.conf` or a variable of another step. Without a sign the name is sent, also a name
with a scope: most scoped packages are public, and malware appears there too. The registry does not know a private name,
so the job then fails with "does not exist". Write `skip: "@corp"` before the first run.

The registry settings and the lockfile come from the pull request. A pull request can therefore declare a scope private
and keep a package from being checked. Such a package is named in the summary: read that list in review.

## Limits

- Up to 600 new packages per run. More are "not checked".
- The action waits for `Retry-After` when the service answers HTTP 429, and stops after 5 minutes in all.
- Files over 10 MB, files that are not UTF-8 text, and requirements files that name another encoding are "not checked".
- Submodules are not looked at.
- When the service does not answer, the packages are "not checked" and the job passes, unless `fail-closed` is `true`.
- When the service knows that records are missing or outdated in its own data, the summary says which. That is a note: it fails
  no job, also with `fail-closed`, because no package is left unchecked for it.
- A pull request that changes only a registry setting such as `.npmrc`, and no lockfile, is not looked at.

## Job summary

The title gives the result in one sentence, for example "Passed: no known problem in 167 packages" or "Failed: 3 problems
to solve". A run without an answer is never called good: it says "Nothing was checked". Then come only the sections that
have something to say:

| Section | Content |
|---|---|
| 🛑 Fix before you merge | Malware, entries that point to another package, packages that do not exist: the problem and what to do, for malware also a clean version when the service knows one |
| ⚠️ Known vulnerabilities | Your version and its age, the version to change to and its age, and why. The worst comes first |
| 👀 No known problem, but look at these | Hints that never fail the job, for example: released less than 3 days ago, deprecated, other versions were malware |
| ❔ Not checked | The file, the reason and the names, up to 200 per reason, then the number of the others |
| ℹ️ Our data has a gap | Which records the service knows to be missing or outdated in its own data |
| Details of this run | Folded: the changed lockfiles, what was sent, `fail-on` and `fail-closed` |

The log shows the result line too, and one warning when the job passes with something not checked. When the summary gets
too large for GitHub, it says how many rows are missing. All text that comes from a file or from the service is escaped,
and links go only to security.vordix.ai. Of an address with `://` only the scheme and the host are shown (and the name in
`#egg=`), because the rest can hold a password.

## Runtime

The action runs on the Node.js runtime `node24` of GitHub-hosted runners. It has no dependencies and no build step. You
can read all of it:

| File | Content |
|---|---|
| `check.mjs` | The inputs, the service, the run |
| `repository.mjs` | What is read from git, and links |
| `lockfiles.mjs` | Which parser reads which file, and the rules for all parsers |
| `lockfiles-npm.mjs` | The parsers for npm, pnpm and yarn |
| `lockfiles-python-go.mjs` | The parsers for uv, Poetry, `pylock.toml` and Go |
| `requirements.mjs` | The parser for requirements files |
| `registry-settings.mjs` | `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pnpm-workspace.yaml` |
| `answer.mjs` | What the answer of the service says about each package |
| `report.mjs` | The findings, the result, and the escaping of texts |
| `summary.mjs` | The job summary |

## Tests

```bash
node --test tests/*.test.mjs     # lockfile excerpts, hostile and random files, a git repository per test, a local stub of the service
node tests/live.mjs              # asks the real service with two lockfile texts; installs nothing
```

## Help and licence

[Contact form](https://vordix.ai/gateway#contact) · [MIT](LICENSE). The licence covers the files of this repository, not the service security.vordix.ai or its
data.
