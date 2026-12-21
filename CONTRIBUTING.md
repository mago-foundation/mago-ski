# Contributing to mago-ski

Thanks for helping. mago-ski is security tooling: it decides whether an agent host may load a Skill. Contributions are welcome, and they are held to that standard. Please read this guide before opening a pull request.

## Reporting security issues

**Do not open a public issue for a vulnerability.** Report it privately as described in [SECURITY.md](SECURITY.md) (the repository's **Security** tab → **Report a vulnerability**). Examples: any input that makes the verifier return `VERIFIED` when it should not, a way for a pull request to change who is trusted in the GitHub Action, a way for an unverified Skill to reach the model in Pi enforce mode, or exposure of key material. Limits already listed in [docs/threat-model.md](docs/threat-model.md) are known and are not vulnerabilities on their own.

## Requirements

| Who | Node.js | Why |
|---|---|---|
| Users of the published package | **22.23.4, 24.22.1 or 26.12.1 or newer in that line** (`engines` in `package.json`) | Earlier versions miss the October 2026 Node.js security releases |
| Contributors | **The same** | Tests, scripts and the GitHub Action run the TypeScript sources directly with Node's built-in type stripping, on by default from 22.18; the floor above is the security one |

Supported platforms are **Linux and macOS**. Windows is not supported yet (it has no POSIX executable bit; see the [digest spec](docs/spec/skill-tree-v2.md)), and npm refuses to install the package there.

## Getting started

```bash
git clone https://github.com/mago-foundation/mago-ski
cd mago-ski
git switch dev
npm ci --ignore-scripts
npm run check        # type-check and run every test
bash examples/demo.sh
```

| Command | Does |
|---|---|
| `npm run typecheck` | `tsc --noEmit` over sources, hosts, tests and scripts |
| `npm test` | All tests with `node --test`, straight from the `.ts` sources |
| `npm run check` | Both of the above. This is the merge baseline |
| `npm run build` | Compiles to `dist/` (what the published package ships) |
| `node src/cli.ts --help` | Runs the CLI from source |
| `node scripts/vectors.ts --write` | Regenerates `tests/vectors/` after a format change |
| `npm run sast` | Semgrep with mago-ski's own rules (`.semgrep.yml`). Needs the `semgrep` command |

One test needs the official, checksum-pinned Cosign v3.1.3 binary and is skipped without it: set `MAGO_COSIGN_BIN` to run it.

### Static analysis

The `sast` workflow runs on every pull request and must be green, like the tests:

- **Semgrep** with mago-ski's own rules in [`.semgrep.yml`](.semgrep.yml) and the community TypeScript, Node.js and Actions rules. The project rules encode how this code base must do things: trust-carrying files are read with `readRegularFile`, ownership and modes inside folders a user controls are set on open handles, renderer text never goes through HTML, child processes never use a shell, workflow command properties are escaped.
- **CodeQL** (`security-extended`) for the TypeScript sources and the workflows. Its findings appear under the repository's code scanning alerts.
- **zizmor** for the workflows and `action.yml`, configured in [`.github/zizmor.yml`](.github/zizmor.yml).

Run the project rules before you push with `npm run sast` (install Semgrep with `pipx install semgrep`), or without installing it:

```bash
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep semgrep scan --config .semgrep.yml --error --metrics=off --timeout 60
```

A finding that is safe for a reason the rule cannot see gets a comment on the line before it, `// nosemgrep: <rule-id> -- <the reason>`, so the reason is reviewed with the code. Semgrep is not part of `npm run check`: `check` also runs before publishing, and it needs only Node.js.

### Testing the installed package

`npm test` runs the sources. Before a release, also check what npm will ship, through the installed command (npm installs it as a symlink in `node_modules/.bin`):

```bash
npm run build && npm pack --pack-destination /tmp
cd "$(mktemp -d)" && npm init -y && npm install --ignore-scripts /tmp/mago-foundation-mago-ski-*.tgz
npx --no-install mago-ski --help
MAGO_SKI="$PWD/node_modules/.bin/mago-ski" bash /path/to/mago-ski/examples/demo.sh
```

The demo changes to its own temporary folder, where `npx --no-install` would not find the package, so it is given the installed command's full path.

## Project layout

```
src/               verifier, formats, CLI (src/experimental/ is not on the verify path)
hosts/pi/          Pi extension (paths.ts mirrors Pi's own tool path resolution)
hosts/github/      GitHub Action runner (action.yml at the repo root)
tests/             node:test suites; tests/vectors/ holds the published test vectors
scripts/           vector generator
docs/spec/         formats and verification order
docs/hosts/        host integration docs
docs/threat-model.md
examples/demo.sh   runnable demos
```

## Branches and pull requests

- Work on a branch from **`dev`** and open your pull request against **`dev`**.
- **`main` is the release branch.** Only maintainers merge `dev` into `main`, as a release.
- Fill in the pull request template ([.github/pull_request_template.md](.github/pull_request_template.md)). Write "N/A" for sections that do not apply instead of deleting them.
- Keep pull requests small enough to review in one sitting. Split large changes.
- Bring your branch up to date with `dev` (`git merge origin/dev`) before asking for review.
- CI runs on Linux and macOS with Node 22.23.4 and the latest 24; it must be green.

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) in English, starting with an imperative verb:

```
feat(pi): refuse grep over Skills with excluded files
fix(verify): check revocation before digest comparison
docs(spec): describe the tree digest ignore file
test(action): cover symlinked Skill directories
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`, `build`. Use a scope (`verify`, `digest`, `cli`, `pi`, `action`, `spec`, …) when it helps.

## Code guidelines

- **TypeScript only.** Strict mode, and only erasable syntax (no `enum`, `namespace` or parameter properties), so Node can run the sources without a build step. Import local files with their `.ts` extension.
- **One runtime dependency: `yaml`**, pinned exactly, so Skill frontmatter is read as other YAML readers read it. Otherwise use Node's standard library. Adding a dependency needs a strong reason and a maintainer's agreement; dev dependencies are fine when they serve tests or builds.
- **Fail closed.** Anything that cannot be checked must end as `UNVERIFIABLE` (and block in enforce mode), never as `VERIFIED`. Error paths must not fail open.
- **Treat inputs as hostile.** Skill trees, certificates, policy files, tool arguments in Pi, and anything in a pull request can be attacker-controlled. Validate exact fields, bound sizes, and avoid following symlinks unless the code says why.
- **Keep secrets away from everything.** Private keys and tokens must never reach Skill trees, logs, decision records, output or the model.
- **Match the surrounding code**: naming, comment density and structure. Comments explain why, not what.

### Changing a format

The tree digest, certificate, trust root, revocation list, policy and host state are specified in `docs/spec/`. If you change one:

1. Update its spec in the same pull request.
2. Bump its version identifier if existing documents would be read differently.
3. Regenerate the vectors (`node scripts/vectors.ts --write`) and commit them; the vectors test checks them byte for byte.

## Tests

- New behavior comes with tests.
- **Bug and security fixes come with a regression test that fails without the fix.** Say in the pull request that you checked this.
- Pi host changes: run the Pi tests (`tests/pi-host.test.ts`, `tests/pi-handlers.test.ts`) against the Pi version pinned in `devDependencies`, and note that version in the pull request.
- Tests must not touch real user files or the network. Use the temporary-directory helpers in `tests/helpers.ts`.

## Security-sensitive changes

A change is security-sensitive if it affects what counts as `VERIFIED`, what a host blocks, what a pull request can influence in the Action, or how keys are handled. For these:

- Check the design invariants in the pull request template.
- Update `docs/threat-model.md` if a guarantee or a known limit changes.
- Expect an independent security review before merge. Reviews may take more than one round.

## Documentation and wording

User-facing text (README, docs, CLI messages, Action metadata) must match what the code does:

- Do not claim a certificate makes a Skill safe or benign. It records who approved which exact version.
- Do not claim OWASP compliance, endorsement or "reference implementation" status. For USF, say only what the code does: mago-ski reads the `permissions` and `requires` blocks of USF v1.0 and checks them against the observed profile. It does not check `content_hash`, `signature` or the other USF fields.
- Qualify enforcement: it applies in enforce mode, on supported hosts, within the limits in the threat model.
- Do not claim support for hosts or platforms that are not supported yet.

## License

mago-ski is licensed under [Apache-2.0](LICENSE). Unless you state otherwise, any contribution you submit is licensed under the same terms (Apache-2.0, section 5).
