# Changelog

All notable changes to mago-ski are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Before 1.0, minor releases may change formats and commands.

## [0.6.1] - 2027-01-02

Patch hardening and specification/vector clarification release with no digest or format changes (`mago.skill-tree/v3`, `mago.observed-profile/v2`, and `scanned-by/v1` stay 100% compatible with 0.6.0).

### Security

- **Sigstore cache and attestation bundle write hardening (`src/experimental/sigstore.ts`, `src/published-by.ts`, `src/scanned-by.ts`):** Addresses CodeQL `js/http-to-file-access` alerts 20–22. Hardened `pinnedCosign()` cache directory and target symlink/junction checks and switched writes to `writeFileAtomic(..., 0o755)`; exported `verifySigstoreAttestationBundle()` using private `mkdtemp` directories and `writeNewFile(..., 0o600)` (`O_EXCL | O_NOFOLLOW` + sync) with `finally` cleanup; hardened `fetchCapped()` to enforce HTTPS, manual bounded redirects, cross-origin credential stripping, and content-length/stream caps; consolidated `published-by.ts` and `scanned-by.ts` verification onto `verifySigstoreAttestationBundle()` with stricter repo/workflow/JSON/bundle-list validation.
- **Pre-exclusion entry-type validation and ASCII-only root `.git` matching (`src/tree-digest.ts`):** Entry-type validation now runs before built-in and `.skilldigestignore` exclusions, rejecting FIFOs, sockets, and devices named `.git`, `.mago-ski-cert.json`, or listed in `.skilldigestignore` alongside symbolic links and junctions. Root `.git` exclusion now uses explicit ASCII-only case-insensitive matching (`isAsciiDotGit`).
- **Canonical JSON lone surrogate rejection (`src/canonical-json.ts`):** Rejects lone UTF-16 surrogates in both string values and object keys during canonical JSON serialization.

### Added

- New `json-escaping` tree-digest test vector (`scripts/vectors.ts`, `tests/vectors/trees.json`) covering unescaped UTF-8, unescaped `/`, and non-HTML-escaped `&`, `U+2028`, and `U+2029`.
- Unit tests covering Sigstore cache/symlink refusal, `fetchCapped()` guards, scratch cleanup, attestation input validation (`tests/sigstore.test.ts`, `tests/published-by.test.ts`, `tests/scanned-by.test.ts`), root `.git` pre-exclusion entry-type validation, and RFC 8785 string escaping and lone surrogate rejection (`tests/tree-digest.test.ts`).

### Changed

- Documented canonical JSON string escaping per RFC 8785 Section 3.2.2.2 in [`docs/spec/skill-tree-v3.md`](docs/spec/skill-tree-v3.md) (explicitly noting the trailing LF difference vs. pure RFC 8785 JCS; no digest change) and clarified pre-exclusion entry-type validation for root `.git` and `.mago-ski-cert.json`.
- Added website, guide, and open-research links to `README.md` and `docs/i18n/README.ko.md`.
- Bumped GitHub Action version pins to `@v0.6.1`.

## [0.6.0] - 2026-12-28

Cross-platform Windows support via [`mago.skill-tree/v3`](docs/spec/skill-tree-v3.md) and [`mago.observed-profile/v2`](docs/spec/observed-profile-v2.md). The CLI, Skill Check Action, Skill Publish Action, Approval Check Action, Pi host and one-command `attestation verify` now run on Linux, macOS and Windows with identical digests and observed profiles; the company gate (`mago-ski gate …`) remains Linux only.

### Breaking Changes

- **Tree digest `mago.skill-tree/v3`** replaces `mago.skill-tree/v2` ([spec](docs/spec/skill-tree-v3.md)). Per-file records now carry `{ path, size, sha256 }` only — the POSIX `exec` boolean is removed so Linux, macOS, Windows (NTFS) and WSL DrvFs produce identical digests for identical raw bytes.
- **Skill certificates** now use subject digest algorithm `magoSkillTreeV3`, `tree_profile: "mago.skill-tree/v3"`, and per-file records without `exec` ([spec](docs/spec/skill-certificate-v1.md)).
- **Observed profile `mago.observed-profile/v2`** replaces `mago.observed-profile/v1` ([spec](docs/spec/observed-profile-v2.md)). The POSIX `executable file` script rule is removed; script detection depends purely on file bytes and names (`#!`, script/binary extensions, build/task filenames, Markdown shell code blocks).

### Upgrading from 0.5.x

- **Certificates and attestations:** Certificates issued under `mago.skill-tree/v2` (`magoSkillTreeV2`) and `published-by` attestations signed over v2 digests / `mago.observed-profile/v1` do not verify under 0.6.0. Re-approve Skills (`mago-ski approve`) and re-run Skill Publish after upgrading.
- **Windows checkouts (`core.autocrlf`):** `mago.skill-tree/v3` hashes raw octets with no CRLF/LF normalization. On Windows, if Git checks out text files with `core.autocrlf=true`, working-tree bytes differ from repository LF bytes and produce a different digest. Set `git config core.autocrlf false` (or pin line endings in `.gitattributes`) when checking out Skills to verify, approve or publish on Windows.
- **Company gate:** Remains Linux only; macOS and Windows are not supported for `mago-ski gate`.

### Added

- **Windows (`win32`) support** across the npm package (`"os": ["darwin", "linux", "win32"]`), CLI, Pi host, Skill Check Action, Skill Publish Action and Approval Check Action (removed the Windows runner hard-exit from `action.yml`, `check/action.yml` and `publish/action.yml`, and added `windows-latest` to the test workflow matrix).
- **One-command `attestation verify` on Windows:** `pinnedCosign()` now downloads the checksum-pinned `cosign-windows-amd64.exe` (`v3.1.3`) on `win32-x64` into `%LOCALAPPDATA%\mago-ski` (when `XDG_CACHE_HOME` is unset), keeping the `.exe` suffix. Pass `--cosign` on platforms without an auto-downloaded binary.
- **CRLF mismatch diagnostics:** `mago-ski diff` drops `exec_before`/`exec_after`/`mode-changed`, reports CRLF-only text diffs with `changed_sections: ["(line endings only: CRLF vs LF)"]` and `line_endings_only: true`, and `verify` / `attestation verify` include a `git config core.autocrlf false` hint when a text file contains `\r\n` on digest mismatch.
- Specs: [`docs/spec/skill-tree-v3.md`](docs/spec/skill-tree-v3.md) and [`docs/spec/observed-profile-v2.md`](docs/spec/observed-profile-v2.md), with `skill-tree-v2.md` and `observed-profile-v1.md` marked superseded.
- Dedicated Windows platform test suite (`tests/windows-platform.test.ts`).
- **Decoupled external scanner attestations (`scanned-by/v1`):** Added [`src/scanned-by.ts`](src/scanned-by.ts) and spec [`docs/spec/scanned-by-v1.md`](docs/spec/scanned-by-v1.md) (`https://magofoundation.dev/attestation/scanned-by/v1`) binding external static scanner reports (raw report SHA-256, scanner name/version, `scanned_at` UTC timestamp for OWASP AST07 freshness, and verbatim upstream recommendation label) to `mago.skill-tree/v3`. Includes the first-class `skillspector` adapter (tested with NVIDIA SkillSpector `2.14.0` static `--no-llm --format json`; refuses `metadata.llm_requested !== false`; gates completeness strictly on `analysis_completeness.is_complete`, never `coverage_percent`; stores `score` as metadata only). `mago-foundation/skill-publish` stays 100% pure (`published-by/v1` only, single `yaml` dependency, zero scanner code).
- **`scan-attest` CLI and decoupled Action:** Added `mago-ski scan-attest SKILL_DIR --scanner skillspector --report FILE --out DIR [--root DIR] [--fail-on-finding]` (attest-only by default), `mago-ski attestation verify --type published-by|scanned-by` (with optional `--scanner`), the composite Action `scan-attest/action.yml` (**Mago SKI Scan Attest**, [guide](docs/hosts/scan-attest.md)), and the 2-job example workflow [`examples/workflows/skillspector-publish-and-attest.yml`](examples/workflows/skillspector-publish-and-attest.yml).
- **Tighten-only `scanned_by` in `mago.admission/v0`:** Added `mago-ski admit --scanned-by BUNDLE` (repeatable) and the tighten-only `when.scanned_by` condition (`scanner`, `incomplete`, `recommendation`, `recommendation_not`, `severity`, `max_age_days`, `missing`). Numeric `score` thresholds are rejected, and the linter refuses `ALLOW` or basis-only admitting rules with `scanned_by`.

### Changed

- Updated certificates, verification, diff, admission, CLI, Pi host, GitHub Actions, GUI and regenerated test vectors (`tests/vectors/`) for `mago.skill-tree/v3`, `magoSkillTreeV3` and `mago.observed-profile/v2`.
- Normalized relative Skill paths and GitHub Action annotation `file=` paths to POSIX `/` on all platforms; `MAGO_SKI_POLICY` accepts `~\` alongside `~/` on Windows; root `.git` exclusion matches case-insensitively on all platforms (nested `.git` entries stay covered).
- Pi host no longer compares POSIX executable bits or emits a Windows unsupported warning; Company Gate generations seal all files `0o444` (directories `0o555`) with no `exec` field in manifests; GUI engine integration drops `exec` for `mago.skill-tree/v3` (desktop GUI package remains Linux/macOS).

### Security

- **Fail-closed Windows symlink and NTFS junction rejection (`src/fs-safe.ts`):** Because `O_NOFOLLOW` is unavailable on Windows, `readRegularFile` and `appendToRegularFile` now check `lstat` before opening and verify the opened handle's identity (`dev`, `ino`, `isFile()`) matches `lstat`, rejecting symlinks and NTFS junctions fail-closed.
- **Windows-compatible base checkout in Skill Check (`hosts/github/check-base.ts`):** Replaced POSIX-only `core.hooksPath=/dev/null` with an empty hooks directory and passed `-c core.autocrlf=false` so base checkouts preserve exact repository bytes.
- Documented the host staging rule for excluded paths (including root `.git` and CVE-2024-32465) in [`docs/spec/skill-tree-v3.md`](docs/spec/skill-tree-v3.md) and [`docs/threat-model.md`](docs/threat-model.md).

## [0.5.4] - 2026-12-21

Documentation only: no change to the CLI, the gate, the GUI or the Actions. The README translations move under `docs/i18n/`, and internal planning documents leave the repository.

### Changed

- The ten README translations moved from the repository root to `docs/i18n/` (`docs/i18n/README.ko.md` and so on); the language switcher in `README.md` links there.
- The pull request template moved from `docs/` to `.github/`.

### Removed

- Internal design, spike and GUI-planning documents (`docs/design/`, `docs/spikes/`, `docs/phase1/`, `docs/capabilities.md`, `docs/mago-ski-ontology.md`, `docs/mago-ski-gui-product-plan.md`, `docs/mago-ski-gui-preview.html`, `docs/spec/gui-admin-rack-v1.md`) and the GUI screenshots in `docs/images/`. Code comments no longer point to them. The public docs stay: `docs/threat-model.md`, `docs/hosts/` and `docs/spec/`.

## [0.5.3] - 2026-12-10

Drafted USF declarations now show where each website appears in a Skill's files, and the Skill Check job summary explains which fields are drafted. Adds 10 README translations.

### Added

- Drafted `permissions.network.allow` lists non-empty hosts one per line with an inline `# path/to/file:line` (and `(+N more)`) comment in deterministic sorted-file order, so publishers can inspect or prune documentation and citation domains before pasting. Paths in comments are sanitized (control, bidi, non-ASCII space and tab characters, `:`, `---`, and an 80-character cap) so pasted declarations always read cleanly. Empty lists stay `allow: []`; `mago.observed-profile/v1` and updated declarations on failing Skills are unchanged.
- Ten README translations (`README.ko.md`, `README.zh-CN.md`, `README.zh-TW.md`, `README.ja.md`, `README.es.md`, `README.fr.md`, `README.de.md`, `README.pt-BR.md`, `README.ru.md`, `README.it.md`) and a language switcher at the top of `README.md`.

### Changed

- Skill Check's job summary now states above each drafted USF declaration that only observable capabilities (`permissions.network.allow`, `permissions.shell`, `requires.binaries`) are drafted, existing frontmatter fields (`name`, `description`) stay untouched, and author, metadata and integrity fields (`version`, `author`, `files`, `tools`, `signature`) are left to the publisher.

## [0.5.2] - 2026-12-09

Accepting a USF declaration now takes one command, and checking a published Skill does too. Includes fixes for what the scan of 1,330 public Skills (100 repositories, mago-ski 0.5.1) found.

### Added

- `mago-ski check SKILL_DIR --write-declaration` writes the USF declaration the check shows into `SKILL.md`, for the publisher to review with `git diff` and commit. Nothing is written when the result would not pass, when `SKILL.md` is not UTF-8, or when it changed while the command ran; the Skill is checked again after writing. The Actions still never edit files.
- When a declared Skill fails because its files name a site `network.allow` does not list, or hold scripts or shell code while `shell` is not `true`, Skill Check shows the updated USF declaration: the Skill's own `permissions` with those sites added and `shell: true`, comments and other keys kept. It is applied and read back before it is shown; anything else that fails stays listed under it.
- `mago-ski attestation verify SKILL_DIR --repo OWNER/NAME` works in one command: without `--bundle` it fetches the repository's published-by attestations for the Skill's digest from GitHub's attestations API (the first 100) and checks each in full, preferring one whose record matches the bytes; without `--trusted-root` Cosign fetches Sigstore's trusted root through TUF; without `--cosign` the pinned Cosign v3.1.3 is downloaded once into `~/.cache/mago-ski` and kept only when its checksum matches. The output's `fetched` list says what came from the network. With all three options the check stays offline.
- A test keeps "safe", "trusted" and "verified" from being said of a Skill without a negation in the CLI, GUI and Action texts (`tests/wording-guard.test.ts`).

### Changed

- Everything about the YAML a publisher pastes is called a **USF declaration** (not a "USF block" or "permissions block").
- `mago-ski check` treats a folder that is a git repository (`.git` with `HEAD` and `objects/`) as the repository root, as the Action treats the repository: its own `.git` is no longer a gap, and a note says it was not searched. In the scan, this blocked the draft for 14 Skills kept at a repository's root. Any other `.git` folder inside a Skill is still a gap.
- When the address scan stops at its limit (more than 128 origins or 100,000 addresses), the draft allows `"*"` with a comment instead of being blocked, and a declaration that allows `"*"` no longer fails on that limit.
- The draft comments on reserved example and local names (`example.com`, `localhost`, `127.0.0.1`, `.test`) in `network.allow`: they are listed because the files name them.
- Counts of the `VERIFIED` verdict read "N/M Skills VERIFIED" (CLI `verify-all`, Approval Check, Pi status bar), naming the verdict rather than describing the Skills.

### Fixed

- Writes to the host state file (the GUI memory of document versions) from two processes could both pass the compare-and-swap check and then both replace the file, so the later replace could drop the other's higher version. Writes now hold a lock file (`<state file>.lock`) while they check and replace; a lock left by a process that ended is removed after 30 s.
- The `attestation verify` help and docs no longer suggest `cosign trusted-root create --with-default-services`, which Cosign v3.1.3 does not have.

## [0.5.1] - 2026-12-06

The USF declaration Skill Check drafts can no longer break a Skill when pasted, and the USF reader can no longer be made to miss a declaration that other hosts read. Found by adversarial stress rounds; every case is a regression test (`tests/draft-stress.test.ts`, catalogue in `tests/fixtures/draft-stress/failure-modes.json`).

### Changed

- The three Actions are named **Mago SKI Skill Check**, **Mago SKI Skill Publish** and **Mago SKI Approval Check** (the organisation Action, formerly "mago-ski verify"), in their job summaries and annotations too. `uses:` paths are unchanged.
- The drafted USF declaration never contains `deny: "*"` or `shell: false`: programs, code that builds addresses and instructions in plain words can reach sites and run commands no file names, and a host enforcing a too-narrow draft would break the Skill. A comment says why and asks the publisher to add them after review.
- The draft adds `requires.binaries`: well-known programs (a curated list) that it finds in command position in shell, PowerShell and cmd code (fenced blocks with an exact language name, shell scripts, `$`-prompted transcripts, `package.json` scripts, GitHub workflow steps, MCP servers, Taskfile tasks, GitLab CI scripts, composite Action steps, CircleCI steps in jobs and commands (with their `shell`), `%%bash` notebook cells). Fences are read only in their clean form (an opener with no quote or list marker on its line and at most three spaces of indent, closed by a bare closing line); indented code, transcripts included, is not read. Beyond that, fences follow CommonMark: fences inside other blocks, inside HTML comments or indented as text, and fences marked as output are not read; HTML in Markdown (any line starting with a tag, comment, `<?` or `<![CDATA[`, up to a blank line or its closing mark) hides the fences in it; `<pre>` blocks are read only in Markdown and HTML files and only where `<pre` starts a line (or follows a tag), never inside code, comments, scripts or text-only elements, nor when marked as output; AsciiDoc comment and passthrough blocks, `<xmp>` and `<template>` contents, HTML and indented code inside quotes and list items, ordered items that cannot start a list, and closing fences indented as text are not read as code. Programs are not listed from scripts, notebooks and data files in template, example, asset, docs, vendored (`node_modules`, `vendor`, `third_party` and similar) folders or named as examples (`*.example`, `*.template`, `*.j2`, …), from text files with a `#!` line, from jobs and steps that never run (`if: false` in workflows and composite Actions, CircleCI `when`/`unless` conditions, GitLab `when: never` rules), from Markdown in example folders, from disabled MCP servers or relative MCP command paths, remote `Invoke-Command` blocks, PowerShell labels and comma-continued lists, zsh glob groups and `for x (list)` word lists, case patterns of any length or form, fish `command -s`, `foreach` word lists, `sudo -l`, `runuser USER`, and `env -a` values (also in shebangs). A name that is not a program is never listed, nor are tools every system has (POSIX utilities and coreutils such as `cat`, `ls`, `grep`, `sed`, `tar`); other programs are left to the publisher, as the comment says. The note on programs missing from a declared `requires.binaries` uses the same list.
- The draft lists every site the profile names; its own address scan lists no site (except an exact site whose only template is the port, such as `http://localhost:{{port}}`) and only decides `"*"`, for any address whose site the profile did not name exactly: templates such as `https://api.<env>.example.com` or `{{ host }}`, glued markup, invisible characters, user or password parts that are not plain text, a second address or a tag glued inside a host, escaped, percent-encoded, entity or one-slash forms of `://`, more addresses than the scan reads), explains every wildcard in a comment, and says when pasting cannot pass yet (files the check cannot search, a frontmatter the reader refuses, an existing `requires` in another shape, size limits).
- Skill Check's job summary: text from a Skill cannot form links, mentions, math or HTML entities (`$` is shown as `＄`; invisible and bidirectional characters are shown as `⟨U+…⟩`, so two names never look the same); lists are cut between items; the summary stays under GitHub's 1 MiB limit, dropping a Skill section cut by the limit whole and saying how many Skills are not shown.
- Skill Check: a `SKILL.md` deeper inside a Skill (in any case) with its own USF declaration fails the check until it is checked on its own; one without a declaration is noted. Linked folders without `SKILL.md` are skipped, a `path` input that is not a folder gets a clear message, and messages name the `path` input instead of `skill_dirs`.
- Skill Check's summary shows at most 20 problems and 20 notes per Skill, notes in their own list (nested `SKILL.md` files in one note), names that look alike marked (`⟨not NFC⟩`, `⟨non-ASCII letters⟩` for any non-ASCII letter; non-ASCII punctuation and symbols, private-use and unassigned characters, leading, trailing and doubled spaces and blank glyphs as code points; list markers escaped; commas in names marked, names with commas quoted in problem and note lists, `:name:` emoji codes kept as text), and cut text with a 64-bit hash; annotations are titled Mago SKI Skill Check and cut, after escaping, at 3,500 characters with a hash of what was cut.
- The draft lists at most 256 sites (`"*"` with a comment beyond that) and reads at most 8 MiB of code per Skill for programs.

### Security

- USF reader: a declaration that PyYAML, python-frontmatter, gray-matter or a split-on-`---` reader would see now counts as declared, so the check fails instead of passing the Skill as undeclared. This covers `? permissions` keys, escaped and alias keys, flow and JSON forms, `<<` merges, frontmatter over 64 KiB, `----` / `--- x` / `---js` openers, characters before `---`, JSON and TOML frontmatter, CR and U+0085 line breaks, and `---` inside the frontmatter.
- USF reader: a frontmatter that no YAML reader can load no longer counts as declared because a top-level value or a comment mentions permissions (`description: Use when: auditing permissions`, a quoted or folded description next to `argument-hint: [path] [options]`). A frontmatter written as one flow map, or using `<<`, is still searched whole, and an indented `permissions:` line still counts when PyYAML cannot load the text (hosts then split lines at their first colon).
- USF reader: a frontmatter that is a flow map behind an anchor or tag, or not a block of keys at all, is searched whole; the fallback leaves out values at any depth (not flow values that hold a key, nor anchored or aliased values); a non-UTF-8 `SKILL.md` is also read as Latin-1; a `.git` folder inside a Skill that is not the repository root is a gap.
- USF reader: Hermes's own line reading (split at `\n`, keys stripped of all whitespace Python strips, including U+001F and U+0085) is checked whenever PyYAML cannot load the frontmatter, also when the frontmatter holds `---` inside a line.
- USF reader: a frontmatter that uses a list, map or alias as a key (`[ permissions ]:`, which js-yaml reads as `permissions`) is searched whole when PyYAML refuses it.
- USF reader: dates that do not exist, numbers with no digits (`0x_`) and integers past Python's 4,300-digit limit are refused (PyYAML raises an error there and hosts read no declaration). A `SKILL.md` left out by `.skilldigestignore` is still read for a declaration. The Hermes-style reading also covers empty first blocks over 64 KiB.
- USF reader: YAML that PyYAML refuses or reads differently is refused (duplicate anchors, unusual anchor names, C1 controls, U+FFFE/U+FFFF, nesting over 64 levels, `=` or `:x` values, `<<` as a value, `?x` in flow lists, out-of-range timestamps, keys over 1024 characters, `<<` as the last value, a byte order mark inside the frontmatter (libyaml readers skip one at a line start and see the key behind it), and a line inside `[ ]` or `{ }` indented no deeper than its key, which js-yaml refuses). Quoted keys and `_` in host names are now accepted.

- Skill discovery (Skill Check, Approval Check, `verify-all`, the gate): a folder whose name is not UTF-8, a folder or `SKILL.md` that cannot be opened, and a `skill.md` in another case (which macOS and Windows hosts load as `SKILL.md`) are reported as not searched, which fails in enforce mode, instead of being skipped silently or ending the run.
- Skill Check: a `.mago-ski-cert.json` that is not a certificate is a problem, since the check never searches that file. A `SKILL.md` saved as UTF-16/32 or with invalid bytes counts as declared when the reader finds a declaration in another decoding (decoded whole; a mention of permissions in prose no longer counts). Nested `SKILL.md` files are read whole. Certificate files up to 32 MiB are read. An empty frontmatter followed by a second `---` block (read by some hosts) and a frontmatter `---` after U+2028 are handled like other hidden declarations, also when the empty block or the opener line holds other whitespace (U+00A0, U+3000, form feed, U+0085), as Python-regex hosts read it.

### Fixed

- Skill Check discovery: a Skill folder named `node_modules` or `.git` is checked; links named `skill.md` and other spellings are reported; a folder named `SKILL.md` is reported and the search goes on below it; a `path` input that is a linked folder works; linked folders inside it are never followed (each real folder is checked once; a linked Skill folder leading outside the searched path fails as unreadable, and other links leading outside are named at the top of the summary); `skill.md.` variants are reported. An empty `path` input means the repository root and `require-manifest` accepts any letter case.
- Skill Check annotations show invisible, blank, private-use and unassigned characters as `⟨U+…⟩`, as the summary does; they name no file for a folder discovery could not search or for a path that would print as another, and their cut never splits a character.
- Skill Check annotations: each problem and the folder are escaped on their own and joined with `—`; marks (`⟨not NFC⟩`, `⟨non-ASCII letters, <hash>⟩`) are added after escaping; long parts are cut with a hash. Names with non-ASCII letters carry a short hash in the summary too, so look-alike names never print the same. "This change" reports removed deny entries and a removed declaration, does not compare an unreadable base declaration, and appears only under Skills. The publish wrapper reads inputs and prints names like Skill Check.
- Skill Check: entries discovery reports carry a label after `—` (a folder named `SKILL.md`, another name that is not UTF-8, a file or folder not searched) instead of changing the name; the header and the row notice count them apart from Skills; annotations give the reason first, then the folder (marked as in the summary), point `file=` at the real path inside the workspace or nowhere, and are cut after escaping; the site list says when the scan stopped at a limit; error texts carry no absolute paths or raw error codes; the path input is trimmed; a base copy that cannot be read lists no changes.
- Skill Check: folder names that decode to the same text (invalid bytes, U+FFFD) are each reported; a folder named `SKILL.md` is reported under its parent; empty lists print `—` and cut lists `…and N more`, which no name can print; annotations start with the folder name; an empty `require-manifest` is false and a missing base checkout describes no changes; the "This change" comparison is linear.
- Skill Check: a linked Skill folder is never checked through the link (the result no longer depends on name order); a link into `node_modules` or `.git` is named, not taken as searched; a run that checks no Skill fails instead of passing 0/0; the header counts folders that could not be searched apart from Skills.
- Skill Check: an empty frontmatter followed by prose that mentions permissions and a later `---` rule no longer counts as declared; `https://user@[::1]/`, international site names, footnote brackets and `<br />` after an address no longer add `"*"`; the note on programs not in `requires.binaries` names only programs the draft would list; the address limit holds across a Skill's files.
- Skill Check: at most 1 MiB of commands is read from one data file (YAML aliases could repeat a long block many times).
- Skill Check: parsing time is linear in the input (pathological inputs took up to minutes): one-pass shell, PowerShell and cmd readers, bounded nesting and work, and bounded YAML parsing.
- Observed profile: trimming trailing punctuation after a backslash host no longer takes quadratic time (results unchanged).

## [0.5.0] - 2026-12-01

The first release of Mago SKI's publisher side, now on npm `latest`. It contains everything in 0.5.0-beta.1 (below) and the changes in this section. Skill publishers can use the free Skill check and keyless publishing from the GitHub Marketplace as `mago-foundation/skill-check` and `mago-foundation/skill-publish`, which run this release's `check` and `publish` Actions. Admission rules stay a **preview**: hosts do not enforce them yet, rule files are not signed yet, and the format may change.

### Added

- Every Action's job summary ends with a short Mago SKI footer: the version that produced the result and a link to the project, both read from `package.json`.
- Publish Action: after the attestation is stored, the job summary offers a README badge for the Skill repository. It states the claim (`Mago SKI | published-by owner/repo`) and links to the repository's attestations; it never says "verified" or "safe".

### Security

- Verify Action: the pull request's base revision is fetched into `RUNNER_TEMP`, not `.mago-ski-base` inside the workspace, where a pull request could place Skills that were then removed and left unchecked.
- Pi: a standalone Markdown Skill is tracked by its own file. One in the skills root no longer blocks every Skill under it, and one named inside an approved Skill's folder is no longer advertised in enforce mode. A write through a dangling link into a Skill folder is blocked.
- Admission rules (preview): a `publisher` condition must name `repository_id` or `owner_id` (breaking for preview rule files that relied on `branch`, `trigger` or `workflow` alone); `websites` matches declared wildcards, trailing dots and IPv6; `undeclared` matches a declaration that cannot be read reliably; `same_publisher` compares the owner id. `admit` refuses signing workflows from another repository, as `attestation verify --repo` does.
- Observed profile: IPv6 URLs in any letter case or after `user@`, and backslash hosts followed by punctuation, are listed. Inline code and text after a closing fence no longer hide shell programs from escalation checks.
- Company gate: cancelled requests are rate-limited before they are logged, so they cannot flood the decision log; Codex user Skill folders are locked through `/proc/<pid>/fd/N/.` (the lock failed on real hosts); `gate doctor` also checks `~/.agents`.

### Fixed

- Company gate: a transient I/O error (EMFILE and similar) reports `io-busy` and no longer leaves the trust store corrupt until an administrator resets it; a failed first `accept` cleans up after itself; only the 16 newest certificates per Skill version are kept, so a renewal is always read; a failed publish during an upgrade restores the previous version's link; a Skill named many times in one Codex prompt is checked once.
- `root adopt` writes both documents or neither.
- `admit --log` uses the same file checks and line escaping as the decision log. Usage errors in `attestation verify` exit 2. `attestation --help` and `admission --help` work. `--require-manifest` and `--explain` are refused by commands that do not take them.
- GUI: the approver's expiry is re-checked right before signing; a copied approve command holds no raw control bytes; hidden characters in Skill paths and headings are shown as code points.
- Large inputs: `SKILL.md` frontmatter is read line by line up to its size limit; the GUI diff handles added and removed files without the edit search.
- The npm package no longer includes `action.yml` or the GitHub host scripts (the Actions run from the repository).

## [0.5.0-beta.1] - 2026-11-28

A pre-release of 0.5.0, published on npm under the `next` tag (`npm install @mago-foundation/mago-ski@next`); `latest` stays 0.4.1. It ships the free Skill check and keyless publishing. Admission rules are a **preview**: the commands work, but hosts (Pi, the company gate for Claude Code and Codex, the verify Action) do not enforce them yet, rule files are not signed yet, and the format may change before 0.5.0.

### Added

- Skill check Action (`uses: mago-foundation/mago-ski/check@…`), free and without keys, for any Skill repository. It shows each Skill's observed profile: the websites its files name, its scripts and shell code, and the programs that shell code calls. For Skills that declare their needs in an OWASP Universal Skill Format v1.0 `permissions` block in `SKILL.md`, it fails when the declaration does not cover the profile. Skills without a declaration pass with their profile shown (`require-manifest: true` makes them fail). On pull requests it lists in plain words what the change adds. See [docs/hosts/skill-check.md](docs/hosts/skill-check.md).
- `mago-ski check SKILL_DIR`: the same check on the command line.
- Spec: [observed profile v1](docs/spec/observed-profile-v1.md) (`mago.observed-profile/v1`).
- Publish Action (`uses: mago-foundation/mago-ski/publish@…`): after the check passes, signs a published-by statement for every Skill with the repository's own GitHub identity through `actions/attest`, with no stored key. Public repositories are recorded in the public Sigstore log. See [docs/hosts/publish.md](docs/hosts/publish.md).
- `mago-ski attestation verify SKILL_DIR`: checks a published-by bundle offline (pinned Cosign v3.1.3, local trusted root) for the Skill's exact bytes, prints the publisher's repository, numeric ids, workflow and commit, and reports any difference between the publisher's record and the bytes.
- Admission rules (`mago.admission/v0`): `mago-ski admit` decides whether a Skill is admitted, from its profile, declaration, review and publisher; `mago-ski admission check` checks a rule file; `mago-ski admission diff OLD NEW --against-log` lists the past decisions a new rule file would change. See [docs/spec/admission-v0.md](docs/spec/admission-v0.md).

### Changed

- mago-ski now has one runtime dependency, `yaml` (pinned), so frontmatter is read as other YAML readers read it. A declared field that YAML 1.1 and YAML 1.2 read differently is reported, not guessed.

## [0.4.1] - 2026-11-27

Security fixes from an independent secure code review of 0.4.0. Upgrade every host, gate and CI workflow that uses mago-ski.

### Security

- Fixes in the root event walk, signing and document writes, the Pi host, the GitHub Action, the company gate and the desktop GUI.
- The [threat model](docs/threat-model.md#accepted-risks) lists the review findings that are kept on purpose, and why.

### Changed

- A policy that pins a key which root events before `root_events_after` show leaving the root, timestamp or recovery role is now `UNVERIFIABLE`, as is an unparseable event in that range. Upgrade note:

> Before upgrading hosts, run `mago-ski policy check --policy FILE` with 0.4.1 against each organisation's policy. If it fails, publish a corrected policy first: in enforce mode a host that cannot verify the policy blocks every Skill.

- Pi: a policy that is named (the `policy` option or `MAGO_SKI_POLICY`) but missing now blocks Skills instead of turning checking off. A missing policy at the default location still means mago-ski is not set up there.
- `approve`, `verify` and `diff` name the paths that `.skilldigestignore` excludes.
- `policy check` reports when rollback protection is missing.
- `root adopt` replaces only files that are unchanged since it read them.

### Added

- Static analysis on every pull request: CodeQL, Semgrep (with project rules in `.semgrep.yml`, run locally with `npm run sast`) and zizmor.

## [0.4.0] - 2026-11-17

### Added

- **The company gate in the `mago-ski` command** (Linux; [design](docs/design/gate-cli.md)): `gate init`, `run`, `trust`, `install`, `uninstall`, `refresh`, `status` and `doctor`, for the Claude Code and Codex hosts. `gate init` writes the instance config, the hook config, the systemd unit and the host's managed settings (`--print` shows them and writes nothing), and refuses when the package, node or a host binary could be edited by a user. `gate doctor` prints PASS, FAIL, SKIP or WARN for each check. Guides: [Claude Code](docs/hosts/claude-code.md), [Codex](docs/hosts/codex.md).
- **The mago-ski Codex profile** ([design](docs/design/codex-profile.md)): `gate init --host codex` also writes `/etc/codex/managed_config.toml`, which turns off bundled and cloud Skills and keeps Skill descriptions out of the prompt, and pins executor capability discovery off in `requirements.toml`. New options `--user-home`, `--codex-home`, `--no-deny-read` and `--lock-user-skill-folders`; a home's `.codex/skills/.system` folder moves to a backup. Codex enforce mode is allowed; what Codex leaves to the organisation is listed in the guide.
- Gate: `gate install` refuses a Skill whose `SKILL.md` frontmatter does not have one plain `name:` line equal to the install name, and a Skill that contains a nested `SKILL.md` (every host). The service re-checks installed Skills every 60 seconds; in enforce mode it hides Skills that expired, no longer match, or whose trust documents are not valid, and restores them when they are servable again. Removed Skill names are recorded in `.mago-ski-removed-names.json`; `gate prune-removed` drops old entries.
- **Moving a gate to a new root** ([design](docs/design/gate-new-root.md)): `gate init --new-root` moves an installed gate to a new root key after a rotation. `gate init` refuses a root fingerprint that differs from the installed one without it. The gate keeps one trust store per root (`<state>/trust/<fingerprint>`), so the new root starts with empty memory instead of reading the old root's documents as corrupt, and nothing of the old root is removed. Installed Skills are restored once `gate trust` delivers the new root's documents. Before this, a gate could not be moved to a new root without deleting its state by hand.
- Codex adapter: admin Skills are keyed by directory name, digest folder name and plain `name:`; a bare `$name` for an approved Skill is served when no non-admin Skill is present; a linked mention is served only when it resolves to the current installed copy.

### Removed

- Desktop GUI: the CAPABILITY EQ, DYNAMICS LIMITER and CLEAR FILTER concept modules and their texts are removed from the rack. They described runtime controls, which are outside mago-ski's scope (it decides only whether a Skill may be loaded). The rack now shows the two working modules, CHANGE MONITOR and APPROVAL GATE. The screenshots in `docs/images/` still show the old rack until they are regenerated.

## [0.3.0] - 2026-11-10

### Added

- Desktop GUI in English and Korean: a language switch in the header (system language by default, stored in `settings.json`), one message catalog, and README screenshots.
- Claude Code interception spike (`docs/spikes/`): which hooks and settings can enforce Skill approval on Claude Code, and the resulting adapter design.
- **Root recovery** ([spec](docs/spec/root-recovery-v1.md), now normative). Policy `mago.policy/v2` pins a recovery set (1-16 offline keys with a rotate and a revoke threshold) next to the root fingerprint. Recovery keys sign numbered root events in a root event log: `revoke` stops hosts trusting the root key, `rotate` replaces it (and optionally the recovery set or the timestamp key). A leaked root key no longer means editing every host's policy. Implemented in the CLI, the Pi host and the GitHub Action.
- **Freshness** (optional, in `mago.policy/v2`): a separate timestamp key signs a short-lived statement of the exact root event log, trust root and revocation list. A host fed old files stops trusting anything once the newest timestamp expires (24 hours by default, at most 7 days).
- Commands: `recovery init`, `root-events init | prepare-revoke | prepare-rotate | show | sign | append` (`show` and `sign` print what the event does; with `--policy` they check it is the next event of the published log), `timestamp sign`, `root adopt` (re-sign the trust documents with the new root after a rotate) and `policy check` (check a policy the way a host does, without writing host state).
- Host state `mago.host-state/v2`: root event progress per pinned root (rollback and fork detection, and whether the root was left revoked) and timestamp versions per timestamp key. Hosts keep writing v1 until they apply a root event or timestamp. Before writing, a host re-reads the state file and merges it, so processes sharing one state file cannot erase each other's progress.
- Live tests of the E3 gate with the real hosts (root, Linux; not part of `npm test`; `MAGO_LIVE_USER` runs the host as an unprivileged user):
  - Claude Code (`npm run test:live:claude-code`, [results](docs/spikes/claude-code-gate-live.md)): on 2.1.318 the gate's symlinked managed Skills load, the managed-settings locks hide project, user and bundled Skills, and the hooks deny planted, revoked and unverifiable Skills on both the Skill tool and `/name`.
  - Codex (`CODEX_BIN=… npm run test:live:codex`, [results](docs/spikes/codex-gate-live.md)): on 0.163.0 and 0.166.0 the hooks block repo, user, revoked and unverifiable Skills and fail closed. Two design assumptions did not hold: `deny_read` does not hide user Skills from Codex's catalog (the user route is hook-only), and because Codex always installs its bundled Skills, admin Skills work only through their linked mention, never a bare `$name`. The comments in `codex-requirements.ts` and `codex.ts`, and the generated requirements file's comment, are corrected.

- GUI administration rack, phase 1 ([spec](docs/spec/gui-admin-rack-v1.md); GUI PoC, not published): a 관리 (administration) tab with six fixed templates. *Approve a Skill version* works: IDENTITY → INSPECT → APPROVE → POLICY CHECK. The organisation is read only from the admin-owned pin `/etc/mago-ski/policy.json`; a role is recognised only by proof of possession of a key the pin's documents name; the key stays in the main process and is re-checked before every signature. The other five templates are shown for later phases.
- `approveSkill` accepts an already-loaded `approverKey` instead of `approverKeyPath` (exactly one).
- `approveSkill` options `expectName` (refuse a Skill whose signed name differs from the reviewed one), `outDir` (write `<outDir>/<signed name>.cert.json`) and `beforeSign` (awaited just before the certificate is written; a throw writes nothing).
- Engine: `loadPolicyRoot` (the root-event part of `loadPolicyTrust`, sharing one pure check), `TimestampRollbackError`, and typed `rollback` and `stateError` fields on trust failures. Messages are unchanged.
- GUI administration rack, phase 1.1 ([design](docs/design/gui-admin-hardening.md)): signing needs two native dialogs answered by a human (a review of the exact version, then the signature with everything it contains), with a 10 second cooldown after a cancel and a 120 second timeout. Disarm is synchronous, operations carry a key generation and run in a queue, and a pin change or a lost role disarms within about 5 seconds. A user-namespace hurdle and the macOS `/etc` mapping for the pin. The GUI keeps its own rollback memory (`admin-state.json`) so older trust roots, revocation lists and root event logs are refused. Keys inside Skill folders are refused; key errors no longer show paths; reasons need three real letters or digits.

- GUI administration rack, phase 2a ([design](docs/design/gui-admin-phase2.md)): the engine for every root and timestamp write (`prepareTrustRootChange` / `commitTrustRoot`, `prepareRevocationsChange` / `commitRevocations`, `prepareTimestamp` / `commitTimestamp`, `signPrepared*`; `addApprover`, `removeApprover`, `updateRevocations` and `signPolicyTimestamp` are rebuilt on them with the same output), `writeFileAtomic` with `expectSha256` (and `FileChangedError`), `StaleDocumentError` and `DocumentChangedError`, `recordDocumentVersions`, `readHostState`, `memoryMinimums`, `loadTrustForPreview` (GUI preview only), `forbiddenApproverKeys`, `RootWalk.retired` and `RootWalk.formerRecovery`, and `isDisplaySafeText` (new approver names and revocation reasons must be display-safe). The GUI's *Manage approvers* template (TRUST ROOT, POLICY CHECK): add, replace, remove and renew approvers, with the consequence for every Skill folder shown before a native signing dialog, a second confirmation for the last approver, a native public-key picker and an offline-computer question when a root or recovery key is armed.
- GUI administration rack, phase 2b ([design](docs/design/gui-admin-phase2.md)): the templates *Revoke* (IDENTITY → TARGET → REVOKE → POLICY CHECK), *Refresh revocation list* and *Sign timestamp* (the timestamp key is its own session). Revoke targets are current approvers, digests the armed key reviewed, or a key chosen with the public-key picker (never taken from certificates); a revocation states its permanence; a claimed review record is restored when a signing is cancelled or refused. *Sign timestamp* refuses, in a fixed order, a missing role, no freshness, a revoked root, an expired trust root or list, no allowed lifetime, a document older than this computer's memory and documents that a timestamp would not fix. Seven new IPC channels with argument checks. The first-seen marks and the root-event counter follow the walk; a timestamp commit records root-event progress. Fixes a crash in the TRUST ROOT approver table (2a): it happened whenever the approver list had rows, not only with a root key armed.
- CLI: `root renew --root-key FILE --trust-root FILE --expires DUR [--out FILE]` and `root add-approver --policy FILE` (refuse keys that hold or held another role in this organisation).

### Changed

- **Hosts refuse a trust root that lists an approver whose key has held the root or timestamp role** in the root events they walked (`trust root lists approver <id>, which has held the root or timestamp role; a key that left those roles never takes another`; `UNVERIFIABLE`). Hosts refuse re-enrolment of a key retired in walked events; former recovery keys are refused only as new approvers, by the GUI and by `--policy`. Upgrade note:

> Before upgrading hosts, open the TRUST ROOT view in a GUI of the new version: it marks any approver whose key has held the root or timestamp role. Remove those approvers (`mago-ski root remove-approver`), and in an organisation that uses timestamps, sign a new timestamp afterwards (`mago-ski timestamp sign`). In an organisation that uses timestamps, remove the approvers and sign the new timestamp in one sitting: between the two, hosts block every Skill. Hosts that use `loadPolicyTrust` (the CLI, Pi, the GitHub Action and the gate's verifier) refuse a trust root that still lists such an approver, and in enforce mode block every Skill. The gate's trust store does not check this.

- Codex adapter: plugin-namespaced mentions (`$ns:name`) and links that do not resolve to an approved Skill file are now blocked in enforce mode even when no other Skill is present; shell-command checks cover every tool with a command and normalise repeated slashes; new NOT_ADMIN block message.
- GUI administration rack, code review fixes ([design v5.1](docs/design/gui-admin-hardening.md)): state writes to one host state file are serialised within a process, and a state file that exists but cannot be read is no longer treated as absent when writing; `stateError` now tells `corrupt` (moved aside) from `unreadable` (retried 3 times, never moved) from `write`. The key file picker counts as a dialog, the key is read once from one opened file, and the key file must be the same file and must not be inside a Skill, both before the dialog and immediately before signing; only one dialog is ever open, the lifetime check uses the refreshed expiry, the key location is re-checked at signing, a stuck dialog stops blocking others after its timeout plus 5 seconds, `dialogSafe` covers all format, private-use and unassigned code points, and a refused reset says why. CLI behaviour and output are unchanged.
- A failure of the trust documents is reported **once per host** instead of once per Skill: one decision record (`event` `root-revoked` or `trust-unavailable`, empty `skill`, null `digest`), one Pi notice and a status-bar message, one `verify-all` line, and one GitHub Action summary line with no per-Skill rows. Scripts that counted per-Skill `UNVERIFIABLE` lines for a broken trust root need updating.
- A root key revoked by a root event blocks every Skill **in shadow mode too**, on every host, and keeps blocking if the log is later missing, malformed, rolled back or forked. Other trust failures still follow the mode.

### Not yet covered

- The E3 gate service keeps its own pinned root fingerprint; root events and timestamps in its inbox are a follow-up.

## [0.2.0] - 2026-10-30

Adds `approve --expect-digest` and the desktop GUI proof of concept (in the repository, not in the npm package), and includes the fixes from the Codex Security review of 0.1.0.

### Added

- `approve --expect-digest DIGEST` (and `expectDigest` in `approveSkill`): refuses to sign when the Skill's bytes are no longer the reviewed version, checked against the same bytes that would be signed. Review tools can pin an approval to exactly what the approver saw.
- `loadPolicyTrust(policy, now, { recordVersions: false })`: reads the host state file and applies its rollback minimums without writing it, for observers that must not move a host's rollback memory.
- GUI PoC (`gui/`, not published): an Electron desktop companion that discovers installed Pi and Agent Skills, remembers each version, shows what changed (file, section, line, executable bit and HTTP(S) origin evidence from the engine diff) and projects the host policy's PKI verdicts read-only. See [gui/README.md](gui/README.md).

### Security

Fixes for the ten findings of the Codex Security review of 0.1.0.

- Release: the manual `workflow_dispatch` trigger is removed. A manual run could select any branch and execute that branch's copy of the workflow, with its tag and ancestry checks. Releases now run only from `v*` tag pushes and publish only through npm trusted publishing (no `NPM_TOKEN` fallback).
- Policy: `decision_log` and `state_file` must name files inside the policy file's directory (symlinks resolved), and may not be the policy file, `trust_root`, `revocations`, each other or a file under `certificate_dirs`. The decision log is opened without following symbolic links and must be a regular file; control, bidi and Unicode line-separator characters in records are escaped. A checkout-controlled policy could append to arbitrary files.
- Certificate discovery is bounded to 64 candidate files and 32 MiB per Skill, and candidates are evaluated one at a time instead of being held in memory.
- `approve` refuses PGP private key blocks, SSH2 and PuTTY private keys and age secret keys, in addition to the PEM and OpenSSH headers it already refused. The scan is linear in the input size.
- CLI: `verify` and `verify-all` no longer trust `.mago-ski/policy.json` from the current directory, where a checkout could choose its own root of trust.
- Pi: a Skill's path reaches the model only if it uses plain characters (outside the working and home directories); other Skills are not advertised or expanded, with a message to rename or move them. `find` and `ls` results no longer list the names of unverified Skills.
- `SKILL.md` is read only if it is a regular file within the size limit, before name resolution.
- Pi: a relative `MAGO_SKI_POLICY`, or a policy inside the project, is refused instead of being resolved against the working directory.
- Skill discovery stops, and fails closed, above 1,000 Skills or 50,000 directory entries.

### Upgrading from 0.1.0

Verdicts, exit codes and every signed format (tree digest, certificate, trust root, revocation list, policy schema) are unchanged; existing certificates verify as before. Check these before upgrading:

- **Node.js:** requires 22.23.4, 24.22.1 or 26.12.1 or newer in its line (`engines`), the October 2026 Node.js security releases. The GitHub Action now runs on Node.js 22.23.4.
- **Policy location:** the CLI no longer reads `.mago-ski/policy.json` from the current directory. `verify` and `verify-all` use `--policy FILE`, else `MAGO_SKI_POLICY` (an absolute path, or starting with `~/`), else `~/.mago-ski/policy.json`. The exported `DEFAULT_POLICY_PATH` is replaced by `defaultPolicyPath()`.
- **Policy contents:** a policy whose `decision_log` or `state_file` points outside the policy file's directory, or at a file the policy reads, no longer loads. In Pi enforce mode that blocks every Skill, so move those files next to the policy first.
- **Pi:** a relative or in-project `MAGO_SKI_POLICY` is refused (every Skill is blocked, with a message). A verified Skill whose path below the working or home directory has characters outside `[A-Za-z0-9._/~@+-]` is not advertised; rename or move it.
- **Reason text:** `UNAPPROVED_CHANGE` reasons now read `Skill changed since approval: …` and name the changed files in quotes. Scripts that match the old `Skill bytes changed since approval` text need updating.
- **Limits:** discovery stops, failing closed, at 1,000 Skills or 50,000 directory entries; at most 64 certificate candidates (32 MiB) are read per Skill; the GitHub Action summary lists at most 200 Skills (failures first) and emits at most 50 annotations.
- **Support:** only 0.2.x receives security fixes ([SECURITY.md](SECURITY.md)).

### Changed

- `UNAPPROVED_CHANGE` reasons name what changed since approval: content, executable bit, added or removed files, for example `Skill changed since approval: executable bit changed on "run.sh" (now executable) (…)`. A mode-only change no longer reads "Skill bytes changed"; a file whose content changed and that became executable reports both; added executables are marked. File names are quoted, with DEL, C1 controls and bidirectional or invisible characters escaped as `\uXXXX`, so a name cannot imitate the reason's wording or reach a terminal or annotation unescaped.
- `approve` takes the Skill name from the same `SKILL.md` bytes it hashes and signs, instead of reading the file a second time.
- Clearer errors: a missing Skill directory reads `Skill directory not found: PATH` (a file: `Skill path is not a directory`) in `digest`, `verify`, `diff` and `approve`; a missing `--policy` file reads `Policy file not found: PATH`; `mago-ski diff A B` explains that the directories go in `--base` and `--candidate`. Each replaced a raw `ENOENT` or a generic argument error.
- `mago-ski --help` is a grouped command index; `mago-ski <command> --help` gives each command's options.
- Releases are re-run with "Re-run jobs" on the tag's workflow run (manual dispatch is removed, see Security).
- Docs: the README Quickstart creates the example Skill before approving it; added [SECURITY.md](SECURITY.md), the [root recovery proposal](docs/spec/root-recovery-v1.md) (not implemented), and the GUI ontology, product plan and preview under `docs/`.
- CI: a `gui` job type-checks, tests and builds the GUI on Linux and macOS; tests run on Node.js 22.23.4 and the latest 24.

## [0.1.0] - 2026-10-09

First release, published to npm as `@mago-foundation/mago-ski`.

### Added

- Skill tree digest `mago.skill-tree/v2`: covers every byte of every covered file and its executable bit; `SKILL.md` is always covered; symlinks are rejected.
- Skill certificates: an in-toto Statement in a DSSE envelope, signed with Ed25519, binding a Skill name, an exact tree digest, an approver and an expiry.
- Trust hierarchy: a root-signed, versioned trust root with approvers limited by Skill-name scopes and expiry.
- Signed revocation lists for approver keys and Skill digests, with expiry (30 days by default).
- Rollback protection through a host state file that rejects older trust roots and revocation lists.
- Seven verdicts: `VERIFIED`, `UNAPPROVED_CHANGE`, `NO_CERTIFICATE`, `UNTRUSTED_SIGNER`, `REVOKED`, `EXPIRED`, `UNVERIFIABLE`.
- Policy file with shadow and enforce modes, and a JSONL decision log.
- CLI: `keygen`, `root`, `revoke`, `approve`, `verify`, `verify-all`, `digest`, `diff`, `inspect`, with help for every command.
- Pi extension: in enforce mode, unverified Skills are not advertised, `/skill:` cannot load them, file tools refuse their files, and verified files are re-hashed on read.
- GitHub Action that checks Skills in pull requests, reading trust from the base revision.
- Specifications, threat model, test vectors for other implementations, and demos.
- Linux and macOS support. Windows is not supported in 0.1.

[Unreleased]: https://github.com/mago-foundation/mago-ski/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/mago-foundation/mago-ski/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/mago-foundation/mago-ski/compare/v0.5.4...v0.6.0
[0.5.4]: https://github.com/mago-foundation/mago-ski/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/mago-foundation/mago-ski/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/mago-foundation/mago-ski/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/mago-foundation/mago-ski/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/mago-foundation/mago-ski/compare/v0.5.0-beta.1...v0.5.0
[0.5.0-beta.1]: https://github.com/mago-foundation/mago-ski/compare/v0.4.1...v0.5.0-beta.1
[0.4.1]: https://github.com/mago-foundation/mago-ski/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/mago-foundation/mago-ski/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mago-foundation/mago-ski/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mago-foundation/mago-ski/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mago-foundation/mago-ski/releases/tag/v0.1.0
