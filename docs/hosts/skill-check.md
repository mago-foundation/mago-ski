# Skill Check Action (free, no keys)

A GitHub Action for any repository that publishes Skills. It works on the Skills that exist today: it needs no keys, no accounts, no mago-ski setup and no new file from the author.

For every Skill (a folder with a `SKILL.md`) it does two things:

1. **Shows what the Skill's files contain**: the websites they name, the files that are code (scripts, build files, shell code blocks) and the programs that shell code calls. This is the Skill's [observed profile](../spec/observed-profile-v2.md). It is computed from the bytes and file names alone and never from what the Skill says about itself.
2. **Checks a declaration, if the Skill has one.** A Skill may declare its needs in a USF declaration (the `permissions` key) of the [OWASP Universal Skill Format](https://github.com/OWASP/www-project-agentic-skills-top-10/blob/main/universal-skill-format.md) (USF) v1.0, in its `SKILL.md` frontmatter. If it does, the check fails when the declaration does not cover what the files contain.

The check does not say that a Skill is safe. It states what the files contain and whether the Skill's own declaration covers it.

## Set up

```yaml
# .github/workflows/skill-check.yml
name: Skill Check
on: [pull_request, push]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: mago-foundation/skill-check@v0.6.0
```

`mago-foundation/skill-check` is the GitHub Marketplace listing; it runs `mago-foundation/mago-ski/check` at the same release, which you can also use directly. Pin the Action to a full commit SHA if your repository pins its Actions. Use `pull_request`, not `pull_request_target`: the check needs no secrets and no write access. The Action installs its single dependency (`yaml`) from mago-ski's lockfile, with install scripts turned off.

Inputs:

- `path` (default `.`): the folder to search for Skills. The contents of `.git` and `node_modules` folders are not searched (a Skill folder with either name is still checked). Linked folders are never followed: a link to a folder inside `path` is checked where it is, a linked Skill folder elsewhere fails as unreadable, and other links leading elsewhere are named at the top of the summary.
- `require-manifest` (default `false`): when `true`, a Skill without a readable USF declaration fails.

Run the same check locally with `mago-ski check SKILL_DIR [--require-manifest]`. Add `--write-declaration` to write the USF declaration the summary shows into `SKILL.md` (see [Accepting a USF declaration](#accepting-a-usf-declaration)). A folder that is a git repository (its `.git` has `HEAD` and `objects/`) is treated as the repository root, as the Action treats the repository: its own `.git` is not searched, and a note says so. Any other `.git` folder inside a Skill is a gap.

## Results

| Situation | Result |
|---|---|
| No USF declaration | **Pass**, with the profile shown and a drafted USF declaration to paste. Fails only with `require-manifest: true`. |
| The declaration covers the profile | **Pass.** |
| A web address (`http://` or `https://`) in any file has a host that `permissions.network.allow` does not cover | **Fail** |
| Scripts or shell code exist and `permissions.shell` is not `true` | **Fail** |
| Either of the two above | The summary also shows the updated USF declaration (see below) |
| A USF declaration exists but cannot be read one way only (see below) | **Fail** |
| A USF declaration exists and some files could not be searched (binary, not UTF-8, over 2 MiB, or left out by `.skilldigestignore`; images, fonts and media are fine) | **Fail**: the declaration cannot be checked against them |
| The frontmatter is not valid YAML and declares nothing | **Pass**, with a note that hosts may not read the Skill's name and description |
| The frontmatter cannot be read one way only and another host could see a `permissions` key in it | **Fail** (counted as declared: a hidden declaration never passes as undeclared) |
| A folder could not be searched (too deep, unreadable, a name that is not UTF-8, a `skill.md` in another case) | **Fail**, listed apart from Skills in the header |

`network.allow` entries are host names: `api.example.com` covers only that host; `*.example.com` covers its subdomains but not `example.com` itself; `"*"` covers every host, and the summary says so. `files`, `tools` and `requires.binaries` are shown but not checked against the files, because a tool cannot reliably tell them from ordinary text.

## Declaring what a Skill needs

```yaml
---
name: release-notes
description: Writes release notes from merged pull requests.
permissions:
  network:
    allow: [api.github.com]
    deny: "*"
  shell: true
  files:
    read: [CHANGELOG.md]
  tools: [web_fetch]
requires:
  binaries: [gh]
---
```

The job summary shows a USF declaration drafted from the profile. Read it before you paste it: it lists what the files contain, not what the Skill should be allowed to do.

## Accepting a USF declaration

The Action only shows USF declarations; it never edits your files. To accept one, paste it, or run this in your clone and review the change with `git diff` before you commit it:

```sh
npx @mago-foundation/mago-ski check path/to/skill --write-declaration
```

- **A Skill without a declaration**: the drafted USF declaration is added at the end of the frontmatter.
- **A declared Skill that fails** because its files name a site `network.allow` does not list, or hold scripts or shell code while `shell` is not `true`: the summary shows the updated USF declaration, your `permissions` with those sites added and `shell: true`. Your comments, other keys and formatting are kept. `--write-declaration` replaces `permissions` in `SKILL.md` with it.

Nothing is written when the result would not pass (the reasons are listed under the declaration in the summary, and in `not_written`), when `SKILL.md` is not UTF-8, or when it changed while the command ran. After writing, the command checks the Skill again and prints that result.

## The drafted USF declaration

The draft is built so that pasting it never breaks the Skill:

- It never contains `deny: "*"` or `shell: false`: programs, code that builds addresses and instructions in plain words can reach sites and run commands no file names. A comment asks you to add them after review.
- `network.allow` lists every site the profile names. Non-empty entries are listed one per line with an inline `# file:line` (and `+N more`) comment showing where each host appears, so you can prune documentation or citation links before pasting. Where the files hold an address whose site cannot be read exactly (a template such as `https://api.<env>.example.com`, text glued to the address, an escaped `://`), or more sites than the check reads (128), the draft adds `"*"` with a comment, and asks you to list the real sites instead. Reserved example and local names (`example.com`, `localhost`, `127.0.0.1`, `.test`) get a comment too: they are listed because the files name them, not because the Skill contacts them.
- `requires.binaries` lists only well-known programs (a curated list that leaves out tools every system has, such as `cat`, `ls`, `grep` and `tar`) found in command position: in shell, PowerShell and cmd code in scripts, clean fenced code blocks (an opener with no quote or list marker on its line), `<pre>` blocks that start their line, `package.json` scripts, GitHub workflow and composite Action steps, CircleCI and GitLab CI jobs, Taskfile tasks, MCP servers and notebook cells. Files in example, template, fixture and vendored folders count as code, but their programs are not listed. Other programs are left to you, as the comment says.
- When pasting cannot pass yet (files the check cannot search, a frontmatter the reader refuses, an existing `requires` in another shape), the summary says so under the USF declaration.

## How the frontmatter is read

The frontmatter is ordinary YAML and is read with a full YAML parser, so anything a YAML reader accepts is accepted: multi-line and quoted descriptions, folded and literal blocks, anchors, Unicode.

YAML readers disagree on some unquoted values. YAML 1.1 (used by PyYAML and others) reads `yes`, `no`, `on`, `off`, some numbers and dates as non-text; YAML 1.2 reads them as text. The declaration is therefore read under both rules. If a declared field reads differently, the check reports it instead of guessing which reader a host uses. Write `shell: true` or `false`, and quote values such as `"on"`.

A few YAML forms make readers disagree, or are accepted by some readers and refused by PyYAML. A frontmatter that uses them cannot carry a declaration: directives and document markers inside it (`%YAML`, `---`, `...`), tags (`!!str`, `!x`), `?` keys, lists or maps used as keys, tabs outside quoted or `|`/`>` text (in unquoted values and keys too), a `:` without a key, control characters and the Unicode line breaks U+0085, U+2028 and U+2029, duplicate keys, more than 2,000 keys or 50 anchors and aliases, or more than 64 KiB. A Skill that uses them and has a `permissions` key fails; one without a `permissions` key passes with a note.

## On pull requests

The summary also lists what the change adds compared with the base branch, in plain words: new websites used or declared, a switch to `shell: true`, new scripts, new programs in shell code, new files to read or write, files no longer protected from writes, and new tools. This list is for the reviewer and does not affect the result: pass or fail depends only on the pull request's own files. The base revision is checked out directly to the runner's temporary folder, outside the workspace, without persisting credentials.

## Limits

- Written instructions cannot be fully checked by a tool. A Skill can tell the model, in ordinary words, to visit a site or run a command. The check sees it only when the address or code is written out. Review by a person stays in the picture.
- Web addresses are found only when written with `http://` or `https://` (not `ws://`, `ftp://`, `ssh://`, `git@…`, `//host` or a bare host name). Where the scan reads glued punctuation (a closing quote, a pipe) as part of a host, the real site is covered only by `"*"`.
- Programs are read where code is written plainly (see above); not in indented code blocks, fences inside quotes or opened on a list-marker line, other languages' code that starts a process (Python's `os.system`, `awk`'s `system()`), or text files. Scripts count by `#!`, file extension, build or task file name, or Markdown shell code blocks.
- USF v1.0 is a proposal and may change; this check follows it. `content_hash` and `signature` are not checked: USF does not yet define what they cover. To sign releases, use the [Skill Publish Action](publish.md).
- Runs on Linux, macOS and Windows runners.
