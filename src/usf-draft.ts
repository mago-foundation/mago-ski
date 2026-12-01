// The USF declaration Skill Check drafts for a Skill that has none. It is shown, never written: the publisher reviews
// it and pastes it into SKILL.md's frontmatter, which is what makes it their declaration.
//
// Rules, from the stress cases in tests/fixtures/draft-stress (failure-modes.json says why each exists):
// - network.allow lists every site the observed profile lists, so the pasted draft passes the check. A site that
//   cannot be written as an allow entry (an address built from a variable, such as https://${HOST}/) becomes "*".
// - deny: "*" is never drafted. Programs (gh, npm, ssh), code that builds addresses and instructions in plain words
//   reach sites no file names; a host enforcing a too-short list would break the Skill for its users.
// - requires.binaries lists the programs run in shell code: Markdown shell blocks and shell scripts, after pipes,
//   `&&`, `$(...)`, `sudo` and the like, without builtins, keywords, functions, heredoc text or the Skill's own scripts.
// - shell is true for scripts, shell code, any code block that is not plain data, or files the check cannot search.
// - When pasting cannot give a declaration that passes (unsearched files, a frontmatter the USF reader refuses or
//   that is not a plain block of keys, an existing `requires` in another shape, the size limits), `blockers` says why.
import path from 'node:path';
import { parseDocument, isMap } from 'yaml';
import { MARKDOWN_EXTENSIONS, type ObservedProfile } from './profile.ts';
import { frontmatter, normalizeHostEntry, readUsf, UsfError, type UsfReading } from './usf.ts';

export interface Draft {
  /** The YAML to add to the SKILL.md frontmatter, with comments for the reviewer. */
  text: string;
  /** Reasons pasting the draft cannot give a declaration that passes; empty when it can. */
  blockers: string[];
}

export interface DraftInput {
  profile: ObservedProfile;
  files: ReadonlyArray<{ path: string; exec: boolean }>;
  /** Contents of the searchable files (the others are gaps in the profile). */
  texts: ReadonlyMap<string, string>;
  skillMd: string;
  reading: UsfReading;
  /** Plain-word reasons the profile is incomplete; each one blocks a passing declaration. */
  gaps: readonly string[];
}

const SHELL_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.ksh', '.fish']);
const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'mksh']);
const SHELL_FENCES = new Set(['sh', 'bash', 'shell', 'zsh', 'fish', 'ksh', 'csh', 'tcsh', 'dash', 'ash', 'console', 'shellsession', 'shellscript', 'terminal', 'powershell', 'ps1', 'pwsh', 'cmd', 'bat', 'batch', 'nushell', 'nu']);
/** Blocks whose lines are output unless they start with a prompt. */
const SESSION_FENCES = new Set(['console', 'shellsession', 'terminal']);
/** Fences that hold data or prose, not code an agent would run. */
const DATA_FENCES = new Set(['text', 'txt', 'plain', 'plaintext', 'md', 'markdown', 'json', 'jsonc', 'json5', 'yaml', 'yml', 'toml', 'ini', 'csv', 'tsv', 'xml', 'html', 'css', 'svg', 'diff', 'patch', 'log', 'output', 'mermaid', 'graphql', 'sql', 'env', 'properties']);
const fenceLanguage = (info: string) => info.toLowerCase().replace(/^\{?\.?/u, '').split(/[-_+.:\s{}]/u)[0]!;

/** Shell builtins and keywords (sh, bash, zsh, fish), cmd builtins, and words that are never a program. */
const NOT_PROGRAMS = new Set([
  'cd', 'echo', 'export', 'set', 'unset', 'source', '.', 'alias', 'unalias', 'read', 'eval', 'exec', 'exit', 'return', 'local', 'declare', 'typeset', 'readonly',
  'shift', 'test', '[', '[[', ']]', 'true', 'false', 'if', 'then', 'else', 'elif', 'fi', 'for', 'in', 'do', 'done', 'while', 'until', 'case', 'esac', 'select', 'function',
  'trap', 'wait', 'jobs', 'bg', 'fg', 'kill', 'umask', 'ulimit', 'hash', 'type', 'builtin', 'command', 'pushd', 'popd', 'dirs', 'let', 'printf', 'pwd', 'times', 'break',
  'continue', 'getopts', 'shopt', 'complete', 'compgen', 'history', 'fc', 'disown', 'suspend', 'logout', 'mapfile', 'readarray', 'caller', 'enable', 'help', ':', '{', '}',
  '(', ')', '!', 'time', 'coproc', 'end', 'begin', 'not', 'and', 'or', 'switch', 'functions', 'set_color', 'string', 'math', 'status', 'contains', 'argparse', 'count',
  'emulate', 'setopt', 'unsetopt', 'autoload', 'zmodload', 'bindkey', 'print', 'whence', 'where', 'rehash', 'noglob', 'nocorrect', 'foreach', 'repeat',
  'abbr', 'compinit', 'compdef', 'zstyle',
  'cls', 'copy', 'del', 'dir', 'erase', 'md', 'rd', 'ren', 'rename', 'rmdir', 'goto', 'call', 'setlocal', 'endlocal', 'pause', 'rem', 'title', 'ver', 'vol',
]);
/** Prefixes that run the next word: `sudo -u x prog`, `env -i A=1 prog`, `xargs -n1 prog`. */
const RUNNERS = new Set(['sudo', 'doas', 'env', 'exec', 'nohup', 'nice', 'ionice', 'time', 'command', 'builtin', 'xargs', 'timeout', 'stdbuf', 'chronic', 'unbuffer', 'caffeinate', 'then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'not', 'and', 'or', 'noglob', 'nocorrect']);
/** Options that take a value, per runner: `sudo -u deploy prog`, `nice -n 10 prog`, `timeout -s KILL 30 prog`. */
const RUNNER_VALUE_OPTIONS: Record<string, RegExp> = {
  sudo: /^-[ugCDhprtU]$|^--(?:user|group|chdir|host|prompt|role|type|other-user)$/u, doas: /^-[uC]$/u, env: /^-[uCS]$|^--(?:unset|chdir|split-string)$/u,
  nice: /^-n$|^--adjustment$/u, ionice: /^-[cnp]$/u, timeout: /^-[sk]$|^--(?:signal|kill-after)$/u, xargs: /^-[IiLlnPsEde]$/u, stdbuf: /^-[ioe]$/u,
};
/** Directories whose programs are named by path: /usr/bin/ffmpeg, $HOME/.cargo/bin/rg. Other paths are the Skill's own files. */
const BIN_PATH = /^(?:\/(?:usr\/(?:local\/)?)?s?bin|\/opt\/homebrew\/bin|\/opt\/[^/]+\/bin|(?:~|\$HOME|\$\{HOME\})(?:\/[^/]+)*\/bin)\/[^/]+$/u;
const programName = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u;
/** PowerShell cmdlets (Verb-Noun) run inside PowerShell; they are not programs. */
const cmdlet = /^[A-Z][a-z]+-[A-Z][A-Za-z]+$/u;

/** Command lines with continuations joined, comments and heredoc bodies removed, prompts handled. */
function commandLines(text: string, session: boolean): string[] {
  const out: string[] = [];
  let heredoc: string | null = null;
  let pending = '';
  let caseDepth = 0;
  for (const raw of text.split(/\r?\n|\r/u)) {
    if (heredoc !== null) {
      if (raw.replace(/^\t+/u, '').trim() === heredoc) heredoc = null;
      continue;
    }
    let line = raw;
    if (session) {
      const prompt = /^\s*(?:[$%#>]|PS[^>]*>|[\w.-]+@[\w.-]+:[^\s$#]*[$#])\s+/u.exec(line);
      if (!prompt && pending === '') continue; // output, not a command
      if (prompt) line = line.slice(prompt[0].length);
    } else {
      line = line.replace(/^\s*(?:\$|PS[^>]*>|%|[\w.-]+@[\w.-]+:[^\s$#]*[$#])\s+/u, '');
    }
    line = (pending + line).replace(/(^|\s)#.*$/u, '$1');
    if (/\\\s*$/u.test(line)) { pending = line.replace(/\\\s*$/u, ' '); continue; }
    pending = '';
    const here = /(?<!<)<<(?!<)-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?/u.exec(line);
    if (here) heredoc = here[1]!;
    if (/\bcase\b.*\bin\b/u.test(line)) caseDepth += 1;
    // Inside case ... esac, a line may start with its pattern: `start|begin)`.
    if (caseDepth > 0) line = line.replace(/^\s*\(?[^\s()|]+(?:\|[^\s()|]+)*\)/u, ' ');
    if (/\besac\b/u.test(line)) caseDepth = Math.max(0, caseDepth - 1);
    out.push(line);
  }
  if (pending) out.push(pending);
  return out;
}

/** The programs one shell command line runs. */
function programsOnLine(line: string, defined: Set<string>, into: Set<string>): void {
  // Each segment after an operator, `$(`, a backtick or an opening bracket starts a new command.
  const segments = line
    .replace(/\$\(\([^)]*\)\)/gu, '$N').replace(/\$\{[^}]*\}/gu, '$V').replace(/\b([A-Za-z_][A-Za-z0-9_]*)=\([^)$`]*\)/gu, '$1=')
    // A quoted word keeps its text when it is one word ("$HOME/.cargo/bin/rg") or holds a command substitution.
    .replace(/'[^']*'|"(?:[^"\\]|\\.)*"/gu, (quoted) => (quoted.includes('$(') || quoted.includes('`') || !/\s/u.test(quoted) ? quoted.slice(1, -1) : '""'))
    // Redirections and their targets: 2>&1, >out.txt, &> all.log, <in.txt (not <(...) process substitution).
    .replace(/[0-9]*[<>]&[0-9]*-?/gu, ' ')
    .replace(/(?:&>>?|[0-9]*>>?\|?|[0-9]*<(?![(<]))[ \t]*(?:[^\s|;&()<>]+)?/gu, ' ')
    .split(/\|\||&&|[|;&`]|\$\(|\(|\)|\{|\}/u);
  for (const segment of segments) {
    let words = segment.trim().split(/\s+/u).filter(Boolean);
    for (;;) {
      const first = words[0];
      if (first === undefined) break;
      if (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(first)) { words = words.slice(1); continue; }
      const runner = first.startsWith('/') ? path.posix.basename(first) : first;
      if (RUNNERS.has(runner)) {
        words = words.slice(1);
        // Options of the runner, and the value of those that take one; numbers are durations and priorities.
        while (words[0] !== undefined && (words[0].startsWith('-') || /^[0-9]+(?:\.[0-9]+)?[smhd]?$/u.test(words[0]))) {
          const option = words[0];
          words = words.slice(1);
          if (RUNNER_VALUE_OPTIONS[runner]?.test(option) && words[0] !== undefined) words = words.slice(1);
        }
        continue;
      }
      break;
    }
    const first = words[0];
    if (first === undefined || first.startsWith('-') || (first.startsWith('$') && !BIN_PATH.test(first)) || first.startsWith('%')) continue;
    // A path names a program only in a bin directory; ./run.sh, scripts/x.sh and other paths are the Skill's own files.
    if (first.includes('/') && !BIN_PATH.test(first)) continue;
    const name = path.posix.basename(first.replace(/\.exe$/iu, ''));
    if (!programName.test(name) || NOT_PROGRAMS.has(name) || NOT_PROGRAMS.has(name.toLowerCase()) || defined.has(name) || cmdlet.test(name)) continue;
    if (/^function$|\(\)$/u.test(name)) continue;
    into.add(name);
  }
}

/** Functions and aliases a script defines: calling them runs no program. */
function definedNames(text: string): Set<string> {
  const names = new Set<string>();
  for (const match of text.matchAll(/^\s*(?:function\s+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)\s*\(\s*\)|alias\s+([A-Za-z_][\w.-]*)=)/gmu))
    names.add((match[1] ?? match[2] ?? match[3])!);
  return names;
}

function shellSource(text: string, session: boolean, into: Set<string>): void {
  const defined = definedNames(text);
  for (const line of commandLines(text, session)) programsOnLine(line, defined, into);
}

/** Fenced code blocks of a Markdown file: language and body. */
function fences(text: string): Array<{ language: string; body: string }> {
  const blocks: Array<{ language: string; body: string }> = [];
  let open: { char: string; length: number; language: string; prefix: string; lines: string[] } | null = null;
  const prefixOf = (line: string) => /^(?:[ \t>]|[-*+][ \t]|[0-9]{1,9}[.)][ \t])*/u.exec(line)![0];
  for (const line of text.split(/\r?\n|\r/u)) {
    if (open) {
      const close = /^(`{3,}|~{3,})[ \t]*$/u.exec(line.slice(prefixOf(line).length));
      if (close && close[1]![0] === open.char && close[1]!.length >= open.length) { blocks.push({ language: open.language, body: open.lines.join('\n') }); open = null; continue; }
      // Only the opening line's own indentation or quote markers are removed: a `> cargo build` prompt line stays.
      open.lines.push(line.startsWith(open.prefix) ? line.slice(open.prefix.length) : line.replace(/^[ \t]+/u, ''));
      continue;
    }
    const prefix = prefixOf(line);
    const start = /^(`{3,}|~{3,})[ \t]*(.*)$/u.exec(line.slice(prefix.length));
    if (start && !(start[1]![0] === '`' && start[2]!.includes('`')))
      open = { char: start[1]![0]!, length: start[1]!.length, language: fenceLanguage(start[2]!), prefix: prefix.replace(/[-*+]|[0-9]{1,9}[.)]/gu, (marker) => ' '.repeat(marker.length)), lines: [] };
  }
  if (open) blocks.push({ language: open.language, body: open.lines.join('\n') });
  return blocks;
}

function shebangInterpreter(text: string): string | null {
  const match = /^#!\s*(\S+)(?:\s+(?:-\S+\s+)*(\S+))?/u.exec(text);
  if (!match) return null;
  const binary = path.posix.basename(match[1]!);
  const name = binary === 'env' ? match[2] ?? null : binary;
  return name !== null && programName.test(name) ? name : null;
}

const yamlList = (values: readonly string[]) => `[${values.map((value) => JSON.stringify(value)).join(', ')}]`;

/** Why the frontmatter cannot take the draft as it is, or null. */
function frontmatterBlocker(skillMd: string, reading: UsfReading): string | null {
  let text: string | null;
  try {
    text = frontmatter(skillMd);
  } catch (error) {
    if (error instanceof UsfError) return `fix the SKILL.md frontmatter first (${error.message})`;
    throw error;
  }
  if (text === null) return null; // a new frontmatter holding the draft is fine
  if (reading.error) return `fix the SKILL.md frontmatter first: the USF reader refuses it (${reading.error})`;
  if (text.trim() === '') return null;
  const doc = parseDocument(text);
  if (!isMap(doc.contents)) return 'the SKILL.md frontmatter is not a block of keys; write it as one "key: value" per line before adding the draft';
  if (doc.contents.flow) return 'the SKILL.md frontmatter is written as { ... }; write it as one "key: value" per line before adding the draft';
  const firstKeyLine = text.split('\n').find((line) => line.trim() !== '' && !line.trimStart().startsWith('#'));
  if (firstKeyLine !== undefined && /^\s/u.test(firstKeyLine)) return 'the SKILL.md frontmatter keys are indented; start each top-level key at the beginning of its line before adding the draft';
  return null;
}

/** The existing `requires` block: absent, in USF form (its binaries), or in another shape. */
function existingRequires(skillMd: string): { present: false } | { present: true; binaries: string[] | null } {
  let text: string | null;
  try {
    text = frontmatter(skillMd);
  } catch {
    return { present: false };
  }
  if (text === null) return { present: false };
  const value = parseDocument(text).toJS() as unknown;
  if (typeof value !== 'object' || value === null || Array.isArray(value) || !Object.hasOwn(value, 'requires')) return { present: false };
  const requires = (value as { requires: unknown }).requires;
  if (requires === null || requires === undefined) return { present: true, binaries: [] };
  if (typeof requires !== 'object' || Array.isArray(requires)) return { present: true, binaries: null };
  const { binaries, min_runtime_version: version } = requires as { binaries?: unknown; min_runtime_version?: unknown };
  if (version !== undefined && version !== null && typeof version !== 'string') return { present: true, binaries: null };
  if (binaries === undefined || binaries === null) return { present: true, binaries: [] };
  if (!Array.isArray(binaries) || !binaries.every((item) => typeof item === 'string')) return { present: true, binaries: null };
  return { present: true, binaries };
}

export function draftDeclaration(input: DraftInput): Draft {
  const blockers = [...input.gaps.map((gap) => `the check cannot search ${gap}; a declaration fails until it can`)];

  const allow = new Set<string>();
  const dynamic: string[] = [];
  for (const host of input.profile.web_hosts) {
    try {
      allow.add(normalizeHostEntry(host));
    } catch {
      dynamic.push(host);
    }
  }
  if (dynamic.length > 0) allow.add('*');

  const programs = new Set<string>();
  let code = input.profile.scripts.length > 0 || input.gaps.length > 0;
  for (const file of input.files) {
    const text = input.texts.get(file.path);
    if (text === undefined) continue;
    const ext = path.posix.extname(file.path).toLowerCase();
    const interpreter = shebangInterpreter(text);
    if (interpreter !== null) programs.add(interpreter);
    if (SHELL_EXTENSIONS.has(ext) || (interpreter !== null && SHELL_INTERPRETERS.has(interpreter))) shellSource(text, false, programs);
    if (MARKDOWN_EXTENSIONS.has(ext)) {
      for (const block of fences(text)) {
        if (SHELL_FENCES.has(block.language)) { code = true; shellSource(block.body, SESSION_FENCES.has(block.language), programs); }
        else if (!DATA_FENCES.has(block.language)) code = true;
      }
    }
  }
  const binaries = [...programs].sort();

  const lines = [
    '# Drafted by Mago SKI Skill Check from what this Skill\'s files show. Review it before you paste it:',
    '# it lists what the files contain, not what the Skill should be allowed to do.',
    'permissions:',
    '  network:',
    `    allow: ${yamlList([...allow].sort())}`,
  ];
  if (dynamic.length > 0) lines.push(`    # "*": the files build web addresses whose site is not fixed (${dynamic.slice(0, 3).map((host) => host.slice(0, 40).replace(/[^\w.$-]/gu, '?')).join(', ')}). List the real sites instead if you know them.`);
  lines.push(
    '    # deny: "*" is left out: programs (such as gh or npm), code that builds addresses and instructions in plain words',
    '    # reach sites no file names. Add it once allow lists every site the Skill reaches.',
    `  shell: ${code}`,
  );

  const requires = existingRequires(input.skillMd);
  if (!requires.present) {
    if (binaries.length > 0) lines.push('requires:', `  binaries: ${yamlList(binaries)}`);
  } else if (requires.binaries === null) {
    blockers.push('the existing requires: in the SKILL.md frontmatter is not in USF form (binaries must be a list of text values and min_runtime_version a quoted text value); fix it before adding the draft');
  } else {
    const missing = binaries.filter((binary) => !requires.binaries!.includes(binary));
    if (missing.length > 0) lines.push(`# Your frontmatter already has requires:. Add to requires.binaries: ${yamlList(missing)}`);
  }

  const shape = frontmatterBlocker(input.skillMd, input.reading);
  if (shape) blockers.push(shape);
  const text = lines.join('\n');
  // Whatever else could go wrong (the size and key limits, YAML forms), pasting is tried here and its result said.
  if (blockers.length === 0) {
    const pasted = readUsf(pasteDraft(input.skillMd, text));
    if (!pasted.manifest) blockers.push(`pasted as it is, the declaration cannot be read: ${pasted.error ?? 'no permissions block found'}`);
  }
  return { text, blockers };
}

/** SKILL.md with the draft added at the end of its frontmatter (a new frontmatter when it has none), as a publisher pastes it. */
export function pasteDraft(skillMd: string, draft: string): string {
  const bom = skillMd.startsWith('\ufeff') ? '\ufeff' : '';
  const text = skillMd.slice(bom.length);
  const open = /^---[ \t]*\r?\n/u.exec(text);
  if (!open) return `${bom}---\n${draft}\n---\n${text}`;
  const eol = open[0].endsWith('\r\n') ? '\r\n' : '\n';
  const rest = text.slice(open[0].length);
  const at = /^---[ \t]*(?:\r?\n|$)/mu.exec(rest);
  if (!at) return skillMd;
  const body = rest.slice(0, at.index);
  const sep = body === '' || body.endsWith('\n') ? '' : eol;
  return `${bom}${open[0]}${body}${sep}${draft.split('\n').join(eol)}${eol}${rest.slice(at.index)}`;
}
