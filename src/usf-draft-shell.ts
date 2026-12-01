// Programs a piece of shell, PowerShell or cmd code runs, for the drafted requires.binaries (src/usf-draft.ts).
// Report-only and best effort, but linear in the input and never confused by text that is not a command: quoted and
// escaped text, comments, heredoc bodies, arithmetic, parameter expansions, case patterns and redirections.
// Commands inside $(...), backticks, <(...), `sh -c '...'`, `eval`, `trap`, `watch`, `find -exec` and the like are read;
// commands that run elsewhere (`ssh host cmd`, `docker run img cmd`) are not.
import path from 'node:path';

const MAX_DEPTH = 12;
/** Longer input is cut: nothing in a real Skill needs more, and the cost stays bounded. */
const MAX_CHARS = 512 * 1024;
const programName = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u;

/** Shell keywords and builtins (sh, bash, zsh, fish): never a program to declare. */
const SHELL_BUILTINS = new Set([
  'cd', 'echo', 'export', 'set', 'unset', 'source', '.', 'alias', 'unalias', 'read', 'eval', 'exec', 'exit', 'return', 'local', 'declare', 'typeset', 'readonly',
  'shift', 'test', '[', '[[', 'true', 'false', 'if', 'then', 'else', 'elif', 'fi', 'for', 'in', 'do', 'done', 'while', 'until', 'case', 'esac', 'select', 'function',
  'trap', 'wait', 'jobs', 'bg', 'fg', 'kill', 'umask', 'ulimit', 'hash', 'type', 'builtin', 'command', 'pushd', 'popd', 'dirs', 'let', 'printf', 'pwd', 'times', 'break',
  'continue', 'getopts', 'shopt', 'complete', 'compgen', 'history', 'fc', 'disown', 'suspend', 'logout', 'mapfile', 'readarray', 'caller', 'enable', 'help', ':', '{', '}',
  '!', 'time', 'coproc', 'end', 'begin', 'not', 'and', 'or', 'switch', 'functions', 'set_color', 'string', 'math', 'status', 'contains', 'argparse', 'count', 'abbr',
  'emulate', 'setopt', 'unsetopt', 'autoload', 'zmodload', 'bindkey', 'print', 'whence', 'where', 'rehash', 'noglob', 'nocorrect', 'foreach', 'repeat', 'compinit', 'compdef', 'zstyle',
]);
/** Words that only prefix the real command. */
const PREFIX_KEYWORDS = new Set(['!', 'then', 'do', 'else', 'elif', 'if', 'while', 'until', 'time', 'exec', 'command', 'builtin', 'noglob', 'nocorrect', 'coproc', 'not', 'and', 'or', '{', 'begin']);
/** External programs that run another program: listed themselves, and the program they run is read too. */
const RUNNERS: Record<string, { value?: RegExp; positional?: number }> = {
  sudo: { value: /^-[ugCDhprtU]$|^--(?:user|group|chdir|host|prompt|role|type|other-user)$/u },
  doas: { value: /^-[uC]$/u },
  env: { value: /^-[uCS]$|^--(?:unset|chdir|split-string)$/u },
  nohup: {}, setsid: {}, chronic: {}, unbuffer: {}, caffeinate: {}, strace: { value: /^-[eoopsSPIuE]$/u }, ltrace: { value: /^-[eoopsSu]$/u },
  nice: { value: /^-n$|^--adjustment$/u }, ionice: { value: /^-[cnp]$/u },
  timeout: { value: /^-[sk]$|^--(?:signal|kill-after)$/u, positional: 1 },
  stdbuf: { value: /^-[ioe]$/u },
  xargs: { value: /^-[aIiLlnPsEde]$|^--(?:arg-file|replace|max-lines|max-args|max-procs|delimiter|eof)$/u },
  parallel: { value: /^-[jSI]$|^--(?:jobs|sshlogin)$/u },
  flock: { value: /^-[wE]$|^--(?:timeout|conflict-exit-code)$/u, positional: 1 },
  'xvfb-run': { value: /^-[nsfe]$|^--(?:server-num|server-args|auth-file|error-file)$/u },
  taskset: { value: /^-c$|^--cpu-list$/u, positional: 1 },
  runuser: { value: /^-[ugl]$|^--(?:user|group)$/u },
  watch: { value: /^-[nd]$|^--(?:interval|differences)$/u },
  chroot: { positional: 1 },
  // /usr/bin/time, written \time or by path; the time keyword is handled as a prefix.
  time: { value: /^-[fo]$|^--(?:format|output)$/u },
};
/** Runners whose positional argument is skipped only when the matching option did not already give it. */
const POSITIONAL_UNLESS = new Map([['taskset', /^-c$|^--cpu-list$/u]]);
/** Programs whose `-c` string is shell code to read. */
const SHELLS = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'mksh', 'su', 'busybox']);
/** Programs whose arguments run on another machine or inside an image: only the client is listed. */
const ELSEWHERE = new Set(['ssh', 'docker', 'podman', 'kubectl', 'oc', 'nerdctl', 'lxc', 'vagrant', 'gcloud', 'az', 'aws']);
/** Directories whose programs are named by path; other paths are the Skill's own files. */
const BIN_PATH = /^(?:\/(?:usr\/(?:local\/)?)?s?bin|\/opt\/homebrew\/bin|\/opt\/[^/]+\/bin|(?:~|\$HOME|\$\{HOME\})(?:\/[^/]+)*\/bin)\/[^/]+$/u;
const WINDOWS_PATH = /^(?:[A-Za-z]:[\\/]|\\\\)/u;

/** The program a command word names, or null: a bin-directory or Windows path gives its file name. */
function programOf(word: string, literal: boolean): string | null {
  let name = word;
  if (WINDOWS_PATH.test(word)) name = word.split(/[\\/]/u).pop()!;
  else if (word.includes('/')) {
    if (!BIN_PATH.test(word)) return null;
    name = path.posix.basename(word);
  } else if (word.startsWith('$') || word.startsWith('%') || word.startsWith('-')) return null;
  name = name.replace(/\.exe$/iu, '');
  if (!programName.test(name) || /^[A-Za-z]+-[A-Z][A-Za-z]+$/u.test(name)) return null; // Get-Process is a PowerShell cmdlet
  if (!literal && SHELL_BUILTINS.has(name)) return null;
  return name;
}

interface Word { text: string; /** Some character was quoted or escaped: `\time` is the program, not the keyword. */ quotedFirst: boolean; quoted: boolean }
interface Out { programs: Set<string>; defined: Set<string>; depth: number }

/** Reads shell code into commands; calls back with each simple command's words. Linear: one pass, bounded nesting. */
class ShellReader {
  private i = 0;
  private readonly pendingHeredocs: Array<{ delimiter: string; stripTabs: boolean }> = [];
  private readonly s: string;
  private readonly out: Out;
  constructor(s: string, out: Out) {
    this.s = s;
    this.out = out;
  }

  run(): void {
    let words: Word[] = [];
    const flush = () => { if (words.length > 0) this.command(words); words = []; };
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '\n') { flush(); this.i += 1; this.readHeredocs(); continue; }
      if (c === ' ' || c === '\t' || c === '\r') { this.i += 1; continue; }
      if (c === '#') { this.skipTo('\n'); continue; }
      if (c === '\\' && this.s[this.i + 1] === '\n') { this.i += 2; continue; }
      if (c === ';' || c === '&' || c === '|') {
        // ;; ;& ;;& end a case branch: the next word is a pattern.
        if (c === ';' && this.s[this.i + 1] === ';') { flush(); this.i += this.s[this.i + 2] === '&' ? 3 : 2; this.casePattern(); continue; }
        if (c === ';' && this.s[this.i + 1] === '&') { flush(); this.i += 2; this.casePattern(); continue; }
        if (c === '&' && this.s[this.i + 1] === '>') { this.i += this.s[this.i + 2] === '>' ? 3 : 2; this.skipBlanks(); this.word(); continue; }
        flush(); this.i += this.s[this.i + 1] === c ? 2 : 1; continue;
      }
      // (( ... )) arithmetic, also after if, while, until or !.
      if (c === '(' && this.s[this.i + 1] === '(' && words.every((w) => !w.quotedFirst && PREFIX_KEYWORDS.has(w.text))) { this.skipArithmetic(); continue; }
      if (c === '(' || c === ')') { flush(); this.i += 1; continue; }
      if ((c === '<' || c === '>') && this.s[this.i + 1] === '(') { this.i += 2; this.sub(')'); continue; }
      if (c === '<' || c === '>' || (/[0-9]/u.test(c) && /^[0-9]+[<>]/u.test(this.s.slice(this.i, this.i + 12)))) { this.redirect(); continue; }
      const w = this.word();
      if (w === null) { this.i += 1; continue; }
      if (words.length === 0 && w.text === 'case' && !w.quoted) { flush(); this.caseHeader(); continue; }
      if (words.length === 0 && (w.text === 'for' || w.text === 'select') && !w.quoted) { this.forHeader(); continue; }
      if (words.length === 0 && w.text === '[[' && !w.quoted) { this.skipUntilWord(']]'); continue; }
      if (words.length === 0 && /^[A-Za-z_][\w-]*$/u.test(w.text) && /^\s*\(\s*\)/u.test(this.s.slice(this.i, this.i + 16))) { this.out.defined.add(w.text); this.i = this.s.indexOf(')', this.i) + 1; continue; }
      if (words.length === 0 && w.text === 'function' && !w.quoted) { this.skipBlanks(); const name = this.word(); if (name) this.out.defined.add(name.text); continue; }
      words.push(w);
    }
    flush();
  }

  private skipBlanks(): void {
    while (this.s[this.i] === ' ' || this.s[this.i] === '\t') this.i += 1;
  }

  private skipTo(ch: string): void {
    const at = this.s.indexOf(ch, this.i);
    this.i = at < 0 ? this.s.length : at;
  }

  /** One word, with quotes and escapes resolved and substitutions read as commands. Null at an operator. */
  private word(): Word | null {
    let text = '';
    let quoted = false;
    let quotedFirst = false;
    const start = this.i;
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (' \t\r\n;&|()<>'.includes(c)) {
        // <( and >( inside a word (diff <(a) <(b)) are process substitutions.
        if ((c === '<' || c === '>') && this.s[this.i + 1] === '(' && this.i > start) break;
        break;
      }
      if (this.i === start) quotedFirst = c === '\\' || c === '\'' || c === '"';
      if (c === '\\') { quoted = true; if (this.s[this.i + 1] !== '\n') text += this.s[this.i + 1] ?? ''; this.i += 2; continue; }
      if (c === '\'') { quoted = true; const end = this.s.indexOf('\'', this.i + 1); text += this.s.slice(this.i + 1, end < 0 ? undefined : end); this.i = end < 0 ? this.s.length : end + 1; continue; }
      if (c === '$' && this.s[this.i + 1] === '\'') { quoted = true; this.i += 2; text += this.ansiC(); continue; }
      if (c === '"') { quoted = true; this.i += 1; text += this.doubleQuoted(); continue; }
      if (c === '`') { this.i += 1; this.sub('`'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '(' && this.s[this.i + 2] === '(') { this.skipArithmetic(1); text += '$N'; continue; }
      if (c === '$' && this.s[this.i + 1] === '(') { this.i += 2; this.sub(')'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '{') { this.i += 2; this.braceExpansion(); text += '$V'; continue; }
      text += c;
      this.i += 1;
    }
    if (this.i === start) return null;
    return { text, quoted, quotedFirst };
  }

  private ansiC(): string {
    let text = '';
    while (this.i < this.s.length && this.s[this.i] !== '\'') {
      if (this.s[this.i] === '\\') { text += this.s[this.i + 1] ?? ''; this.i += 2; continue; }
      text += this.s[this.i]; this.i += 1;
    }
    this.i += 1;
    return text;
  }

  private doubleQuoted(): string {
    let text = '';
    while (this.i < this.s.length && this.s[this.i] !== '"') {
      const c = this.s[this.i]!;
      if (c === '\\') { text += this.s[this.i + 1] ?? ''; this.i += 2; continue; }
      if (c === '`') { this.i += 1; this.sub('`'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '(' && this.s[this.i + 2] === '(') { this.skipArithmetic(1); continue; }
      if (c === '$' && this.s[this.i + 1] === '(') { this.i += 2; this.sub(')'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '{') { this.i += 2; this.braceExpansion(); text += '$V'; continue; }
      text += c; this.i += 1;
    }
    this.i += 1;
    return text;
  }

  /** Reads $(...), backticks or <(...) as commands, from the current position to the closing character. */
  private sub(close: ')' | '`'): void {
    const start = this.i;
    let depth = 0;
    // Find the end with quotes and nesting respected, then read the inside as its own code.
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '\\') { this.i += 2; continue; }
      if (c === '\'' && close === ')') { const end = this.s.indexOf('\'', this.i + 1); this.i = end < 0 ? this.s.length : end + 1; continue; }
      if (c === '"' && close === ')') { this.i += 1; while (this.i < this.s.length && this.s[this.i] !== '"') this.i += this.s[this.i] === '\\' ? 2 : 1; this.i += 1; continue; }
      if (close === '`' && c === '`') break;
      if (close === ')' && c === '(') depth += 1;
      if (close === ')' && c === ')') { if (depth === 0) break; depth -= 1; }
      this.i += 1;
    }
    const inner = this.s.slice(start, this.i);
    this.i += 1;
    read(inner, this.out);
  }

  /** ${...}: only the commands inside it count (${V:-$(git rev-parse HEAD)}). */
  private braceExpansion(): void {
    const start = this.i;
    let depth = 0;
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '\\') { this.i += 2; continue; }
      if (c === '{') depth += 1;
      if (c === '}') { if (depth === 0) break; depth -= 1; }
      this.i += 1;
    }
    const inner = this.s.slice(start, this.i);
    this.i += 1;
    for (const match of inner.matchAll(/\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|`([^`]*)`/gu)) read(match[1] ?? match[2] ?? '', this.out);
  }

  /** (( ... )) or $(( ... )): arithmetic, no commands. `offset` is 1 for the leading $. */
  private skipArithmetic(offset = 0): void {
    this.i += offset + 2;
    let depth = 0;
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '(') depth += 1;
      else if (c === ')') {
        if (depth === 0 && this.s[this.i + 1] === ')') { this.i += 2; return; }
        depth = Math.max(0, depth - 1);
      } else if (c === '\n') return; // arithmetic does not span lines here: an unclosed $(( cannot swallow the rest
      this.i += 1;
    }
  }

  private redirect(): void {
    while (this.i < this.s.length && /[0-9]/u.test(this.s[this.i]!)) this.i += 1;
    const op = /^(?:<<<|<<-?|<>|>>|>\||<&|>&|<|>)/u.exec(this.s.slice(this.i, this.i + 3))?.[0] ?? this.s[this.i]!;
    this.i += op.length;
    if (op === '<&' || op === '>&') { while (this.i < this.s.length && /[0-9-]/u.test(this.s[this.i]!)) this.i += 1; if (/[0-9-]/u.test(this.s[this.i - 1]!)) return; }
    while (this.s[this.i] === ' ' || this.s[this.i] === '\t') this.i += 1;
    if (op === '<<' || op === '<<-') {
      const target = this.word();
      if (target) this.pendingHeredocs.push({ delimiter: target.text, stripTabs: op === '<<-' });
      return;
    }
    if (this.s[this.i] === '(' && (op === '<' || op === '>')) return;
    this.word(); // the target file (its substitutions are still read)
  }

  private readHeredocs(): void {
    while (this.pendingHeredocs.length > 0) {
      const { delimiter, stripTabs } = this.pendingHeredocs.shift()!;
      while (this.i < this.s.length) {
        const end = this.s.indexOf('\n', this.i);
        const line = this.s.slice(this.i, end < 0 ? undefined : end).replace(/\r$/u, '');
        this.i = end < 0 ? this.s.length : end + 1;
        if ((stripTabs ? line.replace(/^\t+/u, '') : line) === delimiter) break;
      }
    }
  }

  private skipUntilWord(target: string): void {
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '\n') return;
      if (c === ' ' || c === '\t') { this.i += 1; continue; }
      const w = this.word();
      if (w === null) { this.i += 1; continue; }
      if (w.text === target) return;
    }
  }

  private forHeader(): void {
    while (this.s[this.i] === ' ' || this.s[this.i] === '\t') this.i += 1;
    if (this.s.startsWith('((', this.i)) { this.skipArithmetic(); return; }
    while (this.i < this.s.length && this.s[this.i] !== '\n' && this.s[this.i] !== ';') {
      // fish: for f in (seq 1 10)
      if (this.s[this.i] === '(') { this.i += 1; this.sub(')'); continue; }
      if (this.word() === null) this.i += 1;
    }
  }

  private caseHeader(): void {
    this.skipUntilWord('in');
    this.casePattern();
  }

  /** Skips a case pattern such as `start|begin)` or `(*)`, if one is next. */
  private casePattern(): void {
    const rest = this.s.slice(this.i, this.i + 512);
    const m = /^[\s]*\(?[^\s()|;]+(?:[ \t]*\|[ \t]*[^\s()|;]+)*[ \t]*\)/u.exec(rest);
    if (m && !/^\s*esac\b/u.test(rest)) this.i += m[0].length;
  }

  private command(words: Word[]): void {
    let k = 0;
    while (k < words.length) {
      const w = words[k]!;
      if (!w.quoted && /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/u.test(w.text)) { k += 1; continue; }
      if (!w.quotedFirst && PREFIX_KEYWORDS.has(w.text)) {
        k += 1;
        if (w.text === 'time') while (words[k]?.text.startsWith('-')) k += words[k]!.text === '-f' || words[k]!.text === '--format' || words[k]!.text === '-o' ? 2 : 1;
        continue;
      }
      break;
    }
    const first = words[k];
    if (!first) return;
    if (!first.quotedFirst && first.text === 'alias') {
      for (const w of words.slice(k + 1)) {
        const eq = w.text.indexOf('=');
        if (eq > 0) { this.out.defined.add(w.text.slice(0, eq)); read(w.text.slice(eq + 1), this.out); }
      }
      return;
    }
    if (!first.quotedFirst && (first.text === 'eval' || first.text === 'trap')) {
      if (first.text === 'eval') read(words.slice(k + 1).map((w) => w.text).join(' '), this.out);
      else if (words[k + 1]) read(words[k + 1]!.text, this.out);
      return;
    }
    const name = this.out.defined.has(first.text) ? null : programOf(first.text, first.quotedFirst);
    if (name === null) return;
    this.out.programs.add(name);
    const rest = words.slice(k + 1);
    const runner = RUNNERS[name];
    if (runner) {
      let j = 0;
      let gaveValue = false;
      while (j < rest.length && rest[j]!.text.startsWith('-')) {
        const option = rest[j]!.text;
        j += 1;
        if (option === '--') break;
        if (runner.value?.test(option)) { j += 1; if (POSITIONAL_UNLESS.get(name)?.test(option)) gaveValue = true; }
      }
      if (runner.positional && !gaveValue) j += runner.positional;
      if (name === 'watch' && rest[j]) { read(rest.slice(j).map((w) => w.text).join(' '), this.out); return; }
      if (j < rest.length) this.command(rest.slice(j));
      return;
    }
    if (SHELLS.has(name)) {
      const c = rest.findIndex((w) => w.text === '-c' || /^-[a-z]*c$/u.test(w.text));
      if (c >= 0 && rest[c + 1]) read(rest[c + 1]!.text, this.out);
      return;
    }
    if (name === 'find') {
      for (let j = 0; j < rest.length; j += 1) if (/^-(?:exec|execdir|ok|okdir)$/u.test(rest[j]!.text) && rest[j + 1]) this.command(rest.slice(j + 1).filter((w) => w.text !== ';' && w.text !== '+'));
      return;
    }
    if (ELSEWHERE.has(name)) return;
  }
}

function read(code: string, out: Out): void {
  if (out.depth >= MAX_DEPTH) return;
  out.depth += 1;
  try {
    new ShellReader(code.length > MAX_CHARS ? code.slice(0, MAX_CHARS) : code, out).run();
  } finally {
    out.depth -= 1;
  }
}

/** Programs that shell code runs. `session` keeps only prompted lines ($, %, #, >, PS>, user@host:~$) and their continuations. */
export function shellPrograms(code: string, into: Set<string>, session = false): void {
  const text = session ? promptedLines(code) : code.replace(/^[ \t]*(?:\$|%|[\w.-]+@[\w.-]+:[^\s$#]*[$#])[ \t]+/gmu, '');
  // Functions and aliases defined anywhere: a call before its definition still runs no program.
  const defined = new Set<string>();
  for (const m of text.matchAll(/^[ \t]*(?:function[ \t]+([A-Za-z_][\w.-]*)|([A-Za-z_][\w.-]*)[ \t]*\([ \t]*\)|alias[ \t]+(?:-[a-z][ \t]+)?([A-Za-z_][\w.-]*)=)/gmu)) defined.add((m[1] ?? m[2] ?? m[3])!);
  read(text, { programs: into, defined, depth: 0 });
}

const PROMPT = /^[ \t]*(?:[$%#>]|PS[^>\n]{0,200}>|[\w.-]+@[\w.-]+:[^\s$#]*[$#])[ \t]+/u;

/** Whether code looks like a transcript: some line starts with a prompt. */
export function hasPrompts(code: string): boolean {
  return code.split('\n').some((line) => /^[ \t]*(?:\$|PS[^>]{0,200}>|[\w.-]+@[\w.-]+:[^\s$#]*[$#])[ \t]+\S/u.test(line));
}

function promptedLines(code: string): string {
  const out: string[] = [];
  let continuing = false;
  for (const line of code.split(/\r?\n/u)) {
    const prompt = PROMPT.exec(line);
    if (prompt) out.push(line.slice(prompt[0].length));
    else if (continuing) out.push(line);
    continuing = (prompt !== null || continuing) && /\\\s*$/u.test(line);
  }
  return out.join('\n');
}

/** PowerShell cmdlet aliases and keywords: never a program to declare. */
const POWERSHELL_WORDS = new Set([
  'iex', 'iwr', 'irm', 'gci', 'gc', 'gi', 'gm', 'gp', 'gps', 'gsv', 'sc', 'sl', 'gl', 'cls', 'clc', 'cpi', 'mi', 'ri', 'rni', 'ni', 'sp', 'select', 'where', 'foreach', 'sort',
  'measure', 'tee', 'echo', 'write', 'cd', 'ls', 'dir', 'cat', 'type', 'copy', 'cp', 'move', 'mv', 'del', 'rm', 'rmdir', 'md', 'mkdir', 'pwd', 'popd', 'pushd', 'cls', 'clear',
  'if', 'else', 'elseif', 'function', 'filter', 'param', 'return', 'try', 'catch', 'finally', 'while', 'do', 'until', 'switch', 'begin', 'process', 'end', 'throw', 'trap',
  'break', 'continue', 'exit', 'in', 'for', 'class', 'enum', 'using', 'data', 'dynamicparam', 'workflow', 'parallel', 'sequence', 'inlinescript', '%', '?',
  'sls', 'ft', 'fl', 'fw', 'fc', 'gal', 'gcm', 'gdr', 'ghy', 'gjb', 'gmo', 'gu', 'gv', 'h', 'history', 'icm', 'ipmo', 'kill', 'man', 'nal', 'ndr', 'nmo', 'nv', 'ogv', 'oh',
  'r', 'rd', 'rjb', 'rmo', 'rv', 'rvpa', 'sajb', 'sal', 'saps', 'sasv', 'sbp', 'set', 'si', 'sleep', 'spjb', 'spps', 'spsv', 'sv', 'wjb', 'write', 'diff', 'compare', 'group', 'epal', 'epcsv', 'ipal', 'ipcsv',
]);

/**
 * PowerShell with <# ... #> comments and @" ... "@ / @' ... '@ here-strings removed, in one pass: an opener without
 * its closer ends the scan, since no later one can close either.
 */
function stripPowershellBlocks(code: string): string {
  let out = '';
  let at = 0;
  const opener = /@["']\r?\n/gu;
  for (;;) {
    const comment = code.indexOf('<#', at);
    opener.lastIndex = at;
    const hereAt = opener.exec(code)?.index ?? -1;
    if (comment < 0 && hereAt < 0) return out + code.slice(at);
    if (hereAt < 0 || (comment >= 0 && comment < hereAt)) {
      out += `${code.slice(at, comment)} `;
      const end = code.indexOf('#>', comment + 2);
      if (end < 0) return out;
      at = end + 2;
    } else {
      out += `${code.slice(at, hereAt)}""`;
      const quote = code[hereAt + 1]!;
      const end = code.indexOf(`\n${quote}@`, hereAt + 2);
      if (end < 0) return out;
      at = end + 3;
    }
  }
}

/** Programs PowerShell code runs: `& 'C:\...\git.exe'`, `git push`, `Start-Process node`, `Invoke-Expression "gh ..."`. */
export function powershellPrograms(code: string, into: Set<string>, depth = 0, session = false): void {
  if (depth > MAX_DEPTH) return;
  // A transcript: only the lines after a PS prompt are commands; the rest is output.
  if (session) code = code.split(/\r?\n/u).filter((line) => /^[ \t]*PS[^>\n]{0,200}>/u.test(line)).join('\n');
  const text = stripPowershellBlocks(code.length > MAX_CHARS ? code.slice(0, MAX_CHARS) : code)
    .replace(/`\r?\n/gu, ' ')
    .replace(/^[ \t]*PS[^>\n]{0,200}>[ \t]*/gmu, '');
  for (const statement of text.split(/\r?\n|;|\|\|?|&&|[{}()]/u)) {
    const line = statement.replace(/(^|\s)#.*$/u, '').trim();
    if (line === '') continue;
    const tokens = line.match(/'[^']*'|"[^"]*"|\S+/gu) ?? [];
    let k = 0;
    if (tokens[0]?.startsWith('$') && tokens[1] === '=') k = 2; // $out = git rev-parse HEAD
    if (tokens[k] === '&' || tokens[k] === '.') k += 1;
    const raw = tokens[k];
    if (raw === undefined || raw.startsWith('$') || raw.startsWith('-') || raw.startsWith('[') || raw.startsWith('@')) continue;
    const word = raw.replace(/^['"]|['"]$/gu, '');
    if (/^[A-Za-z]+-[A-Za-z]+$/u.test(word)) {
      // A cmdlet. Two of them start programs.
      if (/^Start-Process$/iu.test(word)) {
        const target = tokens.slice(k + 1).find((t) => !t.startsWith('-'));
        const name = target && programOf(target.replace(/^['"]|['"]$/gu, ''), true);
        if (name) into.add(name);
      } else if (/^Invoke-Expression$/iu.test(word) && tokens[k + 1]) powershellPrograms(tokens.slice(k + 1).join(' ').replace(/^['"]|['"]$/gu, ''), into, depth + 1);
      continue;
    }
    if (POWERSHELL_WORDS.has(word.toLowerCase()) || /^\.[\\/]/u.test(word)) continue;
    const name = programOf(word, true);
    if (name) into.add(name);
  }
}

/** cmd builtins: never a program to declare. */
const CMD_BUILTINS = new Set(['set', 'echo', 'cd', 'chdir', 'call', 'start', 'move', 'mklink', 'chcp', 'copy', 'del', 'erase', 'dir', 'if', 'for', 'goto', 'setlocal',
  'endlocal', 'pause', 'exit', 'title', 'ver', 'vol', 'type', 'ren', 'rename', 'md', 'mkdir', 'rd', 'rmdir', 'cls', 'pushd', 'popd', 'shift', 'rem', 'prompt', 'path',
  'assoc', 'ftype', 'color', 'date', 'time', 'verify', 'break', 'else', 'not', 'exist', 'defined', 'do', 'in']);

/** Programs cmd code runs: `git push`, `C:\tools\x.exe`, `start /b node`, `cmd /c npm test`. */
export function cmdPrograms(code: string, into: Set<string>, depth = 0): void {
  if (depth > MAX_DEPTH) return;
  const text = (code.length > MAX_CHARS ? code.slice(0, MAX_CHARS) : code).replace(/\^\r?\n/gu, ' ').replace(/^[ \t]*[A-Za-z]:\\[^>\n]{0,200}>/gmu, '');
  for (const statement of text.split(/\r?\n|&&|\|\||[&|()]/u)) {
    const line = statement.trim().replace(/^@/u, '');
    if (line === '' || /^(?:rem\b|::)/iu.test(line)) continue;
    const tokens = line.match(/"[^"]*"|\S+/gu) ?? [];
    let k = 0;
    for (;;) {
      const t = tokens[k]?.toLowerCase();
      if (t === 'start') { k += 1; while (tokens[k] && (tokens[k]!.startsWith('/') || tokens[k]!.startsWith('"'))) k += 1; continue; }
      if (t === 'cmd' || t === 'cmd.exe') { const c = tokens.findIndex((x) => /^\/[ck]$/iu.test(x)); if (c >= 0) cmdPrograms(tokens.slice(c + 1).join(' ').replace(/^"|"$/gu, ''), into, depth + 1); k = tokens.length; break; }
      if (t === 'call') { k += 1; continue; }
      break;
    }
    const raw = tokens[k];
    if (raw === undefined || raw.startsWith('%') || raw.startsWith(':') || raw.startsWith('/')) continue;
    const word = raw.replace(/^"|"$/gu, '');
    if (CMD_BUILTINS.has(word.toLowerCase()) || /\.(?:bat|cmd)$/iu.test(word) || /^\.\\/u.test(word)) continue;
    const name = programOf(word, true);
    if (name) into.add(name);
  }
}
