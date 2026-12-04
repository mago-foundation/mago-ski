// Programs a piece of shell, PowerShell or cmd code runs, for the drafted requires.binaries (src/usf-draft.ts).
// Precision over recall: a name that is not a program must never be listed (a host may refuse a Skill whose required
// program is missing), while a missed program only leaves the list incomplete, which the draft says.
// One pass over the text with bounded nesting and no recursion per command, so the time is linear in the input.
// Commands inside $(...), backticks, <(...), arithmetic, ${...}, `sh -c '...'`, `eval`, `trap`, `watch`, `flock -c`,
// `find -exec`, heredocs fed to a shell and the like are read; commands that run elsewhere (`ssh host cmd`,
// `docker run img cmd`) are not.
import path from 'node:path';

const MAX_DEPTH = 8;
/** Nested quotes and expansions inside one piece of code ("${"${…): beyond this the rest is not read, so the stack cannot overflow. */
const MAX_NEST = 200;
/** Longer input is cut: nothing in a real Skill needs more, and the cost stays bounded. */
const MAX_CHARS = 512 * 1024;
const programName = /^(?=[^A-Za-z]*[A-Za-z])[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u; // a letter somewhere: 7z yes, 5.00 no

/** Shell keywords and builtins (sh, bash, zsh, fish): never a program to declare. */
const SHELL_BUILTINS = new Set([
  'cd', 'echo', 'export', 'set', 'unset', 'source', '.', 'alias', 'unalias', 'read', 'eval', 'exec', 'exit', 'return', 'local', 'declare', 'typeset', 'readonly',
  'shift', 'test', '[', '[[', 'true', 'false', 'if', 'then', 'else', 'elif', 'fi', 'for', 'in', 'do', 'done', 'while', 'until', 'case', 'esac', 'select', 'function',
  'trap', 'wait', 'jobs', 'bg', 'fg', 'kill', 'umask', 'ulimit', 'hash', 'type', 'builtin', 'command', 'pushd', 'popd', 'dirs', 'let', 'printf', 'pwd', 'times', 'break',
  'continue', 'getopts', 'shopt', 'complete', 'compgen', 'history', 'fc', 'disown', 'suspend', 'logout', 'mapfile', 'readarray', 'caller', 'enable', 'help', ':', '{', '}',
  '!', 'time', 'coproc', 'end', 'begin', 'not', 'and', 'or', 'switch', 'functions', 'set_color', 'string', 'math', 'status', 'contains', 'argparse', 'count', 'abbr',
  // direnv's stdlib in .envrc files
  'use', 'layout', 'source_env', 'source_env_if_exists', 'source_up', 'source_up_if_exists', 'dotenv', 'dotenv_if_exists', 'PATH_add', 'path_add', 'watch_file',
  'log_status', 'log_error', 'has', 'expand_path', 'strict_env', 'unstrict_env', 'env_vars_required', 'on_git_branch', 'fetchurl', 'direnv_load',
  'bind', 'compopt', 'fish_add_path', 'funcsave', 'funced', 'zle', 'add-zsh-hook', 'integer', 'float', 'unfunction', 'unhash', 'vared', 'sched', 'ttyctl', 'limit',
  'unlimit', 'zparseopts', 'zcompile', 'zformat', 'zregexparse', 'pushln', 'disable', 'shift', 'local', 'commandline', 'complete', 'isatty', 'fish_config',
  // fish builtins and functions; zsh functions shipped with zsh
  'random', 'path', 'psub', 'emit', 'prevd', 'nextd', 'dirh', 'cdh', 'breakpoint', 'block', 'fish_prompt', 'funcsave', 'fish_vi_key_bindings', 'fish_default_key_bindings',
  'promptinit', 'colors', 'prompt', 'zmv', 'zcalc', 'bashcompinit', 'select-word-style', 'zle-line-init', 'edit-command-line', 'url-quote-magic',
  'bracketed-paste-magic', 'up-line-or-beginning-search', 'down-line-or-beginning-search', 'zsh-mime-setup', 'compaudit', 'zsh-newuser-install', 'zcalc', 'zargs', 'zed', 'zkbd', 'vcs_info', 'is-at-least', 'run-help', 'zrecompile',
  'emulate', 'setopt', 'unsetopt', 'autoload', 'zmodload', 'bindkey', 'print', 'whence', 'where', 'rehash', 'noglob', 'nocorrect', 'foreach', 'repeat', 'compinit', 'compdef', 'zstyle',
]);
/** Words that only prefix the real command (with the options and values some of them take). */
const PREFIX_KEYWORDS = new Set(['!', 'then', 'do', 'else', 'elif', 'if', 'while', 'until', 'time', 'exec', 'command', 'builtin', 'noglob', 'nocorrect', 'coproc', 'not', 'and', 'or', '{', 'begin', 'repeat']);
/** External programs that run another program: listed themselves, and the program they run is read too. */
interface Runner { value?: RegExp; positional?: number; /** Options whose value is shell code. */ code?: RegExp; /** The first argument is shell code. */ codeArg?: boolean; /** Arguments are not a command (su USER): only the code option runs code. */ noUnwrap?: boolean }
const RUNNERS: Record<string, Runner> = {
  sudo: { value: /^-[ugCDhprtU]$|^--(?:user|group|chdir|host|prompt|role|type|other-user)$/u },
  doas: { value: /^-[uC]$/u },
  env: { value: /^-[uCa]$|^--(?:unset|chdir|argv0)$/u, code: /^-S$|^--split-string$/u },
  nohup: {}, setsid: {}, chronic: {}, unbuffer: {}, caffeinate: {}, strace: { value: /^-[eoopsSPIuE]$/u }, ltrace: { value: /^-[eoopsSu]$/u },
  nice: { value: /^-n$|^--adjustment$/u }, ionice: { value: /^-[cnp]$/u },
  timeout: { value: /^-[sk]$|^--(?:signal|kill-after)$/u, positional: 1 },
  stdbuf: { value: /^-[ioe]$/u },
  xargs: { value: /^-[aILnPsEd]$|^--(?:arg-file|replace|max-lines|max-args|max-procs|delimiter|eof)$/u },
  parallel: { value: /^-[jSIaE]$|^--(?:jobs|sshlogin|arg-file|joblog|results|tmpdir|workdir|basefile|sshloginfile|halt|delay|timeout|retries|memfree|load|tagstring|colsep|env|block|trim|header|eta-file|resume-failed|recstart|recend|max-args|max-replace-args|max-line-length|nice|plus|xapply|limit|ssh|transferfile|return|cleanup)$/u, codeArg: true },
  flock: { value: /^-[wE]$|^--(?:timeout|conflict-exit-code)$/u, positional: 1, code: /^-c$|^--command$/u },
  'xvfb-run': { value: /^-[nsfe]$|^--(?:server-num|server-args|auth-file|error-file)$/u },
  taskset: { value: /^-c$|^--cpu-list$/u, positional: 1 },
  runuser: { value: /^-[ugl]$|^--(?:user|group)$/u, code: /^-c$|^--command$/u, positional: 1 }, // runuser USER [-c cmd], unless -u USER
  su: { value: /^-[gGs]$|^--(?:group|shell)$/u, code: /^-c$|^--command$/u, noUnwrap: true },
  watch: { value: /^-n$|^--interval$/u, codeArg: true },
  chroot: { positional: 1, noUnwrap: true }, // the command runs in another root (commands-elsewhere-not-listed)
  // /usr/bin/time, written \time or by path; the time keyword is handled as a prefix.
  time: { value: /^-[fo]$|^--(?:format|output)$/u },
};
/** Runners whose positional argument is skipped only when the matching option did not already give it. */
// A case pattern: alternatives of quoted text, extglobs, escapes and plain characters, concatenated ("docker "*, "$P"/x).
const CASE_ALT = String.raw`(?:'[^'\n]*'|"[^"\n]*"|[!@+?*]\([^()\n]*\)|\\[^\n]|[^\s()|;'"\\])+`;
const CASE_SEP = String.raw`[ \t]*(?:\\\n[ \t]*)?\|[ \t]*(?:\\\n[ \t]*)?`;
// Comment lines may come before a pattern; a pattern may continue over lines (a|\<newline> b).
const CASE_PATTERN = new RegExp(String.raw`(?:\s*#[^\n]*\n)*\s*\(?${CASE_ALT}(?:${CASE_SEP}${CASE_ALT})*[ \t]*\)`, 'uy');
const POSITIONAL_UNLESS = new Map([['taskset', /^-c$|^--cpu-list$/u], ['runuser', /^-u$|^--user$/u]]);
/** Shells: `-c STRING` and a heredoc fed to them are code. */
const SHELLS = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'mksh', 'busybox']);
/** Programs whose arguments run on another machine or inside an image: only the client is listed. */
const ELSEWHERE = new Set(['ssh', 'docker', 'podman', 'kubectl', 'oc', 'nerdctl', 'lxc', 'vagrant', 'gcloud', 'az', 'aws']);
/** Directories whose programs are named by path; other paths are the Skill's own files. */
const BIN_PATH = /^(?:\/(?:usr\/(?:local\/)?)?s?bin|\/opt\/homebrew\/bin|\/opt\/[^/]+\/bin|(?:~|\$HOME|\$\{HOME\})(?:\/\.local|\/go|\/\.[a-z0-9-]+)?\/bin)\/[^/]+$/u; // ~/.claude/skills/x/bin/tool is the Skill's own file
const WINDOWS_PATH = /^(?:[A-Za-z]:[\\/]|\\\\)/u;

/** The program a command word names, or null: a bin-directory or Windows path gives its file name. */
function programOf(word: string, literal: boolean): string | null {
  let name = word;
  if (WINDOWS_PATH.test(word)) name = word.split(/[\\/]/u).pop()!;
  else if (word.includes('/')) {
    if (!BIN_PATH.test(word)) return null;
    name = path.posix.basename(word);
    literal = true; // /bin/echo and /usr/bin/time are the programs, not the builtins
  } else if (word.startsWith('$') || word.startsWith('%') || word.startsWith('-')) return null;
  name = name.replace(/\.exe$/iu, '');
  if (!programName.test(name) || /^[A-Za-z]+-[A-Z][A-Za-z]+$/u.test(name)) return null; // Get-Process is a PowerShell cmdlet
  if (!literal && SHELL_BUILTINS.has(name)) return null;
  return name;
}

interface Word { text: string; /** Some character was quoted or escaped: `\time` is the program, not the keyword. */ quotedFirst: boolean; quoted: boolean }
interface Out { programs: Set<string>; defined: Set<string>; depth: number; /** Pass 1 only collects definitions. */ definitionsOnly: boolean; /** Definitions from the rest of the Skill (looked up, never copied). */ shared?: ReadonlySet<string>; /** Inside an alias body: its own name is the real program. */ unshadow?: string }

/** Reads shell code into commands. Linear: one pass, bounded nesting, commands handled with a work list. */
class ShellReader {
  private i = 0;
  /** Inside an array literal, `x=(` is a word, not another array: no nesting, no recursion. */
  private inArray = false;
  private nest = 0;
  private nextClose = -2;
  private readonly terminators = new WeakMap<Word[], Int32Array>();
  /** The current command's first real word (not a prefix or an assignment), for heredocs fed to a shell. */
  private firstWord: Word | undefined;
  private readonly pendingHeredocs: Array<{ delimiter: string; stripTabs: boolean; quoted: boolean; toShell: boolean }> = [];
  private readonly s: string;
  private readonly out: Out;
  constructor(s: string, out: Out) {
    this.s = s;
    this.out = out;
  }

  run(): void {
    let words: Word[] = [];
    // Only words that just prefix a command came so far: `if [[`, `then case`, `{ for ((`. Kept as a flag, not rescanned.
    let onlyPrefixes = true;
    const flush = () => { if (words.length > 0) this.command(words); words = []; onlyPrefixes = true; this.firstWord = undefined; };
    const atStart = () => onlyPrefixes;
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
      if (c === '(' && this.s[this.i + 1] === '(' && atStart()) { this.skipArithmetic(); continue; }
      // ( after a command's words is a zsh glob group (rm -- ^(make|rake), ls (git|svn)*), not a subshell; f () stays a definition.
      // A group with | and no spaces is a glob; one with spaces is fish command substitution or coproc NAME (cmd), read.
      if (c === '(' && !atStart()) {
        let j = this.i + 1;
        let bar = false;
        while (j < this.s.length && !/[\s()]/u.test(this.s[j]!)) { if (this.s[j] === '|') bar = true; j += 1; }
        if (bar && this.s[j] === ')') { this.i = j + 1; continue; }
      }
      if (c === '(' || c === ')') { flush(); this.i += 1; continue; }
      if ((c === '<' || c === '>') && this.s[this.i + 1] === '(') { this.i += 2; this.sub(')'); continue; }
      if (c === '<' || c === '>' || (/[0-9]/u.test(c) && /^[0-9]+[<>]/u.test(this.s.slice(this.i, this.i + 12)))) { this.redirect(words); continue; }
      const w = this.word();
      if (w === null) { this.i += 1; continue; }
      if (atStart() && !w.quoted) {
        if (w.text === 'case') { flush(); this.caseHeader(); continue; }
        if (w.text === 'for' || w.text === 'select') { flush(); this.forHeader(); continue; }
        // zsh/csh foreach NAME (word list): the list holds words, not commands.
        if (w.text === 'foreach') { flush(); while (this.i < this.s.length && this.s[this.i] !== '\n' && this.s[this.i] !== '(') this.i += 1; if (this.s[this.i] === '(') { const end = this.s.indexOf(')', this.i); this.i = end < 0 ? this.s.length : end + 1; } continue; }
        if (w.text === '[[') { this.skipUntilWord(']]', true); continue; }
        if (w.text === 'function') { this.skipBlanks(); const name = this.word(); if (name) this.out.defined.add(name.text); continue; }
        if (/^[A-Za-z_][\w.-]*$/u.test(w.text) && /^[ \t]*\([ \t]*\)/u.test(this.s.slice(this.i, this.i + 16))) { this.out.defined.add(w.text); this.i = this.s.indexOf(')', this.i) + 1; continue; }
      }
      words.push(w);
      if (w.quotedFirst || !PREFIX_KEYWORDS.has(w.text)) onlyPrefixes = false;
      if (this.firstWord === undefined && !PREFIX_KEYWORDS.has(w.text) && !/^[A-Za-z_]\w*=/u.test(w.text)) this.firstWord = w;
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
    let globbed = false; // * ? [ seen in this word (flags: rescanning the word at each ( was quadratic)
    let hasEquals = false;
    const start = this.i;
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '*' || c === '?' || c === '[') globbed = true;
      if (c === '=') hasEquals = true;
      // The source characters before ( decide (tests on the growing text flatten it each time: quadratic).
      const before = this.i > start ? this.s[this.i - 1] : '';
      if (c === '(' && !this.inArray && before === '=' && this.s[this.i - 2] !== '\\' && !quoted) { this.array(); text += '()'; continue; } // arr=(a b)
      // *(N) glob qualifiers and !(a|b), @(x|y), +(z) extglobs are part of the word
      if (c === '(' && !hasEquals && (globbed || before === '!' || before === '@' || before === '+')) { const end = this.s.indexOf(')', this.i); this.i = end < 0 ? this.s.length : end + 1; continue; } // *(N) glob qualifier
      if (' \t\r\n;&|()<>'.includes(c)) break;
      if (this.i === start) quotedFirst = c === '\\' || c === '\'' || c === '"';
      if (c === '\\') { quoted = true; if (this.s[this.i + 1] !== '\n') text += this.s[this.i + 1] ?? ''; this.i += 2; continue; }
      if (c === '\'') { quoted = true; const end = this.s.indexOf('\'', this.i + 1); text += this.s.slice(this.i + 1, end < 0 ? undefined : end); this.i = end < 0 ? this.s.length : end + 1; continue; }
      if (c === '$' && this.s[this.i + 1] === '\'') { quoted = true; this.i += 2; text += this.ansiC(); continue; }
      if (c === '"') { quoted = true; this.i += 1; text += this.doubleQuoted(); continue; }
      if (c === '`') { this.i += 1; this.sub('`'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '(' && this.s[this.i + 2] === '(') { this.skipArithmetic(1); text += '$N'; continue; }
      if (c === '$' && this.s[this.i + 1] === '(') { this.i += 2; this.sub(')'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '{') { this.i += 2; text += this.braceExpansion(); continue; }
      text += c;
      this.i += 1;
    }
    if (this.i === start) return null;
    return { text, quoted, quotedFirst };
  }

  /** An array literal after `name=(`: its words are values, but substitutions in it are read. */
  private array(): void {
    this.i += 1;
    this.inArray = true;
    while (this.i < this.s.length && this.s[this.i] !== ')') {
      const c = this.s[this.i]!;
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') { this.i += 1; continue; }
      if (c === '#') { this.skipTo('\n'); continue; }
      if (this.word() === null) this.i += 1;
    }
    this.inArray = false;
    this.i += 1;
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
    if (++this.nest > MAX_NEST) { this.i = this.s.length; this.nest -= 1; return ''; }
    try { return this.doubleQuotedBody(); } finally { this.nest -= 1; }
  }

  private doubleQuotedBody(): string {
    let text = '';
    while (this.i < this.s.length && this.s[this.i] !== '"') {
      const c = this.s[this.i]!;
      if (c === '\\') { text += this.s[this.i + 1] ?? ''; this.i += 2; continue; }
      if (c === '`') { this.i += 1; this.sub('`'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '(' && this.s[this.i + 2] === '(') { this.skipArithmetic(1); continue; }
      if (c === '$' && this.s[this.i + 1] === '(') { this.i += 2; this.sub(')'); text += '$S'; continue; }
      if (c === '$' && this.s[this.i + 1] === '{') { this.i += 2; text += this.braceExpansion(); continue; }
      text += c; this.i += 1;
    }
    this.i += 1;
    return text;
  }

  /**
   * Reads $(...), backticks or <(...) as commands: finds the end with quotes, nesting, case patterns and heredoc
   * bodies respected, then reads the inside as its own code.
   */
  private sub(close: ')' | '`'): void {
    const start = this.i;
    let depth = 0;
    let caseDepth = 0;
    const heredocs: string[] = [];
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '\\') { this.i += 2; continue; }
      if (c === '\n' && heredocs.length > 0) {
        // Skip heredoc bodies: their quotes and parentheses are text.
        this.i += 1;
        while (heredocs.length > 0 && this.i < this.s.length) {
          const end = this.s.indexOf('\n', this.i);
          const line = this.s.slice(this.i, end < 0 ? undefined : end).replace(/\r$/u, '').replace(/^\t+/u, '');
          this.i = end < 0 ? this.s.length : end + 1;
          if (line === heredocs[0]) heredocs.shift();
        }
        continue;
      }
      // A comment (# at a word start) runs to the end of its line: a ) in it closes nothing.
      if (close === ')' && c === '#' && (this.i === start || /[\s;&|(]/u.test(this.s[this.i - 1]!))) { const end = this.s.indexOf('\n', this.i); this.i = end < 0 ? this.s.length : end; continue; }
      if (close === ')' && c === '\'') { const end = this.s.indexOf('\'', this.i + 1); this.i = end < 0 ? this.s.length : end + 1; continue; }
      if (close === ')' && c === '"') { this.i += 1; while (this.i < this.s.length && this.s[this.i] !== '"') this.i += this.s[this.i] === '\\' ? 2 : 1; this.i += 1; continue; }
      if (close === '`' && c === '`') break;
      if (c === '<' && this.s[this.i + 1] === '<' && this.s[this.i + 2] !== '<') {
        const m = /^<<-?[ \t]*(?:'([^'\n]*)'|"([^"\n]*)"|\\?([A-Za-z_][\w-]*))/u.exec(this.s.slice(this.i, this.i + 200));
        if (m) { heredocs.push(m[1] ?? m[2] ?? m[3]!); this.i += m[0].length; continue; }
      }
      // case ... esac inside: a pattern's ) does not close the substitution.
      if (/[a-z]/u.test(c) && (this.i === 0 || /[\s;(&|]/u.test(this.s[this.i - 1]!))) {
        if (this.s.startsWith('case', this.i) && /\s/u.test(this.s[this.i + 4] ?? '')) caseDepth += 1;
        else if (this.s.startsWith('esac', this.i) && !/[\w]/u.test(this.s[this.i + 4] ?? '')) caseDepth = Math.max(0, caseDepth - 1);
      }
      if (close === ')' && c === '(') depth += 1;
      if (close === ')' && c === ')') {
        if (depth === 0 && caseDepth > 0) { this.i += 1; continue; }
        if (depth === 0) break;
        depth -= 1;
      }
      this.i += 1;
    }
    let inner = this.s.slice(start, this.i);
    this.i += 1;
    if (close === '`') inner = inner.replace(/\\([`\\$])/gu, '$1'); // nested backticks are escaped inside backticks
    read(inner, this.out);
  }

  /** ${...}: its substitutions are read (${V:-$(git rev-parse HEAD)}); ${HOME} stays a readable $HOME. */
  private braceExpansion(): string {
    if (++this.nest > MAX_NEST) { this.i = this.s.length; this.nest -= 1; return '$V'; }
    try { return this.braceExpansionBody(); } finally { this.nest -= 1; }
  }

  private braceExpansionBody(): string {
    const start = this.i;
    let depth = 0;
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '\\') { this.i += 2; continue; }
      if (c === '\'') { const end = this.s.indexOf('\'', this.i + 1); this.i = end < 0 ? this.s.length : end + 1; continue; }
      if (c === '"') { this.i += 1; this.doubleQuoted(); continue; }
      if (c === '`') { this.i += 1; this.sub('`'); continue; }
      if (c === '$' && this.s[this.i + 1] === '(' && this.s[this.i + 2] !== '(') { this.i += 2; this.sub(')'); continue; }
      if (c === '{') depth += 1;
      if (c === '}') { if (depth === 0) break; depth -= 1; }
      this.i += 1;
    }
    const inner = this.s.slice(start, this.i);
    this.i += 1;
    return /^[A-Za-z_]\w*$/u.test(inner) ? `$${inner}` : '$V';
  }

  /** (( ... )) or $(( ... )): arithmetic, but $( ) inside it are read. `offset` is 1 for the leading $. */
  private skipArithmetic(offset = 0): void {
    this.i += offset + 2;
    const start = this.i;
    // The next )) is remembered across calls (positions only grow): a scan per (( made unclosed (( quadratic.
    if (this.nextClose === -2 || (this.nextClose !== -1 && this.nextClose < start)) this.nextClose = this.s.indexOf('))', start);
    const closeAt = this.nextClose;
    let depth = 0;
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '$' && this.s[this.i + 1] === '(' && this.s[this.i + 2] !== '(') { this.i += 2; this.sub(')'); continue; }
      if (c === '`') { this.i += 1; this.sub('`'); continue; }
      if (c === '(') depth += 1;
      else if (c === ')') {
        if (depth === 0 && this.s[this.i + 1] === ')') { this.i += 2; return; }
        depth = Math.max(0, depth - 1);
      } else if (c === '\n' && (this.i - start > 4096 || closeAt < 0 || closeAt - start > 4096)) return; // an unclosed (( cannot swallow the rest
      this.i += 1;
    }
  }

  private redirect(words: Word[]): void {
    while (this.i < this.s.length && /[0-9]/u.test(this.s[this.i]!)) this.i += 1;
    const op = /^(?:<<<|<<-?|<>|>>|>\||<&|>&|<|>)/u.exec(this.s.slice(this.i, this.i + 3))?.[0] ?? this.s[this.i]!;
    this.i += op.length;
    if (op === '<&' || op === '>&') { while (this.i < this.s.length && /[0-9-]/u.test(this.s[this.i]!)) this.i += 1; if (/[0-9-]/u.test(this.s[this.i - 1]!)) return; }
    this.skipBlanks();
    if (op === '<<' || op === '<<-') {
      const target = this.word();
      // bash <<EOF and sh -s <<EOF run the body here: it is code.
      const first = this.firstWord;
      // The body is the shell's script only when the shell has no script file or -c (bash <<EOF, sh -s <<EOF); for
      // bash install.sh <<EOF it is that script's input.
      const at = first === undefined ? -1 : words.indexOf(first);
      const args = at < 0 ? [] : words.slice(at + 1);
      const toShell = first !== undefined && SHELLS.has(path.posix.basename(first.text)) && args.every((w) => w.text.startsWith('-') && !/^-[a-z]*c/u.test(w.text));
      if (target) this.pendingHeredocs.push({ delimiter: target.text, stripTabs: op === '<<-', quoted: target.quoted, toShell });
      return;
    }
    if (this.s[this.i] === '(' && (op === '<' || op === '>')) return;
    this.word(); // the target file (its substitutions are still read)
  }

  private readHeredocs(): void {
    // Taken in order with an index (shift() on a long queue was quadratic); at the end of the text the rest have no body.
    for (let h = 0; h < this.pendingHeredocs.length && this.i < this.s.length; h += 1) {
      const { delimiter, stripTabs, quoted, toShell } = this.pendingHeredocs[h]!;
      const start = this.i;
      let bodyEnd = this.s.length;
      while (this.i < this.s.length) {
        const end = this.s.indexOf('\n', this.i);
        const line = this.s.slice(this.i, end < 0 ? undefined : end).replace(/\r$/u, '');
        const lineStart = this.i;
        this.i = end < 0 ? this.s.length : end + 1;
        if ((stripTabs ? line.replace(/^\t+/u, '') : line) === delimiter) { bodyEnd = lineStart; break; }
      }
      const body = this.s.slice(start, bodyEnd);
      if (toShell) read(body, this.out, true);
      // An unquoted heredoc expands $( ) and backticks in its body.
      else if (!quoted) for (const m of body.matchAll(/(?<!\\)\$\(([^()]{0,4096})\)|(?<!\\)`([^`\\]{0,4096})`/gu)) read(m[1] ?? m[2] ?? '', this.out);
    }
    this.pendingHeredocs.length = 0;
  }

  private skipUntilWord(target: string, acrossLines = false): void {
    while (this.i < this.s.length) {
      const c = this.s[this.i]!;
      if (c === '\n' && !acrossLines) return;
      if (c === '\n') { this.i += 1; continue; }
      if (c === ' ' || c === '\t' || c === '(' || c === ')' || c === '|' || c === '&' || c === '<' || c === '>' || c === ';') { this.i += 1; continue; }
      const w = this.word();
      if (w === null) { this.i += 1; continue; }
      if (w.text === target) return;
    }
  }

  private forHeader(): void {
    this.skipBlanks();
    if (this.s.startsWith('((', this.i)) { this.skipArithmetic(); return; }
    let sawIn = false;
    while (this.i < this.s.length && this.s[this.i] !== '\n' && this.s[this.i] !== ';') {
      // fish: for f in (seq 1 10) runs seq; zsh: for x (a b) is a word list.
      if (this.s[this.i] === '(' && !sawIn) { const end = this.s.indexOf(')', this.i); this.i = end < 0 ? this.s.length : end + 1; continue; }
      if (this.s[this.i] === '(') { this.i += 1; this.sub(')'); continue; }
      const w = this.word();
      if (w === null) this.i += 1;
      else if (w.text === 'in') sawIn = true;
    }
  }

  private caseHeader(): void {
    this.skipUntilWord('in');
    this.casePattern();
  }

  /** Skips a case pattern such as `start|begin)`, `'two words'|"c")` or `(*)`, if one is next. */
  private casePattern(): void {
    // Sticky, from here: the pattern is read as far as it goes (no window), and the regex is built once.
    CASE_PATTERN.lastIndex = this.i;
    const m = CASE_PATTERN.exec(this.s);
    if (m && !/^\s*esac\b/u.test(this.s.slice(this.i, this.i + 64))) this.i += m[0].length;
  }

  /** One simple command, and the commands it runs (runners, -c strings, find -exec), with a work list instead of recursion. */
  private command(initial: Word[]): void {
    // Work items are ranges of one word array (no copies): a chain of runners stays linear.
    const work: Array<{ words: Word[]; from: number; to: number; bypass: boolean }> = [{ words: initial, from: 0, to: initial.length, bypass: false }];
    let steps = 0;
    while (work.length > 0 && steps < 10_000) {
      steps += 1;
      const { words, from, to, bypass: bypassAtStart } = work.pop()!;
      let bypass = bypassAtStart;
      let k = from;
      while (k < to) {
        const w = words[k]!;
        if (!w.quoted && /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/u.test(w.text)) { k += 1; continue; }
        if (!w.quotedFirst && PREFIX_KEYWORDS.has(w.text)) {
          k += 1;
          if (w.text === 'command' || w.text === 'builtin') {
            // command -v NAME and -V only look NAME up; command -p ls runs the real ls, also when a function shadows it.
            let lookup = false;
            for (let j = k; j < to && words[j]!.text.startsWith('-'); j += 1) if (/^-[a-zA-Z]*[vVqs]/u.test(words[j]!.text) || words[j]!.text === '--query' || words[j]!.text === '--search') lookup = true; // fish: command -s / --search
            if (w.text === 'command' && lookup) { k = to; break; }
            bypass = true;
            while (k < to && words[k]!.text.startsWith('-')) k += 1;
          }
          if (w.text === 'exec') while (k < to && words[k]!.text.startsWith('-')) k += words[k]!.text === '-a' ? 2 : 1;
          if (w.text === 'time') while (k < to && words[k]!.text.startsWith('-')) k += /^-[fo]$|^--(?:format|output)$/u.test(words[k]!.text) ? 2 : 1;
          if (w.text === 'repeat' && /^[0-9]+$/u.test(words[k]?.text ?? '')) k += 1;
          if (w.text === 'coproc' && (words[k + 1]?.text === '{' || (k === to - 1 && /^[A-Z_][A-Z0-9_]*$/u.test(words[k]?.text ?? '')))) k += words[k + 1]?.text === '{' ? 2 : 1; // coproc NAME { ...; } or coproc NAME (...)
          continue;
        }
        break;
      }
      if (k >= to) continue;
      const first = words[k]!;
      if (!first.quotedFirst && first.text === 'alias') {
        // fish: alias NAME 'BODY' (no =)
        if (to - k === 3 && !words[k + 1]!.text.includes('=')) {
          const name = words[k + 1]!.text;
          this.out.defined.add(name);
          if (!this.out.definitionsOnly) read(words[k + 2]!.text, { ...this.out, unshadow: name });
          continue;
        }
        for (let j = k + 1; j < to; j += 1) {
          const w = words[j]!;
          const eq = w.text.indexOf('=');
          if (eq <= 0) continue;
          const name = w.text.slice(0, eq);
          // The alias body runs the real program even when it has the alias's name (alias ls='ls --color'): read it
          // with the name briefly undefined (no copy of the set, so many aliases stay linear).
          const had = this.out.defined.has(name);
          this.out.defined.delete(name);
          const body = new Set<string>();
          read(w.text.slice(eq + 1), { ...this.out, programs: body, unshadow: name });
          if (had || this.out.definitionsOnly) this.out.defined.add(name);
          this.out.defined.add(name);
          if (!this.out.definitionsOnly) for (const p of body) this.out.programs.add(p);
        }
        continue;
      }
      if (!first.quotedFirst && first.text === 'eval') {
        let j = k + 1;
        while (j < to && words[j]!.text === 'eval') j += 1; // eval eval x is eval x
        read(words.slice(j, to).map((w) => w.text).join(' '), this.out);
        continue;
      }
      if (!first.quotedFirst && first.text === 'trap') { if (k + 1 < to) read(words[k + 1]!.text, this.out); continue; }
      if (this.out.definitionsOnly) continue;
      const shadowed = first.text !== this.out.unshadow && (this.out.defined.has(first.text) || this.out.shared?.has(first.text) === true);
      const name = !bypass && shadowed ? null : programOf(first.text, first.quotedFirst);
      if (name === null) continue;
      this.out.programs.add(name);
      const r = k + 1; // the arguments: words[r .. to)
      const runner = RUNNERS[name];
      if (runner) {
        // A code option anywhere (flock FILE -c 'cmd', env --split-string='python3 -u'): that string is the command.
        // Only the runner's own options and positional arguments are searched (flock FILE -c 'cmd'), so a chain stays linear.
        let codeAt = -1;
        if (runner.code) for (let j = r, positional = runner.positional ?? 0; j < to; j += 1) {
          const w = words[j]!.text;
          if (runner.code.test(w.split('=')[0]!)) { codeAt = j; break; }
          if (w.startsWith('-')) { if (runner.value?.test(w) && !w.includes('=')) j += 1; continue; } // -l deploy: the value is skipped
          if (positional-- <= 0) break;
        }
        if (codeAt >= 0) {
          const option = words[codeAt]!.text;
          const value = option.includes('=') ? option.slice(option.indexOf('=') + 1) : words[codeAt + 1]?.text;
          if (value !== undefined && (option.includes('=') || codeAt + 1 < to)) read(value, this.out, name !== 'env');
          continue;
        }
        if (runner.noUnwrap) continue;
        let j = r;
        let gaveValue = false;
        // sudo -l / --list only shows what may be run; parallel -S runs elsewhere. Only the runner's own options are
        // looked at (a scan of the whole command was quadratic in a chain of runners).
        let notRun = false;
        while (j < to && words[j]!.text.startsWith('-') && words[j]!.text !== '-') {
          const option = words[j]!.text.split('=')[0]!;
          const attached = words[j]!.text.includes('=');
          if (name === 'sudo' && /^-[A-Za-z]*l[A-Za-z]*$|^--list$/u.test(option)) notRun = true;
          if (name === 'parallel' && /^-S$|^--(?:sshlogin|slf|sshloginfile)$/u.test(option)) notRun = true;
          j += 1;
          if (option === '--') break;
          // In a cluster, the first letter that takes a value takes the rest of the word (-ugit) or, when it is last, the next word (-nu deploy).
          let takes = runner.value?.test(option) ?? false;
          if (/^-[A-Za-z]{2,}$/u.test(option)) {
            const letters = option.slice(1);
            const at = [...letters].findIndex((l) => runner.value?.test(`-${l}`));
            takes = at === letters.length - 1;
          }
          if (takes && !attached) { j += 1; if (POSITIONAL_UNLESS.get(name)?.test(option)) gaveValue = true; }
        }
        if (runner.positional && !gaveValue) j += runner.positional;
        // parallel -S / --sshlogin / --slf run the command on other machines (commands-elsewhere-not-listed).
        if (notRun) continue;
        if (runner.codeArg && j < to) { read(words.slice(j, to).map((w) => w.text).join(' ').split(' ::: ')[0]!, this.out, true); continue; }
        if (j < to) work.push({ words, from: j, to, bypass: false });
        continue;
      }
      if (SHELLS.has(name)) {
        // Options come before the script: bash -c 'cmd', but not bash script.sh -c production.
        for (let j = r; j < to && words[j]!.text.startsWith('-') && words[j]!.text !== '--'; j += 1) {
          if (/^-[a-z]*c[a-z]*$/u.test(words[j]!.text)) { if (j + 1 < to) read(words[j + 1]!.text, this.out, true); break; }
        }
        continue;
      }
      if (name === 'find') {
        // Each -exec ... ; or + is a command. The next terminator of every word is found in one backward pass, so a
        // chain of find -exec find -exec … without terminators stays linear.
        // The table is built once per word list, not per nested find (find . -exec find . -exec … would rebuild it each time).
        let table = this.terminators.get(words);
        if (!table) {
          table = new Int32Array(words.length);
          for (let j = words.length - 1, end = words.length; j >= 0; j -= 1) { if (words[j]!.text === ';' || words[j]!.text === '+') end = j; table[j] = end; }
          this.terminators.set(words, table);
        }
        const next = { at: (j: number) => Math.min(table![j]!, to) };
        let j = r;
        while (j < to) {
          if (!/^-(?:exec|execdir|ok|okdir)$/u.test(words[j]!.text)) { j += 1; continue; }
          const end = j + 1 < to ? next.at(j + 1) : to;
          work.push({ words, from: j + 1, to: end, bypass: false });
          if (end >= to) break; // the rest belongs to that command (one item, read once)
          j = end + 1;
        }
        continue;
      }
    }
  }
}

/** Input past MAX_CHARS is cut at a line end, never inside a word. */
function cut(code: string): string {
  if (code.length <= MAX_CHARS) return code;
  const end = code.lastIndexOf('\n', MAX_CHARS);
  return code.slice(0, end < 0 ? 0 : end);
}

function read(code: string, out: Out, newShell = false): void {
  if (out.depth >= MAX_DEPTH) return;
  // Code run by a new shell (sh -c, a heredoc fed to bash, flock -c) has its own functions and aliases.
  const scope = newShell ? { ...out, defined: new Set<string>() } : out;
  scope.depth = out.depth + 1;
  try {
    new ShellReader(cut(code), scope).run();
  } finally {
    scope.depth -= 1;
    if (newShell) out.depth = scope.depth;
  }
}

/** Programs that shell code runs. `session` keeps only prompted lines ($, %, #, >, PS>, user@host:~$) and their continuations. */
function shellText(code: string, session: boolean): string {
  return session ? promptedLines(code) : code.replace(/^[ \t]*(?:\$|[\w.-]+@[\w.-]+:[^\s$#]*[$#])[ \t]+/gmu, '');
}

/** Functions and aliases that shell code defines in real code (not in strings or heredocs), to share across a Skill's files. */
export function shellDefinitions(code: string, into: Set<string>, session = false): void {
  read(shellText(code, session), { programs: new Set(), defined: into, depth: 0, definitionsOnly: true });
}

/** Programs that shell code runs. Definitions known from elsewhere in the Skill can be given (`defined`). */
export function shellPrograms(code: string, into: Set<string>, session = false, shared?: ReadonlySet<string>): void {
  const text = shellText(code, session);
  // Two passes: functions and aliases defined anywhere in real code are known before calls.
  const defined = new Set<string>();
  // With the Skill's definitions given (they were collected from this code too), the definitions pass is not repeated.
  if (!shared) read(text, { programs: new Set(), defined, depth: 0, definitionsOnly: true });
  read(text, { programs: into, defined, depth: 0, definitionsOnly: false, shared });
}

// Prompts: $, PS ...>, C:\...>, user@host:~$. Not #, > or %: output lines start with those too.
// A PowerShell or drive prompt ends with > right after a path, never an arrow (PS1 --> PS2, C:\a -> D:\b).
const PROMPT = /^[ \t]*(?:\$|PS(?: [^>\n]{1,200}[^->=\s])?>|[A-Za-z]:\\(?:[^>\n]{0,200}[^->=\s])?>|[\w.-]+@[\w.-]+:[^\s$#]*[$#])[ \t]+/u;

/** Whether code looks like a transcript: some line starts with a prompt. */
export function hasPrompts(code: string): boolean {
  return code.split('\n').some((line) => PROMPT.test(line) && /\S/u.test(line.replace(PROMPT, '')));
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

/** PowerShell aliases and keywords: never a program to declare. */
const POWERSHELL_WORDS = new Set([
  'iex', 'iwr', 'irm', 'gci', 'gc', 'gi', 'gm', 'gp', 'gps', 'gsv', 'sc', 'sl', 'gl', 'cls', 'clc', 'cpi', 'mi', 'ri', 'rni', 'ni', 'sp', 'select', 'where', 'foreach', 'sort',
  'measure', 'tee', 'echo', 'write', 'cd', 'ls', 'dir', 'cat', 'type', 'copy', 'cp', 'move', 'mv', 'del', 'rm', 'rmdir', 'md', 'mkdir', 'pwd', 'popd', 'pushd', 'clear',
  'if', 'else', 'elseif', 'function', 'filter', 'param', 'return', 'try', 'catch', 'finally', 'while', 'do', 'until', 'switch', 'begin', 'process', 'end', 'throw', 'trap',
  'break', 'continue', 'exit', 'in', 'for', 'class', 'enum', 'using', 'data', 'dynamicparam', 'workflow', 'parallel', 'sequence', 'inlinescript', '%', '?', 'default',
  'sls', 'ft', 'fl', 'fw', 'fc', 'gal', 'gcm', 'gdr', 'ghy', 'gjb', 'gmo', 'gu', 'gv', 'h', 'history', 'icm', 'ipmo', 'kill', 'man', 'nal', 'ndr', 'nmo', 'nv', 'ogv', 'oh',
  'r', 'rd', 'rjb', 'rmo', 'rv', 'rvpa', 'sajb', 'sal', 'saps', 'sasv', 'sbp', 'set', 'si', 'sleep', 'spjb', 'spps', 'spsv', 'sv', 'wjb', 'diff', 'compare', 'group', 'epal',
  'epcsv', 'ipal', 'ipcsv', 'start', 'saps', 'curl', 'wget', 'static', 'hidden', 'help', 'prompt', 'tabexpansion2', 'oss', 'more', 'pause', 'mkdir', 'cd..', 'cd\\',
  'ac', 'asnp', 'chdir', 'clhy', 'cli', 'clp', 'clv', 'cnsn', 'cvpa', 'dbp', 'dnsn', 'ebp', 'epsn', 'erase', 'etsn', 'exsn', 'fhx', 'gbp', 'gcb', 'gcs', 'gcim', 'gin',
  'gpv', 'gsn', 'gsnp', 'gtz', 'gwmi', 'ihy', 'ii', 'ipsn', 'ise', 'iwmi', 'lp', 'mount', 'mp', 'npssc', 'nsn', 'ps', 'rbp', 'rcjb', 'rcsn', 'rdr', 'ren', 'rmdir', 'rnp',
  'rp', 'rsn', 'rsnp', 'rujb', 'rwmi', 'scb', 'shcm', 'stz', 'sujb', 'swmi', 'trcm', 'cat', 'ls',
]);
// curl and wget are aliases of Invoke-WebRequest in Windows PowerShell 5; in pwsh they are the programs. Not listed either way.
/** Approved PowerShell verbs: Verb-Noun is a cmdlet; other hyphenated names (yt-dlp, docker-compose, git-lfs) are programs. */
const POWERSHELL_VERBS = new Set(['add', 'approve', 'assert', 'backup', 'block', 'build', 'checkpoint', 'clear', 'close', 'compare', 'complete', 'compress', 'confirm', 'connect',
  'convert', 'convertfrom', 'convertto', 'copy', 'debug', 'deny', 'deploy', 'disable', 'disconnect', 'dismount', 'edit', 'enable', 'enter', 'exit', 'expand', 'export', 'find',
  'foreach', 'format', 'get', 'grant', 'group', 'hide', 'import', 'initialize', 'install', 'invoke', 'join', 'limit', 'lock', 'measure', 'merge', 'mount', 'move', 'new', 'open',
  'optimize', 'out', 'ping', 'pop', 'protect', 'publish', 'push', 'read', 'receive', 'redo', 'register', 'remove', 'rename', 'repair', 'request', 'reset', 'resize', 'resolve',
  'restart', 'restore', 'resume', 'revoke', 'save', 'search', 'select', 'send', 'set', 'show', 'skip', 'sort', 'split', 'start', 'step', 'stop', 'submit', 'suspend', 'switch',
  'sync', 'tee', 'test', 'trace', 'unblock', 'undo', 'uninstall', 'unlock', 'unprotect', 'unpublish', 'unregister', 'update', 'use', 'wait', 'watch', 'where', 'write']);
const isCmdlet = (word: string) => /^[A-Za-z]+-[A-Za-z0-9][\w]*$/u.test(word) && POWERSHELL_VERBS.has(word.slice(0, word.indexOf('-')).toLowerCase());
/** Start-Process switches (no value); every other -Parameter takes one. */
const START_PROCESS_SWITCHES = /^-(?:wait|nonewwindow|passthru|usenewenvironment|loaduserprofile|whatif|confirm)$/iu;

/**
 * PowerShell with <# ... #> comments and @" ... "@ / @' ... '@ here-strings removed, in one pass: an opener without
 * its closer ends the scan, since no later one can close either.
 */
function stripPowershellBlocks(code: string): string {
  let out = '';
  let at = 0;
  const opener = /@["']\r?\n/gu;
  let hereAt = -2;
  for (;;) {
    if (hereAt !== -1 && hereAt < at) {
      opener.lastIndex = at;
      hereAt = opener.exec(code)?.index ?? -1; // found once per position past the last one: one pass in total
    }
    const comment = code.indexOf('<#', at);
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

/** PowerShell statements as token lists, with strings kept as tokens and $( ) / @( ) subexpressions read as statements. */
function powershellStatements(text: string, onStatement: (tokens: string[], end: string) => void, depth: number): void {
  let tokens: string[] = [];
  let word = '';
  const flushWord = () => { if (word !== '') tokens.push(word); word = ''; };
  // `end` is what ended the statement: a word ended by ( or { (a method, a label, a block) or followed by = is no command.
  const flush = (end = '') => { flushWord(); if (tokens.length > 0) onStatement(tokens, end); tokens = []; };
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i]!;
    if (c === '`') { word += text[i + 1] ?? ''; i += 1; continue; } // an escaped character, outside strings too
    if (c === '$' && text[i + 1] === '{') { const end = text.indexOf('}', i); word += '$V'; i = end < 0 ? text.length : end; continue; } // ${env:ProgramFiles(x86)}
    if (c === '[' && word === '') { const end = matchBracket(text, i); word += text.slice(i, end + 1); i = end; continue; } // [Parameter(Mandatory)], [int]
    if (c === '@' && text[i + 1] === '{') { flush(); i = matchBrace(text, i + 1); continue; } // a hashtable: keys and values, no commands
    if (c === '#' && word === '') { const end = text.indexOf('\n', i); i = end < 0 ? text.length : end - 1; continue; }
    if (c === '\'' || c === '"') {
      // A string: one token. In "…", $( ) subexpressions are read as statements.
      let j = i + 1;
      let body = '';
      while (j < text.length) {
        const d = text[j]!;
        if (d === c && text[j + 1] === c) { body += d; j += 2; continue; }
        if (d === c) break;
        if (c === '"' && d === '`') { body += text[j + 1] ?? ''; j += 2; continue; }
        if (c === '"' && d === '$' && text[j + 1] === '(') { const end = matchParen(text, j + 1); if (depth < MAX_DEPTH) powershellStatements(text.slice(j + 2, end), onStatement, depth + 1); j = end + 1; continue; }
        body += d; j += 1;
      }
      word += `${c}${body}${c}`;
      i = j;
      continue;
    }
    if ((c === '$' || c === '@') && text[i + 1] === '(') {
      const end = matchParen(text, i + 1);
      if (depth < MAX_DEPTH) powershellStatements(text.slice(i + 2, end), onStatement, depth + 1);
      word += '$S';
      i = end;
      continue;
    }
    if (c === '\n') {
      flushWord();
      // A line ending in a comma continues the statement (a list); a word alone before a line starting with { is a
      // label or a block's head (switch labels in Allman style), not a command. One look ahead per statement.
      if (tokens[tokens.length - 1]?.endsWith(',')) continue;
      if (tokens.length > 0) { let j = i + 1; while (j < text.length && /\s/u.test(text[j]!)) j += 1; if (text[j] === '{') { flush('{'); continue; } }
      flush('\n');
      continue;
    }
    if (c === ';' || c === '{' || c === '}' || c === '(' || c === ')') { flush(c); continue; }
    if (c === '|') { flush(); if (text[i + 1] === '|') i += 1; continue; }
    if (c === '&' && text[i + 1] === '&') { flush(); i += 1; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { flushWord(); continue; }
    word += c;
  }
  flush();
}

/** The index of the ] closing the [ at `open` (nested brackets and quotes respected); the end of the text when unclosed. */
function matchBracket(text: string, open: number): number {
  let level = 0;
  for (let i = open; i < text.length && i < open + 4096; i += 1) {
    const c = text[i]!;
    if (c === '\'' || c === '"') { const end = text.indexOf(c, i + 1); if (end < 0) return text.length; i = end; continue; }
    if (c === '[') level += 1;
    else if (c === ']') { level -= 1; if (level === 0) return i; }
    else if (c === '\n') return i - 1;
  }
  return Math.min(text.length, open + 4096);
}

/** The index of the } closing the { at `open`, with quotes respected; the end of the text when unclosed. */
function matchBrace(text: string, open: number): number {
  let level = 0;
  for (let i = open; i < text.length; i += 1) {
    const c = text[i]!;
    if (c === '\'' || c === '"') { const end = text.indexOf(c, i + 1); if (end < 0) return text.length; i = end; continue; }
    if (c === '{') level += 1;
    else if (c === '}') { level -= 1; if (level === 0) return i; }
  }
  return text.length;
}

/** The index of the ) closing the ( at `open`, with quotes respected; the end of the text when unclosed. */
function matchParen(text: string, open: number): number {
  let level = 0;
  for (let i = open; i < text.length; i += 1) {
    const c = text[i]!;
    if (c === '\'' || c === '"') { const end = text.indexOf(c, i + 1); if (end < 0) return text.length; i = end; continue; }
    if (c === '(') level += 1;
    else if (c === ')') { level -= 1; if (level === 0) return i; }
  }
  return text.length;
}

const unquote = (token: string) => token.replace(/^(['"])([\s\S]*)\1$/u, '$2');

/** Programs PowerShell code runs: `& 'C:\...\git.exe'`, `git push`, `Start-Process node`, `Invoke-Expression "gh ..."`, `cmd /c npm test`. */
/** PowerShell without script blocks that run elsewhere: Invoke-Command / icm with -ComputerName, -Session, -HostName, -VMName or -ContainerId. */
function withoutRemoteBlocks(text: string): string {
  // One pass: at each Invoke-Command or icm, the rest of its line up to the first { is checked for a remote parameter.
  let out = '';
  let at = 0;
  let nextBrace = -2;
  const call = /\b(?:Invoke-Command|icm)\b/giu;
  for (let m = call.exec(text); m !== null; m = call.exec(text)) {
    const lineEnd = text.indexOf('\n', m.index);
    // The next { is remembered (positions only grow): a search per icm to the end of the text was quadratic.
    if (nextBrace === -2 || (nextBrace !== -1 && nextBrace < m.index)) nextBrace = text.indexOf('{', m.index);
    const brace = nextBrace;
    if (brace < 0 || (lineEnd >= 0 && brace > lineEnd)) continue;
    // Every Invoke-Command block is skipped: where it runs depends on parameters in many forms (before or after the
    // block, abbreviated, positional), and the commands in it may run on another machine.
    const close = matchBrace(text, brace);
    out += `${text.slice(at, m.index)}\n`;
    at = close + 1;
    call.lastIndex = at;
  }
  return out + text.slice(at);
}

/** PowerShell without class and enum bodies: their members are not commands. One pass. */
function withoutTypeBodies(text: string): string {
  let out = '';
  let at = 0;
  const head = /\b(?:class|enum)[ \t]+[\w.]+[ \t]*(?::[^{\n]{0,200})?\{/giu;
  for (let m = head.exec(text); m !== null; m = head.exec(text)) {
    const open = m.index + m[0].length - 1;
    const close = matchBrace(text, open);
    out += `${text.slice(at, m.index)}\n`;
    at = close + 1;
    head.lastIndex = at;
  }
  return out + text.slice(at);
}

export function powershellPrograms(code: string, into: Set<string>, depth = 0, session = false): void {
  if (depth > MAX_DEPTH) return;
  if (session) {
    // A transcript: lines after a PS prompt, and their >> continuation lines, are commands; the rest is output.
    const kept: string[] = [];
    let inCommand = false;
    for (const line of code.split(/\r?\n/u)) {
      const prompt = /^[ \t]*PS(?: [^>\n]{1,200}[^->=\s])?>[ \t]?/u.exec(line);
      if (prompt) { kept.push(line.slice(prompt[0].length)); inCommand = true; }
      else if (inCommand && /^[ \t]*>>[ \t]?/u.test(line)) kept.push(line.replace(/^[ \t]*>>[ \t]?/u, ''));
      else inCommand = false;
    }
    code = kept.join('\n');
  }
  // Script blocks run on another machine (Invoke-Command -ComputerName/-Session …) are removed (commands-elsewhere-not-listed).
  const text = withoutRemoteBlocks(stripPowershellBlocks(cut(code)).replace(/`\r?\n/gu, ' '));
  const defined = new Set<string>();
  for (const m of text.matchAll(/\b(?:function|filter)[ \t]+([\w-]+)/giu)) defined.add(m[1]!.toLowerCase());
  // Set-Alias / New-Alias names run what they alias, not a program of that name.
  for (const m of text.matchAll(/\b(?:set|new)-alias[ \t]+(?:-name[ \t]+)?['"]?([\w-]+)/giu)) defined.add(m[1]!.toLowerCase());
  powershellStatements(withoutTypeBodies(text), (tokens, end) => {
    // A word ended by ( or { is a method, a label or a block keyword (Name() { }, linux { }, class X {); one followed by = is a key or assignment.
    if (tokens.length === 1 && (end === '(' || end === '{')) return;
    if (tokens[1] === '=' || /^[-+*/%]?=/u.test(tokens[1] ?? '') || /=$/u.test(tokens[0] ?? '')) { if (!tokens[0]?.startsWith('$')) return; }
    let k = 0;
    while (/^\[[^\]]*\]$/u.test(tokens[k] ?? '')) k += 1; // [string] $h = ...
    if (/^(?:\[[^\]]*\])+\$/u.test(tokens[k] ?? '')) tokens[k] = tokens[k]!.replace(/^(?:\[[^\]]*\])+/u, ''); // [string]$h = ...
    if (tokens[k]?.startsWith('$') && /^[-+*/%]?=$/u.test(tokens[k + 1] ?? '')) k += 2; // $x = git rev-parse HEAD
    for (;;) {
      const t = tokens[k]?.toLowerCase();
      if (t === 'else' || t === 'try' || t === 'finally' || t === 'do' || t === 'begin' || t === 'process' || t === 'end') { k += 1; continue; }
      if (t === 'catch') { k += 1; while (/^\[[^\]]*\]$/u.test(tokens[k] ?? '')) k += 1; continue; }
      break;
    }
    let raw = tokens[k];
    if (raw === undefined) return;
    let called = false;
    if (raw === '&' || raw === '.') { called = raw === '&'; k += 1; raw = tokens[k]; if (raw === undefined) return; if (!called) return; }
    // A string, number or variable alone is a value (switch labels, output), not a command, unless called with &.
    if (!called && (/^['"$@[0-9-]/u.test(raw) || /^-?[0-9]/u.test(raw))) return;
    const word = unquote(raw);
    const lower = word.toLowerCase();
    if (/^(?:function|filter|param|return|throw|exit|break|continue|class|enum|using|if|elseif|while|until|switch|foreach|for|default)$/u.test(lower)) return;
    if (isCmdlet(word)) {
      if (/^start-process$/u.test(lower)) {
        const rest = tokens.slice(k + 1);
        let target: string | undefined;
        for (let j = 0; j < rest.length; j += 1) {
          const p = rest[j]!;
          if (/^-(?:filepath|path|fi|fp)$/iu.test(p)) { target = rest[j + 1]; break; }
          if (p.startsWith('-')) { if (!START_PROCESS_SWITCHES.test(p)) j += 1; continue; }
          target ??= p;
        }
        // A document (report.html, readme.md) opens in its program; only a program name or .exe is listed.
        const file = target ? unquote(target) : '';
        const name = file !== '' && !/\.(?!exe$)[A-Za-z0-9]{1,5}$/iu.test(file) ? programOf(file, true) : null;
        if (name) into.add(name);
      } else if (/^invoke-expression$/u.test(lower) && tokens[k + 1]) powershellPrograms(tokens.slice(k + 1).map(unquote).join(' '), into, depth + 1);
      return;
    }
    if (lower === 'iex' && tokens[k + 1]) { powershellPrograms(tokens.slice(k + 1).map(unquote).join(' '), into, depth + 1); return; }
    if (!called && (POWERSHELL_WORDS.has(lower) || defined.has(lower))) return;
    if (/^\.{1,2}[\\/]/u.test(word) || /\.ps1$/iu.test(word)) return; // the Skill's own script
    const name = programOf(word, true);
    if (!name) return;
    into.add(name);
    const rest = tokens.slice(k + 1);
    if (name.toLowerCase() === 'cmd') { const c = rest.findIndex((x) => /^\/[ck]$/iu.test(x)); if (c >= 0) cmdPrograms(rest.slice(c + 1).map(unquote).join(' '), into, depth + 1); }
    if (/^(?:powershell|pwsh)$/iu.test(name)) { const c = rest.findIndex((x) => /^-(?:c|command|encodedcommand)$/iu.test(x)); if (c >= 0 && !/^-enc/iu.test(rest[c]!)) powershellPrograms(rest.slice(c + 1).map(unquote).join(' '), into, depth + 1); }
  }, depth);
}

/** cmd builtins: never a program to declare. */
const CMD_BUILTINS = new Set(['set', 'echo', 'echo.', 'cd', 'chdir', 'call', 'start', 'move', 'mklink', 'chcp', 'copy', 'del', 'erase', 'dir', 'if', 'for', 'goto', 'setlocal',
  'endlocal', 'pause', 'exit', 'title', 'ver', 'vol', 'type', 'ren', 'rename', 'md', 'mkdir', 'rd', 'rmdir', 'cls', 'pushd', 'popd', 'shift', 'rem', 'prompt', 'path',
  'assoc', 'ftype', 'color', 'date', 'time', 'verify', 'break', 'else', 'not', 'exist', 'defined', 'do', 'in']);
const CMD_COMPARE = new Set(['equ', 'neq', 'lss', 'leq', 'gtr', 'geq']);

/** cmd statements as token lists: quotes kept, ^ escapes applied, redirections dropped, ( ) blocks opened. */
function cmdStatements(text: string, onStatement: (tokens: string[]) => void): void {
  let tokens: string[] = [];
  let word = '';
  const flushWord = () => {
    if (word !== '') { tokens.push(word); if (/^in$/iu.test(word)) hasIn = true; if (tokens.length === 1 && /^@?for$/iu.test(word)) forOpen = true; else if (/^do$/iu.test(word)) forOpen = false; }
    word = '';
  };
  const flush = () => { flushWord(); if (tokens.length > 0) onStatement(tokens); tokens = []; forOpen = false; hasIn = false; };
  let hasIn = false; // an 'in' among the tokens (tracked: a scan of the tokens at every ) was quadratic)
  let echoing = false; // after echo, the rest of the statement is text, parentheses included
  let forOpen = false; // a for statement before its do: ( ) hold its set
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i]!;
    if (c === '^') { word += text[i + 1] ?? ''; i += 1; continue; }
    if (c === '"') { const end = text.indexOf('"', i + 1); const stop = end < 0 || text.slice(i, end).includes('\n') ? text.indexOf('\n', i) : end; const j = stop < 0 ? text.length : stop; word += text.slice(i, j + 1); i = j; continue; }
    if (c === '\n') { flush(); echoing = false; continue; }
    if (c === '&' || c === '|') { flush(); echoing = false; if (text[i + 1] === c) i += 1; continue; }
    // In a for statement, ( ) hold its set until do: for /f %%a in ('git rev-parse HEAD') do ...
    if (forOpen && (c === '(' || c === ')')) {
      if (c === '(') { const end = text.indexOf(')', i); const j = end < 0 ? text.length : end; flushWord(); tokens.push(text.slice(i, j + 1)); i = j; }
      continue;
    }
    if (!echoing && (c === '(' || c === ')')) {
      // A ( at the start of a command opens a block; elsewhere it belongs to the word (or is a for set).
      // A ( opens a block only where a command starts: at the start, after do or else, or in an if statement.
      if (c === '(' && word === '' && (tokens.length === 0 || /^(?:do|else)$/iu.test(tokens.at(-1)!) || /^@?if$/iu.test(tokens[0]!))) {
        flush(); continue;
      }
      if (c === ')' && !hasIn) { flush(); continue; }
      word += c; continue;
    }
    if (!echoing && /[0-9<>]/u.test(c) && word === '' && /^[0-9]?(?:>>?|<)&?[0-9]?/u.test(text.slice(i, i + 5))) {
      // A redirection and its target.
      const op = /^[0-9]?(?:>>?|<)(&[0-9])?/u.exec(text.slice(i, i + 5))![0];
      i += op.length;
      if (!op.includes('&')) { while (text[i] === ' ' || text[i] === '\t') i += 1; while (i < text.length && !/[\s&|()]/u.test(text[i]!)) i += 1; }
      i -= 1;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r') {
      flushWord();
      // After echo (also after an if condition), rem, :: or set /p, the rest of the statement is text.
      const last = tokens.at(-1)?.toLowerCase() ?? '';
      if (/^@?(?:echo|rem)$/u.test(last) || /^@?echo[.(:;\\/+,=[\]]/u.test(last) || last.startsWith('::') || (last === '/p' && /^@?set$/iu.test(tokens.at(-2) ?? ''))) echoing = true;
      continue;
    }
    word += c;
  }
  flush();
}

/** Programs cmd code runs: `git push`, `C:\tools\x.exe`, `start /b node`, `cmd /c npm test`, `if exist x npm ci`, `for /f %%a in ('git ...') do echo %%a`. */
export function cmdPrograms(code: string, into: Set<string>, depth = 0, session = false): void {
  if (depth > MAX_DEPTH) return;
  let text = cut(code);
  // A transcript (C:\> prompts): only the prompted lines are commands.
  const drivePrompt = /^[ \t]*[A-Za-z]:\\(?:[^>\n]{0,200}[^->=\s])?>[ \t]?/u;
  if (session || text.split('\n').some((line) => drivePrompt.test(line))) {
    text = text.split(/\r?\n/u).flatMap((line) => { const m = drivePrompt.exec(line); return m ? [line.slice(m[0].length)] : []; }).join('\n');
  }
  text = text.replace(/\^\r?\n/gu, '');
  const command = (tokens: string[]): void => {
    let k = 0;
    let startedBy = '';
    for (;;) {
      const t = tokens[k]?.replace(/^@/u, '').toLowerCase();
      if (t === undefined) return;
      if (t === 'rem' || t.startsWith('::') || t.startsWith(':')) return;
      if (t === 'if') {
        k += 1;
        if (tokens[k]?.toLowerCase() === '/i') k += 1;
        if (tokens[k]?.toLowerCase() === 'not') k += 1;
        const cond = tokens[k]?.toLowerCase();
        if (cond === 'exist' || cond === 'defined' || cond === 'errorlevel' || cond === 'cmdextversion') k += 2;
        else if (tokens[k]?.includes('==')) k += 1;
        else if (CMD_COMPARE.has(tokens[k + 1]?.toLowerCase() ?? '')) k += 3;
        else k += 1;
        continue;
      }
      if (t === 'else') { k += 1; continue; }
      if (t === 'for') {
        // Scanned from here on (findIndex from 0 made a chain of for statements quadratic).
        let inAt = -1;
        for (let j = k + 1; j < tokens.length; j += 1) if (tokens[j]!.toLowerCase() === 'in') { inAt = j; break; }
        let doAt = -1;
        if (inAt >= 0) for (let j = inAt + 1; j < tokens.length; j += 1) if (tokens[j]!.toLowerCase() === 'do') { doAt = j; break; }
        if (inAt < 0) return;
        // for /f ... in ('command') or (`command`) with usebackq: the set is a command.
        const set = tokens.slice(inAt + 1, doAt < 0 ? undefined : doAt).join(' ').replace(/^\(|\)$/gu, '').trim();
        if (/^\/f$/iu.test(tokens[k + 1] ?? '') && /^(['`]).*\1$/u.test(set)) cmdPrograms(set.slice(1, -1), into, depth + 1);
        if (doAt < 0) return;
        k = doAt + 1;
        continue;
      }
      if (t === 'start') { startedBy = 'start'; k += 1; while (tokens[k] && (tokens[k]!.startsWith('/') || tokens[k]!.startsWith('"'))) k += 1; continue; }
      if (t === 'call') { k += 1; continue; }
      if (t === 'cmd' || t === 'cmd.exe') { into.add('cmd'); const c = tokens.findIndex((x) => /^\/[ck]$/iu.test(x)); if (c >= 0) cmdPrograms(tokens.slice(c + 1).join(' ').replace(/^"|"$/gu, ''), into, depth + 1); return; }
      break;
    }
    const raw = tokens[k];
    if (raw === undefined || /^[%!:/]/u.test(raw)) return;
    const word = raw.replace(/^@/u, '').replace(/^"|"$/gu, '');
    const lower = word.toLowerCase();
    if (CMD_BUILTINS.has(lower) || /^echo[.(:;\\/+,=[\]]/u.test(lower) || (startedBy === 'start' && /\.(?!exe$)[A-Za-z0-9]{1,5}$/iu.test(word)) || /\.(?:bat|cmd)$/iu.test(word) || /^\.{1,2}\\/u.test(word) || word.includes('%')) return;
    const name = programOf(word, true);
    if (name) into.add(name);
  };
  cmdStatements(text, command);
}
