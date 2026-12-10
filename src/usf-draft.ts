// The USF declaration Skill Check drafts for a Skill that has none, and the updated one it shows when a declared Skill
// fails. The Action only shows them; the publisher reviews one and pastes it (or runs `mago-ski check
// --write-declaration` locally), which is what makes it their declaration.
//
// Rules, from the stress cases in tests/fixtures/draft-stress (failure-modes.json says why each exists):
// - network.allow lists every site the observed profile lists, so the pasted draft passes the check. A site that
//   cannot be written as an allow entry, or an address whose site the profile did not name exactly (a template such
//   as https://api.<env>.example.com, glued text, an escaped ://), adds "*"; every wildcard gets a comment saying why.
// - deny: "*" is never drafted. Programs (gh, npm, ssh), code that builds addresses and instructions in plain words
//   reach sites no file names; a host enforcing a too-short list would break the Skill for its users.
// - requires.binaries lists the well-known programs (src/known-programs.ts, without tools every system has) that
//   shell, PowerShell and cmd code runs (src/usf-draft-shell.ts), and the interpreters of #! scripts.
// - shell: true for scripts, shell code, any code block or file that is not plain data, workflow `run:` steps,
//   package.json scripts, MCP `command`s, or files the check cannot search. shell: false is
//   never drafted: a command written in plain words or inline code is still a command.
// - When pasting cannot give a declaration that passes (unsearched files, a frontmatter the USF reader refuses or
//   that is not a plain block of keys, an existing `requires` in another shape, the size limits), `blockers` says why.
import path from 'node:path';
import { domainToASCII } from 'node:url';
import { Document, isAlias, isMap, isScalar, isSeq, parseDocument, YAMLMap, type Pair } from 'yaml';
import { KNOWN_PROGRAMS } from './known-programs.ts';
import { backslashHost, MARKDOWN_EXTENSIONS, MAX_SEARCHED_BYTES, type ObservedProfile, SCRIPT_EXTENSIONS } from './profile.ts';
import { cmdPrograms, hasPrompts, powershellPrograms, shellDefinitions, shellPrograms } from './usf-draft-shell.ts';
import { frontmatter, frontmatterSpan, hostAllowed, normalizeHostEntry, readUsf, UsfError, yamlParseable, type UsfManifest, type UsfReading } from './usf.ts';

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
  /** The profile's address scan stopped at a limit: the files may name more sites, so the draft allows "*". */
  limited?: boolean;
}

type Dialect = 'sh' | 'powershell' | 'cmd';
/** Code blocks read for programs per file; more only set shell (see the bounded-work decision). */
const MAX_BLOCKS = 2000;
/** Sites listed in the draft at most; past this, "*" with a comment. */
const MAX_ALLOW = 256;
/** Characters of code read for programs per Skill; past this, files only decide whether the Skill has code. */
const MAX_CODE_CHARS = 8 * 1024 * 1024;
const SHELL_EXTENSIONS = new Map<string, Dialect>([['.sh', 'sh'], ['.bash', 'sh'], ['.zsh', 'sh'], ['.ksh', 'sh'], ['.fish', 'sh'], ['.command', 'sh'], ['.ps1', 'powershell'], ['.psm1', 'powershell'], ['.bat', 'cmd'], ['.cmd', 'cmd']]);
const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'mksh']);
/** Shell files without an extension (direnv, shell profiles). */
const SHELL_FILES = new Set(['.envrc', 'envrc', '.bashrc', '.zshrc', '.profile', '.bash_profile', '.zprofile', '.zshenv']);
/** Build and task files whose recipes run on this machine; a Dockerfile's RUN lines run in the image. */
const SCRIPT_FILES = new Set(['makefile', 'gnumakefile', 'justfile', '.justfile', 'dockerfile', 'containerfile', 'rakefile', 'taskfile']);
/** Code an agent could run that the profile's script list (a fixed spec) does not name. */
const CODE_EXTENSIONS = new Set(['.ipynb', '.tsx', '.jsx', '.dart', '.zig', '.nim', '.hs', '.lhs', '.clj', '.cljs', '.cljc', '.nix', '.gradle', '.command', '.vue', '.svelte',
  '.elm', '.erl', '.hrl', '.ml', '.mli', '.fs', '.fsx', '.cr', '.d', '.pas', '.f90', '.m', '.mm', '.coffee', '.raku', '.p6', '.tf', '.hcl', '.bicep', '.sql']);
/** Fence languages by dialect (the info string's first word, lower case). */
const FENCE_DIALECTS = new Map<string, Dialect>([
  ...['sh', 'bash', 'shell', 'zsh', 'fish', 'ksh', 'dash', 'ash', 'console', 'shellsession', 'shellscript', 'terminal', 'bashrc', 'zshrc', 'profile',
    'sh-session', 'shell-session', 'bash-session', 'zsh-session', 'console-session'].map((l) => [l, 'sh'] as [string, Dialect]),
  ...['powershell', 'ps1', 'pwsh', 'posh', 'ps1con', 'pscon', 'psm1'].map((l) => [l, 'powershell'] as [string, Dialect]),
  ...['cmd', 'bat', 'batch', 'dosbatch', 'winbatch', 'dos'].map((l) => [l, 'cmd'] as [string, Dialect]),
]);
/** Fences that hold data or prose, not code an agent would run (their content is still checked for run steps and prompts). */
const DATA_FENCES = new Set(['', 'text', 'txt', 'plain', 'plaintext', 'md', 'markdown', 'json', 'jsonc', 'json5', 'yaml', 'yml', 'toml', 'ini', 'csv', 'tsv', 'xml', 'html',
  'css', 'svg', 'diff', 'patch', 'log', 'output', 'mermaid', 'graphql', 'env', 'properties', 'http']);

/** The fence's language: the info string's first word, lower case, without {. } decoration. */
function fenceLanguage(info: string): string {
  // A fence marked as output ({.bash .cell-output}, bash {.output}, bash output) holds output: data, not code.
  if (/(?:^|[\s{.])(?:output|cell-output|result|results|stdout|stderr)\b/iu.test(info)) return 'output';
  return /^\{?\.?([^\s{}=,]*)/u.exec(info.trim().toLowerCase())![1]!.replace(/^language-/u, '');
}

/** The dialect of a fence language, also for forms such as `bash title="x"` or `sh+session`. */
function dialectOf(language: string): Dialect | null {
  // Exact names, or a template suffix such as bash+jinja; bash-output, sh+output or ps-aux is not code.
  const plus = /^([a-z0-9]+)\+([a-z0-9]+)$/u.exec(language);
  if (plus && !/^(?:output|out|result|results|log|logs|aux|text|txt|stdout|stderr)$/u.test(plus[2]!)) return FENCE_DIALECTS.get(plus[1]!) ?? null;
  return FENCE_DIALECTS.get(language) ?? null;
}
const isSession = (language: string, body: string) => /session|console|transcript|con$|^term/u.test(language) || hasPrompts(body);

/** Fenced code blocks of a Markdown file: language and body. Linear in the text. */
function fences(text: string): Array<{ language: string; body: string }> {
  // Decision clean-fences-only: a fence is read only when its opener has no container prefix (no >, no list marker
  // on that line) and at most three spaces of indent; it closes only at a bare closing line; a body line indented less
  // than the opener makes it ambiguous, and it is not read. HTML at a line start hides fences (html-context-is-text).
  // Each rule can only leave code unread (precision-over-recall).
  const blocks: Array<{ language: string; body: string }> = [];
  let open: { char: string; length: number; language: string; indent: number; lines: string[]; ambiguous: boolean } | null = null;
  let htmlEnd: string | null = null;
  const blank = (line: string) => /^[ \t]*$/u.test(line);
  for (const line of text.split(/\r\n?|\n/u)) {
    if (open !== null) {
      const o: { char: string; length: number; language: string; indent: number; lines: string[]; ambiguous: boolean } = open;
      const close = /^ {0,3}(`{3,}|~{3,})[ \t]*$/u.exec(line);
      if (close && close[1]![0] === o.char && close[1]!.length >= o.length) { if (!o.ambiguous) blocks.push({ language: o.language, body: o.lines.join('\n') }); open = null; continue; }
      const lead = /^ */u.exec(line)![0].length;
      if (o.indent > 0 && !blank(line) && lead < o.indent) o.ambiguous = true;
      o.lines.push(line.slice(Math.min(lead, o.indent)));
      continue;
    }
    if (htmlEnd !== null) {
      // A comment ends at --> or --!> (HTML).
      if (htmlEnd === '' ? blank(line) : htmlEnd === '-->' ? /--!?>/u.test(line) : line.toLowerCase().includes(htmlEnd)) htmlEnd = null;
      continue;
    }
    if (blank(line)) continue;
    // Also after list or quote markers on the line: HTML in a list item or quote hides what follows it too.
    const html = /^ {0,3}(?:(?:[-*+]|[0-9]{1,9}[.)])[ \t]+|>[ ]?)*<(?:(pre|script|style|textarea)(?:[\s>]|$)|(!--)|(\?)|(!\[CDATA\[)|[A-Za-z/!])/iu.exec(line);
    if (html) {
      const until = html[1] ? `</${html[1].toLowerCase()}` : html[2] ? '-->' : html[3] ? '?>' : html[4] ? ']]>' : '';
      const rest = line.slice(html.index + html[0].length);
      if (until !== '' && (until === '-->' ? /--!?>/u.test(rest) : rest.toLowerCase().includes(until))) continue;
      htmlEnd = until;
      continue;
    }
    const start = /^( {0,3})(`{3,}|~{3,})[ \t]*(.*)$/u.exec(line);
    if (start && !(start[2]![0] === '`' && start[3]!.includes('`'))) open = { char: start[2]![0]!, length: start[2]!.length, language: fenceLanguage(start[3]!), indent: start[1]!.length, lines: [], ambiguous: false };
  }
  // An unclosed fence runs to the end (CommonMark).
  if (open !== null && !(open as { ambiguous: boolean }).ambiguous) blocks.push({ language: (open as { language: string }).language, body: (open as { lines: string[] }).lines.join('\n') });
  return blocks;
}

/** Code outside fences: HTML <pre><code class="language-x"> blocks (pre-at-line-start), AsciiDoc and reStructuredText blocks. */
/**
 * Text with what a page does not show as HTML blanked (same length): fence contents (also in lists and quotes),
 * indented lines and inline code in Markdown; <!-- --> comments, <script>, <style> and <textarea> everywhere.
 */
function withoutCode(text: string, markdown: boolean): string {
  // Comments and other unshown HTML first: a fence opener inside a comment does not hide what follows the comment.
  let out = blankHtml(text);
  if (markdown) {
    // The same fences as fences(): no container prefix; indented lines (4+ spaces) and inline code are text too.
    let fence: string | null = null;
    out = out.replace(/\r(?!\n)/gu, '\n').split('\n').map((line) => {
      const marker = /^ {0,3}(`{3,}|~{3,})/u.exec(line);
      if (fence !== null) { if (marker && marker[1]![0] === fence[0] && marker[1]!.length >= fence.length && /^ {0,3}[`~]+[ \t]*\r?$/u.test(line)) fence = null; return ' '.repeat(line.length); }
      // As in fences(): a backtick opener with a backtick after it is inline code, not a fence.
      if (marker && !(marker[1]![0] === '`' && line.slice(marker.index + marker[0].length).includes('`'))) { fence = marker[1]!; return ' '.repeat(line.length); }
      if (/^(?: {4}|\t)/u.test(line)) return ' '.repeat(line.length);
      return line.replace(/(`+)[^`]*?\1/gu, (span) => ' '.repeat(span.length));
    }).join('\n');
  }
  return out;
}

/** Text with the HTML a page does not show as markup blanked (same length): comments, scripts, styles, text-only elements. */
function blankHtml(text: string): string {
  let out = text;
  // One space per UTF-16 unit (an astral character is two), so offsets stay those of the original text.
  const blank = (s: string) => s.replace(/[^\n]/g, ' ');
  // Searched without changing case (toLowerCase can change lengths: İ), with a case-insensitive pattern.
  for (const [open, close] of [['<!--', '--!?>'], ['<script', '</script>'], ['<style', '</style>'], ['<textarea', '</textarea>'], ['<xmp', '</xmp>'], ['<template', '</template>'], ['<title', '</title>'], ['<iframe', '</iframe>'], ['<noframes', '</noframes>'], ['<noscript', '</noscript>'], ['<noembed', '</noembed>'], ['<plaintext', null]] as const) {
    const opens = new RegExp(open, 'giu'); // < ! - / are no pattern syntax
    const closes = close === null ? null : new RegExp(close, 'giu');
    let result = '';
    let at = 0;
    for (let m = opens.exec(out); m !== null; m = opens.exec(out)) {
      let stop = out.length;
      if (closes) { closes.lastIndex = m.index + open.length; const c = closes.exec(out); if (c) stop = c.index + c[0].length; }
      result += out.slice(at, m.index) + blank(out.slice(m.index, stop));
      at = stop;
      opens.lastIndex = stop;
      if (stop === out.length) break;
    }
    out = result + out.slice(at);
  }
  return out;
}

/** Text without HTML tags, in one pass: a < with no > after it ends the stripping. */
function stripTags(s: string): string {
  let out = '';
  let at = 0;
  for (;;) {
    const open = s.indexOf('<', at);
    if (open < 0) return out + s.slice(at);
    const close = s.indexOf('>', open);
    if (close < 0) return out + s.slice(at);
    out += s.slice(at, open);
    at = close + 1;
  }
}

function otherBlocks(text: string, ext: string): Array<{ language: string; body: string }> {
  const blocks: Array<{ language: string; body: string }> = [];
  const html = (s: string) => stripTags(s).replace(/&lt;/gu, '<').replace(/&gt;/gu, '>').replace(/&quot;/gu, '"').replace(/&#39;/gu, '\'').replace(/&amp;/gu, '&');
  // Decision pre-at-line-start: only in Markdown and HTML files, a <pre> that starts its line, outside what the page
  // shows as text (fences, indented code, inline code, comments, scripts, text-only elements), is a block. One pass:
  // each is closed by the next </pre>; once none is left, no later block can close either.
  const shown = MARKDOWN_EXTENSIONS.has(ext) || ext === '.html' || ext === '.htm' ? withoutCode(text, MARKDOWN_EXTENSIONS.has(ext)) : '';
  // In HTML files also right after a tag's > (not inside a quoted attribute value).
  const opens = MARKDOWN_EXTENSIONS.has(ext) ? /^[ \t]*(<pre)(?=[\s>])/gimu : /(?:^|>)[ \t]*(<pre)(?=[\s>])/gimu;
  const closes = /<\/pre\s*>/giu;
  for (let m = opens.exec(shown); m !== null; m = opens.exec(shown)) {
    const at = m.index + m[0].length - 4;
    // In HTML, the > before it must end a tag: the quotes since that tag's < are balanced (not a > inside a value).
    if (!MARKDOWN_EXTENSIONS.has(ext) && shown[m.index] === '>') {
      const tagText = shown.slice(shown.lastIndexOf('<', m.index) + 1, m.index);
      if ((tagText.split('"').length - 1) % 2 === 1 || (tagText.split("'").length - 1) % 2 === 1) continue;
    }
    const open = /^<pre\b([^>]{0,200})>/iu.exec(text.slice(at, at + 256));
    if (!open) continue;
    closes.lastIndex = at + open[0].length;
    const closed = closes.exec(shown);
    if (closed === null) break;
    const close = closed.index;
    const inner = text.slice(at + open[0].length, close);
    const code = /^\s*<code\b([^>]{0,200})>/iu.exec(inner);
    const attributes = `${code?.[1] ?? ''} ${open[1]}`;
    // Only a language-x or lang-x class names the language; a bare class ("sh output") does not.
    // A class marking output (output, cell-output, result, stdout, stderr) makes it data.
    const language = /(?:^|[\s"'.-])(?:output|cell-output|results?|stdout|stderr)\b/iu.test(attributes) ? 'output' : /(?:^|[\s"'])(?:language|lang)-([a-z][\w+-]*)/iu.exec(attributes)?.[1]?.toLowerCase() ?? '';
    blocks.push({ language, body: html(inner) });
    opens.lastIndex = close + 6;
  }
  // Indented code (transcripts included) is not read (decision no-indented-transcripts).
  if (ext === '.adoc' || ext === '.asciidoc') {
    // [source], [source,lang] or [,lang], then a ---- (or ....) line, up to the same line again; .... literal blocks too.
    const lines = text.split(/\r?\n/u);
    for (let k = 0; k < lines.length; k += 1) {
      // Block lines start their line: an indented line is a literal paragraph (text).
      if (/^[ \t]/u.test(lines[k]!)) continue;
      const line = lines[k]!.trim();
      // A //// comment block is not shown: skipped to its closing line.
      // [comment] before a delimited block makes it a comment too.
      if (/^\[comment\]$/iu.test(line) && /^(?:-{2,}|\.{4,}|={4,}|\*{4,})$/u.test(lines[k + 1]?.trim() ?? '')) { const d = lines[k + 1]!.trim(); let e = k + 2; while (e < lines.length && lines[e]!.trim() !== d) e += 1; k = e; continue; }
      if (/^(?:\/{4,}|\+{4,})$/u.test(line)) { let e = k + 1; while (e < lines.length && lines[e]!.trim() !== line) e += 1; k = e; continue; }
      const head = line.startsWith('[') && line.endsWith(']') && line.length < 200 ? /^\[(?:source)?(?:,[ \t]*([\w+-]*))?/u.exec(line) : null;
      const opener = head ? lines[k + 1]?.trim() : lines[k]!.trim();
      if (opener === undefined || !/^(?:-{4,}|\.{4,})$/u.test(opener)) continue;
      const from = head ? k + 2 : k + 1;
      let end = from;
      while (end < lines.length && lines[end]!.trim() !== opener) end += 1;
      blocks.push({ language: head?.[1]?.toLowerCase() ?? (head ? 'source' : ''), body: lines.slice(from, end).join('\n') });
      k = end;
    }
  }
  if (ext === '.rst') {
    // `.. code-block:: lang` (with :option: lines) or a paragraph ending in ::, then the indented or blank lines after it.
    const lines = text.split(/\r?\n/u);
    for (let k = 0; k < lines.length; k += 1) {
      const head = /^\.\. (?:code-block|code|sourcecode)::[ \t]*([\w+-]*)/u.exec(lines[k]!);
      const literal = !head && /::[ \t]*$/u.test(lines[k]!) && !/^\.\. /u.test(lines[k]!);
      if (!head && !literal) continue;
      let end = k + 1;
      while (end < lines.length && (lines[end]!.trim() === '' || /^[ \t]/u.test(lines[end]!))) end += 1;
      const body = lines.slice(k + 1, end).filter((line) => !/^[ \t]+:[\w-]+:/u.test(line)).map((line) => line.replace(/^[ \t]{3,4}/u, '')).join('\n');
      if (body.trim() !== '') blocks.push({ language: head ? head[1]!.toLowerCase() || 'source' : 'source', body });
      k = end - 1;
    }
  }
  return blocks;
}

/** A program named by a path or name with spaces (MCP `command`): its file name, or null. */
function programFromPath(command: string): string | null {
  const name = command.split(/[\\/]/u).pop()!.replace(/\.exe$/iu, '');
  return /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u.test(name) ? name : null;
}

/**
 * Commands in parsed data, only from structures known to hold commands run here (precision-over-recall): package.json
 * `scripts`, GitHub workflow `steps[].run`, MCP servers (`mcpServers`/`servers` entries with `command`), Taskfile
 * `tasks.*.cmds` and GitLab CI `script` lists. `kind` says which structure the file is.
 */
type DataKind = 'package' | 'workflow' | 'action' | 'circleci' | 'mcp' | 'taskfile' | 'gitlab' | 'compose' | null;
function commandsInValue(value: unknown, kind: DataKind, programs: Set<string>): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  // A literal if: false (or 'false', ${{ false }}) never runs: its job or step is skipped.
  const neverRuns = (x: unknown) => x === false || x === 0 || (typeof x === 'string' && /^\s*(?:\$\{\{\s*)?(?:false|0|!\s*true|false\s*&&[^}]*)(?:\s*\}\})?\s*$/u.test(x));
  const asMap = (x: unknown) => (x && typeof x === 'object' && !Array.isArray(x) ? (x as Record<string, unknown>) : {});
  const strings = (x: unknown) => (Array.isArray(x) ? x : [x]).filter((s): s is string => typeof s === 'string');
  let found = false;
  // Bounded: YAML aliases can repeat one long run: block many times; past 1 MiB of commands per file, no more are read.
  let budget = 1024 * 1024;
  const shell = (s: string) => { found = true; budget -= s.length; if (budget >= 0) shellPrograms(s, programs); };
  // "//" entries are comments by npm convention.
  if (kind === 'package') for (const [name, script] of Object.entries(asMap(v['scripts']))) if (typeof script === 'string' && !name.startsWith('/') && !name.startsWith('#')) shell(script);
  if (kind === 'workflow') {
    const workflowShell = asMap(asMap(v['defaults'])['run'])['shell'];
    const never = neverRuns;
    // on: {} or on: [] never triggers the workflow.
    const triggers = v['on'];
    const noTrigger = (Array.isArray(triggers) && triggers.length === 0) || (triggers !== null && typeof triggers === 'object' && !Array.isArray(triggers) && Object.keys(triggers).length === 0);
    for (const job of noTrigger ? [] : Object.values(asMap(v['jobs']))) {
      if (never(asMap(job)['if'])) continue;
      // Per job, not per step (a JSON workflow could repeat a huge runs-on for each step).
      const runsOn = asMap(job)['runs-on'];
      const windows = /windows/iu.test(typeof runsOn === 'string' ? runsOn : Array.isArray(runsOn) ? runsOn.filter((x) => typeof x === 'string').join(' ').slice(0, 4096) : '');
      const jobShell = asMap(asMap(asMap(job)['defaults'])['run'])['shell'];
      for (const step of Array.isArray(asMap(job)['steps']) ? (asMap(job)['steps'] as unknown[]) : []) {
      if (never(asMap(step)['if'])) continue;
      const run = asMap(step)['run'];
      // The step's shell, else the job's and the workflow's defaults, else bash (pwsh on Windows runners).
      const pick = (x: unknown) => (typeof x === 'string' ? x : undefined);
      const using = pick(asMap(step)['shell']) ?? pick(jobShell) ?? pick(workflowShell) ?? (windows ? 'pwsh' : '');
      if (typeof run !== 'string') continue;
      if (/^(?:pwsh|powershell)$/u.test(using)) { found = true; powershellPrograms(run, programs); }
      else if (using === 'cmd') { found = true; cmdPrograms(run, programs); }
      else if (using === '' || /^(?:bash|sh)\b/u.test(using)) shell(run);
      else found = true; // python or another interpreter: code, programs not read
      }
    }
  }
  if (kind === 'mcp') {
    for (const server of [...Object.values(asMap(v['mcpServers'])), ...Object.values(asMap(v['servers']))]) {
      const command = asMap(server)['command'];
      if (typeof command !== 'string' || asMap(server)['disabled'] === true || asMap(server)['enabled'] === false) continue;
      found = true;
      const args = strings(asMap(server)['args']);
      // A program the server is started with: a bare name or a system path; the Skill's own files (./bin/server,
      // run.sh) and placeholders (your-command-here) are not. npx.cmd is npx.
      // A whole command line (npx -y @scope/server) names its first word; a variable path (${CLAUDE_PLUGIN_ROOT}/…) is the Skill's own.
      const trimmed = /\s/u.test(command.trim()) && !/^[A-Za-z]:[\\/]/u.test(command.trim()) ? command.trim().split(/\s+/u)[0]! : command.trim();
      const name = /^\$|^\.{0,2}[\\/]|^(?![A-Za-z]:)[^\\/]+[\\/]|\.(?:sh|py|js|mjs|cjs|ts|rb|ps1|bat)$/iu.test(trimmed) || /^(?:your|my|<|\{|\$)|-here$|^mcp-server-name$/iu.test(trimmed) ? null : programFromPath(trimmed)?.replace(/\.(?:cmd|exe)$/iu, '') ?? null;
      if (name === null) continue;
      programs.add(name);
      // The shell's own -c: the first argument (sh run.sh -c git passes -c to run.sh).
      const c = /^\/[ck]$/iu.test(args[0] ?? '') || args[0] === '-c' ? 0 : -1;
      if (c >= 0 && /^cmd$/iu.test(name)) cmdPrograms(args.slice(c + 1).join(' '), programs);
      else if (c >= 0 && SHELL_INTERPRETERS.has(name)) shellPrograms(args[c + 1] ?? '', programs);
    }
  }
  // A composite Action's steps, and CircleCI job steps (run: cmd or run: {command: cmd}).
  if (kind === 'action' && asMap(v['runs'])['using'] === 'composite') for (const step of Array.isArray(asMap(v['runs'])['steps']) ? (asMap(v['runs'])['steps'] as unknown[]) : []) {
    if (neverRuns(asMap(step)['if'])) { found = typeof asMap(step)['run'] === 'string' || found; continue; }
    const run = asMap(step)['run'];
    const using = asMap(step)['shell'];
    if (typeof run !== 'string') continue;
    if (typeof using === 'string' && /^(?:pwsh|powershell)$/u.test(using)) { found = true; powershellPrograms(run, programs); }
    else if (using === undefined || (typeof using === 'string' && /^(?:bash|sh)\b/u.test(using))) shell(run);
    else found = true;
  }
  // CircleCI: steps in jobs and reusable commands, also inside when/unless; a step's or job's shell decides the reader.
  if (kind === 'circleci') {
    const walk = (steps: unknown, jobShell: unknown, depth: number): void => {
      if (!Array.isArray(steps) || depth > 8) return;
      for (const step of steps) {
        const s = asMap(step);
        // when: {condition: false} and unless: {condition: true} never run their steps.
        const cond = (b: string) => asMap(s[b])['condition'];
        if (!(cond('when') === false)) walk(asMap(s['when'])['steps'], jobShell, depth + 1);
        if (!(cond('unless') === true)) walk(asMap(s['unless'])['steps'], jobShell, depth + 1);
        const run = s['run'];
        const command = typeof run === 'string' ? run : typeof asMap(run)['command'] === 'string' ? (asMap(run)['command'] as string) : null;
        if (command === null) continue;
        const using = asMap(run)['shell'] ?? jobShell;
        if (using === undefined || (typeof using === 'string' && /^(?:\/(?:usr\/)?bin\/)?(?:bash|sh)\b/u.test(using))) shell(command);
        else if (typeof using === 'string' && /(?:^|[\\/])(?:pwsh|powershell)(?:\.exe)?\b/iu.test(using)) { found = true; powershellPrograms(command, programs); }
        else found = true;
      }
    };
    // With workflows, only jobs a workflow that can run uses (when not false, unless not true) run.
    const workflows = asMap(v['workflows']);
    const used = new Set<string>();
    for (const wf of Object.values(workflows)) {
      if (asMap(wf)['when'] === false || asMap(wf)['unless'] === true) continue;
      for (const entry of Array.isArray(asMap(wf)['jobs']) ? (asMap(wf)['jobs'] as unknown[]) : []) {
        if (typeof entry === 'string') used.add(entry);
        else for (const name of Object.keys(asMap(entry))) used.add(name);
      }
    }
    const hasWorkflows = Object.keys(workflows).some((k) => k !== 'version');
    for (const [name, job] of Object.entries(asMap(v['jobs']))) if (!hasWorkflows || used.has(name)) walk(asMap(job)['steps'], asMap(job)['shell'], 0); else found = true;
    for (const command of Object.values(asMap(v['commands']))) walk(asMap(command)['steps'], undefined, 0);
  }
  if (kind === 'taskfile') for (const task of Object.values(asMap(v['tasks']))) for (const cmd of Array.isArray(asMap(task)['cmds']) ? (asMap(task)['cmds'] as unknown[]) : []) {
    if (typeof cmd === 'string') shell(cmd);
    else if (typeof asMap(cmd)['cmd'] === 'string') shell(asMap(cmd)['cmd'] as string);
  }
  // GitLab CI: jobs on Windows runners (a windows tag) run PowerShell: not read as shell.
  // Top-level keys that are not jobs (variables, stages, include …) are skipped.
  const workflowRules = asMap(v['workflow'])['rules'];
  if (kind === 'gitlab' && Array.isArray(workflowRules) && workflowRules.length > 0 && workflowRules.every((rule) => asMap(rule)['when'] === 'never')) return true; // the pipeline never runs
  if (kind === 'gitlab') for (const [jobName, job] of Object.entries(v)) { if (['variables', 'stages', 'include', 'workflow', 'image', 'services', 'cache', 'spec'].includes(jobName)) continue; if (strings(asMap(job)['tags']).some((tag) => /windows/iu.test(tag))) { found = true; continue; } const rules = asMap(job)['rules']; if (asMap(job)['when'] === 'never' || (Array.isArray(rules) && rules.length > 0 && rules.every((rule) => asMap(rule)['when'] === 'never'))) { found = true; continue; } for (const key of ['before_script', 'script', 'after_script']) for (const line of strings(asMap(job)[key])) shell(line); }
  if (kind === 'compose') for (const service of Object.values(asMap(v['services']))) if (asMap(service)['command'] !== undefined) found = true; // runs in the image: code, no programs
  return found;
}

/** Which command-holding structure a data file is, from its name and top-level keys. */
function dataKind(file: string, value: unknown): DataKind {
  const name = path.posix.basename(file).toLowerCase();
  const keys = value && typeof value === 'object' && !Array.isArray(value) ? Object.keys(value) : [];
  if (name === 'package.json') return 'package';
  if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/u.test(file) || (keys.includes('jobs') && keys.includes('on'))) return 'workflow';
  if (keys.includes('mcpServers') || (keys.includes('servers') && /mcp/u.test(name))) return 'mcp';
  if (/^taskfile(?:\.dist)?\.ya?ml$/u.test(name) && keys.includes('tasks')) return 'taskfile';
  if (/^\.gitlab-ci\.ya?ml$/u.test(name)) return 'gitlab';
  if (/^action\.ya?ml$/u.test(name) && keys.includes('runs')) return 'action';
  if (/(?:^|\/)\.circleci\/config\.ya?ml$/u.test(file)) return 'circleci';
  if (/^(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml$/u.test(name)) return 'compose';
  return null;
}

/** YAML characters parsed per Skill; past this, data files are not read for commands (bounded-work). */
const MAX_YAML_CHARS = 256 * 1024;
let yamlBudget = MAX_YAML_CHARS;

/** Commands in a data file or block: JSON, or YAML that yamlParseable allows (the YAML parser's cost grows faster than linearly). */
function commandsInData(text: string, file: string, programs: Set<string>): boolean {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    try {
      const affordable = text.length <= yamlBudget;
      if (affordable) yamlBudget -= text.length;
      value = affordable && yamlParseable(text) ? parseDocument(text, { uniqueKeys: false, strict: false, logLevel: 'error' }).toJS({ maxAliasCount: 50 }) : undefined;
    } catch {
      value = undefined;
    }
  }
  if (value === undefined) return false;
  return commandsInValue(value, dataKind(file, value), programs);
}

/** Commands in a Jupyter notebook: %%bash and %%sh cells, and %pip / %conda / %mamba lines. `!` lines set shell only. */
function notebookPrograms(text: string, programs: Set<string>): void {
  let cells: unknown[] = [];
  try {
    const parsed = (JSON.parse(text) as { cells?: unknown }).cells;
    cells = Array.isArray(parsed) ? parsed : [];
  } catch {
    return;
  }
  for (const cell of cells.slice(0, MAX_BLOCKS)) {
    if (typeof cell !== 'object' || cell === null) continue;
    const source = (cell as { cell_type?: unknown; source?: unknown });
    if (source.cell_type !== 'code') continue;
    // Only strings: joining nested arrays recurses (a deep one overflowed the stack).
    const code = Array.isArray(source.source) ? source.source.filter((s): s is string => typeof s === 'string').join('') : typeof source.source === 'string' ? source.source : '';
    if (/^%%(?:bash|sh|script[ \t]+(?:bash|sh))\b/u.test(code)) { shellPrograms(code.replace(/^.*\n?/u, ''), programs); continue; }
    // A %pip, %conda or %mamba magic only as the cell's first line (one inside a string or a %%writefile cell is text).
    const first = /^%(pip|conda|mamba)\b/u.exec(code.replace(/^\s+/u, ''));
    if (first) programs.add(first[1]!);
  }
}

/** A #! line's interpreter: only a #! that names a path (#!/bin/sh, #! /usr/bin/env python3), not text such as "#! generated". */
function shebangInterpreter(text: string): string | null {
  const line = /^#![ \t]*\/.*/u.exec(text)?.[0];
  if (line === undefined) return null;
  const words = line.slice(2).trim().split(/\s+/u);
  let k = 0;
  let name = path.posix.basename(words[k] ?? '');
  if (name === 'env') {
    k += 1;
    // env -S, env -i and VAR=value assignments come before the interpreter.
    while (words[k] !== undefined && (words[k]!.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[k]!))) k += /^-[uCa]$|^--(?:unset|chdir|argv0)$/u.test(words[k]!) ? 2 : 1; // env -u VAR, -C DIR, -a NAME take a value
    name = words[k] ?? '';
  }
  return /^[A-Za-z][A-Za-z0-9._+-]{0,63}$/u.test(name) ? name : null;
}

/** Shell code found in the Skill, read once all of it is known: a helper defined in one file or block is no program in another. */
interface Task { code: string; dialect: Dialect; session: boolean }
type Tasks = Task[] & { overBudget?: boolean; used?: number };
function programsIn(code: string, dialect: Dialect, session: boolean, tasks: Tasks): void {
  // Bounded work per Skill: past MAX_CODE_CHARS of code, programs are not read (the draft says so).
  if ((tasks.used ?? 0) + code.length > MAX_CODE_CHARS) { tasks.overBudget = true; return; }
  tasks.used = (tasks.used ?? 0) + code.length;
  tasks.push({ code, dialect, session });
}

function runTasks(tasks: readonly Task[], into: Set<string>): void {
  const shared = new Set<string>();
  for (const task of tasks) if (task.dialect === 'sh') shellDefinitions(task.code, shared, task.session);
  for (const { code, dialect, session } of tasks) {
    if (dialect === 'powershell') powershellPrograms(code, into, 0, session);
    else if (dialect === 'sh' && session && /^[ \t]*PS(?: [^>\n]{1,200}[^->=\s])?>[ \t]/mu.test(code)) powershellPrograms(code, into, 0, true);
    else if (dialect === 'sh' && session && /^[ \t]*[A-Za-z]:\\(?:[^>\n]{0,200}[^->=\s])?>/mu.test(code)) cmdPrograms(code, into, 0, true);
    else if (dialect === 'cmd') cmdPrograms(code, into);
    else shellPrograms(code, into, session, shared);
  }
}

const yamlList = (values: readonly string[]) => `[${values.map((value) => JSON.stringify(value)).join(', ')}]`;

/** File path made safe for a YAML comment in SKILL.md frontmatter: no control/bidi/tab chars, colons, `---`, or long paths. */
function safeCommentPath(file: string): string {
  const sanitized = file
    .replace(/[\p{Cc}\p{Cf}\p{Cn}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\t]|(?! )\p{Zs}/gu, '?')
    .replace(/:/gu, '?')
    .replace(/-{3,}/gu, '--');
  const chars = [...sanitized];
  return chars.length > 80 ? `\u2026${chars.slice(-79).join('')}` : sanitized;
}

/** Why the frontmatter cannot take the draft as it is, or null. */
function frontmatterBlocker(skillMd: string, reading: UsfReading): string | null {
  let text: string | null;
  try {
    text = frontmatter(skillMd);
  } catch (error) {
    if (error instanceof UsfError) return `fix the SKILL.md frontmatter first (${error.message})`;
    throw error;
  }
  if (text === null) {
    return null;
  }
  if (reading.error) return `fix the SKILL.md frontmatter first: the USF reader refuses it (${reading.error})`;
  const doc = parseDocument(text, { logLevel: 'error' });
  if (doc.contents === null) return null; // empty, or only comments
  if (!isMap(doc.contents)) return 'the SKILL.md frontmatter is not a block of keys; write it as one "key: value" per line before adding the draft';
  if (doc.contents.flow) return 'the SKILL.md frontmatter is written as { ... }; write it as one "key: value" per line before adding the draft';
  const firstKeyLine = text.split('\n').find((line) => line.trim() !== '' && !line.trimStart().startsWith('#'));
  if (firstKeyLine !== undefined && /^[ \t]/u.test(firstKeyLine)) return 'the SKILL.md frontmatter keys are indented; start each top-level key at the beginning of its line before adding the draft';
  return null;
}

/** The existing `requires` block in either YAML reading (1.1 also applies << merge keys): absent, USF form (its binaries), or another shape. */
function existingRequires(skillMd: string): { present: false } | { present: true; binaries: string[] | null } {
  let text: string | null;
  try {
    text = frontmatter(skillMd);
  } catch {
    return { present: false };
  }
  if (text === null) return { present: false };
  let found: { present: true; binaries: string[] | null } | null = null;
  for (const version of ['1.1', '1.2'] as const) {
    let value: unknown;
    try {
      if (!yamlParseable(text)) continue;
      value = parseDocument(text, { version, merge: version === '1.1', logLevel: 'error' }).toJS({ maxAliasCount: 50 });
    } catch {
      continue; // aliases that cannot be resolved: the frontmatter is a blocker already
    }
    if (typeof value !== 'object' || value === null || Array.isArray(value) || !Object.hasOwn(value, 'requires')) continue;
    const requires = (value as { requires: unknown }).requires;
    let binaries: string[] | null = [];
    if (requires !== null && requires !== undefined) {
      if (typeof requires !== 'object' || Array.isArray(requires)) binaries = null;
      else {
        const { binaries: list, min_runtime_version: version } = requires as { binaries?: unknown; min_runtime_version?: unknown };
        if (version !== undefined && version !== null && typeof version !== 'string') binaries = null;
        else if (list !== undefined && list !== null) binaries = Array.isArray(list) && list.every((item) => typeof item === 'string') ? list : null;
      }
    }
    if (found === null || binaries === null) found = { present: true, binaries };
  }
  return found ?? { present: false };
}

export function draftDeclaration(input: DraftInput): Draft {
  yamlBudget = MAX_YAML_CHARS;
  const blockers = [...input.gaps.map((gap) => `the check cannot search ${gap}; a declaration fails until it can`)];

  const allow = new Set<string>();
  const wildcards: string[] = [];
  const wildcardSet = new Set<string>();
  const addWildcard = (entry: string) => { if (!wildcardSet.has(entry)) { wildcardSet.add(entry); wildcards.push(entry); } };
  const unwritable: string[] = [];
  for (const host of input.profile.web_hosts) {
    try {
      // A --- inside the frontmatter is refused (some hosts end the frontmatter there): such a site is covered by "*".
      if (host.includes('---')) throw new Error('--- in a site');
      const entry = normalizeHostEntry(host);
      allow.add(entry);
      if (entry.includes('*')) addWildcard(entry);
    } catch {
      unwritable.push(host);
    }
  }
  // Every address the check cannot read exactly (decision unreadable-address-means-any-site): after the credentials, an
  // IPv6 literal and the port, the site must be a plain host name followed by the end of the address. A template
  // ({{ host }}, <env>, %s, ${HOST}, #{host}, <%= %>), glued markup or text, an escaped address (https:\/\/ in JSON)
  // or an invisible character means the Skill may reach a site the files do not name: "*", with a comment. The scan
  // lists no site of its own (scan-never-lists), except an exact site whose only template is the port.
  const templated: string[] = [];
  let addresses = 0;
  // Shown without the scheme: the comment must not add addresses of its own to the pasted SKILL.md.
  const note = (address: string) => { if (templated.length < 1000) templated.push(address.replace(/^https?:(?:\\?\/){2}/iu, '').slice(0, 60) || '(empty site)'); };
  // Punctuation that ends a sentence or closes a quote or bracket: after a site it cannot be part of it.
  const PUNCTUATION = new Set('*_~.,;:!?]}>|-、。，．」』】》〉〕»›…”’—–');
  const LABEL = '[\\p{L}\\p{N}\\p{M}_](?:[\\p{L}\\p{N}\\p{M}_-]{0,61}[\\p{L}\\p{N}\\p{M}_])?';
  const PLAIN = new RegExp(`^(?:\\[[0-9A-Fa-f:.]{2,45}\\]|${LABEL}(?:\\.${LABEL})*)$`, 'u');
  // A port: digits, or one template ({{ values.port }}, ${process.env.PORT}, <port>, $PORT, %(port)s).
  const PORT = /^(?:[0-9]{0,5}(?:(?![\u0000-\u007f])\p{L}+)?|\$\{[^{}]{1,80}\}|\{\{?[^{}]{1,80}\}\}?|<[^<>]{1,80}>|\$[A-Za-z_][A-Za-z0-9_]{0,80}|%\([A-Za-z_]{1,80}\)s|%[A-Za-z_][A-Za-z0-9_]{0,80}%|[A-Za-z_][A-Za-z0-9_]{0,40})$/u;
  // Separators written another way: escaped, entity, percent or named forms of : and /.
  const COLON = String.raw`(?::|\\+:|\\u003a|\\x3a|&(?:amp;)?#0*58;|&(?:amp;)?#x0*3a;|%3a|&(?:amp;)?colon;)`;
  const SLASH = String.raw`(?:\/|\\+\/?|\\u002f|\\x2f|&(?:amp;)?#0*47;|&(?:amp;)?#x0*2f;|%2f|&(?:amp;)?sol;)`;
  const SEPARATOR = new RegExp(String.raw`https?${COLON}${SLASH}${SLASH}?`, 'giu');
  const hostSources = new Map<string, { firstFile: string; firstLine: number; lastFile: string; lastLine: number; extra: number }>();
  const recordSource = (host: string, file: string, line: number): void => {
    const existing = hostSources.get(host);
    if (existing === undefined) {
      hostSources.set(host, { firstFile: file, firstLine: line, lastFile: file, lastLine: line, extra: 0 });
    } else if (existing.lastFile !== file || existing.lastLine !== line) {
      existing.lastFile = file;
      existing.lastLine = line;
      existing.extra += 1;
    }
  };
  const recordRawMatch = (raw: string, file: string, line: number): void => {
    if (allow.size === 0) return;
    if (raw.includes('\\')) {
      const back = backslashHost(raw);
      if (back !== null) {
        try {
          const entry = normalizeHostEntry(back);
          if (allow.has(entry)) recordSource(entry, file, line);
        } catch { /* not writable */ }
      }
    }
    const slice = /^https?:\/\/(?:[^\s"'`<>()[\]{}@/\\?#]+@)?\[[0-9A-Fa-f:.]{2,45}\](?::[0-9]{1,5})?/iu.exec(raw)?.[0]
      ?? /^https?:\/\/[^\s"'`<>()[\]{}]+/iu.exec(raw)?.[0];
    if (!slice) return;
    let cut = slice.length;
    while (cut > 0 && '.,;:!?'.includes(slice[cut - 1]!)) cut -= 1;
    try {
      const parsed = new URL(slice.slice(0, cut));
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
      const entry = normalizeHostEntry(parsed.hostname);
      if (allow.has(entry)) recordSource(entry, file, line);
    } catch { /* not a URL */ }
  };
  const skip = (raw: string, file: string, line: number): void => {
    note(raw);
    recordRawMatch(raw, file, line);
  };
  for (const file of [...input.texts.keys()].sort()) {
    const text = input.texts.get(file)!;
    if (addresses > 100_000) break; // the cap holds for the whole Skill, not each file
    // Any address whose :// is written another way (https:\/\/, https:/\, %3A%2F%2F, &colon;&sol;, https:/host): not read.
    for (const s of text.matchAll(SEPARATOR)) if (!/^https?:\/\/$/iu.test(s[0])) { note('an escaped or one-slash address'); break; }
    let cursor = 0;
    let line = 1;
    const lineAt = (index: number): number => {
      while (cursor < index) {
        const code = text.charCodeAt(cursor);
        if (code === 10) { line += 1; cursor += 1; }
        else if (code === 13) { line += 1; cursor += text.charCodeAt(cursor + 1) === 10 ? 2 : 1; }
        else { cursor += 1; }
      }
      return line;
    };
    for (const m of text.matchAll(/https?:\/\/([^\s/?#"'`()]{0,512})/giu)) {
      // The scan stops at a limit: what it did not see may name any site.
      if (++addresses > 100_000) { note('more than 100,000 addresses'); break; }
      const matchLine = lineAt(m.index);
      if (m[0].includes('\\')) recordRawMatch(m[0], file, matchLine);
      const end = m.index + m[0].length;
      // User and password: everything up to the last @ before the path, even characters the address pattern stops at
      // ((pw), 'x', <b>): when the part before @ is not plain, the site after it is not read exactly.
      const rest = /^[^\s/?#\\]{0,512}/u.exec(text.slice(end - m[1]!.length, end - m[1]!.length + 512))![0];
      if (rest.includes('@') && !/^[A-Za-z0-9._~%!$&+,;=:-]*$/u.test(rest.slice(0, rest.lastIndexOf('@')))) { skip(m[0], file, matchLine); continue; }
      // Another address glued inside this one (good.example.https://evil.example): the site is not read.
      if (/https?:/iu.test(m[1]!)) { skip(m[0], file, matchLine); continue; }
      // The address ends at a glued HTML tag (</a>, <br/>), at > or | (never in a site), or at an escape such as \n in a
      // string. When host text follows (api<wbr>.example.com, x</b>@evil.example), the site is not read exactly.
      const wide = m[1]! + text.slice(end, end + 128).replace(/\s[\s\S]*$/u, '');
      const stop = /<\/?[A-Za-z][A-Za-z0-9-]*(?=[\s/>]|$)|[>|]|(?<=[^@])\[|(?<!\{[^{}]*)\}|\\(?:[nrt"'`]|$)|(?![\u0000-\u007f])[\p{P}\p{S}]/iu.exec(wide);
      const glued = stop !== null && stop.index < m[1]!.length;
      const isTag = glued && stop[0].startsWith('<');
      // Escapes and raw line breaks right after the stop are removed or decoded before a URL parser reads the text.
      const tail = (!glued ? '' : isTag ? wide.slice(stop.index).replace(/^<[^<>]*>?/u, '') : wide.slice(stop.index + stop[0].length)).replace(/^(?:\\[nrt]|[\t\r\n])+/u, '');
      // > and | end an address (shell redirections and pipes; never in a site): what follows is a file or a command.
      // A line-break tag (<br>, a block tag) ends it too, unless a dot or @ goes on. An inline tag inside a word
      // (<wbr>, <b>, <i>, …), or a symbol that closes nothing (· ・ emoji ․), followed by host text: the site goes on.
      // Inline tags (inside a word) let the word go on; any other tag ends it.
      const blockTag = isTag && !/^<\/?(?:wbr|b|i|em|strong|span|code|u|s|small|kbd|a|sub|sup|mark|abbr|q|bdi|bdo)\b/iu.test(stop[0] + wide.slice(stop.index + stop[0].length, stop.index + stop[0].length + 4));
      const closer = glued && !isTag && /^[”’」』】》〉〕）。．、，»›…]$/u.test(stop[0]);
      const continues = /^[\p{L}\p{N}_-]*(?:<[^<>\s]*>[\p{L}\p{N}_-]*)*[.@。．｡][\p{L}\p{N}]/u.test(tail) || (/^[。．｡]$/u.test(glued ? stop[0] : '') && /^[A-Za-z0-9-]+(?:$|[.。．｡/:])/u.test(tail));
      const wordGoesOn = /^[\p{L}\p{N}_]/u.test(tail);
      // An escape (\t, \r, \n, \") is removed or decoded before a URL parser sees the text: host text after it that
      // leads to a dot or @ goes on the same site. So does a raw tab or line break before . or @.
      // [ (a footnote, a link label) ends the address unless the host goes on past its ] (db.[env].internal).
      if (glued && stop[0] === '[' && /^[^\s\]]*\](?:[.@-][\p{L}\p{N}]|[\p{L}\p{N}])/u.test(wide.slice(stop.index + 1))) { skip(m[0], file, matchLine); continue; }
      if (glued && stop[0] !== '>' && stop[0] !== '|' && (continues || (!stop[0].startsWith('\\') && stop[0] !== '[' && wordGoesOn && !blockTag && !closer))) { skip(m[0], file, matchLine); continue; }
      if (!glued && /^[\t\r\n]+[.@]/u.test(text.slice(end, end + 64))) { skip(m[0], file, matchLine); continue; }
      // A host written as a regular expression in docs (github\.com): its escaped dots and hyphens are plain ones.
      const authority = (glued ? m[1]!.slice(0, stop.index) : m[1]!).replace(/\\([.-])/gu, '$1');
      // Punctuation after the site (**https://api.example.com**, a full stop, a closing quote) ends it; an IPv6 literal
      // keeps its ], a template its }.
      let cut = authority.length;
      while (cut > 0 && PUNCTUATION.has(authority[cut - 1]!) && !(authority[authority.lastIndexOf('@') + 1] === '[' && authority[cut - 1] === ']') && !(authority[cut - 1] === '}' && authority.slice(0, cut).includes('{'))) cut -= 1;
      const core = authority.slice(0, cut);
      // A site ending in . : or - right before code (#{env}, (env), ?, ${…}, a backtick) goes on in that code.
      // (:#{port} is a template port, not code.)
      if (!glued && /[.:-]$/u.test(authority) && /^[#({$`?]/u.test(text[end] ?? '') && !(authority.endsWith(':') && /^#\{[^{}\n]{1,80}\}/u.test(text.slice(end, end + 90)) && !/@[\p{L}\p{N}]/u.test(text.slice(end, end + 300).split('\n')[0]!))) { skip(m[0], file, matchLine); continue; }
      // A line break right after a trailing . or - in an attribute value: the host goes on on the next line.
      if (!glued && /[.-]$/u.test(authority) && /^[\t\r\n]+[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}]|["'>/])/u.test(text.slice(end, end + 300))) { skip(m[0], file, matchLine); continue; }
      // "https://" alone (prose) names no site; before a quote, backtick or paren it may be code that adds one.
      // "https://" alone names no site (prose, or code that adds one: code that builds addresses, never-deny-all).
      // "https://..." or "https://…" is an address left out on purpose (prose), not a site.
      if (/^(?:\.{2,}|\u2026)$/u.test(m[1]!)) continue;
      // `https://` alone in a code span is the scheme, named in prose.
      if (core === '' && text[end] === '`' && text[m.index - 1] === '`') continue;
      if (core === '' && !glued && (/^[\s.,;:!?)]?$/u.test(text[end] ?? '') || /^["'][\s.,;:!?)]?$/u.test(text.slice(end, end + 2)))) continue;
      const host = core.slice(core.lastIndexOf('@') + 1);
      const split = host.startsWith('[') ? /^(\[[^\]]*\])(?::(.*))?$/u.exec(host) : /^([^:]*)(?::(.*))?$/u.exec(host);
      let port = split && split[2] !== undefined ? split[2] : null;
      const site = split ? split[1]! : host;
      // A template port written with spaces or parentheses ({{ .Values.port }}, $(PORT), <%= port %>): read to its close.
      if (port !== null && /^(?:\{\{|<%|\$\(?)$|^\{\{|^<%|^\$\(/u.test(port)) {
        const closing = /^[^\n]{0,80}?(?:\}\}|%>|\))/u.exec(text.slice(end, end + 100));
        // Followed by @, the template was a password (user:{{ token }}@host): the site is after the @.
        // An @ later on the line (user:{{ a }}{{ b }}@host, user:<%= f('x') %>@host): the template was a password.
        if (/@[\p{L}\p{N}]/u.test(text.slice(end, end + 300).split('\n')[0]!)) { skip(m[0], file, matchLine); continue; }
        if (closing) port = 'template';
      }
      const after = glued || core !== authority || port === 'template' ? '' : text[end] ?? '';
      const ends = after === '' || /[\s/?#"'`()]/u.test(after);
      // A label mixing ASCII letters with letters of another script (example.com에서, api.example.com的): text glued on.
      const mixed = site.split('.').some((label) => /[A-Za-z]/u.test(label) && /(?![\u0000-ɏ])\p{L}/u.test(label));
      // A wildcard site the profile lists (https://*.example.com) is covered by that entry.
      if (/^\*\./u.test(site) && PLAIN.test(site.slice(2)) && allow.has(site.toLowerCase())) { recordSource(site.toLowerCase(), file, matchLine); continue; }
      if (!PLAIN.test(site) || mixed || !ends || (port !== null && port !== 'template' && !PORT.test(port)) || (isTag && /[.-]$/u.test(authority))) { skip(m[0], file, matchLine); continue; }
      // The scan never lists a site (decision scan-never-lists): a site the profile did not name as written is "*".
      let named = false;
      // Compared as the profile writes it: international names in punycode.
      try {
        const entry = normalizeHostEntry(domainToASCII(site) || site);
        named = allow.has(entry);
        if (named) recordSource(entry, file, matchLine);
      } catch { named = false; }
      // One exception: a site written exactly, with only a template port (http://localhost:{{port}}), is listed.
      // A numeric site that is not plain dotted IPv4 (1.2.3, 0x7f.1, 2130706433) means another address: "*".
      if (/^[0-9a-fA-Fx.]+$/u.test(site) && /[0-9]/u.test(site) && !/^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/u.test(site) && !/[g-wyzG-WYZ]/u.test(site) && /^[0-9]|^0x/iu.test(site)) { skip(m[0], file, matchLine); continue; }
      // Never a numeric form other than plain dotted IPv4 (2130706433, 0x7f.1, 0177.0.0.1 name other addresses).
      const numericOk = !/^[0-9a-fA-Fx.]+$/u.test(site) || /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/u.test(site);
      if (!named && numericOk && port !== null && !glued && core === m[1] && !/^[0-9]{0,5}$/u.test(port)) {
        try { const entry = normalizeHostEntry(site); if (!entry.includes('*') && !entry.includes('---') && allow.size <= MAX_ALLOW) { allow.add(entry); named = true; recordSource(entry, file, matchLine); } } catch { /* not a site */ }
      }
      if (!named) skip(m[0], file, matchLine);
    }
  }
  if (unwritable.length > 0 || templated.length > 0 || input.limited) allow.add('*');
  // More sites than a reviewer can read: "*" alone, with a comment (the profile also stops at 128 sites).
  const tooMany = allow.size > MAX_ALLOW;
  if (tooMany) { allow.clear(); allow.add('*'); wildcards.length = 0; wildcardSet.clear(); }

  const programs = new Set<string>();
  const tasks: Tasks = [];
  let code = input.profile.scripts.length > 0 || input.gaps.length > 0;
  let read = 0; // blocks read in the whole Skill (bounded-work: the cap is per Skill, not per file)
  for (const file of input.files) {
    const text = input.texts.get(file.path);
    if (text === undefined) continue;
    const ext = path.posix.extname(file.path).toLowerCase();
    // Files in template, example or fixture folders, or named as examples (mcp.example.json), describe other projects:
    // they still mean the Skill holds code, but their programs are not listed (precision-over-recall).
    const sample = /(?:^|\/)(?:templates?|examples?|samples?|fixtures?|scaffold|skeleton|boilerplate|assets|docs?|node_modules|bower_components|jspm_packages|site-packages|dist-packages|Pods|Carthage|elm-stuff|\.terraform|_deps|_?vendors?|vendored|third[_-]?party|3rdparty|deps|external|extern|asset|__fixtures__|testdata|test[-_]data|demos?)\/|(?:^|[\/._-])(?:examples?|samples?|templates?|dist)[._-][^\/]*$|[._-](?:examples?|samples?|templates?|dist)\.[a-z0-9]+$|\.(?:examples?|samples?|templates?|dist|tmpl|tpl|j2|jinja2?|erb|in)$/iu.test(file.path);
    const into = sample ? new Set<string>() : programs;
    // A #! line makes a script only of a file without an extension or with a code extension (not .txt, .md, .conf).
    const interpreter = ext === '' || file.exec || SCRIPT_EXTENSIONS.has(ext) || CODE_EXTENSIONS.has(ext) || SHELL_EXTENSIONS.has(ext) ? shebangInterpreter(text) : null;
    if (interpreter !== null) { into.add(interpreter); code = true; }
    if (CODE_EXTENSIONS.has(ext)) code = true;
    const base = path.posix.basename(file.path).toLowerCase();
    const dialect = SHELL_EXTENSIONS.get(ext) ?? (SHELL_FILES.has(base) ? 'sh' : null)
      ?? (interpreter !== null && SHELL_INTERPRETERS.has(interpreter) ? 'sh' : interpreter !== null && /^(?:pwsh|powershell)$/u.test(interpreter) ? 'powershell' : null);
    if (dialect) { code = true; if (!sample) programsIn(text, dialect, false, tasks); }
    if (['.json', '.yml', '.yaml'].includes(ext) && commandsInData(text, file.path, into)) code = true;
    if (ext === '.ipynb') notebookPrograms(text, into);
    if (SCRIPT_FILES.has(base) || base.endsWith('.mk')) code = true; // recipes run here, but their lines mix make or just syntax: programs not read
    if (MARKDOWN_EXTENSIONS.has(ext) || ext === '.adoc' || ext === '.asciidoc' || ext === '.rst' || ext === '.html' || ext === '.htm') {
      // The frontmatter is data, not Markdown: its indented description lines are not code.
      const markdown = text.replace(/^\ufeff?---[ \t]*\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/u, '');
      const blocks: Array<{ language: string; body: string }> = [...(MARKDOWN_EXTENSIONS.has(ext) ? fences(markdown) : []), ...otherBlocks(markdown, ext)];
      const sampleDocs = /(?:^|\/)(?:templates?|examples?|samples?|fixtures?|__fixtures__|testdata|test[-_]data|node_modules|bower_components|jspm_packages|site-packages|dist-packages|Pods|_?vendors?|vendored|third[_-]?party|3rdparty|deps|external|extern)\//iu.test(file.path);
      for (const block of blocks) {
        // Bounded work: past MAX_BLOCKS blocks a file only decides whether it holds code (bounded-work).
        if (++read > MAX_BLOCKS) { if (dialectOf(block.language) || !DATA_FENCES.has(block.language)) code = true; continue; }
        const dialectOfBlock = dialectOf(block.language);
        // Pages in example, template, sample or fixture folders show other projects: code, but their programs are not listed.
        if (dialectOfBlock) { code = true; if (!sampleDocs) programsIn(block.body, dialectOfBlock, isSession(block.language, block.body), tasks); continue; }
        if (!DATA_FENCES.has(block.language)) { code = true; continue; }
        // Data blocks (text, json, yaml, …) are examples or output in docs: not read for programs.
      }
    }
  }
  runTasks(tasks, programs);
  // Only well-known programs are drafted (known-programs-only): a word the readers misread can never be listed.
  const binaries = [...programs].filter((program) => KNOWN_PROGRAMS.has(program)).sort();

  const sortedAllow = [...allow].sort();
  const allowLines = sortedAllow.length === 0
    ? ['    allow: []']
    : [
        '    allow:',
        ...sortedAllow.map((host) => {
          if (host === '*') return `      - ${JSON.stringify(host)}`;
          const source = hostSources.get(host);
          if (source === undefined) return `      - ${JSON.stringify(host)}`;
          const more = source.extra > 0 ? ` (+${source.extra} more)` : '';
          return `      - ${JSON.stringify(host)}  # ${safeCommentPath(source.firstFile)}:${source.firstLine}${more}`;
        }),
      ];

  const lines = [
    '# Drafted by Mago SKI Skill Check from what this Skill\'s files show. Review it before you paste it:',
    '# it lists what the files contain, not what the Skill should be allowed to do.',
    'permissions:',
    '  network:',
    ...allowLines,
  ];
  // Wildcards grant more than one site, so each reason is said; names are reduced to plain characters.
  // Plain characters only, and never --- (a frontmatter holding it is refused).
  const shown = (values: string[]) => values.slice(0, 3).map((value) => value.slice(0, 60).replace(/[^\w.:/<>{}[\]%$*-]/gu, '?').replace(/-{3,}/gu, '--')).join(', ');
  // Every wildcard is named in full (allow entries are plain host names, so they are safe in a comment).
  for (let k = 0; k < wildcards.length; k += 4)
    lines.push(`    # ${wildcards.slice(k, k + 4).join(', ')}: the files name addresses with a wildcard site. Narrow these if the Skill does not need them.`);
  if (unwritable.length > 0) lines.push(`    # "*": the files name sites that cannot be written as an allow entry (${shown(unwritable)}). List the real sites instead if you know them.`);
  if (tooMany) lines.push(`    # "*": the files name more than ${MAX_ALLOW} sites. List the ones the Skill needs instead.`);
  if (templated.length > 0) lines.push(`    # "*": the files name addresses whose site the check cannot read exactly (${shown(templated)}). List the real sites instead if you know them.`);
  if (input.limited) lines.push('    # "*": the files name more sites than the check reads (128), so not every site is listed. List the ones the Skill needs instead.');
  // Reserved example and local names (RFC 2606, RFC 6761) are listed so the check passes; they are rarely sites the Skill contacts.
  const reserved = [...allow].filter((host) => /(?:^|\.)(?:example(?:\.(?:com|net|org))?|test|invalid|localhost)$|^127\.[0-9.]+$|^\[::1\]$/u.test(host)).sort();
  if (reserved.length > 0) lines.push(`    # ${reserved.slice(0, 8).join(', ')}${reserved.length > 8 ? ` and ${reserved.length - 8} more` : ''}: example or local names; listed because the files name them.`);
  lines.push(
    '    # deny: "*" is left out: programs (such as gh or npm), code that builds addresses and instructions in plain words',
    '    # reach sites no file names. Add it once allow lists every site the Skill reaches.',
    // shell: false is never drafted either: a command in plain words or inline code is still a command.
    ...(code ? ['  shell: true'] : ['  # shell: false is left out: no code was found, but instructions in plain words can still ask for commands. Add it if the Skill never runs any.']),
  );

  const requires = existingRequires(input.skillMd);
  if (!requires.present) {
    if (binaries.length > 0) lines.push('requires:', `  binaries: ${yamlList(binaries)}`, tasks.overBudget ? `  # Well-known programs the check found in the first ${MAX_CODE_CHARS / 1024 / 1024} MiB of code; add any others the Skill runs.` : '  # Well-known programs the check found in the code; add any others the Skill runs.');
  } else if (requires.binaries === null) {
    blockers.push('the existing requires: in the SKILL.md frontmatter is not in USF form (binaries must be a list of text values and min_runtime_version a quoted text value); fix it before adding the draft');
  } else {
    const missing = binaries.filter((binary) => !requires.binaries!.includes(binary));
    if (missing.length > 0) lines.push(`# Your frontmatter already has requires:. Add to requires.binaries: ${yamlList(missing)}`);
  }

  // Not a blocker (the paste works), but the old block would no longer be the frontmatter.
  if (/^(?:\ufeff)?(?:[ \t]*\r?\n)+---[ \t]*\r?\n/u.test(input.skillMd)) lines.unshift('# SKILL.md starts with blank lines, so its --- block is not read as frontmatter. Remove the blank lines and add this to that block instead.');
  const shape = frontmatterBlocker(input.skillMd, input.reading);
  if (shape) blockers.push(shape);
  const text = lines.join('\n');
  // Whatever else could go wrong (the size and key limits, YAML forms), pasting is tried here and its result said.
  if (blockers.length === 0) {
    const pasted = pasteDraft(input.skillMd, text);
    const reading = readUsf(pasted);
    if (!reading.manifest) blockers.push(`pasted as it is, the declaration cannot be read: ${reading.error ?? 'no permissions block found'}`);
    else if (Buffer.byteLength(pasted) > MAX_SEARCHED_BYTES) blockers.push(`with the draft pasted, SKILL.md is larger than ${MAX_SEARCHED_BYTES} bytes, which the check cannot search; shorten it first`);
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

/** The top-level `permissions` pair of a frontmatter, read as YAML 1.2, with its place in the text; null when there is none. */
function permissionsPair(body: string): { doc: Document; pair: Pair; start: number; end: number } | null {
  const doc = parseDocument(body, { logLevel: 'error' });
  if (!isMap(doc.contents)) return null;
  const pair = doc.contents.items.find((item) => isScalar(item.key) && item.key.value === 'permissions');
  const keyRange = (pair?.key as { range?: [number, number, number] } | undefined)?.range;
  const valueRange = (pair?.value as { range?: [number, number, number] } | null | undefined)?.range;
  if (!pair || !keyRange || !valueRange) return null;
  return { doc, pair, start: keyRange[0], end: valueRange[2] };
}

/**
 * SKILL.md with a USF declaration in place: a draft (or an updated declaration) replaces the frontmatter's top-level
 * `permissions` key when there is one, and is added at the end of the frontmatter otherwise. Every other byte is kept,
 * except that the frontmatter's line ends become the ones its first line uses.
 */
export function applyDeclaration(skillMd: string, text: string): string {
  let span: ReturnType<typeof frontmatterSpan> = null;
  try { span = frontmatterSpan(skillMd); } catch { /* pasteDraft adds to what is there */ }
  const found = span === null ? null : permissionsPair(span.body);
  if (span === null || found === null) return pasteDraft(skillMd, text);
  const { body } = span;
  const keepBreak = body.slice(found.start, found.end).endsWith('\n') ? '\n' : '';
  const next = `${body.slice(0, found.start)}${text}${keepBreak}${body.slice(found.end)}`;
  const eol = skillMd[span.start - 2] === '\r' ? '\r\n' : '\n'; // the opening --- line's end
  return `${skillMd.slice(0, span.start)}${next.split('\n').join(eol)}${eol}${skillMd.slice(span.end)}`;
}

/**
 * For a declared Skill that fails the check: its `permissions` with the sites it does not list added to
 * network.allow and, when it has scripts or shell code, shell: true. Comments and every other key are kept. The result
 * is applied and read back; `blockers` says when it would not pass or would change anything else.
 */
export function updateDeclaration(skillMd: string, manifest: UsfManifest, missingHosts: readonly string[], needsShell: boolean): Draft {
  const failed = (why: string): Draft => ({ text: '# The check could not update the USF declaration; edit permissions in SKILL.md by hand.', blockers: [why] });
  let span: ReturnType<typeof frontmatterSpan>;
  try { span = frontmatterSpan(skillMd); } catch (error) { return failed(`the frontmatter cannot be read (${(error as Error).message})`); }
  const found = span === null ? null : permissionsPair(span.body);
  if (span === null || found === null) return failed('the frontmatter has no top-level permissions key this check can edit');
  const entries: string[] = [];
  for (const host of missingHosts) {
    try { entries.push(normalizeHostEntry(host)); } catch { return failed(`the site ${host.slice(0, 80)} cannot be written as an allow entry; add the site to permissions.network.allow by hand`); }
  }
  const { doc, pair } = found;
  try {
    // An alias would be replaced, not extended (its other users and its entries lost): left to the author.
    if (isAlias(pair.value) || isAlias(doc.getIn(['permissions', 'network'], true)) || isAlias(doc.getIn(['permissions', 'network', 'allow'], true))) return failed('permissions uses a YAML alias (*name); edit it by hand');
    if (!isMap(pair.value)) pair.value = doc.createNode({}); // `permissions:` with no value (read as {}): start its map
    const allow = doc.getIn(['permissions', 'network', 'allow'], true);
    if (isSeq(allow)) for (const entry of entries) allow.add(doc.createNode(entry));
    else if (entries.length > 0) doc.setIn(['permissions', 'network', 'allow'], doc.createNode(entries, { flow: true }));
    if (needsShell) doc.setIn(['permissions', 'shell'], true);
  } catch (error) {
    return failed(`permissions could not be edited (${String((error as Error).message).slice(0, 120)})`);
  }
  // A comment above `permissions:` lies before the replaced range, so the file keeps it: not printed again.
  if (isScalar(pair.key)) { pair.key.commentBefore = null; pair.key.spaceBefore = false; }
  const out = new Document();
  out.contents = new YAMLMap();
  out.contents.items.push(pair);
  const text = out.toString().replace(/\n$/u, '');

  // Read back: it must pass for these sites and shell, and change nothing else in the declaration or the frontmatter.
  const after = applyDeclaration(skillMd, text);
  const reading = readUsf(after);
  if (!reading.manifest) return { text, blockers: [`with the update applied, the declaration cannot be read: ${reading.error ?? 'no permissions found'}`] };
  const rest = (m: UsfManifest) => JSON.stringify({ ...m, network: { ...m.network, allow: [] }, shell: needsShell ? null : m.shell });
  // The whole frontmatter in both YAML readings, without the two fields the update may change: nothing else may differ
  // (a value the editor rewrote, such as 012 to 12, reads differently in YAML 1.1).
  const others = (md: string, version: '1.1' | '1.2') => {
    const value = (parseDocument(frontmatter(md) ?? '', { version, logLevel: 'error' }).toJS({ maxAliasCount: 50 }) ?? {}) as { permissions?: { network?: { allow?: unknown }; shell?: unknown } | null };
    const permissions = value.permissions ?? {}; // `permissions:` with no value reads as {} too
    if (permissions.network) { delete permissions.network.allow; if (Object.keys(permissions.network).length === 0) delete permissions.network; }
    if (needsShell) delete permissions.shell;
    return JSON.stringify({ ...value, permissions });
  };
  const kept = manifest.network.allow.every((entry) => reading.manifest!.network.allow.includes(entry));
  const blockers: string[] = [];
  if (missingHosts.some((host) => !hostAllowed(reading.manifest!.network.allow, host)) || (needsShell && reading.manifest.shell !== true)) blockers.push('with the update applied, the declaration still does not cover what the files show');
  else if (!kept || rest(reading.manifest) !== rest(manifest) || (['1.1', '1.2'] as const).some((version) => others(after, version) !== others(skillMd, version))) blockers.push('the update would change more than network.allow and shell; edit permissions in SKILL.md by hand');
  if (Buffer.byteLength(after) > MAX_SEARCHED_BYTES) blockers.push(`with the update applied, SKILL.md is larger than ${MAX_SEARCHED_BYTES} bytes, which the check cannot search; shorten it first`);
  return { text, blockers };
}
