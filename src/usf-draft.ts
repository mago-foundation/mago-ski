// The USF declaration Skill Check drafts for a Skill that has none. It is shown, never written: the publisher reviews
// it and pastes it into SKILL.md's frontmatter, which is what makes it their declaration.
//
// Rules, from the stress cases in tests/fixtures/draft-stress (failure-modes.json says why each exists):
// - network.allow lists every site the observed profile lists, so the pasted draft passes the check. A site that
//   cannot be written as an allow entry, or an address whose site is a template (https://api.<env>.example.com,
//   https://${HOST}/), adds "*"; every wildcard entry gets a comment saying why.
// - deny: "*" is never drafted. Programs (gh, npm, ssh), code that builds addresses and instructions in plain words
//   reach sites no file names; a host enforcing a too-short list would break the Skill for its users.
// - requires.binaries lists the programs shell, PowerShell and cmd code runs (src/usf-draft-shell.ts), and the
//   interpreters of #! scripts.
// - shell is true for scripts, shell code, any code block or file that is not plain data, workflow `run:` steps,
//   package.json scripts, MCP `command`s, transcripts with prompts, or files the check cannot search.
// - When pasting cannot give a declaration that passes (unsearched files, a frontmatter the USF reader refuses or
//   that is not a plain block of keys, an existing `requires` in another shape, the size limits), `blockers` says why.
import path from 'node:path';
import { parseDocument, isMap } from 'yaml';
import { MARKDOWN_EXTENSIONS, MAX_SEARCHED_BYTES, type ObservedProfile } from './profile.ts';
import { cmdPrograms, hasPrompts, powershellPrograms, shellPrograms } from './usf-draft-shell.ts';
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

type Dialect = 'sh' | 'powershell' | 'cmd';
const SHELL_EXTENSIONS = new Map<string, Dialect>([['.sh', 'sh'], ['.bash', 'sh'], ['.zsh', 'sh'], ['.ksh', 'sh'], ['.fish', 'sh'], ['.command', 'sh'], ['.ps1', 'powershell'], ['.psm1', 'powershell'], ['.bat', 'cmd'], ['.cmd', 'cmd']]);
const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'mksh']);
/** Code an agent could run that the profile's script list (a fixed spec) does not name. */
const CODE_EXTENSIONS = new Set(['.ipynb', '.tsx', '.jsx', '.dart', '.zig', '.nim', '.hs', '.lhs', '.clj', '.cljs', '.cljc', '.nix', '.gradle', '.command', '.vue', '.svelte',
  '.elm', '.erl', '.hrl', '.ml', '.mli', '.fs', '.fsx', '.cr', '.d', '.pas', '.f90', '.m', '.mm', '.coffee', '.raku', '.p6', '.tf', '.hcl', '.bicep', '.sql']);
/** Fence languages by dialect (the info string's first word, lower case). */
const FENCE_DIALECTS = new Map<string, Dialect>([
  ...['sh', 'bash', 'shell', 'zsh', 'fish', 'ksh', 'csh', 'tcsh', 'dash', 'ash', 'console', 'shellsession', 'shellscript', 'terminal', 'nushell', 'nu', 'bashrc', 'zshrc', 'profile',
    'sh-session', 'shell-session', 'bash-session', 'zsh-session', 'console-session', 'command', 'commandline', 'cli', 'term'].map((l) => [l, 'sh'] as [string, Dialect]),
  ...['powershell', 'ps1', 'pwsh', 'posh', 'ps1con', 'pscon', 'ps', 'psm1'].map((l) => [l, 'powershell'] as [string, Dialect]),
  ...['cmd', 'bat', 'batch', 'dosbatch', 'winbatch', 'dos'].map((l) => [l, 'cmd'] as [string, Dialect]),
]);
/** Fences that hold data or prose, not code an agent would run (their content is still checked for run steps and prompts). */
const DATA_FENCES = new Set(['', 'text', 'txt', 'plain', 'plaintext', 'md', 'markdown', 'json', 'jsonc', 'json5', 'yaml', 'yml', 'toml', 'ini', 'csv', 'tsv', 'xml', 'html',
  'css', 'svg', 'diff', 'patch', 'log', 'output', 'mermaid', 'graphql', 'env', 'properties', 'http']);

/** The fence's language: the info string's first word, lower case, without {. } decoration. */
function fenceLanguage(info: string): string {
  return /^\{?\.?([^\s{}=,]*)/u.exec(info.trim().toLowerCase())![1]!.replace(/^language-/u, '');
}

/** The dialect of a fence language, also for forms such as `bash title="x"` or `sh+session`. */
function dialectOf(language: string): Dialect | null {
  return FENCE_DIALECTS.get(language) ?? FENCE_DIALECTS.get(language.split(/[-_+.:]/u)[0]!) ?? null;
}
const isSession = (language: string, body: string) => /session|console|transcript|con$|^term/u.test(language) || hasPrompts(body);

/** Fenced code blocks of a Markdown file: language and body. Linear in the text. */
function fences(text: string): Array<{ language: string; body: string }> {
  const blocks: Array<{ language: string; body: string }> = [];
  let open: { char: string; length: number; language: string; prefix: string; quoted: boolean; indent: number; lines: string[] } | null = null;
  const prefixOf = (line: string) => /^(?:[ \t>]|[-*+][ \t]|[0-9]{1,9}[.)][ \t])*/u.exec(line)![0];
  const end = () => { blocks.push({ language: open!.language, body: open!.lines.join('\n') }); open = null; };
  for (const line of text.split(/\r?\n|\r/u)) {
    if (open !== null) {
      const o: { char: string; length: number; language: string; prefix: string; quoted: boolean; indent: number; lines: string[] } = open;
      // A fence also ends with its container: a blockquote line without >, or a list item's dedented line.
      const leftQuote = o.quoted && line.trim() !== '' && !/^[ \t]*>/u.test(line);
      const dedented = o.indent > 0 && line.trim() !== '' && /^[ \t]*/u.exec(line)![0].length < o.indent;
      if (leftQuote || dedented) end();
      else {
        const close = /^(`{3,}|~{3,})[ \t]*$/u.exec(line.slice(prefixOf(line).length));
        if (close && close[1]![0] === o.char && close[1]!.length >= o.length) { end(); continue; }
        o.lines.push(line.startsWith(o.prefix) ? line.slice(o.prefix.length) : line.replace(/^[ \t>]+/u, ''));
        continue;
      }
    }
    const prefix = prefixOf(line);
    const start = /^(`{3,}|~{3,})[ \t]*(.*)$/u.exec(line.slice(prefix.length));
    if (start && !(start[1]![0] === '`' && start[2]!.includes('`'))) {
      const body = prefix.replace(/[-*+]|[0-9]{1,9}[.)]/gu, (marker) => ' '.repeat(marker.length));
      open = { char: start[1]![0]!, length: start[1]!.length, language: fenceLanguage(start[2]!), prefix: body, quoted: prefix.includes('>'), indent: /^[ \t]*/u.exec(body)![0].length, lines: [] };
    }
  }
  if (open !== null) {
    // An unclosed fence runs to the end (CommonMark), but its body may hold the real blocks: read them too.
    const o: { language: string; lines: string[] } = open;
    blocks.push({ language: o.language, body: o.lines.join('\n') }, ...fences(o.lines.join('\n')));
  }
  return blocks;
}

/** Code outside fences: HTML <pre><code class="language-x">, indented transcripts, AsciiDoc and reStructuredText blocks. */
function otherBlocks(text: string, ext: string): Array<{ language: string; body: string }> {
  const blocks: Array<{ language: string; body: string }> = [];
  const html = (s: string) => s.replace(/&lt;/gu, '<').replace(/&gt;/gu, '>').replace(/&quot;/gu, '"').replace(/&#39;/gu, '\'').replace(/&amp;/gu, '&');
  // One pass: each <pre><code> is closed by the next </code>; once none is left, no later block can close either.
  const lower = text.toLowerCase();
  for (let at = lower.indexOf('<pre'); at >= 0; at = lower.indexOf('<pre', at)) {
    const open = /^<pre\b[^>]{0,200}>\s*<code\b([^>]{0,200})>/iu.exec(text.slice(at, at + 512));
    if (!open) { at += 4; continue; }
    const close = lower.indexOf('</code>', at + open[0].length);
    if (close < 0) break;
    blocks.push({ language: /language-([\w+-]+)/iu.exec(open[1]!)?.[1]?.toLowerCase() ?? '', body: html(text.slice(at + open[0].length, close)) });
    at = close + 7;
  }
  // Indented code blocks (four spaces or a tab, after a blank line, not inside a list item).
  if (MARKDOWN_EXTENSIONS.has(ext)) {
    let current: string[] | null = null;
    let previousBlank = true;
    let inList = false;
    let inFence = false;
    const flush = () => { if (current !== null) blocks.push({ language: hasPrompts(current.join('\n')) ? 'console' : 'sh', body: current.join('\n') }); current = null; };
    for (const line of text.split(/\r?\n/u)) {
      if (/^[ \t]{0,3}(?:`{3,}|~{3,})/u.test(line)) inFence = !inFence;
      const blank = line.trim() === '';
      const indented = /^(?: {4}|\t)/u.test(line);
      if (current !== null && !blank && !indented) flush();
      if (current !== null) current.push(line.replace(/^(?: {4}|\t)/u, ''));
      else if (!inFence && !inList && previousBlank && indented && !blank) current = [line.replace(/^(?: {4}|\t)/u, '')];
      if (!blank && !/^[ \t]/u.test(line)) inList = /^(?:[-*+]|[0-9]{1,9}[.)])[ \t]/u.test(line);
      previousBlank = blank;
    }
    flush();
  }
  if (ext === '.adoc' || ext === '.asciidoc') {
    // [source,lang] then a ---- (or ....) line, up to the same line again: one pass over the lines.
    const lines = text.split(/\r?\n/u);
    for (let k = 0; k < lines.length; k += 1) {
      const head = /^\[source,\s*([\w+-]+)/u.exec(lines[k]!);
      const fence = lines[k + 1]?.trim();
      if (!head || fence === undefined || !/^(?:-{4,}|\.{4,})$/u.test(fence)) continue;
      let end = k + 2;
      while (end < lines.length && lines[end]!.trim() !== fence) end += 1;
      blocks.push({ language: head[1]!.toLowerCase(), body: lines.slice(k + 2, end).join('\n') });
      k = end;
    }
  }
  if (ext === '.rst') {
    // `.. code-block:: lang`, then the indented (or blank) lines that follow: one pass over the lines.
    const lines = text.split(/\r?\n/u);
    for (let k = 0; k < lines.length; k += 1) {
      const head = /^\.\. (?:code-block|code|sourcecode)::[ \t]*([\w+-]*)/u.exec(lines[k]!);
      if (!head) continue;
      let end = k + 1;
      while (end < lines.length && (lines[end]!.trim() === '' || /^[ \t]/u.test(lines[end]!))) end += 1;
      blocks.push({ language: head[1]!.toLowerCase(), body: lines.slice(k + 1, end).map((line) => line.replace(/^[ \t]{3,4}/u, '')).join('\n') });
      k = end - 1;
    }
  }
  return blocks;
}

/** Commands inside data: workflow `run:` steps, package.json scripts, MCP server `command`s. Returns whether any were found. */
function commandsInData(text: string, programs: Set<string>): boolean {
  let found = false;
  for (const m of text.matchAll(/^[ \t]*-?[ \t]*run:[ \t]*(?:[|>][-+]?[ \t]*\r?\n((?:[ \t]+.*\r?\n?)+)|(.+))/gmu)) { found = true; shellPrograms(m[1] ?? m[2] ?? '', programs); }
  for (const m of text.matchAll(/"command"[ \t]*:[ \t]*"([^"\n]{1,200})"/gu)) { found = true; shellPrograms(m[1]!, programs); }
  const scripts = /"scripts"[ \t]*:[ \t]*\{([^{}]{0,100000})\}/u.exec(text);
  if (scripts) for (const m of scripts[1]!.matchAll(/"[^"\n]*"[ \t]*:[ \t]*"((?:[^"\\\n]|\\.){1,2000})"/gu)) { found = true; shellPrograms(m[1]!.replace(/\\"/gu, '"'), programs); }
  if (/\bPROGRAM\b\s*'/u.test(text)) found = true;
  return found;
}

function shebangInterpreter(text: string): string | null {
  const line = /^#!.*/u.exec(text)?.[0];
  if (line === undefined) return null;
  const words = line.slice(2).trim().split(/\s+/u);
  let k = 0;
  let name = path.posix.basename(words[k] ?? '');
  if (name === 'env') {
    k += 1;
    // env -S, env -i and VAR=value assignments come before the interpreter.
    while (words[k] !== undefined && (words[k]!.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[k]!))) k += 1;
    name = words[k] ?? '';
  }
  return /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u.test(name) ? name : null;
}

function programsIn(code: string, dialect: Dialect, session: boolean, into: Set<string>): void {
  if (dialect === 'powershell') powershellPrograms(code, into, 0, session);
  else if (dialect === 'cmd') cmdPrograms(code, into);
  else shellPrograms(code, into, session);
}

const depthOf = (block: { nested?: boolean }) => (block.nested ? 1 : 0);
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
  if (text === null) {
    return null;
  }
  if (reading.error) return `fix the SKILL.md frontmatter first: the USF reader refuses it (${reading.error})`;
  const doc = parseDocument(text);
  if (doc.contents === null) return null; // empty, or only comments
  if (!isMap(doc.contents)) return 'the SKILL.md frontmatter is not a block of keys; write it as one "key: value" per line before adding the draft';
  if (doc.contents.flow) return 'the SKILL.md frontmatter is written as { ... }; write it as one "key: value" per line before adding the draft';
  const firstKeyLine = text.split('\n').find((line) => line.trim() !== '' && !line.trimStart().startsWith('#'));
  if (firstKeyLine !== undefined && /^\s/u.test(firstKeyLine)) return 'the SKILL.md frontmatter keys are indented; start each top-level key at the beginning of its line before adding the draft';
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
      value = parseDocument(text, { version, merge: version === '1.1' }).toJS({ maxAliasCount: 50 });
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
  const blockers = [...input.gaps.map((gap) => `the check cannot search ${gap}; a declaration fails until it can`)];

  const allow = new Set<string>();
  const wildcards: string[] = [];
  const unwritable: string[] = [];
  for (const host of input.profile.web_hosts) {
    try {
      const entry = normalizeHostEntry(host);
      allow.add(entry);
      if (entry.includes('*')) wildcards.push(entry);
    } catch {
      unwritable.push(host);
    }
  }
  // An address whose site is a template names a site that is not fixed: https://api.<env>.example.com, https://example.{tld}/.
  const templated: string[] = [];
  for (const text of input.texts.values()) {
    for (const m of text.matchAll(/https?:\/\/[^\s/?#"'`()]{0,253}?(?:<[^>\s]{0,64}>|\{\{?[^}\s]{0,64}\}?\}|\[[^\]\s]{0,64}\]|%\(?[a-z_]{0,32}\)?[sd]|\$\{?[A-Za-z_])/gu)) {
      if (templated.length < 3) templated.push(m[0].slice(0, 60));
      else break;
    }
  }
  if (unwritable.length > 0 || templated.length > 0) allow.add('*');

  const programs = new Set<string>();
  let code = input.profile.scripts.length > 0 || input.gaps.length > 0;
  for (const file of input.files) {
    const text = input.texts.get(file.path);
    if (text === undefined) continue;
    const ext = path.posix.extname(file.path).toLowerCase();
    const interpreter = shebangInterpreter(text);
    if (interpreter !== null) { programs.add(interpreter); code = true; }
    if (CODE_EXTENSIONS.has(ext)) code = true;
    const dialect = SHELL_EXTENSIONS.get(ext) ?? (interpreter !== null && SHELL_INTERPRETERS.has(interpreter) ? 'sh' : null);
    if (dialect) { code = true; programsIn(text, dialect, false, programs); }
    if (['.json', '.yml', '.yaml'].includes(ext) && commandsInData(text, programs)) code = true;
    if (MARKDOWN_EXTENSIONS.has(ext) || ext === '.adoc' || ext === '.asciidoc' || ext === '.rst' || ext === '.html' || ext === '.htm') {
      const blocks: Array<{ language: string; body: string; nested?: boolean }> = [...(MARKDOWN_EXTENSIONS.has(ext) ? fences(text) : []), ...otherBlocks(text, ext)];
      for (const block of blocks) {
        const dialectOfBlock = dialectOf(block.language);
        if (dialectOfBlock) { code = true; programsIn(block.body, dialectOfBlock, isSession(block.language, block.body), programs); continue; }
        if (!DATA_FENCES.has(block.language)) { code = true; continue; }
        // A data fence that swallowed the fences after it (CommonMark) still holds them: read those too, one level deep.
        if (depthOf(block) === 0 && /^[ \t]*(?:`{3,}|~{3,})[ \t]*\S/mu.test(block.body)) blocks.push(...fences(block.body).map((inner) => Object.assign(inner, { nested: true })));
        // Data blocks: a transcript with prompts, workflow run: steps or MCP commands are code too.
        if (hasPrompts(block.body)) { code = true; shellPrograms(block.body, programs, true); }
        if (commandsInData(block.body, programs)) code = true;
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
  // Wildcards grant more than one site, so each reason is said; names are reduced to plain characters.
  const shown = (values: string[]) => values.slice(0, 3).map((value) => value.slice(0, 60).replace(/[^\w.:/<>{}[\]%$*-]/gu, '?')).join(', ');
  if (wildcards.length > 0) lines.push(`    # ${shown(wildcards)}: the files name addresses with a wildcard site. Narrow these if the Skill does not need them.`);
  if (unwritable.length > 0) lines.push(`    # "*": the files name sites that cannot be written as an allow entry (${shown(unwritable)}). List the real sites instead if you know them.`);
  if (templated.length > 0) lines.push(`    # "*": the files build addresses whose site is a template (${shown(templated)}). List the real sites instead if you know them.`);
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
