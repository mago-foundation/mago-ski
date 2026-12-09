// OWASP Universal Skill Format (USF) v1.0: the optional `permissions` and `requires` blocks of a SKILL.md frontmatter.
// Real Skills write ordinary YAML, so the frontmatter is read with a full YAML parser. Readers disagree on some plain
// values (YAML 1.1, used by PyYAML, reads `yes`, `on` and dates as non-text; YAML 1.2 does not), so the declaration is
// read under both rules, and a field whose two readings differ is reported as ambiguous instead of being guessed.
import { CST, Lexer, parseDocument } from 'yaml';

export const USF_FORMAT = 'owasp.usf/v1.0';

/** Frontmatter larger than this is not read. */
export const MAX_FRONTMATTER_BYTES = 64 * 1024;
const MAX_ALIASES = 50;
/** Real frontmatter has tens of keys; the YAML parser's cost grows faster than linearly with thousands. */
const MAX_KEYS = 2_000;
const MAX_HOST_CHARS = 253;
/** Deeper nesting than this is refused: PyYAML stops near 500 levels, and nothing in a frontmatter needs more. */
const MAX_DEPTH = 64;

export interface UsfManifest {
  files: { read: string[]; write: string[]; deny_write: string[] };
  network: { allow: string[]; deny: string | null };
  shell: boolean | null;
  tools: string[];
  requires: { binaries: string[]; min_runtime_version: string | null };
  /** Keys this reader does not know; they are listed, not enforced. */
  unknownKeys: string[];
}

export interface UsfReading {
  /** The declaration, when the frontmatter has a `permissions` block that reads the same under YAML 1.1 and 1.2. */
  manifest: UsfManifest | null;
  /** Whether the frontmatter has a `permissions` key at all. */
  declared: boolean;
  /** Why the frontmatter or the declaration could not be read; null when it could. */
  error: string | null;
  /** Fields whose YAML 1.1 and YAML 1.2 readings differ. */
  ambiguous: string[];
}

export class UsfError extends Error {}

const hostPattern = /^(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?$/u;
const ipv6Pattern = /^\[[0-9a-f:.]+\]$/u;

/**
 * The frontmatter text between the opening and the closing `---`, or null when SKILL.md has none.
 * Lines end at LF or CRLF, as in the Markdown frontmatter convention hosts follow.
 */
export function frontmatter(skillMd: string): string | null {
  return frontmatterSpan(skillMd)?.body ?? null;
}

/** The frontmatter as frontmatter() reads it, with where its lines start and end in SKILL.md (end: the closing --- line). */
export function frontmatterSpan(skillMd: string): { start: number; end: number; body: string } | null {
  const bom = skillMd.startsWith('\ufeff') ? 1 : 0;
  const text = skillMd.slice(bom);
  const open = /^---[ \t]*\r?\n/u.exec(text);
  if (!open) return null;
  // Line by line from the opening line, never past the size limit: a huge SKILL.md is not split into lines first.
  const start = open[0].length;
  const closing = /---[ \t]*(?:\r?\n|$)/uy;
  let pos = start;
  for (;;) {
    closing.lastIndex = pos;
    if (closing.test(text)) break;
    const nl = text.indexOf('\n', pos);
    // UTF-16 units never outnumber UTF-8 bytes, so more units than the limit is too large.
    if ((nl < 0 ? text.length : nl) - start > MAX_FRONTMATTER_BYTES) throw new UsfError(`SKILL.md frontmatter is larger than ${MAX_FRONTMATTER_BYTES} bytes`);
    if (nl < 0) throw new UsfError('SKILL.md frontmatter has no closing --- line');
    pos = nl + 1;
  }
  const body = text.slice(start, pos).replace(/\r?\n$/u, '').replace(/\r\n/gu, '\n');
  if (Buffer.byteLength(body) > MAX_FRONTMATTER_BYTES) throw new UsfError(`SKILL.md frontmatter is larger than ${MAX_FRONTMATTER_BYTES} bytes`);
  return { start: bom + start, end: bom + pos, body };
}

/**
 * A token pass before parsing. It refuses the YAML forms where the readers in use disagree, or where this
 * parser accepts what PyYAML rejects: directives and document markers (`%YAML 1.1` would override the version a
 * reading asks for), tags, `?` keys, collections as keys and a tab before `:`. It also bounds the work.
 */
function requireSimpleYaml(text: string): void {
  let keys = 0;
  let anchors = 0;
  let previousSolid = 'start';
  let previousSource = '';
  let flowDepth = 0;
  let pendingMergeValue = false;
  let lineIndent = 0;
  let lineStart = true;
  let openerIndent = -1;
  const anchorNames = new Set<string>();
  const history: string[] = [];
  // Controls and the characters YAML 1.1 (PyYAML) reads as line breaks but YAML 1.2 does not. Tabs are checked below.
  // C1 controls and the noncharacters U+FFFE and U+FFFF too: PyYAML refuses them as unprintable.
  if (/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u2028\u2029\ufeff\ufffe\uffff]/u.test(text)) throw new UsfError('the frontmatter holds a control character, a Unicode line break (U+0085, U+2028, U+2029), a byte order mark (U+FEFF, which libyaml readers skip at the start of a line) or U+FFFE/U+FFFF');
  for (const source of new Lexer().lex(text)) {
    const type = CST.tokenType(source) ?? '';
    // A | or > block's text arrives as one token after its header; tabs are fine there and refused everywhere else.
    const blockText = history.length >= 3 && history[history.length - 3] === 'block-scalar-header' && history[history.length - 2] === 'newline' && history[history.length - 1] === 'scalar';
    if (type === 'space' && source.includes('\t') && !blockText) throw new UsfError('the frontmatter has a tab outside quoted or | > text; PyYAML refuses it');
    // A plain value or key (the lexer gives it no type) with a tab: PyYAML refuses it; quoted text may hold tabs.
    if (type === '' && source.includes('\t') && !/^["']/u.test(source)) throw new UsfError('the frontmatter has a tab in an unquoted value or key; PyYAML refuses it');
    // js-yaml refuses a line inside [ ] or { } indented no deeper than the line that opened it (deficient indentation).
    if (type === 'newline') { lineStart = true; lineIndent = 0; }
    else if (lineStart && type === 'space') lineIndent = source.replace(/\n[\s\S]*$/u, '').length;
    else if (lineStart && type !== 'comment') {
      lineStart = false;
      if (flowDepth > 0 && lineIndent <= openerIndent) throw new UsfError('a line inside a [ ] or { } list is not indented deeper than its key; js-yaml refuses it');
    }
    history.push(type);
    if (history.length > 3) history.shift();
    if (type === 'directive-line' || type === 'doc-start' || type === 'doc-end') throw new UsfError('the frontmatter holds a YAML directive or a document marker (%, --- or ...); remove it');
    if (type === 'tag') throw new UsfError(`the frontmatter uses the YAML tag ${source.slice(0, 40)}; tags are not accepted, because YAML readers resolve them differently`);
    if (type === 'explicit-key-ind') throw new UsfError('the frontmatter uses a "?" key; write keys as plain text');
    if (type === 'flow-seq-start' || type === 'flow-map-start') { if (flowDepth === 0) openerIndent = lineIndent; flowDepth += 1; if (flowDepth > MAX_DEPTH) throw new UsfError(`the frontmatter nests lists or maps more than ${MAX_DEPTH} levels deep`); }
    if (type === 'flow-seq-end' || type === 'flow-map-end') flowDepth = Math.max(0, flowDepth - 1);
    // Forms PyYAML cannot load although this parser can: a host using it would see no declaration at all.
    if (type === 'map-value-ind' && (previousSource.length > 1024 || previousSource.includes('\n'))) throw new UsfError('the frontmatter has a key longer than 1024 characters or spanning lines; PyYAML refuses it');
    if ((type === 'anchor' || type === 'alias') && !/^[&*][A-Za-z0-9_-]+$/u.test(source)) throw new UsfError(`the anchor name ${source.slice(0, 40)} uses characters PyYAML refuses; use letters, digits, - and _`);
    // << is a merge key only before a colon; as a value PyYAML refuses it.
    if (pendingMergeValue && type !== 'space' && type !== 'map-value-ind') throw new UsfError('the frontmatter has the value <<, which PyYAML refuses; quote it');
    if (type !== 'space') pendingMergeValue = type === '' && source === '<<';
    // In a flow collection PyYAML reads ?x as a key (a map); this parser reads text.
    if (type === '' && flowDepth > 0 && source.startsWith('?')) throw new UsfError(`the frontmatter has ${source.slice(0, 20)} in a [ ] or { } list, which PyYAML reads as a key; quote it`);
    if (type === '' && (source === '=' || source.startsWith(':'))) throw new UsfError(`the frontmatter has the value ${source.slice(0, 20)}, which PyYAML refuses or reads differently; quote it`);
    if (type === '' && /^\d{4}-\d\d?-\d\d?(?:[Tt]|[ \t]+)\d\d?:\d\d:\d\d(?:\.\d*)?[ \t]*(?:Z|[-+]\d\d?(?::?\d\d)?)?$/u.test(source)) {
      const offset = /[-+](\d\d?)(?::?\d\d)?$/u.exec(source);
      if (/\.(?:[ \t]|Z|[-+]|$)/u.test(source) || (offset && Number(offset[1]) > 23)) throw new UsfError(`the timestamp ${source.slice(0, 40)} reads differently in PyYAML; quote it`);
    }
    // Values PyYAML resolves and then cannot build (ValueError, not a YAMLError: hosts read no declaration at all):
    // impossible dates and times, integers with no digits (0x_) and integers past Python's 4,300-digit limit.
    if (type === '') {
      const date = /^(\d{4})-(\d\d?)-(\d\d?)(?:(?:[Tt]|[ \t]+)(\d\d?):\d\d:\d\d)?/u.exec(source);
      if (date) {
        const [y, mo, d, h] = [Number(date[1]), Number(date[2]), Number(date[3]), date[4] === undefined ? 0 : Number(date[4])];
        const day = new Date(Date.UTC(y, mo - 1, d));
        if (mo < 1 || mo > 12 || d < 1 || day.getUTCDate() !== d || day.getUTCMonth() !== mo - 1 || h > 23) throw new UsfError(`the date ${source.slice(0, 40)} does not exist, and PyYAML refuses it; quote it`);
      }
      if (/^[-+]?0[xXoObB]?_+$/u.test(source) || (/^[-+]?[0-9][0-9_]*$/u.test(source) && source.replace(/[^0-9]/gu, '').length > 4300)) throw new UsfError(`the number ${source.slice(0, 40)} cannot be read by PyYAML; quote it`);
    }
    if (type === 'map-value-ind') {
      // A key is plain or quoted text; "name": x is ordinary YAML that every reader takes the same way.
      if (!['', 'double-quoted-scalar', 'single-quoted-scalar', 'flow-seq-end', 'flow-map-end'].includes(previousSolid)) throw new UsfError('the frontmatter has a ":" without a key');
      if (previousSolid === 'flow-seq-end' || previousSolid === 'flow-map-end') throw new UsfError('the frontmatter uses a list or map as a key; write keys as plain text');
      keys += 1;
      if (keys > MAX_KEYS) throw new UsfError(`the frontmatter has more than ${MAX_KEYS} keys`);
    }
    if (type === 'anchor') {
      // PyYAML refuses an anchor defined twice; other readers keep one or the other.
      if (anchorNames.has(source)) throw new UsfError(`the frontmatter defines the anchor ${source.slice(0, 40)} twice`);
      anchorNames.add(source);
    }
    if (type === 'anchor' || type === 'alias') {
      anchors += 1;
      if (anchors > MAX_ALIASES) throw new UsfError(`the frontmatter has more than ${MAX_ALIASES} anchors and aliases`);
    }
    if (type !== 'space') { previousSolid = type; previousSource = source; }
  }
  if (pendingMergeValue) throw new UsfError('the frontmatter has the value <<, which PyYAML refuses; quote it');
}

/** Whether a value nests deeper than `limit` (iterative, so a deep value cannot overflow the stack here). */
function depthOver(value: unknown, limit: number): boolean {
  const stack: Array<[unknown, number]> = [[value, 0]];
  while (stack.length > 0) {
    const [item, depth] = stack.pop()!;
    if (typeof item !== 'object' || item === null) continue;
    if (depth >= limit) return true;
    for (const child of Object.values(item)) stack.push([child, depth + 1]);
  }
  return false;
}

/**
 * Whether a frontmatter the reader refuses may still hold a `permissions` key for another reader. Fail closed: a key
 * line in any form, or a lenient YAML 1.1 or 1.2 reading (with merges, aliases, flow maps, escapes) or a JSON reading
 * that has the key, counts; so does any text that mentions it when no lenient reading succeeds or the text is too
 * large to read. Prose such as "file permissions: read" in a value of a readable frontmatter does not count.
 */
/**
 * Whether lenient YAML parsing of this text stays cheap: at most 64 KiB, flow nesting of at most 64 levels and at most
 * 50 explicit ? keys. The parser's cost grows faster than linearly (a few hundred nested { took seconds), so text that
 * fails this is treated as unreadable. One linear scan.
 */
export function yamlParseable(text: string): boolean {
  if (text.length > 64 * 1024) return false;
  let depth = 0;
  let explicit = 0;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i]!;
    if (c === '{' || c === '[') { depth += 1; if (depth > 64) return false; }
    else if (c === '}' || c === ']') depth = Math.max(0, depth - 1);
    else if (c === '?' && (i === 0 || /[\s,[{]/u.test(text[i - 1]!)) && /[\s]/u.test(text[i + 1] ?? ' ')) { explicit += 1; if (explicit > 50) return false; }
  }
  return true;
}

/** Whether PyYAML would refuse the text: a form this reader refuses for PyYAML, or a YAML error (bounded cost). */
function pyyamlRefuses(text: string): boolean {
  try { requireSimpleYaml(text); } catch { return true; }
  if (!yamlParseable(text)) return true;
  try { return parseDocument(text, { version: '1.1', uniqueKeys: false, logLevel: 'error' }).errors.length > 0; } catch { return true; }
}

/** `pyyamlFails`: PyYAML refuses the text, so a host may fall back to splitting lines (Hermes). */
function mayDeclare(raw: string, pyyamlFails = true): boolean {
  // Every line break any reader honours (PyYAML: CR alone and U+0085 too) is a line break here.
  // Byte order marks are dropped: libyaml readers (python-frontmatter, Ruby, serde_yaml) skip one at a line start.
  // Vertical tab, form feed and U+001C-U+001E too: Python's str.splitlines() breaks lines there.
  const text = raw.replace(/\r\n?|[\u000b\u000c\u001c-\u001e\u0085\u2028\u2029]/gu, '\n').replace(/\ufeff/gu, '');
  // A top-level key line (column 0: a block frontmatter's keys start there; indented text is a value).
  const keyLine = /^(?:\?[ \t]*)?(?:[!&][^\s]*[ \t]+)*["']?permissions["']?[ \t]*(?::|=|$)|^\[permissions[\].\]]/mu;
  if (keyLine.test(text)) return true;
  // An indented permissions key line: a host that falls back to splitting lines at their first colon (Hermes, when
  // PyYAML refuses the text) reads it as a key.
  // Any leading whitespace Python strips (U+00A0, U+3000, …).
  if (pyyamlFails && /^[^\S\n]+["']?permissions["']?[^\S\n]*:/mu.test(text)) return true;
  // Hermes's own reading: lines split at \n only, each key stripped with Python's strip() (which also removes
  // U+001C-U+001F, U+0085, VT, FF and U+2028/9): a permissions key there counts too.
  if (pyyamlFails) {
    // The two classes are disjoint ([^\S\n] already holds VT, FF, U+2028 and U+2029), and each line is tested on its
    // own without the m flag: linear, and ^ does not match after U+2028/U+2029, which Hermes does not split on.
    const hermesKey = /^(?:[^\S\n]|[\u001c-\u001f\u0085])*["']?permissions["']?(?:[^\S\n]|[\u001c-\u001f\u0085])*:/u;
    if (raw.replace(/\r\n?/gu, '\n').replace(/\ufeff/gu, '').split('\n').some((line) => hermesKey.test(line))) return true;
  }
  // A list, map or alias used as a key ([ permissions ]:, ? - permissions, *k :): js-yaml reads a one-item list key
  // as its item, so such a frontmatter is searched whole.
  if (/^[ \t]*(?:\?[ \t]*)?(?:[&!]\S*[ \t]+)*(?:[[{]|-[ \t])|^[ \t]*\?[ \t]*$|^[ \t]*\*[^\s:]+[ \t]*:/mu.test(text.replace(/^[ \t]*-[ \t].*$/gmu, ''))) return namesPermissions(text);
  // Lenient YAML readings cost more than linear time: above 64 KiB, the decoded word decides (fail closed).
  if (text.length > 64 * 1024) return namesPermissions(text);
  // Thousands of tags, anchors or aliases make the YAML library build an error object for each: bounded work, the
  // decoded word decides (fail closed). Real frontmatter has a handful.
  if ((text.match(/(?:^|[\s[{,])[!&*]/gu)?.length ?? 0) > 500) return namesPermissions(text);
  const hasKey = (value: unknown) => isMap(value) && Object.keys(value).some((key) => key.normalize('NFKC').replace(/[\u200b-\u200f\u2060\ufeff]/gu, '').trim().toLowerCase() === 'permissions');
  // Lenient readings of the whole text and of the part before a first --- (where some hosts end the frontmatter).
  // A reading with errors may have dropped the key (the parser recovers into a different map): it counts as unreadable.
  const cut = text.indexOf('---');
  let readable = false;
  // Only readings of the whole text decide that it is readable; the part before a --- can only reveal a key.
  for (const part of cut >= 0 ? [text, text.slice(0, cut)] : [text]) {
    const whole = part === text;
    if (!yamlParseable(part)) continue;
    for (const version of ['1.1', '1.2'] as const) {
      try {
        const doc = parseDocument(part, { version, merge: version === '1.1', uniqueKeys: false, strict: false, logLevel: 'error' });
        const value = doc.toJS({ maxAliasCount: MAX_ALIASES }) as unknown;
        if (hasKey(value)) return true;
        if (doc.errors.length === 0 && whole) readable = true;
      } catch {
        // try the next reading
      }
    }
    try {
      if (hasKey(JSON.parse(part))) return true;
      if (whole) readable = true;
    } catch {
      // not JSON
    }
  }
  if (readable) return false;
  // Unreadable as YAML: no YAML host loads it, and line-based readers take each top-level key's value as text. The word
  // search leaves out those values (plain, quoted or block, with their indented continuation lines) and comments.
  // A frontmatter written as one flow map or list, or using <<, is searched whole: its keys may sit on any line.
  // Also behind an anchor or tag (&a {, !!map {), and a << merge key (a heredoc << in a value is text).
  // Linear: a comment starts only after whitespace, so a tag or anchor (any characters, # included) cannot overlap it.
  if (/^\s*(?:#[^\n]*\n\s*)*(?:[&!]\S*\s+(?:#[^\n]*\n\s*)*)*[{[|>]/u.test(text) || /<<[ \t]*:/u.test(text)) return namesPermissions(text);
  // Values (plain, quoted, flow or block, at any depth) are left out, unless a flow value holds a key: permissions: x.
  // Kept: a flow value holding a key (permissions: x), and anchored, aliased or tagged values (an alias may be a key).
  const value = (v: string) => (/^[&*!]/u.test(v) || (/^[[{]/u.test(v) && namesPermissions(v) && v.includes(':')) ? v : '');
  let scalar = false;
  const kept = text.split('\n').map((raw) => {
    const line = raw.replace(/(^|[ \t])#.*$/u, '$1');
    if (/^[^\s#]/u.test(line)) {
      const pair = /^([^\s:#][^:]*:)(?:[ \t]+(.*))?$/u.exec(line);
      scalar = pair !== null && pair[2] !== undefined && pair[2] !== '';
      return pair ? `${pair[1]} ${scalar ? value(pair[2]!) : ''}` : line;
    }
    if (scalar && line.trim() !== '') return '';
    const nested = /^([ \t]*(?:-[ \t]+)?[^\s:#-][^:]*:)(?:[ \t]+(.*))?$/u.exec(line);
    if (nested) return `${nested[1]} ${nested[2] === undefined ? '' : value(nested[2])}`;
    // A list item without a key is a value.
    if (/^[ \t]*-[ \t]/u.test(line)) return value(line);
    return line;
  });
  return namesPermissions(kept.join('\n'));
}

const PY_SPACE_ALL = /[\s\u0085\u001c-\u001f]/gu;
/** Whether a Hermes-style reader (^---\s*\n(.*?)\n---\s*\n with Python's \s, DOTALL) finds a block naming permissions. */
function hermesDeclares(skillMd: string): boolean {
  // The regex ^---\s*\n(.*?)\n---\s*\n run by hand, linear: the opener's \s* ends at the last \n of its whitespace
  // run (a block cannot start inside whitespace with no -), then the first \n--- whose following whitespace holds a \n.
  const space = /[\s\u0085\u001c-\u001f]/u;
  let i = skillMd.startsWith('\ufeff') ? 1 : 0;
  if (!skillMd.startsWith('---', i)) return false;
  i += 3;
  let lastBreak = -1;
  while (i < skillMd.length && space.test(skillMd[i]!)) { if (skillMd[i] === '\n') lastBreak = i; i += 1; }
  if (lastBreak < 0) return false;
  // The closing \n--- comes after the opener's \n (an earlier opener end only finds whitespace as the block).
  for (let at = skillMd.indexOf('\n---', lastBreak + 1); at >= 0; at = skillMd.indexOf('\n---', at + 1)) {
    let j = at + 4;
    let broke = false;
    while (j < skillMd.length && space.test(skillMd[j]!)) { if (skillMd[j] === '\n') { broke = true; break; } j += 1; }
    // The block is read as such a host reads it (keys, not words): prose that mentions permissions declares nothing.
    if (broke) { const block = skillMd.slice(lastBreak + 1, at); return namesPermissions(block) && mayDeclare(block, pyyamlRefuses(block)); }
  }
  return false;
}

/** Leading characters frontmatter splitters skip (python-frontmatter strips all whitespace, BOMs and controls). */
const LEADING = /^[\s\u0000-\u001f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]*/u;

/**
 * Whether text names `permissions` once decoded the way YAML, JSON and TOML readers decode keys: escapes (\x73,
 * \u0073, \U00000073), folded quoted lines (per\<newline>missions), NFKC forms and zero-width characters. Used where
 * no reading can tell (fail-closed-declarations): any spelling of the word counts, and stray escapes do not. Linear.
 */
export function namesPermissions(text: string): boolean {
  const decoded = text
    .replace(/\\\r?\n[ \t]*/gu, '')
    .replace(/\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})/gu, (_, x?: string, u?: string, w?: string) => {
      const code = Number.parseInt((x ?? u ?? w)!, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .normalize('NFKC')
    .replace(/[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]/gu, '');
  return decoded.includes('permissions');
}

/**
 * Whether a SKILL.md starts with something other hosts' frontmatter splitters read and this reader does not, and that
 * may declare: `---js` blocks always (code a host may run); blank lines or other characters before a plain `---`: the
 * block up to its closing line names permissions; ----, `--- x`, `+++` or `{`: the file names permissions anywhere
 * (these openers are not ordinary Skill files, and splitters disagree on where their blocks end).
 */
function nearDeclares(skillMd: string): boolean {
  const text = skillMd.replace(/\r\n?|[\u0085\u2028\u2029]/gu, '\n');
  const lead = LEADING.exec(text)![0].length;
  const rest = text.slice(lead);
  const m = /^(---+|\+\+\+|\{)([^\n]*)/u.exec(rest);
  if (!m) return false;
  if (m[1]!.startsWith('-') && /^[ \t]*(?:js|javascript|coffee|coffeescript)\b/iu.test(m[2]!)) return true;
  if (m[1] === '---' && m[2]!.trim() === '') {
    const block = rest.slice(m[0].length);
    const close = /\n---[ \t]*(?:\n|$)/u.exec(block);
    return mayDeclare(close ? block.slice(0, close.index) : block);
  }
  return namesPermissions(rest);
}

function readYaml(text: string, version: '1.1' | '1.2'): unknown {
  // Duplicate keys are an error: readers keep different copies (PyYAML the last, others the first or none).
  const doc = parseDocument(text, { version, uniqueKeys: true, prettyErrors: false, logLevel: 'error' });
  const error = doc.errors[0];
  if (error) throw new UsfError(`the frontmatter is not valid YAML ${version}: ${error.message.split('\n')[0]}`);
  try {
    // Alias expansion is capped, so a few lines cannot expand into a huge value.
    const value: unknown = doc.toJS({ maxAliasCount: MAX_ALIASES });
    if (depthOver(value, MAX_DEPTH)) throw new UsfError(`the frontmatter nests lists or maps more than ${MAX_DEPTH} levels deep`);
    return value;
  } catch (error) {
    throw new UsfError(`the frontmatter could not be read as YAML ${version}: ${(error as Error).message}`);
  }
}

type Plain = { [key: string]: unknown };
const isMap = (value: unknown): value is Plain => typeof value === 'object' && value !== null && !Array.isArray(value) && !(value instanceof Date);

function stringList(value: unknown, label: string): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || !value.every((item): item is string => typeof item === 'string'))
    throw new UsfError(`${label} must be a list of text values`);
  return value;
}

function section(value: unknown, label: string, known: readonly string[], unknownKeys: string[]): Plain {
  if (value === undefined || value === null) return {};
  if (!isMap(value)) throw new UsfError(`${label} must be a block of keys`);
  for (const key of Object.keys(value)) if (!known.includes(key)) unknownKeys.push(`${label}.${key}`);
  return value;
}

/** A `network.allow` entry: a host name, `*.` plus a host name (its subdomains), a bracketed IPv6 address, or `*` (any host). */
export function normalizeHostEntry(entry: string): string {
  const trimmed = entry.trim();
  // ASCII only before case folding: toLowerCase() turns some non-ASCII letters (the Kelvin sign) into ASCII ones.
  const host = /^[\x21-\x7e]+$/u.test(trimmed) ? trimmed.toLowerCase() : '';
  if (host === '*') return host;
  if (host.replace(/\.$/u, '').length > MAX_HOST_CHARS || !(hostPattern.test(host) || ipv6Pattern.test(host)))
    throw new UsfError(`permissions.network.allow entry "${entry.slice(0, 80)}" is not a host name (write api.example.com, not a URL)`);
  if (ipv6Pattern.test(host)) {
    // The same normal form the profile's URL parser gives (it rewrites, for example, IPv4-mapped addresses).
    try {
      return new URL(`http://${host}/`).hostname;
    } catch {
      throw new UsfError(`permissions.network.allow entry "${entry.slice(0, 80)}" is not an IPv6 address`);
    }
  }
  return host.endsWith('.') ? host.slice(0, -1) : host;
}

/** The declaration in one YAML reading of the frontmatter. */
function declaration(document: Plain): UsfManifest {
  const unknownKeys: string[] = [];
  const permissions = section(document.permissions, 'permissions', ['files', 'network', 'shell', 'tools'], unknownKeys);
  const files = section(permissions.files, 'permissions.files', ['read', 'write', 'deny_write'], unknownKeys);
  const network = section(permissions.network, 'permissions.network', ['allow', 'deny'], unknownKeys);
  const requires = section(document.requires, 'requires', ['binaries', 'min_runtime_version'], unknownKeys);
  const shell = permissions.shell ?? null;
  if (shell !== null && typeof shell !== 'boolean') throw new UsfError('permissions.shell must be true or false');
  const deny = network.deny ?? null;
  if (deny !== null && typeof deny !== 'string') throw new UsfError('permissions.network.deny must be a text value such as "*"');
  const minRuntime = requires.min_runtime_version ?? null;
  if (minRuntime !== null && typeof minRuntime !== 'string') throw new UsfError('requires.min_runtime_version must be a text value');
  return {
    files: {
      read: stringList(files.read, 'permissions.files.read'),
      write: stringList(files.write, 'permissions.files.write'),
      deny_write: stringList(files.deny_write, 'permissions.files.deny_write'),
    },
    network: { allow: [...new Set(stringList(network.allow, 'permissions.network.allow').map(normalizeHostEntry))].sort(), deny },
    shell,
    tools: stringList(permissions.tools, 'permissions.tools'),
    requires: { binaries: stringList(requires.binaries, 'requires.binaries'), min_runtime_version: minRuntime },
    unknownKeys: unknownKeys.sort(),
  };
}

type Outcome = { manifest: UsfManifest } | { error: string };

function attempt(read: () => UsfManifest): Outcome {
  try {
    return { manifest: read() };
  } catch (error) {
    if (error instanceof UsfError) return { error: error.message };
    throw error;
  }
}

const FIELDS: ReadonlyArray<[string, (m: UsfManifest) => unknown]> = [
  ['permissions.shell', (m) => m.shell],
  ['permissions.network.allow', (m) => m.network.allow],
  ['permissions.network.deny', (m) => m.network.deny],
  ['permissions.files.read', (m) => m.files.read],
  ['permissions.files.write', (m) => m.files.write],
  ['permissions.files.deny_write', (m) => m.files.deny_write],
  ['permissions.tools', (m) => m.tools],
  ['requires.binaries', (m) => m.requires.binaries],
  ['requires.min_runtime_version', (m) => m.requires.min_runtime_version],
];

/**
 * Reads the USF declaration from SKILL.md. Never throws on Skill content: a Skill without frontmatter, with
 * frontmatter that is not YAML, or without a `permissions` block simply has no declaration, and `error` says why.
 */
/** The text after an opening --- up to the closing one (or the end), unbounded: only for telling whether a refused frontmatter may declare. */
function rawFrontmatter(skillMd: string): string {
  const text = skillMd.startsWith('\ufeff') ? skillMd.slice(1) : skillMd;
  const open = /^---[ \t]*\r?\n/u.exec(text);
  if (!open) return '';
  const rest = text.slice(open[0].length);
  // A closer only after \n: with the m flag, ^ also matches after U+2028 and U+2029, which other hosts do not split on.
  const close = /(?:^|\n)---[ \t]*(?:\r?\n|$)/u.exec(rest);
  return close ? rest.slice(0, close.index) : rest;
}

export function readUsf(skillMd: string): UsfReading {
  const none = (error: string | null, declared = false): UsfReading => ({ manifest: null, declared, error, ambiguous: [] });
  let text: string | null;
  try {
    text = frontmatter(skillMd);
  } catch (error) {
    if (error instanceof UsfError) return none(error.message, mayDeclare(rawFrontmatter(skillMd)) || hermesDeclares(skillMd));
    throw error;
  }
  if (text === null) {
    if (hermesDeclares(skillMd)) return none('SKILL.md starts with a --- line followed by whitespace other than spaces, which some hosts read as a frontmatter opener; start the file with a plain --- line', true);
    if (nearDeclares(skillMd)) return none('SKILL.md starts with a frontmatter form some hosts read and this check does not (----, a --- line with more on it, characters before ---, ---js, JSON or TOML); start the file with a plain --- line', true);
    return none(null);
  }
  // An empty frontmatter followed by another --- block: some hosts (gemini-cli) read that second block as the frontmatter.
  // Python's \s (Hermes: ^---\s*\n(.*?)\n---\s*\n) also covers U+00A0, U+3000, form feed, U+0085 and U+001C-U+001F.
  if (text.replace(PY_SPACE_ALL, '') === '' && hermesDeclares(skillMd)) return none('SKILL.md has an empty frontmatter followed by another --- block, which some hosts read as the frontmatter; remove the empty one', true);
  // Some hosts end the frontmatter at the first --- anywhere, even inside a line.
  if (text.includes('---')) return none('the frontmatter holds --- inside a line; some hosts end the frontmatter there, so remove it', mayDeclare(text, pyyamlRefuses(text)));

  let modern: unknown;
  let legacy: unknown;
  try {
    requireSimpleYaml(text);
    modern = readYaml(text, '1.2');
    legacy = readYaml(text, '1.1');
  } catch (error) {
    if (!(error instanceof UsfError)) throw error;
    // Unreadable: count it as declared whenever a permissions key may be there, so it cannot pass as "no declaration".
    return none(error.message, mayDeclare(text));
  }
  if (modern === null || modern === undefined) return none(null);
  // A frontmatter that is one string or list (| text, - item): PyYAML hosts may refuse it and fall back to lines.
  if (!isMap(modern) || !isMap(legacy)) return none('the frontmatter is not a block of keys', mayDeclare(text));
  // A << merge key where it can change the declaration: YAML 1.1 (PyYAML) merges it, YAML 1.2 keeps a key named <<.
  const merges = (value: unknown) => isMap(value) && Object.hasOwn(value, '<<');
  if (merges(modern) || merges(modern.permissions) || merges(modern.requires) || (isMap(modern.permissions) && Object.values(modern.permissions).some(merges)))
    return none('the frontmatter uses a << merge key at the top level or in permissions or requires; YAML 1.1 and 1.2 readers read it differently, so write the keys out',
      Object.hasOwn(modern, 'permissions') || Object.hasOwn(legacy, 'permissions'));
  if (!Object.hasOwn(modern, 'permissions') && !Object.hasOwn(legacy, 'permissions')) return none(null);

  const a = attempt(() => declaration(modern));
  const b = attempt(() => declaration(legacy));
  if ('error' in a && 'error' in b) return none(a.error, true);
  if ('error' in a || 'error' in b) {
    const failed = 'error' in a ? `in YAML 1.2, ${a.error}` : `in YAML 1.1 (PyYAML), ${(b as { error: string }).error}`;
    return { manifest: null, declared: true, error: `the declaration reads differently in YAML 1.1 and 1.2 (${failed}); quote text values and write true or false`, ambiguous: ['permissions'] };
  }
  const ambiguous = FIELDS.filter(([, get]) => JSON.stringify(get(a.manifest)) !== JSON.stringify(get(b.manifest))).map(([name]) => name);
  if (ambiguous.length > 0)
    return { manifest: null, declared: true, error: `these fields read differently in YAML 1.1 (PyYAML) and YAML 1.2: ${ambiguous.join(', ')}; quote text values and write true or false`, ambiguous };
  return { manifest: a.manifest, declared: true, error: null, ambiguous: [] };
}

/** Whether a declared `network.allow` list covers a host found in the Skill's files. */
export function hostAllowed(allow: readonly string[], host: string): boolean {
  const name = host.toLowerCase().replace(/\.$/u, '');
  return allow.some((entry) => entry === '*' || entry === name || (entry.startsWith('*.') && name.endsWith(entry.slice(1))));
}
