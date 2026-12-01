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
  const text = skillMd.startsWith('﻿') ? skillMd.slice(1) : skillMd;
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
  return body;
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
  const anchorNames = new Set<string>();
  const history: string[] = [];
  // Controls and the characters YAML 1.1 (PyYAML) reads as line breaks but YAML 1.2 does not. Tabs are checked below.
  // C1 controls and the noncharacters U+FFFE and U+FFFF too: PyYAML refuses them as unprintable.
  if (/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u2028\u2029\ufffe\uffff]/u.test(text)) throw new UsfError('the frontmatter holds a control character, a Unicode line break (U+0085, U+2028, U+2029) or U+FFFE/U+FFFF');
  for (const source of new Lexer().lex(text)) {
    const type = CST.tokenType(source) ?? '';
    // A | or > block's text arrives as one token after its header; tabs are fine there and refused everywhere else.
    const blockText = history.length >= 3 && history[history.length - 3] === 'block-scalar-header' && history[history.length - 2] === 'newline' && history[history.length - 1] === 'scalar';
    if (type === 'space' && source.includes('\t') && !blockText) throw new UsfError('the frontmatter has a tab outside quoted or | > text; PyYAML refuses it');
    // A plain value or key (the lexer gives it no type) with a tab: PyYAML refuses it; quoted text may hold tabs.
    if (type === '' && source.includes('\t') && !/^["']/u.test(source)) throw new UsfError('the frontmatter has a tab in an unquoted value or key; PyYAML refuses it');
    history.push(type);
    if (history.length > 3) history.shift();
    if (type === 'directive-line' || type === 'doc-start' || type === 'doc-end') throw new UsfError('the frontmatter holds a YAML directive or a document marker (%, --- or ...); remove it');
    if (type === 'tag') throw new UsfError(`the frontmatter uses the YAML tag ${source.slice(0, 40)}; tags are not accepted, because YAML readers resolve them differently`);
    if (type === 'explicit-key-ind') throw new UsfError('the frontmatter uses a "?" key; write keys as plain text');
    if (type === 'flow-seq-start' || type === 'flow-map-start') { flowDepth += 1; if (flowDepth > MAX_DEPTH) throw new UsfError(`the frontmatter nests lists or maps more than ${MAX_DEPTH} levels deep`); }
    if (type === 'flow-seq-end' || type === 'flow-map-end') flowDepth = Math.max(0, flowDepth - 1);
    // Forms PyYAML cannot load although this parser can: a host using it would see no declaration at all.
    if (type === 'map-value-ind' && (previousSource.length > 1024 || previousSource.includes('\n'))) throw new UsfError('the frontmatter has a key longer than 1024 characters or spanning lines; PyYAML refuses it');
    if ((type === 'anchor' || type === 'alias') && !/^[&*][A-Za-z0-9_-]+$/u.test(source)) throw new UsfError(`the anchor name ${source.slice(0, 40)} uses characters PyYAML refuses; use letters, digits, - and _`);
    // << is a merge key only before a colon; as a value PyYAML refuses it.
    if (pendingMergeValue && type !== 'space' && type !== 'map-value-ind') throw new UsfError('the frontmatter has the value <<, which PyYAML refuses; quote it');
    if (type !== 'space') pendingMergeValue = type === '' && source === '<<';
    if (type === '' && (source === '=' || source.startsWith(':'))) throw new UsfError(`the frontmatter has the value ${source.slice(0, 20)}, which PyYAML refuses or reads differently; quote it`);
    if (type === '' && /^\d{4}-\d\d?-\d\d?(?:[Tt]|[ \t]+)\d\d?:\d\d:\d\d(?:\.\d*)?[ \t]*(?:Z|[-+]\d\d?(?::?\d\d)?)?$/u.test(source)) {
      const offset = /[-+](\d\d?)(?::?\d\d)?$/u.exec(source);
      if (/\.(?:[ \t]|Z|[-+]|$)/u.test(source) || (offset && Number(offset[1]) > 23)) throw new UsfError(`the timestamp ${source.slice(0, 40)} reads differently in PyYAML; quote it`);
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
function mayDeclare(text: string): boolean {
  // A top-level key line (column 0: a block frontmatter's keys start there; indented text is a value).
  const keyLine = /^(?:\?[ \t]*)?(?:[!&][^\s]*[ \t]+)*["']?permissions["']?[ \t]*(?::|=|$)|^\[permissions[\].\]]/mu;
  if (keyLine.test(text)) return true;
  const mentions = /permis|\\[xuUN]/iu;
  // Lenient YAML readings cost more than linear time: above 256 KiB, any mention counts (fail closed).
  if (text.length > 256 * 1024) return mentions.test(text);
  const hasKey = (value: unknown) => isMap(value) && Object.keys(value).some((key) => key.normalize('NFKC').replace(/[\u200b-\u200f\u2060\ufeff]/gu, '').trim().toLowerCase() === 'permissions');
  // Lenient readings of the whole text and of the part before a first --- (where some hosts end the frontmatter).
  const cut = text.indexOf('---');
  let readable = false;
  for (const part of cut >= 0 ? [text, text.slice(0, cut)] : [text]) {
    for (const version of ['1.1', '1.2'] as const) {
      try {
        const value = parseDocument(part, { version, merge: version === '1.1', uniqueKeys: false, strict: false }).toJS({ maxAliasCount: MAX_ALIASES }) as unknown;
        readable = true;
        if (hasKey(value)) return true;
      } catch {
        // try the next reading
      }
    }
    try {
      if (hasKey(JSON.parse(part))) return true;
    } catch {
      // not JSON
    }
  }
  return readable ? false : mentions.test(text);
}

/** Where a SKILL.md starts with something other hosts' frontmatter splitters read and this reader does not: ----, a
 * --- line with more on it, blank lines or spaces before ---, JSON { } or TOML +++. Returns that text, or null. */
function nearFrontmatter(skillMd: string): string | null {
  const text = skillMd.replace(/^\ufeff/u, '');
  const m = /^(?:[ \t]*\r?\n)*[ \t]*(---+[^\r\n]*|\+\+\+[^\r\n]*|\{)/u.exec(text);
  if (!m) return null;
  if (m[1] === '{') return text.slice(m.index, m.index + 1024 * 1024);
  const rest = text.slice(m[0].length);
  const close = /^(?:---|\+\+\+|\.\.\.)[ \t]*$/mu.exec(rest);
  return close ? rest.slice(0, close.index) : rest.slice(0, 1024 * 1024);
}

function readYaml(text: string, version: '1.1' | '1.2'): unknown {
  // Duplicate keys are an error: readers keep different copies (PyYAML the last, others the first or none).
  const doc = parseDocument(text, { version, uniqueKeys: true, prettyErrors: false });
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
  const close = /^---[ \t]*(?:\r?\n|$)/mu.exec(rest);
  return close ? rest.slice(0, close.index) : rest;
}

export function readUsf(skillMd: string): UsfReading {
  const none = (error: string | null, declared = false): UsfReading => ({ manifest: null, declared, error, ambiguous: [] });
  let text: string | null;
  try {
    text = frontmatter(skillMd);
  } catch (error) {
    if (error instanceof UsfError) return none(error.message, mayDeclare(rawFrontmatter(skillMd)));
    throw error;
  }
  if (text === null) {
    const near = nearFrontmatter(skillMd);
    if (near !== null && (mayDeclare(near) || /permissions/iu.test(near))) return none('SKILL.md starts with a frontmatter form some hosts read and this check does not (----, a --- line with more on it, blank lines or spaces before ---, JSON or TOML); start the file with a plain --- line', true);
    return none(null);
  }
  // Some hosts end the frontmatter at the first --- anywhere, even inside a line.
  if (text.includes('---')) return none('the frontmatter holds --- inside a line; some hosts end the frontmatter there, so remove it', mayDeclare(text));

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
  if (!isMap(modern) || !isMap(legacy)) return none('the frontmatter is not a block of keys');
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
