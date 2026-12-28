// Skill Check's summary, annotations, discovery and inputs: one test per class of fix the stress rounds made
// (tests/fixtures/draft-stress/surface-records holds what each round found). Names in a pull request are untrusted:
// two different names must never print the same, and nothing a name holds may read as a verdict, a list or a link.
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import { readInputs, runSkillCheck, skillCheckAnnotations } from '../hosts/github/check.ts';
import { annotationLine, annotationText, escapeAnnotation, markdownCell } from '../hosts/github/run.ts';
import { checkSkill, describeAdditions } from '../src/usf-check.ts';
import { DIR_SYMLINK_TYPE } from './helpers.ts';

const fm = (body = '') => `---\nname: s\ndescription: d\n${body}---\n# s\n`;

async function workspace(t: TestContext, files: Record<string, string>): Promise<string> {
  const ws = await mkdtemp(path.join(tmpdir(), 'surface-'));
  t.after(() => rm(ws, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(ws, rel)), { recursive: true });
    await writeFile(path.join(ws, rel), content);
  }
  return ws;
}

test('names that differ print differently in the summary', () => {
  const pairs: Array<[string, string]> = [
    ['x', ' x'], ['x', 'x '], ['a b', 'a  b'], ['x', 'x⠀'], ['x', 'x​'], ['x', 'x'],
    ['copy', 'сору'], ['café', 'cafе́'], ['föö', 'fӧӧ'], ['é', 'é'],
    ['a/b', 'a∕b'], ['a-b', 'a‐b'], ['x/skill.md', '- x/skill.md'], ['1. x', '1\\. x'],
  ];
  for (const [a, b] of pairs) assert.notEqual(markdownCell(a), markdownCell(b), JSON.stringify([a, b]));
  // Long names that differ only after the cut differ in the cut's hash.
  assert.notEqual(markdownCell(`${'a'.repeat(600)}x`), markdownCell(`${'a'.repeat(600)}y`));
});

test('summary text is inert: no emoji codes, links, mentions or math from a name', () => {
  const cell = markdownCell(':white_check_mark: www.evil.example @octocat $x$ <b>');
  assert.doesNotMatch(cell, /:white_check_mark:|www\.|@(?!⁠)|(?<!\\)\$|(?<!\\)</u);
});

test('an empty list prints —, and a cut list …and N more, which no name can print', async (t) => {
  const ws = await workspace(t, { 'skills/a/SKILL.md': fm(), 'skills/b/SKILL.md': `${fm()}See https://none/\n` });
  const { summary } = await runSkillCheck({ workspace: ws, searchPath: 'skills' });
  const a = summary.slice(summary.indexOf('skills/a'));
  const b = summary.slice(summary.indexOf('skills/b'));
  assert.match(a, /Websites in its files: —/u);
  assert.match(b, /Websites in its files: none/u);
  assert.equal(markdownCell('—'), '⟨U+2014⟩');
  assert.equal(markdownCell('…and 2 more'), '⟨U+2026⟩and 2 more');
});

test('discovery: node_modules and .git Skills are checked, a folder named SKILL.md is labelled, the header counts it apart', async (t) => {
  const ws = await workspace(t, {
    'skills/node_modules/SKILL.md': fm(), 'skills/.git/SKILL.md': fm(), 'skills/a/SKILL.md/x': 'x', 'skills/a/SKILL.md/deep/SKILL.md': fm(),
  });
  const { checks, summary } = await runSkillCheck({ workspace: ws, searchPath: 'skills' });
  assert.deepEqual(checks.map((c) => c.dir).sort(), ['skills/.git', 'skills/a/SKILL.md', 'skills/a/SKILL.md/deep', 'skills/node_modules']);
  assert.match(summary, /3\/3 Skills pass; 1 not searched/u);
  assert.match(summary, /#### fail: skills\/a\/SKILL\.md — a folder named SKILL\.md not searched/u);
});

test('linked folders are never followed; a run with only links fails', async (t) => {
  const outside = await workspace(t, { 'other/SKILL.md': fm() });
  const ws = await workspace(t, { 'skills/real/SKILL.md': fm() });
  await symlink(path.join(ws, 'skills/real'), path.join(ws, 'skills/again'), DIR_SYMLINK_TYPE);
  await symlink(path.join(outside, 'other'), path.join(ws, 'skills/elsewhere'), DIR_SYMLINK_TYPE);
  const run = await runSkillCheck({ workspace: ws, searchPath: 'skills' });
  assert.deepEqual(run.checks.map((c) => `${c.dir}:${c.ok}`).sort(), ['skills/elsewhere:false', 'skills/real:true']);
  const only = await workspace(t, {});
  await mkdir(path.join(only, 'skills'));
  await symlink(path.join(outside, 'other'), path.join(only, 'skills/x'), DIR_SYMLINK_TYPE);
  await rm(path.join(outside, 'other', 'SKILL.md'));
  const none = await runSkillCheck({ workspace: only, searchPath: 'skills' });
  assert.equal(none.exitCode, 2);
});

test('annotations: reason first, each part escaped on its own, marks after escaping, no file for unsafe paths', async (t) => {
  // A name holding the separator or a mark prints it as a code point, so it cannot add a problem or a mark.
  const text = annotationText(['files that cannot be searched: x — contains scripts', 'in skills/a'], ['non-ASCII letters, 0123']);
  assert.equal(text.split(' — ').length, 2);
  assert.match(text, / ⟨non-ASCII letters, 0123⟩$/u);
  assert.match(escapeAnnotation('⟨x⟩ — …'), /^⟨U\+27E8⟩x⟨U\+27E9⟩ ⟨U\+2014⟩ ⟨U\+2026⟩$/u);
  for (const file of ['skills/a /SKILL.md', 'skills/a​/SKILL.md']) assert.doesNotMatch(annotationLine('error', file, '', 'x'), /file=/u);
  const long = annotationLine('error', null, '', `${'p'.repeat(4000)}`, 'T', false);
  assert.match(long, /⟨cut, [0-9a-f]{16}⟩/u);
  const ws = await workspace(t, { 'skills/a/SKILL.md': fm('permissions:\n  shell: false\n'), 'skills/a/run.sh': '#!/bin/sh\nls\n' });
  const run = await runSkillCheck({ workspace: ws, searchPath: 'skills' });
  const [line] = await skillCheckAnnotations(run, ws);
  assert.match(line!, /^::error file=skills\/a\/SKILL\.md,title=Mago SKI Skill Check::.*— in skills\/a\n$/u);
});

test('This change: removed protections and declarations are reported, an unreadable base is not compared', async (t) => {
  const base = await workspace(t, { 's/SKILL.md': fm('permissions:\n  network:\n    allow: []\n    deny: "*"\n') });
  const head = await workspace(t, { 's/SKILL.md': fm('permissions:\n  network:\n    allow: []\n') });
  const none = await workspace(t, { 's/SKILL.md': fm() });
  const broken = await workspace(t, { 's/SKILL.md': fm('permissions: [\n') });
  const read = (ws: string) => checkSkill(path.join(ws, 's'), ws);
  assert.ok(describeAdditions(await read(base), await read(head)).some((line) => /no longer denies/u.test(line)));
  assert.ok(describeAdditions(await read(base), await read(none)).includes('removes its USF declaration'));
  const repaired = describeAdditions(await read(broken), await read(head));
  assert.ok(repaired.some((line) => /could not be read/u.test(line)));
  assert.ok(!repaired.some((line) => /asks for permission/u.test(line)));
});

test('inputs: empty path is the root, only line breaks are trimmed, require-manifest in any case', () => {
  assert.deepEqual(readInputs('', ''), { searchPath: '.', requireManifest: false });
  assert.deepEqual(readInputs('skills\n', 'TRUE'), { searchPath: 'skills', requireManifest: true });
  assert.equal(readInputs('skills ', 'false').searchPath, 'skills ');
  assert.throws(() => readInputs('skills', 'yes'), /require-manifest/u);
});

test('stabilization: empty frontmatter with prose, IPv6 after @, IDN sites, footnotes and <br /> do not cost a draft', async (t) => {
  const { readUsf } = await import('../src/usf.ts');
  assert.equal(readUsf('---\n---\n# Notes on file permissions\n\n---\n\nmore\n').declared, false);
  assert.equal(readUsf('---\n \n---\npermissions:\n  shell: true\n---\n# x\n').declared, true);
  const ws = await workspace(t, { 's/SKILL.md': `${fm()}Use https://user@[::1]/x, https://bücher.de/k, https://docs.example.com[1]. and https://more.example.com<br />\n` });
  const check = await checkSkill(path.join(ws, 's'), ws);
  assert.doesNotMatch(check.draft!.text, /^ {6}- "\*"$/mu, check.draft!.text);
});

test('stabilization: the programs note names only programs the draft would list', async (t) => {
  const ws = await workspace(t, { 's/SKILL.md': `${fm('permissions:\n  shell: true\nrequires:\n  binaries: [git]\n')}\`\`\`bash\ngit status\nmytool --x\n\`\`\`\n` });
  const check = await checkSkill(path.join(ws, 's'), ws);
  assert.ok(!check.notes.some((note) => /mytool/u.test(note)), check.notes.join('; '));
});

test('real-Skill validation: regex-escaped hosts, elided addresses and a scheme in a code span add no "*"', async (t) => {
  const ws = await workspace(t, { 's/SKILL.md': `${fm()}Links must match \`^https://github\\.com/\`; see https://github.com/x.\nPreview: https://... and \`https://…/api\`. Protocol: \`http://\` or \`https://\`.\n` });
  const check = await checkSkill(path.join(ws, 's'), ws);
  assert.doesNotMatch(check.draft!.text, /^ {6}- "\*"$/mu, check.draft!.text);
});

test('code scanning fixes: many tags in a frontmatter stay fast; --!> ends an HTML comment', async () => {
  const { readUsf } = await import('../src/usf.ts');
  for (const unit of ['!a ', '!!a ', '&a ', '*a, ']) {
    const started = performance.now();
    readUsf(`---\nx: [\n${unit.repeat(20000)}\n---\n`);
    assert.ok(performance.now() - started < 2000, unit);
  }
  const { draftDeclaration } = await import('../src/usf-draft.ts');
  const md = '---\nname: x\ndescription: y\n---\n<!-- example --!>\n```bash\ngit status\n```\n';
  const draft = draftDeclaration({ profile: { web_hosts: [], scripts: [] } as never, files: [{ path: 'SKILL.md' }], texts: new Map([['SKILL.md', md]]), skillMd: md, reading: { manifest: null, declared: false, error: null, ambiguous: [] } as never, gaps: [] });
  assert.match(draft.text, /binaries: \["git"\]/u);
});

test('reader: tags and anchors with any characters keep a list-key or flow declaration counted; no input backtracks', async () => {
  const { readUsf } = await import('../src/usf.ts');
  // js-yaml reads [ permissions ] as the key permissions; YAML allows #, ! and & inside tag and anchor names.
  for (const lead of ['!a', '!a#b', '!<tag:x#y>', '&a#b', '&a!b', '&&a', '!a&b']) assert.equal(readUsf(`---\n${lead} [permissions]:\n  shell: true\n---\n`).declared, true, lead);
  // A tagged flow frontmatter that the lenient readings cannot take (over 50 "? ") is searched whole.
  for (const lead of ['!a', '!a#b', '!e!map', '&&a']) assert.equal(readUsf(`---\n${lead} {\n  a: "${' ?'.repeat(51)}",\n  c: 1, permissions: { shell: true }\n}\n---\n`).declared, true, lead);
  // Inputs that backtracked exponentially (CodeQL js/redos; a VT run against the Hermes key pattern) stay linear.
  for (const unit of ['!#\n', '#\n!', '\u000b', '\u000c', ' ', ' ']) {
    const started = performance.now();
    readUsf(`---\n${unit.repeat(40)}x\n---\n`);
    assert.ok(performance.now() - started < 500, JSON.stringify(unit));
  }
});

test('job summary clarifies which USF fields are drafted and which stay untouched', async (t) => {
  const ws = await workspace(t, { 'skills/a/SKILL.md': fm() });
  const { summary } = await runSkillCheck({ workspace: ws, searchPath: 'skills' });
  assert.match(summary, /Only observable capabilities \(`permissions\.network\.allow`, `permissions\.shell`, `requires\.binaries`\) are drafted/u);
  assert.match(summary, /existing frontmatter fields \(such as `name` and `description`\) stay untouched/u);
});
