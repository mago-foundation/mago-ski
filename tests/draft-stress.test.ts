// Every stress case for the drafted USF declaration must pass: tests/fixtures/draft-stress/failure-modes.json lists the
// failure modes the cases were written for, and how each was fixed or decided.
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import test from 'node:test';
import { evaluateCase, type DraftCase } from './draft-stress/eval.ts';

const dir = new URL('./fixtures/draft-stress/', import.meta.url);
const files = (await readdir(new URL('cases/', dir))).filter((file) => file.endsWith('.json')).sort();
const catalogue = JSON.parse(await readFile(new URL('failure-modes.json', dir), 'utf8')) as { modes: Array<{ id: string; cases: string[] }> };

// Summary and discovery records: what a stress round found in Skill Check's summary, annotations and discovery, with the
// round's own runner. They are not DraftCases; tests/skill-check-surface.test.ts tests each class of fix directly.
const records = (await readdir(new URL('surface-records/', dir))).filter((file) => file.endsWith('.json'));

test('every case in the failure-mode catalogue exists, and every case belongs to a mode', () => {
  const ids = new Set([...files, ...records].map((file) => file.replace(/\.json$/u, '')));
  const listed = new Set(catalogue.modes.flatMap((mode) => mode.cases));
  for (const id of listed) assert.ok(ids.has(id), `failure-modes.json names a missing case: ${id}`);
  for (const id of ids) assert.ok(listed.has(id), `case ${id} is in no failure mode`);
});

test(`the drafted USF declaration survives all ${files.length} stress cases`, async () => {
  const failed: string[] = [];
  for (const file of files) {
    const c = JSON.parse(await readFile(new URL(`cases/${file}`, dir), 'utf8')) as DraftCase;
    const result = await evaluateCase(c);
    if (!result.ok) failed.push(`${c.id}: ${result.failures.join('; ')}`);
  }
  assert.deepEqual(failed, []);
});

test('the draft takes time linear in its input: 2 MiB of pathological text (a quadratic parser took seconds on 30 KiB)', async () => {
  const { draftDeclaration } = await import('../src/usf-draft.ts');
  const reading = { manifest: null, declared: false, error: null, ambiguous: [] };
  const time = (file: string, text: string) => {
    const started = performance.now();
    draftDeclaration({ profile: { web_hosts: [], scripts: [] } as never, files: [{ path: file }], texts: new Map([[file, text]]), skillMd: file === 'SKILL.md' ? text : '---\nname: x\n---\n', reading, gaps: [] });
    return performance.now() - started;
  };
  for (const unit of ['1', '\n', '$((', '${', 'case ', '\'', '"', '(', '<<', '\\', '`', '{', 'a=(', '$(', '# ', 'f() ', '<pre><code>', '    $ x\n', '```\n', 'https://a.<b>',
    '[source,bash]\n----\n', '.. code-block:: bash\n', '  x\n', '@"\n', '<#', '^\n', 'PS> ', '"scripts": {', 'run: |\n']) {
    for (const file of ['SKILL.md', 'run.sh', 'ref.adoc', 'ref.rst', 'page.html', 'run.ps1', 'run.bat', 'package.json']) {
      const make = (bytes: number) => {
        const body = unit.repeat(Math.floor(bytes / unit.length));
        return file === 'SKILL.md' ? `---\nname: x\ndescription: y\n---\n\`\`\`bash\n${body}\n\`\`\`\n` : body;
      };
      const small = time(file, make(512 * 1024));
      const large = time(file, make(2 * 1024 * 1024));
      // Four times the input: linear work takes about four times as long, quadratic work sixteen (GC adds noise).
      assert.ok(large < 10 * small + 500 && large < 10_000, `${JSON.stringify(unit)} in ${file}: ${Math.round(small)} ms for 512 KiB, ${Math.round(large)} ms for 2 MiB`);
    }
  }
});

test('job summary text is inert: no links from names, no bidirectional or invisible characters', async () => {
  const { markdownCell } = await import('../hosts/github/run.ts');
  const cell = markdownCell('see www.evil.example, pay@evil.example, @octocat, $\\textbf{pass}$, https://x.example \u202Eabc\u2066\u200B\u0085');
  assert.doesNotMatch(cell, /www\.|@(?!\u2060)|https?:\/\/|(?<!\\)\$/iu);
  assert.doesNotMatch(cell, /[\u202A-\u202E\u2066-\u2069\u200B\u0085]/u);
});

test('summary text shows $ as full-width and invisible characters as code points, so two names never look the same', async () => {
  const { markdownCell } = await import('../hosts/github/run.ts');
  assert.equal(markdownCell('$x$'), '\uff04x\uff04');
  const plain = markdownCell('skills/deploy');
  const hidden = markdownCell('skills/dep\u200Bloy');
  assert.notEqual(plain, hidden);
  assert.match(hidden, /\u27e8U\+200B\u27e9/u);
  assert.match(markdownCell('a\u061Cb\u{E0041}c'), /U\+061C[\s\S]*U\+E0041/u);
});

test('the USF reader refuses what PyYAML refuses or reads differently, and never hides a declaration', async () => {
  const { readUsf } = await import('../src/usf.ts');
  const fm = (body: string) => `---\nname: x\ndescription: y\n${body}---\n`;
  for (const body of ['a: &x 1\nb: &x 2\n', 'c: "\u0086"\n', `d: ${'['.repeat(80)}${']'.repeat(80)}\n`, 'base: &b {requires: {binaries: [git]}}\n<<: *b\n']) assert.ok(readUsf(fm(body)).error, body.slice(0, 30));
  for (const hidden of ['? permissions\n: {shell: true}\n', 'tags: !!str x\n"permis\\x73ions": {shell: true}\n', `big: "${'x'.repeat(70 * 1024)}"\npermissions: {shell: true}\n`])
    assert.equal(readUsf(fm(hidden)).declared, true, hidden.slice(0, 30));
  assert.equal(readUsf(fm('tags: !!str x\ndescription2: "file permissions: read and write"\n')).declared, false);
});

test('summary lists are cut between items, and a block cut by the size limit is dropped whole', async (t) => {
  const { mkdtemp, mkdir, writeFile, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const path = await import('node:path');
  const { runSkillCheck } = await import('../hosts/github/check.ts');
  const ws = await mkdtemp(path.join(tmpdir(), 'summary-'));
  t.after(() => rm(ws, { recursive: true, force: true }));
  const label = (n: number) => `${String(n)}${'a'.repeat(60)}`;
  const hosts = [`${label(0)}.${label(1)}.${label(2)}.example`, `${label(3)}.${label(4)}.${label(5)}.example`, 'github.com.evil.example'];
  // 80 Skills with long host lists: the summary passes the size limit.
  for (let s = 0; s < 80; s += 1) {
    const dir = path.join(ws, 'skills', `s${s}`);
    await mkdir(dir, { recursive: true });
    const many = Array.from({ length: 120 }, (_, k) => `https://h${k}-${'b'.repeat(80)}.s${s}.example/`).join('\n');
    await writeFile(path.join(dir, 'SKILL.md'), `---\nname: s${s}\ndescription: x\n---\n${hosts.map((h) => `https://${h}/`).join('\n')}\n${many}\n`);
  }
  const { summary } = await runSkillCheck({ workspace: ws, searchPath: '.' });
  for (const line of summary.split('\n').filter((l) => l.startsWith('- Websites in its files: '))) {
    const items = line.slice('- Websites in its files: '.length).replace(/ \u2026and [0-9]+ more$/u, '').split(', ');
    for (const item of items) assert.match(item.replace(/\\/gu, ''), /^[a-z0-9.-]+\.example$/u, `a listed site is cut: ${item.slice(0, 60)}`);
  }
  assert.ok(Buffer.byteLength(summary) <= 900 * 1024 + 200);
  assert.equal((summary.match(/^```/gmu) ?? []).length % 2, 0, 'every block is closed');
  const lastBlock = summary.lastIndexOf('```yaml');
  if (lastBlock >= 0) assert.match(summary.slice(lastBlock), /^```yaml\n[\s\S]*\n```/u, 'the last block is whole');
});

test('summary names that differ only in spaces, blank glyphs, look-alike letters or a list marker print differently', async () => {
  const { markdownCell, escapeAnnotation } = await import('../hosts/github/run.ts');
  for (const [a, b] of [['x', ' x'], ['x', 'x '], ['a b', 'a  b'], ['x', 'x⠀'], ['copy', 'сору'], ['x/skill.md', '- x/skill.md']]) assert.notEqual(markdownCell(a!), markdownCell(b!), JSON.stringify(b));
  assert.match(markdownCell('- x'), /^\\-/u);
  assert.doesNotMatch(escapeAnnotation('a‮b​c\u001b'), /[‮​\u001b]/u);
});

test('discovery checks a Skill named node_modules or .git, and searches on below a SKILL.md that is not a file', async (t) => {
  const { mkdtemp, mkdir, writeFile, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const path = await import('node:path');
  const { findSkillDirs } = await import('../src/policy.ts');
  const ws = await mkdtemp(path.join(tmpdir(), 'discovery-'));
  t.after(() => rm(ws, { recursive: true, force: true }));
  const skill = async (dir: string) => { await mkdir(path.join(ws, dir), { recursive: true }); await writeFile(path.join(ws, dir, 'SKILL.md'), '---\nname: x\ndescription: y\n---\n'); };
  await skill('skills/node_modules');
  await skill('skills/.git');
  await mkdir(path.join(ws, 'skills/a/SKILL.md'), { recursive: true });
  await skill('skills/a/deep');
  const found = await findSkillDirs([ws]);
  const rel = (list: readonly string[]) => list.map((dir) => path.relative(ws, dir).split(path.sep).join('/')).sort();
  assert.deepEqual(rel(found.skillDirs), ['skills/.git', 'skills/a/deep', 'skills/node_modules']);
  assert.deepEqual(rel(found.tooDeep), ['skills/a/SKILL.md']);
});
