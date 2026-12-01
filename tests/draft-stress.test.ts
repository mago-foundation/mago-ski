// Every stress case for the drafted USF block must pass: tests/fixtures/draft-stress/failure-modes.json lists the
// failure modes the cases were written for, and how each was fixed or decided.
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import test from 'node:test';
import { evaluateCase, type DraftCase } from './draft-stress/eval.ts';

const dir = new URL('./fixtures/draft-stress/', import.meta.url);
const files = (await readdir(new URL('cases/', dir))).filter((file) => file.endsWith('.json')).sort();
const catalogue = JSON.parse(await readFile(new URL('failure-modes.json', dir), 'utf8')) as { modes: Array<{ id: string; cases: string[] }> };

test('every case in the failure-mode catalogue exists, and every case belongs to a mode', () => {
  const ids = new Set(files.map((file) => file.replace(/\.json$/u, '')));
  const listed = new Set(catalogue.modes.flatMap((mode) => mode.cases));
  for (const id of listed) assert.ok(ids.has(id), `failure-modes.json names a missing case: ${id}`);
  for (const id of ids) assert.ok(listed.has(id), `case ${id} is in no failure mode`);
});

test(`the drafted USF block survives all ${files.length} stress cases`, async () => {
  const failed: string[] = [];
  for (const file of files) {
    const c = JSON.parse(await readFile(new URL(`cases/${file}`, dir), 'utf8')) as DraftCase;
    const result = await evaluateCase(c);
    if (!result.ok) failed.push(`${c.id}: ${result.failures.join('; ')}`);
  }
  assert.deepEqual(failed, []);
});
