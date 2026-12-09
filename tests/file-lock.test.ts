// withFileLock: callers for one file never overlap, the lock is removed afterwards, and a stale lock is taken over.
import assert from 'node:assert/strict';
import { access, utimes, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { withFileLock } from '../src/fs-safe.ts';
import { tempDir } from './helpers.ts';

test('withFileLock never runs two callers for one file at once and removes the lock', async (t) => {
  const file = path.join(await tempDir(t, 'mago-ski-lock-'), 'state.json');
  let inside = 0;
  let most = 0;
  await Promise.all(Array.from({ length: 8 }, () => withFileLock(file, async () => {
    inside += 1;
    most = Math.max(most, inside);
    await new Promise((resolve) => setTimeout(resolve, 5));
    inside -= 1;
  })));
  assert.equal(most, 1);
  await assert.rejects(access(`${file}.lock`), { code: 'ENOENT' });
});

test('withFileLock releases the lock when the caller throws', async (t) => {
  const file = path.join(await tempDir(t, 'mago-ski-lock-'), 'state.json');
  await assert.rejects(withFileLock(file, async () => { throw new Error('boom'); }), /boom/);
  assert.equal(await withFileLock(file, async () => 'again'), 'again');
});

test('withFileLock waits for a held lock, then fails closed; a stale lock is taken over', async (t) => {
  const file = path.join(await tempDir(t, 'mago-ski-lock-'), 'state.json');
  await writeFile(`${file}.lock`, '1\n');
  await assert.rejects(withFileLock(file, async () => 'never', 100), /locked by another process/);
  const old = new Date(Date.now() - 60_000);
  await utimes(`${file}.lock`, old, old);
  assert.equal(await withFileLock(file, async () => 'taken', 100), 'taken');
});
