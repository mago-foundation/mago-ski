import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { shellQuote } from '../src/service/service.ts';

test('shellQuote: a copied command holds no raw control bytes, and bash reads back the exact path', { skip: process.platform === 'win32' }, () => {
  for (const value of ['/skills/plain', "/it's here", '/esc\u001b[31mred', '/c1\u0085next', '/back\\slash\'q\u0007', '/é/日本']) {
    const quoted = shellQuote(value);
    assert.doesNotMatch(quoted, /[\u0000-\u001f\u007f-\u009f]/u);
    assert.equal(spawnSync('bash', ['-c', `printf %s ${quoted}`], { encoding: 'utf8' }).stdout, value);
  }
});
