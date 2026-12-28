import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

// Admission Policy R6: no text Mago SKI shows calls a Skill safe, trusted or verified. A sentence that names a Skill and
// one of those words fails unless a negation comes before the word ("does not say a Skill is safe"). The VERIFIED
// verdict (upper case) and Sigstore's "trusted root" are names, not claims.
const root = fileURLToPath(new URL('..', import.meta.url));
const CLAIM = /\b(safe|trusted|verified|secure)\b/iu;

/** The claims in one line of text, as `word: sentence`. */
function claims(line: string): string[] {
  if (/^\s*(?:\/\/|\/\*|\*|#)/u.test(line)) return []; // code comments are not shown to anyone
  const found: string[] = [];
  for (const sentence of line.split(/(?<=[.!?:;])\s+|['"`]\s*[,)]/u)) {
    if (!/\bskills?\b/iu.test(sentence)) continue;
    const plain = sentence.replace(/\bVERIFIED\b/gu, '').replace(/trusted[-_ ]root/giu, '');
    const match = CLAIM.exec(plain);
    if (match && !/\b(?:not|never|no|nothing|without)\b|n't\b/iu.test(plain.slice(0, match.index))) found.push(`${match[1]}: ${sentence.trim().slice(0, 160)}`);
  }
  return found;
}

test('the guard catches a claim and lets a negation or the verdict name through', () => {
  assert.equal(claims('This Skill is safe.').length, 1);
  assert.equal(claims("`${n} Skills verified`").length, 1);
  assert.equal(claims('It does not say that a Skill is safe.').length, 0);
  assert.equal(claims('0/2 Skills VERIFIED (mode: enforce)').length, 0);
  assert.equal(claims('the Skill was checked against the trusted root').length, 0);
});

test('no CLI, GUI or Action text says a Skill is safe, trusted or verified', async () => {
  const files = [
    'src/cli.ts', 'src/usf-check.ts', 'src/usf-draft.ts', 'src/published-by.ts', 'src/scanned-by.ts', 'hosts/pi/index.ts', 'action.yml', 'check/action.yml', 'publish/action.yml', 'scan-attest/action.yml',
    'gui/src/i18n/messages.ts',
    ...(await readdir(path.join(root, 'hosts/github'))).filter((name) => name.endsWith('.ts')).map((name) => `hosts/github/${name}`),
    ...(await readdir(path.join(root, 'gui/src/renderer'))).filter((name) => name.endsWith('.ts')).map((name) => `gui/src/renderer/${name}`),
  ];
  const found: string[] = [];
  for (const file of files) {
    (await readFile(path.join(root, file), 'utf8')).split('\n').forEach((line, index) => {
      for (const claim of claims(line)) found.push(`${file}:${index + 1}: ${claim}`);
    });
  }
  assert.deepEqual(found, []);
});
