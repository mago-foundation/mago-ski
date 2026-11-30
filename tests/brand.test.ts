import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { badgeSummary, brandFooter, publishedByBadge } from '../hosts/github/brand.ts';

const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')) as { version: string; repository: { url: string } };

test('the footer names Mago SKI, the package version and the repository, taken from package.json', () => {
  const footer = brandFooter();
  assert.ok(footer.includes(`${pkg.version},`), footer);
  const home = pkg.repository.url.replace(/^git\+/u, '').replace(/\.git$/u, '');
  assert.ok(footer.includes(`[Mago SKI](${home})`), footer);
  assert.doesNotMatch(footer, /\.git\)/u);
});

test('the badge states the published-by claim, keeps - and _ literal, and links to the attestations', () => {
  const badge = publishedByBadge('my-org/skills_repo.v2', 'https://github.com/');
  assert.equal(
    badge,
    '[![Mago SKI: published-by my-org/skills_repo.v2](https://img.shields.io/badge/Mago%20SKI-published--by%20my--org%2Fskills__repo.v2-blue)](https://github.com/my-org/skills_repo.v2/attestations)',
  );
  assert.doesNotMatch(badge, /verified|safe|trusted/iu);
});

test('the badge refuses names that could break out of the Markdown', () => {
  for (const repository of ['', 'owner', 'a/b/c', 'a/b)](https://evil', 'a/b c', 'a/b\n']) {
    assert.throws(() => publishedByBadge(repository, 'https://github.com'), /owner\/repository/u, JSON.stringify(repository));
  }
  assert.throws(() => publishedByBadge('a/b', 'http://github.com'), /https server URL/u);
  assert.throws(() => publishedByBadge('a/b', 'https://x) [y'), /https server URL/u);
});

test('the summary shows the badge only after the attestation was stored; the footer always', () => {
  const signed = badgeSummary('success', 'acme/skills', 'https://github.com');
  assert.match(signed, /published-by acme\/skills/u);
  assert.ok(signed.endsWith(brandFooter()));
  for (const outcome of ['failure', 'skipped', 'cancelled', '']) assert.equal(badgeSummary(outcome, 'acme/skills', 'https://github.com'), brandFooter());
});
