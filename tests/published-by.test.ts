import assert from 'node:assert/strict';
import { readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { preparePublish } from '../hosts/github/publish.ts';
import { describeSkill, fulcioIdentity, PUBLISHED_BY_PREDICATE_TYPE, subjectChecksums, verifyPublishedBy } from '../src/published-by.ts';
import { tempDir, writeSkill } from './helpers.ts';

// A real, public Sigstore bundle: the SLSA provenance that actions/attest made for gh 2.106.0 (cli/cli).
const REAL_BUNDLE = path.join(import.meta.dirname, 'fixtures', 'sigstore', 'cli-cli-v2.106.0-provenance.sigstore.json');

test('reads the Fulcio identity of a real GitHub Actions signing certificate', async () => {
  const bundle = JSON.parse(await readFile(REAL_BUNDLE, 'utf8'));
  const identity = fulcioIdentity(Buffer.from(bundle.verificationMaterial.certificate.rawBytes, 'base64'));
  assert.equal(identity.issuer, 'https://token.actions.githubusercontent.com');
  assert.equal(identity.source_repository_uri, 'https://github.com/cli/cli');
  assert.equal(identity.source_repository_id, '212613049');
  assert.equal(identity.build_config_uri, 'https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk');
  assert.equal(identity.source_repository_digest, '529111a21612ff1e29dc45e567a157df24e0e243');
  assert.equal(identity.runner_environment, 'github-hosted');
});

test('truncated or malformed certificates are refused, never misread', () => {
  assert.throws(() => fulcioIdentity(Buffer.from([0x30, 0x82, 0xff, 0xff, 0x00])), /truncated/u);
  assert.throws(() => fulcioIdentity(Buffer.from([0x30])), /truncated/u);
});

test('subject lines: one per Skill, and a path with a line break is refused', async (t) => {
  const root = await tempDir(t);
  const skill = await describeSkill(await writeSkill(path.join(root, 'skills'), 'demo'), root);
  assert.equal(skill.path, 'skills/demo');
  assert.equal(subjectChecksums([skill]), `${skill.digest.slice(7)}  skill:skills/demo\n`);
  assert.throws(() => subjectChecksums([{ ...skill, path: 'a\nb' }]), /control character/u);
});

test('publish: writes the statement only when every Skill passes the check', async (t) => {
  const workspace = await tempDir(t);
  await writeSkill(path.join(workspace, 'skills'), 'good', {
    'SKILL.md': '---\nname: good\ndescription: d\npermissions:\n  network:\n    allow: [api.example.com]\n---\nCall https://api.example.com/x\n',
  });
  await writeSkill(path.join(workspace, 'skills'), 'plain', { 'SKILL.md': '---\nname: plain\ndescription: "no\n  declaration"\n---\nUse https://x.example\n' });
  const out = path.join(await tempDir(t), 'out');
  const ok = await preparePublish(workspace, '.', out, false);
  assert.equal(ok.exitCode, 0);
  const predicate = JSON.parse(await readFile(path.join(out, 'predicate.json'), 'utf8'));
  assert.equal(predicate.generator.name, 'mago-ski');
  assert.deepEqual(predicate.skills.map((s: { path: string }) => s.path), ['skills/good', 'skills/plain']);
  assert.deepEqual(predicate.skills[0].declaration.network.allow, ['api.example.com']);
  assert.equal(predicate.skills[1].declaration, null);
  assert.deepEqual(predicate.skills[1].profile.web_hosts, ['x.example']);
  assert.equal((await readFile(path.join(out, 'subjects.txt'), 'utf8')).split('\n').filter(Boolean).length, 2);
  if (process.platform !== 'win32') {
    assert.equal(((await stat(path.join(out, 'predicate.json'))).mode & 0o777), 0o600);
  }

  await writeSkill(path.join(workspace, 'skills'), 'bad', { 'SKILL.md': '---\nname: bad\ndescription: d\npermissions:\n  shell: false\n---\nhttps://y.example\n' });
  const out2 = path.join(await tempDir(t), 'out');
  const refused = await preparePublish(workspace, '.', out2, false);
  assert.equal(refused.exitCode, 1);
  assert.match(refused.summary, /Nothing was signed/u);
  await assert.rejects(stat(out2), { code: 'ENOENT' });
});

test('verify: bad arguments are refused before anything runs', async (t) => {
  const dir = await writeSkill(await tempDir(t), 'demo');
  const base = { bundlePath: REAL_BUNDLE, trustedRootPath: REAL_BUNDLE, cosignPath: '/nonexistent', repository: 'cli/cli' };
  await assert.rejects(verifyPublishedBy(dir, { ...base, repository: 'cli' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, repository: '../orgs' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, repository: 'cli/..' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, repository: './cli' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, repository: 'cli/.' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, workflow: '../x.yml' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, workflow: '.github/workflows/../x.yml' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, workflow: '.github/workflows/./x.yml' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, workflow: '.github/workflows//x.yml' }), RangeError);
  await assert.rejects(verifyPublishedBy(dir, { ...base, repositoryId: '12a' }), RangeError);
  // A real bundle for other bytes never gets as far as the statement: Cosign must run (and here cannot).
  await assert.rejects(verifyPublishedBy(dir, base), (error: Error) => !(error instanceof RangeError));
  assert.equal(PUBLISHED_BY_PREDICATE_TYPE, 'https://magofoundation.dev/attestation/published-by/v1');
});

test('verify: malformed GitHub attestations responses and bundle shapes fail closed', async (t) => {
  const dir = await writeSkill(await tempDir(t), 'demo');
  const nullBundle = path.join(await tempDir(t), 'null.json');
  await writeFile(nullBundle, 'null');
  await assert.rejects(verifyPublishedBy(dir, { bundlePath: nullBundle }), /holds no in-toto DSSE envelope/u);

  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });

  const mockJson = (payload: unknown) => {
    globalThis.fetch = async () => new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
  };

  mockJson(null);
  await assert.rejects(verifyPublishedBy(dir, { repository: 'acme/skills' }), /has no list of attestations/u);

  mockJson([]);
  await assert.rejects(verifyPublishedBy(dir, { repository: 'acme/skills' }), /has no list of attestations/u);

  mockJson({ attestations: Array.from({ length: 101 }, () => ({ bundle: null })) });
  await assert.rejects(verifyPublishedBy(dir, { repository: 'acme/skills' }), /more than 100 attestations/u);

  mockJson({ attestations: [{ bundle: [] }, { bundle: 'str' }, { bundle: null }, null] });
  await assert.rejects(verifyPublishedBy(dir, { repository: 'acme/skills' }), /GitHub lists no published-by attestation/u);
});

// A real published-by attestation made by the publish Action in a public test repository
// (github.com/pjy010218/skill-attestation-demo, run 46141861108), with the exact Skill bytes it covers.
const DEMO_BUNDLE = path.join(import.meta.dirname, 'fixtures', 'sigstore', 'skill-attestation-demo-published-by.sigstore.json');
const DEMO_SKILL = path.join(import.meta.dirname, 'fixtures', 'sigstore', 'skill-attestation-demo', 'weather-lookup');
const TRUSTED_ROOT = path.join(import.meta.dirname, 'fixtures', 'sigstore', 'sigstore-public-good-trusted-root.json');
const COSIGN = process.env.MAGO_SKI_COSIGN;

/** The fixture's bytes in a fresh folder. */
async function demoSkill(t: Parameters<typeof tempDir>[0], extra = ''): Promise<string> {
  return await writeSkill(await tempDir(t), 'weather-lookup', { 'SKILL.md': (await readFile(path.join(DEMO_SKILL, 'SKILL.md'), 'utf8')) + extra });
}

test('a published-by attestation is refused, in plain words, for other bytes, CRLF mismatches, or another signer', async (t) => {
  const skill = await demoSkill(t);
  const crlfSkill = await writeSkill(await tempDir(t), 'weather-lookup', {
    'SKILL.md': (await readFile(path.join(DEMO_SKILL, 'SKILL.md'), 'utf8')).replaceAll('\n', '\r\n'),
  });
  const base = { bundlePath: DEMO_BUNDLE, trustedRootPath: TRUSTED_ROOT, cosignPath: '/nonexistent' };
  // Historical v2 fixture does not match the v3 tree digest and must fail closed.
  await assert.rejects(verifyPublishedBy(skill, base), /attestation is for other bytes/u);
  await assert.rejects(verifyPublishedBy(crlfSkill, base), /attestation is for other bytes.*CRLF line endings detected.*core\.autocrlf false/u);

  // Rewrite only the statement subject digest to the v3 digest while keeping the real Fulcio cert to test signer checks.
  const bundle = JSON.parse(await readFile(DEMO_BUNDLE, 'utf8'));
  const statement = JSON.parse(Buffer.from(bundle.dsseEnvelope.payload, 'base64').toString('utf8'));
  const v3 = await describeSkill(skill, path.dirname(skill));
  statement.subject[0].digest.sha256 = v3.digest.slice('sha256:'.length);
  bundle.dsseEnvelope.payload = Buffer.from(JSON.stringify(statement)).toString('base64');
  const v3Bundle = path.join(await tempDir(t), 'v3-subject.sigstore.json');
  await writeFile(v3Bundle, JSON.stringify(bundle));
  const withV3Subject = { bundlePath: v3Bundle, trustedRootPath: TRUSTED_ROOT, cosignPath: '/nonexistent' };
  await assert.rejects(verifyPublishedBy(skill, { ...withV3Subject, repository: 'mago-foundation/skill-attestation-demo' }), /not by a workflow of mago-foundation/u);
  await assert.rejects(verifyPublishedBy(skill, { ...withV3Subject, repository: 'pjy010218/skill-attestation-demo', workflow: '.github/workflows/other.yml' }), /not by \.github\/workflows\/other\.yml/u);
});

test('Cosign refuses a historical v2 bundle whose statement digest does not match v3 bytes', { skip: COSIGN ? false : 'set MAGO_SKI_COSIGN to a Cosign v3.1.3 binary' }, async (t) => {
  const skill = await demoSkill(t);
  await assert.rejects(verifyPublishedBy(skill, {
    bundlePath: DEMO_BUNDLE, trustedRootPath: TRUSTED_ROOT, cosignPath: COSIGN!,
    repository: 'pjy010218/skill-attestation-demo', workflow: '.github/workflows/publish-skills.yml', repositoryId: '1475524970',
  }), /attestation is for other bytes/u);
});
