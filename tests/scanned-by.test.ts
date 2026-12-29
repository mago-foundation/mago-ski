import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { runCli } from '../src/cli.ts';
import {
  hasScannerFinding,
  parseSkillSpectorReport,
  prepareScannedBy,
  SCANNED_BY_PREDICATE_TYPE,
  validateScannedByPredicate,
  verifyScannedBy,
} from '../src/scanned-by.ts';
import { collectSkillTree } from '../src/tree-digest.ts';
import { T0, tempDir, writeSkill } from './helpers.ts';

/** Minimal fixture mirroring the real NVIDIA SkillSpector v2.14.0 JSON output schema. */
function skillSpectorFixture(overrides: {
  recommendation?: string;
  severity?: string;
  score?: number | null;
  isComplete?: boolean;
  coveragePercent?: number;
  status?: string;
  llmRequested?: boolean;
  executionSuccessful?: boolean;
  version?: string;
  issues?: unknown[];
  scannedAt?: string | null;
} = {}): Buffer {
  const report = {
    skill: {
      name: '3d-web-experience',
      source: '/tmp/sr-repro/sample',
      ...(overrides.scannedAt === null ? {} : { scanned_at: overrides.scannedAt ?? '2026-12-28T09:07:52.816802+00:00' }),
    },
    risk_assessment: {
      ...(overrides.score === null ? {} : { score: overrides.score ?? 0 }),
      severity: overrides.severity ?? 'LOW',
      recommendation: overrides.recommendation ?? 'SAFE',
      max_issue_severity: overrides.severity === 'HIGH' ? 'HIGH' : 'NONE',
    },
    issues: overrides.issues ?? [],
    metadata: {
      skillspector_version: overrides.version ?? '2.14.0',
      llm_requested: overrides.llmRequested ?? false,
      llm_available: false,
      meta_analysis_applied: false,
    },
    execution_successful: overrides.executionSuccessful ?? true,
    analysis_completeness: {
      total_components: 3,
      scanned_components: 3,
      coverage_percent: overrides.coveragePercent ?? 100.0,
      is_complete: overrides.isComplete ?? true,
      status: overrides.status ?? ((overrides.isComplete ?? true) ? 'complete' : 'partial'),
      execution_successful: overrides.executionSuccessful ?? true,
    },
  };
  return Buffer.from(JSON.stringify(report, null, 2), 'utf8');
}

async function captureStdout<T>(fn: () => Promise<T>): Promise<{ value: T; out: string }> {
  let out = '';
  const orig = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    out += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  }) as typeof process.stdout.write;
  try {
    const value = await fn();
    return { value, out };
  } finally {
    process.stdout.write = orig;
  }
}

test('parseSkillSpectorReport handles v2.14.0 clean and SC9 partial reports accurately', () => {
  const clean = parseSkillSpectorReport(skillSpectorFixture());
  assert.deepEqual(clean.scanner, { name: 'skillspector', version: '2.14.0', mode: 'static', llm_requested: false });
  assert.equal(clean.scanned_at, '2026-12-28T09:07:52Z');
  assert.equal(clean.report_format, 'skillspector-json');
  assert.deepEqual(clean.summary, {
    is_complete: true,
    scanner_recommendation: 'SAFE',
    max_severity: 'LOW',
    issue_count: 0,
    score: 0,
  });
  assert.equal(hasScannerFinding(clean.summary), false);

  // Critical SC9 regression: coverage_percent is 100.0 while is_complete is false.
  const swapped = parseSkillSpectorReport(skillSpectorFixture({
    recommendation: 'DO_NOT_INSTALL',
    severity: 'HIGH',
    score: 51,
    isComplete: false,
    coveragePercent: 100.0,
    status: 'partial',
    scannedAt: '2026-12-28T09:08:41.471826+00:00',
    issues: [{ id: 'SC9', severity: 'HIGH' }],
  }));
  assert.equal(swapped.scanned_at, '2026-12-28T09:08:41Z');
  assert.equal(swapped.summary.is_complete, false);
  assert.equal(swapped.summary.scanner_recommendation, 'DO_NOT_INSTALL');
  assert.equal(swapped.summary.max_severity, 'HIGH');
  assert.equal(swapped.summary.issue_count, 1);
  assert.equal(swapped.summary.score, 51);
  assert.equal(hasScannerFinding(swapped.summary), true);

  // Even if recommendation says "SAFE", is_complete: false with coverage_percent: 100.0 must be flagged as a finding.
  const incompleteClean = parseSkillSpectorReport(skillSpectorFixture({
    recommendation: 'SAFE',
    isComplete: false,
    coveragePercent: 100.0,
  }));
  assert.equal(incompleteClean.summary.is_complete, false);
  assert.equal(hasScannerFinding(incompleteClean.summary), true);

  // Falls back to explicit UTC now when report omits skill.scanned_at.
  const noTs = parseSkillSpectorReport(skillSpectorFixture({ scannedAt: null }), { now: T0 });
  assert.equal(noTs.scanned_at, '2026-10-01T00:00:00Z');
});

test('parseSkillSpectorReport rejects LLM-assisted, failed, and malformed reports', () => {
  assert.throws(() => parseSkillSpectorReport(skillSpectorFixture({ llmRequested: true })), /llm_requested must be false/u);
  assert.throws(() => parseSkillSpectorReport(skillSpectorFixture({ executionSuccessful: false })), /execution_successful/u);
  assert.throws(() => parseSkillSpectorReport(Buffer.from('not json')), /not JSON/u);
  assert.throws(() => parseSkillSpectorReport(Buffer.from('{}')), /execution_successful/u);
});

test('prepareScannedBy binds raw report sha256 to local mago.skill-tree/v3 digest with POSIX path', async (t) => {
  const root = await tempDir(t, 'mago-scan-');
  const skillDir = await writeSkill(path.join(root, 'skills'), 'demo-skill', { 'helper.txt': 'hello\n' });
  const reportBytes = skillSpectorFixture({ recommendation: 'CAUTION', severity: 'MEDIUM', score: 25, issues: [{ id: 'X1' }] });
  const reportPath = path.join(root, 'report.json');
  await writeFile(reportPath, reportBytes);

  const tree = await collectSkillTree(skillDir);
  const prepared = await prepareScannedBy(skillDir, root, { scanner: 'skillspector', reportPath });
  const expectedReportHash = `sha256:${createHash('sha256').update(reportBytes).digest('hex')}`;

  assert.equal(prepared.predicate.generator.name, 'mago-ski');
  assert.equal(prepared.predicate.skill.path, 'skills/demo-skill');
  assert.equal(prepared.predicate.skill.digest, tree.digest);
  assert.equal(prepared.predicate.report.sha256, expectedReportHash);
  assert.equal(prepared.predicate.summary.scanner_recommendation, 'CAUTION');
  assert.equal(prepared.predicate.summary.score, 25);
  assert.equal(prepared.findingDetected, true);
  assert.equal(prepared.subjectChecksums, `${tree.digest.slice('sha256:'.length)}  skill:skills/demo-skill\n`);

  // validateScannedByPredicate accepts valid predicate and rejects invalid schema.
  assert.deepEqual(validateScannedByPredicate(prepared.predicate), prepared.predicate);
  assert.throws(() => validateScannedByPredicate({ ...prepared.predicate, scanner: { ...prepared.predicate.scanner, llm_requested: true } }), /llm_requested/u);
  assert.throws(() => validateScannedByPredicate({ ...prepared.predicate, scanned_at: '2026-12-28T09:07:52+00:00' }), /UTC ISO-8601/u);
  assert.throws(() => validateScannedByPredicate({ ...prepared.predicate, skill: { ...prepared.predicate.skill, path: 'skills\\demo-skill' } }), /POSIX/u);

  // Unsupported scanner rejected cleanly.
  await assert.rejects(prepareScannedBy(skillDir, root, { scanner: 'other', reportPath }), RangeError);
});

test('verifyScannedBy rejects bundles for another digest with CRLF hint and validates predicate type', async (t) => {
  const root = await tempDir(t, 'mago-scan-verify-');
  const skillDir = await writeSkill(root, 'crlf-skill', { 'note.txt': 'line1\r\nline2\r\n' });
  const fakeBundle = {
    verificationMaterial: { certificate: { rawBytes: Buffer.from('not-a-cert').toString('base64') } },
    dsseEnvelope: {
      payloadType: 'application/vnd.in-toto+json',
      payload: Buffer.from(JSON.stringify({
        _type: 'https://in-toto.io/Statement/v1',
        subject: [{ name: 'skill:crlf-skill', digest: { sha256: '0'.repeat(64) } }],
        predicateType: SCANNED_BY_PREDICATE_TYPE,
        predicate: {},
      })).toString('base64'),
    },
  };
  const bundlePath = path.join(root, 'bundle.json');
  await writeFile(bundlePath, JSON.stringify(fakeBundle));
  await assert.rejects(
    verifyScannedBy(skillDir, { bundlePath, repository: 'acme/skills' }),
    /other bytes.*core\.autocrlf false/u,
  );
  await assert.rejects(verifyScannedBy(skillDir, {}), RangeError);
});

test('CLI scan-attest defaults to attest-only (exit 0) and respects --fail-on-finding (exit 1)', async (t) => {
  const root = await tempDir(t, 'mago-scan-cli-');
  const skillDir = await writeSkill(path.join(root, 'skills'), 'demo-skill');
  const reportPath = path.join(root, 'swapped.json');
  const outDir = path.join(root, 'out');
  await writeFile(reportPath, skillSpectorFixture({
    recommendation: 'DO_NOT_INSTALL',
    severity: 'HIGH',
    score: 51,
    isComplete: false,
    coveragePercent: 100.0,
    issues: [{ id: 'SC9' }],
  }));

  const attestOnly = await captureStdout(() => runCli([
    'scan-attest', skillDir, '--scanner', 'skillspector', '--report', reportPath, '--out', outDir, '--root', root,
  ], T0));
  assert.equal(attestOnly.value, 0);
  const json = JSON.parse(attestOnly.out);
  assert.equal(json.status, 'SCANNED_BY_PREPARED');
  assert.equal(json.finding_detected, true);
  assert.equal(json.summary.is_complete, false);
  assert.equal(json.summary.scanner_recommendation, 'DO_NOT_INSTALL');
  assert.equal(json.skill.path, 'skills/demo-skill');

  const writtenPredicate = JSON.parse(await readFile(path.join(outDir, 'predicate.json'), 'utf8'));
  assert.equal(writtenPredicate.scanner.name, 'skillspector');
  assert.equal(writtenPredicate.skill.digest, json.skill.digest);
  const writtenSubjects = await readFile(path.join(outDir, 'subjects.txt'), 'utf8');
  assert.equal(writtenSubjects, `${json.skill.digest.slice('sha256:'.length)}  skill:skills/demo-skill\n`);

  const failMode = await captureStdout(() => runCli([
    'scan-attest', skillDir, '--scanner', 'skillspector', '--report', reportPath, '--out', outDir, '--root', root, '--fail-on-finding',
  ], T0));
  assert.equal(failMode.value, 1);

  // Also check clean report with --fail-on-finding exits 0.
  const cleanReport = path.join(root, 'clean.json');
  await writeFile(cleanReport, skillSpectorFixture());
  const cleanRun = await captureStdout(() => runCli([
    'scan-attest', skillDir, '--scanner', 'skillspector', '--report', cleanReport, '--out', outDir, '--root', root, '--fail-on-finding',
  ], T0));
  assert.equal(cleanRun.value, 0);
  assert.equal(JSON.parse(cleanRun.out).finding_detected, false);
});

test('verifyScannedBy rejects traversal arguments, malformed bundles, and hostile GitHub API responses', async (t) => {
  const root = await tempDir(t, 'mago-scan-hardening-');
  const skillDir = await writeSkill(root, 'demo');

  for (const repository of ['acme', '../orgs', 'acme/..', './acme', 'acme/.']) {
    await assert.rejects(verifyScannedBy(skillDir, { repository }), RangeError);
  }
  for (const workflow of ['../scan.yml', '.github/workflows/../scan.yml', '.github/workflows/./scan.yml', '.github/workflows//scan.yml']) {
    await assert.rejects(verifyScannedBy(skillDir, { repository: 'acme/skills', workflow }), RangeError);
  }

  const nullBundle = path.join(root, 'null.json');
  await writeFile(nullBundle, 'null');
  await assert.rejects(verifyScannedBy(skillDir, { bundlePath: nullBundle }), /holds no in-toto DSSE envelope/u);

  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });

  const mockJson = (payload: unknown) => {
    globalThis.fetch = async () => new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
  };

  mockJson(null);
  await assert.rejects(verifyScannedBy(skillDir, { repository: 'acme/skills' }), /has no list of attestations/u);

  mockJson({ attestations: Array.from({ length: 101 }, () => ({ bundle: null })) });
  await assert.rejects(verifyScannedBy(skillDir, { repository: 'acme/skills' }), /more than 100 attestations/u);

  mockJson({ attestations: [{ bundle: [] }, { bundle: 42 }, { bundle: null }, null] });
  await assert.rejects(verifyScannedBy(skillDir, { repository: 'acme/skills' }), /GitHub lists no scanned-by attestation/u);
});

test('CLI attestation verify rejects bad --type and admits --scanner only with --type scanned-by', async () => {
  await assert.rejects(runCli(['attestation', 'verify', '.', '--type', 'bogus', '--repo', 'acme/skills']), /--type must be/u);
  await assert.rejects(runCli(['attestation', 'verify', '.', '--repo', 'acme/skills', '--scanner', 'skillspector']), /only valid with --type scanned-by/u);
});
