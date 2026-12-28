import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { access, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { checkoutBaseRevision } from '../hosts/github/check-base.ts';
import { runSkillCheck, skillCheckAnnotations } from '../hosts/github/check.ts';
import { preparePublish } from '../hosts/github/publish.ts';
import { annotationLine, runGitHubCheck } from '../hosts/github/run.ts';
import { parseFailOnFinding, runScanAttest } from '../hosts/github/scan-attest.ts';
import {
  assertPinnedCosignBinary, COSIGN_ASSETS, COSIGN_BINARY_SHA256, COSIGN_PINNED_VERSION, defaultCosignCacheRoot,
} from '../src/experimental/sigstore.ts';
import {
  appendToRegularFile, FileChangedError, isInside, readRegularFile, realpathAllowingMissing,
  resolveInsideDirectory, withFileLock, writeFileAtomic, writeNewFile,
} from '../src/fs-safe.ts';
import { defaultPolicyPath, findSkillDirs, tooDeepResult } from '../src/policy.ts';
import { approve, setupOrg, T0, tempDir, writeSkill } from './helpers.ts';

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const isWin = process.platform === 'win32';

/** Attempts to create a file symlink; returns false when Windows privileges disallow unprivileged file symlinks. */
async function tryFileSymlink(target: string, linkPath: string): Promise<boolean> {
  try {
    await symlink(target, linkPath, 'file');
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (isWin && (code === 'EPERM' || code === 'EACCES')) return false;
    throw error;
  }
}

/** Creates a directory link: NTFS junction on Windows (works without admin/Dev Mode) or symlink on POSIX. */
async function dirLink(target: string, linkPath: string): Promise<void> {
  await symlink(target, linkPath, isWin ? 'junction' : 'dir');
}

/* ************************************************************ */
/*  1. fs-safe.ts: Windows symlink/junction & path safety       */
/* ************************************************************ */

test('fs-safe: readRegularFile and appendToRegularFile reject directories, junctions, and symlinks', async (t) => {
  const dir = await tempDir(t, 'mago-win-fs-');
  const file = path.join(dir, 'doc.txt');
  await writeFile(file, 'hello\n', 'utf8');

  assert.equal((await readRegularFile(file, 'Doc')).toString('utf8'), 'hello\n');
  await assert.rejects(readRegularFile(path.join(dir, 'missing.txt'), 'Doc'), { code: 'ENOENT' });

  const sub = path.join(dir, 'subdir');
  await mkdir(sub);
  await assert.rejects(readRegularFile(sub, 'Doc'), /must be a regular, non-symlink file/u);
  await assert.rejects(appendToRegularFile(sub, 'line\n', 'Log'), /must be a regular, non-symlink file/u);

  const junction = path.join(dir, 'sub-link');
  await dirLink(sub, junction);
  await assert.rejects(readRegularFile(junction, 'Doc'), /must be a regular, non-symlink file/u);
  await assert.rejects(appendToRegularFile(junction, 'line\n', 'Log'), /must be a regular, non-symlink file/u);

  const logFile = path.join(dir, 'decisions.jsonl');
  await appendToRegularFile(logFile, 'first\n', 'Log');
  await appendToRegularFile(logFile, 'second\n', 'Log');
  assert.equal(await readFile(logFile, 'utf8'), 'first\nsecond\n');

  const sym = path.join(dir, 'sym.txt');
  if (await tryFileSymlink(file, sym)) {
    await assert.rejects(readRegularFile(sym, 'Doc'), /must be a regular, non-symlink file/u);
    await assert.rejects(appendToRegularFile(sym, 'injected\n', 'Log'), /must be a regular, non-symlink file/u);
    assert.equal(await readFile(file, 'utf8'), 'hello\n');

    const danglingTarget = path.join(dir, 'dangling-target.txt');
    const danglingLink = path.join(dir, 'dangling.txt');
    await symlink(danglingTarget, danglingLink, 'file');
    await assert.rejects(appendToRegularFile(danglingLink, 'injected\n', 'Log'), /must be a regular, non-symlink file/u);
    await assert.rejects(access(danglingTarget), { code: 'ENOENT' });
  }
});

test('fs-safe: writeNewFile, writeFileAtomic, withFileLock, and realpathAllowingMissing work cleanly', async (t) => {
  const dir = await tempDir(t, 'mago-win-atomic-');
  const created = path.join(dir, 'new.txt');
  await writeNewFile(created, Buffer.from('v1\n'));
  await assert.rejects(writeNewFile(created, Buffer.from('v2\n')), { code: 'EEXIST' });

  const h1 = `sha256:${createHash('sha256').update('v1\n').digest('hex')}`;
  await writeFileAtomic(created, Buffer.from('v2\n'), 0o644, { expectSha256: h1 });
  assert.equal(await readFile(created, 'utf8'), 'v2\n');
  await assert.rejects(writeFileAtomic(created, Buffer.from('v3\n'), 0o644, { expectSha256: h1 }), FileChangedError);

  const sub = path.join(dir, 'target-dir');
  await mkdir(sub);
  const junction = path.join(dir, 'dir-junction');
  await dirLink(sub, junction);
  await assert.rejects(writeFileAtomic(junction, Buffer.from('x')), /Refusing to replace non-regular file/u);

  // Dangling junction must fail closed in realpathAllowingMissing.
  await rm(sub, { recursive: true });
  await assert.rejects(realpathAllowingMissing(path.join(junction, 'leaf.json')), /dangling symbolic link/u);

  let ran = 0;
  await Promise.all(Array.from({ length: 4 }, () => withFileLock(created, async () => { ran += 1; })));
  assert.equal(ran, 4);
  await assert.rejects(access(`${created}.lock`), { code: 'ENOENT' });
});

test('fs-safe: isInside and resolveInsideDirectory handle drive-letter case on Windows', async (t) => {
  const dir = await tempDir(t, 'mago-win-inside-');
  const child = path.join(dir, 'state.json');

  assert.equal(isInside(dir, child), true);
  assert.equal(isInside(dir, path.join(dir, '..', 'outside.json')), false);
  await assert.rejects(resolveInsideDirectory(dir, '.', 'state_file'), /must name a file inside/u);
  await assert.rejects(resolveInsideDirectory(dir, '../escape.json', 'state_file'), /must name a file inside/u);

  const resolved = await resolveInsideDirectory(dir, 'state.json', 'state_file');
  assert.equal(path.basename(resolved), 'state.json');

  if (isWin && /^[A-Za-z]:\\/u.test(dir)) {
    const flippedDrive = `${dir[0] === dir[0]!.toUpperCase() ? dir[0]!.toLowerCase() : dir[0]!.toUpperCase()}${dir.slice(1)}`;
    assert.equal(isInside(flippedDrive, child), true);
    assert.equal(isInside(dir, path.join(flippedDrive, 'state.json')), true);
    await assert.rejects(resolveInsideDirectory(flippedDrive, dir, 'state_file'), /must name a file inside/u);
  }
});

/* ************************************************************ */
/*  2. policy.ts: Windows tilde, tooDeepResult, discovery       */
/* ************************************************************ */

test('policy: defaultPolicyPath supports ~\\ on win32 and rejects relative paths', () => {
  assert.equal(
    defaultPolicyPath({ MAGO_SKI_POLICY: '~\\.mago-ski\\policy.json' }, 'C:\\Users\\alice', 'win32'),
    path.join('C:\\Users\\alice', '.mago-ski\\policy.json'),
  );
  assert.equal(
    defaultPolicyPath({ MAGO_SKI_POLICY: '~/.mago-ski/policy.json' }, 'C:\\Users\\alice', 'win32'),
    path.join('C:\\Users\\alice', '.mago-ski/policy.json'),
  );
  assert.throws(() => defaultPolicyPath({ MAGO_SKI_POLICY: '~\\policy.json' }, '/home/alice', 'linux'), /must be an absolute path/u);
  assert.throws(() => defaultPolicyPath({ MAGO_SKI_POLICY: 'relative/policy.json' }, 'C:\\Users\\alice', 'win32'), /must be an absolute path/u);
});

test('policy: tooDeepResult detects SKILL.md directory with both POSIX and Windows separators', () => {
  const posixResult = tooDeepResult('/repo/skills/bad/SKILL.md', T0);
  const winResult = tooDeepResult('C:\\repo\\skills\\bad\\SKILL.md', T0);
  assert.match(posixResult.reason, /SKILL\.md here is a folder/u);
  assert.match(winResult.reason, /SKILL\.md here is a folder/u);
});

test('policy: findSkillDirs detects case-mismatched skill.md and directory junctions', async (t) => {
  const root = await tempDir(t, 'mago-win-discover-');
  const good = path.join(root, 'good');
  const badCase = path.join(root, 'bad-case');
  const outside = await tempDir(t, 'mago-win-outside-');
  const outsideSkill = path.join(outside, 'ext');

  await mkdir(good, { recursive: true });
  await mkdir(badCase, { recursive: true });
  await mkdir(outsideSkill, { recursive: true });
  await writeFile(path.join(good, 'SKILL.md'), '---\nname: good\ndescription: ok\n---\n# good\n');
  await writeFile(path.join(badCase, 'skill.md'), '---\nname: bad\ndescription: lower\n---\n# bad\n');
  await writeFile(path.join(outsideSkill, 'SKILL.md'), '---\nname: ext\ndescription: ext\n---\n# ext\n');

  const linked = path.join(root, 'linked-ext');
  await dirLink(outsideSkill, linked);

  const discovered = await findSkillDirs([root]);
  assert.ok(discovered.skillDirs.includes(good), 'good skill should be discovered');
  assert.ok(discovered.skillDirs.includes(linked), 'linked skill folder should be reported for rejection');
  assert.ok(!discovered.skillDirs.includes(badCase), 'lowercase skill.md must not be treated as exact SKILL.md');
  assert.ok(discovered.tooDeep.some((entry) => path.basename(entry) === 'skill.md'), 'lowercase skill.md must be reported in tooDeep');
});

/* ************************************************************ */
/*  3. sigstore.ts: win32-x64 asset, checksum, cache dir        */
/* ************************************************************ */

test('sigstore: win32-x64 asset pin, .exe name, cache directory, and unpinned binary rejection', async (t) => {
  assert.equal(COSIGN_ASSETS['win32-x64'], 'windows-amd64.exe');
  const cachedName = `cosign-${COSIGN_PINNED_VERSION}-${COSIGN_ASSETS['win32-x64']}`;
  assert.ok(cachedName.endsWith('.exe'));

  const checksums = await readFile(path.join(repoRoot, 'tests', 'fixtures', 'cosign_checksums.txt'), 'utf8');
  assert.ok(
    checksums.split(/\r?\n/u).includes(`${COSIGN_BINARY_SHA256['win32-x64']}  cosign-${COSIGN_ASSETS['win32-x64']}`),
    'win32-x64 checksum must match cosign-windows-amd64.exe in release checksums',
  );

  assert.equal(defaultCosignCacheRoot({ XDG_CACHE_HOME: 'D:\\xdg', LOCALAPPDATA: 'C:\\Local' }, 'C:\\Users\\a', 'win32'), 'D:\\xdg');
  assert.equal(defaultCosignCacheRoot({ LOCALAPPDATA: 'C:\\Local' }, 'C:\\Users\\a', 'win32'), 'C:\\Local');
  assert.equal(defaultCosignCacheRoot({}, 'C:\\Users\\a', 'win32'), path.join('C:\\Users\\a', '.cache'));
  assert.equal(defaultCosignCacheRoot({ LOCALAPPDATA: '/ignored' }, '/home/a', 'linux'), path.join('/home/a', '.cache'));

  const dir = await tempDir(t, 'mago-win-cosign-');
  const fakeExe = path.join(dir, 'cosign.exe');
  await writeFile(fakeExe, 'not-a-real-cosign-binary', { mode: 0o755 });
  await assert.rejects(assertPinnedCosignBinary(fakeExe), /checksum does not match/u);

  const sub = path.join(dir, 'sub');
  await mkdir(sub);
  const junction = path.join(dir, 'cosign-link.exe');
  await dirLink(sub, junction);
  await assert.rejects(assertPinnedCosignBinary(junction), /must be a regular, non-symlink file/u);
});

/* ************************************************************ */
/*  4. hosts/github/check-base.ts: real local git checkout      */
/* ************************************************************ */

test('check-base: checkoutBaseRevision works against a local git repo, preserves LF bytes, and disables hooks', async (t) => {
  const dir = await tempDir(t, 'mago-win-git-');
  const originRepo = path.join(dir, 'origin');
  const destRepo = path.join(dir, 'base-checkout');
  const hookMarker = path.join(dir, 'hook-ran.txt');

  await mkdir(path.join(originRepo, 'skills', 'demo'), { recursive: true });
  await execFileAsync('git', ['-C', originRepo, 'init', '--quiet']);
  await execFileAsync('git', ['-C', originRepo, 'config', 'core.autocrlf', 'false']);
  const skillBytes = Buffer.from('---\nname: demo\ndescription: lf-bytes\n---\n# Demo\nline1\nline2\n', 'utf8');
  await writeFile(path.join(originRepo, 'skills', 'demo', 'SKILL.md'), skillBytes);
  await execFileAsync('git', ['-C', originRepo, 'add', '.']);
  await execFileAsync('git', ['-C', originRepo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'init', '--quiet']);
  const { stdout } = await execFileAsync('git', ['-C', originRepo, 'rev-parse', 'HEAD']);
  const baseSha = stdout.trim();

  // Place a post-checkout hook in origin (and verify none execute in dest).
  await mkdir(path.join(originRepo, '.git', 'hooks'), { recursive: true });
  await writeFile(path.join(originRepo, '.git', 'hooks', 'post-checkout'), `#!/bin/sh\necho ran > "${hookMarker.replaceAll('\\', '/')}"\n`, { mode: 0o755 });

  const checkedOut = await checkoutBaseRevision({
    repoUrl: originRepo,
    baseSha,
    destination: destRepo,
  });

  assert.equal(checkedOut, path.resolve(destRepo));
  const actualBytes = await readFile(path.join(destRepo, 'skills', 'demo', 'SKILL.md'));
  assert.deepEqual(actualBytes, skillBytes, 'checked-out bytes must keep exact LF bytes without CRLF conversion');
  await assert.rejects(access(hookMarker), { code: 'ENOENT' });
});

/* ************************************************************ */
/*  5. hosts/github/{check,run,publish}.ts POSIX paths          */
/* ************************************************************ */

test('github runners: check, annotations, run, and publish normalize paths to POSIX /', async (t) => {
  const ws = await tempDir(t, 'mago-win-gh-');
  const goodSkill = path.join(ws, 'skills', 'alpha');
  const failingSkill = path.join(ws, 'skills', 'beta');
  const folderNamedSkillMd = path.join(ws, 'skills', 'gamma', 'SKILL.md');

  await mkdir(goodSkill, { recursive: true });
  await mkdir(failingSkill, { recursive: true });
  await mkdir(folderNamedSkillMd, { recursive: true });
  await writeFile(path.join(goodSkill, 'SKILL.md'), '---\nname: alpha\ndescription: ok\n---\n# Alpha\n');
  await writeFile(path.join(failingSkill, 'SKILL.md'), '---\nname: beta\ndescription: fail\npermissions:\n  shell: false\n---\n# Beta\n');
  await writeFile(path.join(failingSkill, 'run.sh'), '#!/bin/sh\necho hi\n');
  await writeFile(path.join(folderNamedSkillMd, 'note.txt'), 'not a skill file\n');

  const checkRun = await runSkillCheck({ workspace: ws, searchPath: 'skills' });
  assert.equal(checkRun.exitCode, 1);
  for (const entry of checkRun.checks) {
    assert.ok(!entry.dir.includes('\\'), `check.dir must use POSIX /: got ${entry.dir}`);
  }
  assert.match(checkRun.summary, /#### fail: skills\/gamma\/SKILL\.md — a folder named SKILL\.md not searched/u);

  const annotations = await skillCheckAnnotations(checkRun, ws);
  const betaAnnotation = annotations.find((line) => line.includes('in skills/beta'));
  assert.ok(betaAnnotation, 'expected annotation for skills/beta');
  assert.match(betaAnnotation, /^::error file=skills\/beta\/SKILL\.md,/u);
  assert.doesNotMatch(annotationLine('error', 'skills\\bad \\SKILL.md', '', 'msg'), /file=/u);

  // publish: preparePublish writes POSIX paths and LF line endings.
  const pubWs = await tempDir(t, 'mago-win-pub-');
  const outDir = await tempDir(t, 'mago-win-pub-out-');
  await mkdir(path.join(pubWs, 'skills', 'clean'), { recursive: true });
  await writeFile(path.join(pubWs, 'skills', 'clean', 'SKILL.md'), '---\nname: clean\ndescription: ok\n---\n# Clean\n');
  const pub = await preparePublish(pubWs, 'skills', outDir, false);
  assert.equal(pub.exitCode, 0);
  assert.equal(pub.predicate?.generator.version, '0.6.0');
  assert.equal(pub.predicate?.skills[0]?.path, 'skills/clean');
  const subjectsText = await readFile(path.join(outDir, 'subjects.txt'), 'utf8');
  assert.ok(!subjectsText.includes('\r'), 'subjects.txt must use LF endings');
  assert.match(subjectsText, /^[0-9a-f]{64} {2}skill:skills\/clean\n$/u);

  // runGitHubCheck: summary table paths use POSIX /.
  const org = await setupOrg(t);
  const policyRepo = await tempDir(t, 'mago-win-run-');
  await mkdir(path.join(policyRepo, '.mago-ski'));
  await writeFile(path.join(policyRepo, '.mago-ski', 'trust-root.json'), await readFile(org.trustRoot));
  await writeFile(path.join(policyRepo, '.mago-ski', 'revocations.json'), await readFile(org.revocations));
  await writeFile(path.join(policyRepo, '.mago-ski', 'policy.json'), JSON.stringify({
    policy_version: 'mago.policy/v1', mode: 'enforce', root_fingerprint: org.rootKeyId,
    trust_root: 'trust-root.json', revocations: 'revocations.json', skill_dirs: ['../skills'],
  }));
  const approved = await writeSkill(path.join(policyRepo, 'skills'), 'approved-skill');
  await approve(org, approved);
  const ghRun = await runGitHubCheck({ policyRoot: policyRepo, workspace: policyRepo, policy: '.mago-ski/policy.json', now: T0 });
  assert.equal(ghRun.exitCode, 0);
  assert.match(ghRun.summary, /\| pass \| approved-skill \| skills\/approved-skill \| VERIFIED \|/u);
});

/* ************************************************************ */
/*  6. Composite Actions, packaging, and CI Windows support     */
/* ************************************************************ */

test('packaging, composite Actions, and CI workflows enable Windows cleanly', async () => {
  for (const rel of ['action.yml', 'check/action.yml', 'publish/action.yml']) {
    const content = await readFile(path.join(repoRoot, rel), 'utf8');
    assert.doesNotMatch(content, /runner\.os\s*==\s*'Windows'/u, `${rel} must not block Windows runners`);
    assert.doesNotMatch(content, /Windows runners are not supported/iu, `${rel} must not say Windows is unsupported`);
  }

  const pkg = JSON.parse(await readFile(path.join(repoRoot, 'package.json'), 'utf8')) as { version: string; os: string[] };
  assert.equal(pkg.version, '0.6.0');
  assert.deepEqual(pkg.os, ['darwin', 'linux', 'win32']);

  const lock = JSON.parse(await readFile(path.join(repoRoot, 'package-lock.json'), 'utf8')) as {
    version: string;
    packages: Record<string, { version?: string; os?: string[] }>;
  };
  assert.equal(lock.version, '0.6.0');
  assert.equal(lock.packages['']?.version, '0.6.0');
  assert.deepEqual(lock.packages['']?.os, ['darwin', 'linux', 'win32']);

  const testYml = await readFile(path.join(repoRoot, '.github', 'workflows', 'test.yml'), 'utf8');
  assert.match(testYml, /os:\s*\[ubuntu-24\.04,\s*macos-15,\s*windows-latest\]/u);

  const releaseYml = await readFile(path.join(repoRoot, '.github', 'workflows', 'release.yml'), 'utf8');
  assert.match(releaseYml, /smoke-test-windows:/u);
  assert.match(releaseYml, /runs-on:\s*windows-latest/u);
  assert.match(releaseYml, /needs:\s*\[build,\s*smoke-test-windows\]/u);
});

/* ************************************************************ */
/*  7. Decoupled scan-attest Action, runner & example workflow  */
/* ************************************************************ */

test('scan-attest: runner writes POSIX predicate/subjects, supports RUNNER_TEMP report, and enforces attest-only vs fail-on-finding', async (t) => {
  const ws = await tempDir(t, 'mago-win-scan-ws-');
  const runnerTemp = await tempDir(t, 'mago-win-scan-tmp-');
  const skillDir = path.join(ws, 'skills', 'demo');
  await mkdir(skillDir, { recursive: true });
  await writeFile(path.join(skillDir, 'SKILL.md'), '---\nname: demo\ndescription: scanned\n---\n# Demo\n');

  const reportPayload = JSON.stringify({
    execution_successful: true,
    metadata: { skillspector_version: '2.14.0', llm_requested: false },
    skill: { scanned_at: '2026-12-28T09:07:52Z' },
    analysis_completeness: { is_complete: false, coverage_percent: 100.0 },
    risk_assessment: { recommendation: 'DO_NOT_INSTALL', severity: 'HIGH', score: 90 },
    issues: [{ id: 'TEST-1' }],
  });
  const reportPath = path.join(runnerTemp, 'skillspector-report.json');
  await writeFile(reportPath, reportPayload, 'utf8');

  // Strict boolean parsing.
  assert.equal(parseFailOnFinding(undefined), false);
  assert.equal(parseFailOnFinding(''), false);
  assert.equal(parseFailOnFinding('TRUE'), true);
  assert.throws(() => parseFailOnFinding('yes'), /fail-on-finding/u);

  // Reject report escaping both workspace and RUNNER_TEMP.
  const outside = await tempDir(t, 'mago-win-scan-out-');
  const outsideReport = path.join(outside, 'evil.json');
  await writeFile(outsideReport, reportPayload, 'utf8');
  await assert.rejects(
    runScanAttest({
      workspace: ws,
      skillDir: 'skills/demo',
      scanner: 'skillspector',
      report: outsideReport,
      outDir: path.join(runnerTemp, 'out-bad'),
      failOnFinding: false,
      runnerTemp,
    }),
    /report must stay inside/u,
  );

  // Default attest-only mode exits 0 and writes predicate.json + subjects.txt even with findings / incomplete scan.
  const outAttest = path.join(runnerTemp, 'out-attest');
  const attestRes = await runScanAttest({
    workspace: ws,
    skillDir: 'skills/demo',
    scanner: 'skillspector',
    report: reportPath,
    outDir: outAttest,
    failOnFinding: false,
    runnerTemp,
  });
  assert.equal(attestRes.exitCode, 0);
  assert.equal(attestRes.findingDetected, true);
  assert.equal(attestRes.predicate?.skill.path, 'skills/demo');
  assert.equal(attestRes.predicate?.summary.is_complete, false);
  assert.equal(attestRes.predicate?.summary.scanner_recommendation, 'DO_NOT_INSTALL');
  assert.match(attestRes.summary, /Scanner recommendation \(skillspector label\)/u);
  assert.match(attestRes.summary, /"DO\\_NOT\\_INSTALL"/u);
  assert.match(attestRes.summary, /does not say a Skill is safe/u);

  const subjects = await readFile(path.join(outAttest, 'subjects.txt'), 'utf8');
  assert.ok(!subjects.includes('\r'), 'subjects.txt must use LF endings');
  assert.match(subjects, /^[0-9a-f]{64} {2}skill:skills\/demo\n$/u);

  // fail-on-finding: true exits 1 and writes nothing to outDir.
  const outFail = path.join(runnerTemp, 'out-fail');
  const failRes = await runScanAttest({
    workspace: ws,
    skillDir: 'skills/demo',
    scanner: 'skillspector',
    report: reportPath,
    outDir: outFail,
    failOnFinding: true,
    runnerTemp,
  });
  assert.equal(failRes.exitCode, 1);
  assert.equal(failRes.findingDetected, true);
  assert.match(failRes.summary, /nothing was signed/iu);
  await assert.rejects(access(path.join(outFail, 'predicate.json')), { code: 'ENOENT' });
});

test('scan-attest Action and example workflow stay decoupled; publish Action stays 100% pure', async () => {
  const publishAction = await readFile(path.join(repoRoot, 'publish', 'action.yml'), 'utf8');
  assert.doesNotMatch(publishAction, /skillspector|scanned-by|scan-attest/iu, 'publish/action.yml must stay 100% pure');

  const scanAction = await readFile(path.join(repoRoot, 'scan-attest', 'action.yml'), 'utf8');
  assert.match(scanAction, /name:\s*Mago SKI Scan Attest/u);
  assert.match(scanAction, /predicate-type:\s*https:\/\/magofoundation\.dev\/attestation\/scanned-by\/v1/u);
  assert.match(scanAction, /github\.event_name == 'pull_request'/u);
  assert.doesNotMatch(scanAction, /runner\.os\s*==\s*'Windows'/u);
  assert.match(scanAction, /actions\/setup-node@[0-9a-f]{40}/u);
  assert.match(scanAction, /actions\/attest@[0-9a-f]{40}/u);

  const exampleWorkflow = await readFile(path.join(repoRoot, 'examples', 'workflows', 'skillspector-publish-and-attest.yml'), 'utf8');
  assert.match(exampleWorkflow, /skillspector==2\.14\.0/u);
  assert.match(exampleWorkflow, /--no-llm/u);
  assert.match(exampleWorkflow, /mago-foundation\/skill-publish@v0\.6\.0/u);
  assert.match(exampleWorkflow, /mago-foundation\/mago-ski\/scan-attest@v0\.6\.0/u);
  // Job 1 (`scan`) must not hold id-token or attestations permissions.
  const scanJob = exampleWorkflow.slice(exampleWorkflow.indexOf('  scan:'), exampleWorkflow.indexOf('  publish-and-attest:'));
  assert.doesNotMatch(scanJob, /id-token:\s*write|attestations:\s*write/u);
});
