import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { lstat, mkdir, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os, { endianness } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  assertPinnedCosignBinary, buildCosignVerifyArgs, COSIGN_ASSETS, COSIGN_BINARY_SHA256, verificationEnv,
  COSIGN_PINNED_VERSION, CosignVerificationError, fetchCapped, pinnedCosign,
  verifySigstoreAttestationBundle, verifySigstoreBlob,
} from '../src/experimental/sigstore.ts';
import { CAN_SYMLINK_FILE, DIR_SYMLINK_TYPE, tempDir } from './helpers.ts';

const fixtures = fileURLToPath(new URL('./fixtures/', import.meta.url));
const checksumFixture = path.join(fixtures, 'cosign_checksums.txt');
const bundleFixture = path.join(fixtures, 'cosign_checksums.txt.sigstore.json');
const trustedRootFixture = path.join(fixtures, 'cosign-trusted-root.json');

test('Cosign adapter builds v3.1.3 blob arguments without deprecated offline flags', () => {
  assert.equal(COSIGN_PINNED_VERSION, 'v3.1.3');
  assert.deepEqual(buildCosignVerifyArgs('/tmp/bundle', '/tmp/root.json', 'id', 'https://issuer', '/tmp/payload'), [
    'verify-blob', '--bundle', '/tmp/bundle', '--trusted-root', '/tmp/root.json',
    '--certificate-identity', 'id', '--certificate-oidc-issuer', 'https://issuer', '/tmp/payload',
  ]);
});

test('pinned Cosign checksums match the signed public release checksum fixture', async () => {
  const checksumText = await readFile(checksumFixture, 'utf8');
  const filenames: Record<string, string> = {
    'darwin-arm64': 'cosign-darwin-arm64', 'darwin-x64': 'cosign-darwin-amd64', 'linux-arm': 'cosign-linux-arm',
    'linux-arm64': 'cosign-linux-arm64', 'linux-ppc64le': 'cosign-linux-ppc64le', 'linux-riscv64': 'cosign-linux-riscv64',
    'linux-s390x': 'cosign-linux-s390x', 'linux-x64': 'cosign-linux-amd64', 'win32-x64': 'cosign-windows-amd64.exe',
  };
  const lines = new Set(checksumText.split(/\r?\n/u));
  for (const [platform, digest] of Object.entries(COSIGN_BINARY_SHA256)) {
    assert.ok(lines.has(`${digest}  ${filenames[platform]}`), `checksum pin must match ${platform}`);
  }
  assert.equal(createHash('sha256').update(checksumText).digest('hex'), 'aec2a6f68d307b09ae196e388dc691a146fa8bdba7fcce9ca4ca41b918adfa63');
});

test('public Sigstore bundle and trusted-root fixture hashes are pinned', async () => {
  assert.equal(createHash('sha256').update(await readFile(bundleFixture)).digest('hex'), '976bcb216e45ed0274e464e2e16d81e84cc85a69b3ed6e3488c1e7cda116379a');
  assert.equal(createHash('sha256').update(await readFile(trustedRootFixture)).digest('hex'), '6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66');
});

test('an unpinned executable is rejected', async (t) => {
  const fake = path.join(await tempDir(t), 'cosign');
  await writeFile(fake, '#!/bin/sh\necho GitVersion: v3.1.3\n', { mode: 0o755 });
  await assert.rejects(assertPinnedCosignBinary(fake), /checksum does not match/u);
});

test('authentic public keyless release fixture verifies with the pinned adapter', {
  skip: process.env.MAGO_COSIGN_BIN ? false : 'set MAGO_COSIGN_BIN to the official Cosign v3.1.3 binary',
}, async () => {
  const binaryPath = process.env.MAGO_COSIGN_BIN!;
  const options = {
    binaryPath, payloadPath: checksumFixture, bundlePath: bundleFixture, trustedRootPath: trustedRootFixture,
    certificateIdentity: 'keyless@projectsigstore.iam.gserviceaccount.com', certificateOidcIssuer: 'https://accounts.google.com',
  };
  await verifySigstoreBlob(options);
  await assert.rejects(verifySigstoreBlob({ ...options, certificateIdentity: 'attacker@example.invalid' }),
    (error) => error instanceof CosignVerificationError && error.exitCode === 1);
});

test('verification runs cosign without the variables that configure its trust', () => {
  const env = verificationEnv({ PATH: '/usr/bin', HOME: '/home/u', COSIGN_EXPERIMENTAL: '1', SIGSTORE_REKOR_PUBLIC_KEY: '/tmp/k', TUF_ROOT: '/tmp/t', sigstore_x: 'y' });
  assert.deepEqual(env, { PATH: '/usr/bin', HOME: '/home/u' });
});

function currentPlatformAssetName(): string {
  const key = process.platform === 'linux' && process.arch === 'ppc64' && endianness() === 'LE'
    ? 'linux-ppc64le'
    : `${process.platform}-${process.arch}`;
  const asset = COSIGN_ASSETS[key];
  assert.ok(asset, `expected pinned Cosign asset for ${key}`);
  return `cosign-${COSIGN_PINNED_VERSION}-${asset}`;
}

test('fetchCapped enforces HTTPS, redirect safety, header stripping, and size caps', async (t) => {
  await assert.rejects(fetchCapped('http://example.invalid/a', 100), /non-HTTPS URL protocol/u);
  await assert.rejects(fetchCapped('file:///etc/passwd', 100), /non-HTTPS URL protocol/u);
  await assert.rejects(fetchCapped('not a url', 100), /valid https:\/\/ URL/u);
  await assert.rejects(fetchCapped('https://user:pass@example.invalid/a', 100), /embedded credentials/u);
  await assert.rejects(fetchCapped('https://example.invalid/a', -1), /non-negative safe integer/u);
  await assert.rejects(fetchCapped('https://example.invalid/a', 1.5), /non-negative safe integer/u);

  const seen: Array<{ url: string; headers: Record<string, string>; redirect: string | undefined }> = [];
  t.mock.method(globalThis, 'fetch', async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = Object.fromEntries(new Headers(init?.headers).entries());
    seen.push({ url, headers, redirect: init?.redirect });
    if (url === 'https://api.example.invalid/start') {
      return new Response(null, { status: 302, headers: { location: '/same-origin' } });
    }
    if (url === 'https://api.example.invalid/same-origin') {
      return new Response(null, { status: 307, headers: { location: 'https://cdn.example.invalid/final' } });
    }
    if (url === 'https://cdn.example.invalid/final') {
      return new Response('ok', { status: 200 });
    }
    if (url === 'https://api.example.invalid/downgrade') {
      return new Response(null, { status: 302, headers: { location: 'http://cdn.example.invalid/bad' } });
    }
    if (url === 'https://api.example.invalid/no-location') {
      return new Response(null, { status: 302 });
    }
    if (url === 'https://api.example.invalid/cred-redirect') {
      return new Response(null, { status: 302, headers: { location: 'https://u:p@cdn.example.invalid/x' } });
    }
    if (url === 'https://api.example.invalid/loop') {
      return new Response(null, { status: 302, headers: { location: 'https://api.example.invalid/loop' } });
    }
    if (url === 'https://api.example.invalid/not-found') {
      return new Response('missing', { status: 404 });
    }
    if (url === 'https://api.example.invalid/too-big-header') {
      return new Response('small', { status: 200, headers: { 'content-length': '999' } });
    }
    if (url === 'https://api.example.invalid/too-big-stream') {
      return new Response('0123456789abcdef', { status: 200, headers: { 'content-length': '4' } });
    }
    throw new Error(`unexpected fetch URL: ${url}`);
  });

  const body = await fetchCapped('https://api.example.invalid/start', 16, {
    Authorization: 'Bearer secret',
    'Proxy-Authorization': 'Basic x',
    Cookie: 'sid=1',
    Accept: 'application/json',
  });
  assert.equal(body.toString('utf8'), 'ok');
  assert.equal(seen.length, 3);
  assert.equal(seen[0]?.redirect, 'manual');
  assert.equal(seen[1]?.headers.authorization, 'Bearer secret');
  assert.equal(seen[1]?.headers.cookie, 'sid=1');
  assert.equal(seen[2]?.headers.authorization, undefined);
  assert.equal(seen[2]?.headers['proxy-authorization'], undefined);
  assert.equal(seen[2]?.headers.cookie, undefined);
  assert.equal(seen[2]?.headers.accept, 'application/json');

  await assert.rejects(fetchCapped('https://api.example.invalid/downgrade', 16), /redirect to non-HTTPS protocol/u);
  await assert.rejects(fetchCapped('https://api.example.invalid/no-location', 16), /without a Location header/u);
  await assert.rejects(fetchCapped('https://api.example.invalid/cred-redirect', 16), /embedded credentials/u);
  await assert.rejects(fetchCapped('https://api.example.invalid/loop', 16), /maximum number of redirects/u);
  await assert.rejects(fetchCapped('https://api.example.invalid/not-found', 16), { message: 'api.example.invalid answered HTTP 404' });
  await assert.rejects(fetchCapped('https://api.example.invalid/too-big-header', 10), /sent more than 10 bytes/u);
  await assert.rejects(fetchCapped('https://api.example.invalid/too-big-stream', 10), /sent more than 10 bytes/u);
});

test('pinnedCosign rejects symlinked/junctioned cache dir, dangling cache root, and non-regular target before fetching', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('network fetch must not be called');
  });

  const base = await tempDir(t, 'mago-cosign-cache-');
  const outside = await tempDir(t, 'mago-cosign-outside-');

  // Symlink/junction at <cacheRoot>/mago-ski
  const symlinkedCache = path.join(base, 'linked-cache');
  await mkdir(symlinkedCache);
  await symlink(outside, path.join(symlinkedCache, 'mago-ski'), DIR_SYMLINK_TYPE);
  await assert.rejects(pinnedCosign(symlinkedCache), /cache directory must be a regular, non-symlink directory/u);

  // Regular file at <cacheRoot>/mago-ski
  const fileCache = path.join(base, 'file-cache');
  await mkdir(fileCache);
  await writeFile(path.join(fileCache, 'mago-ski'), 'not-a-dir');
  await assert.rejects(pinnedCosign(fileCache), /cache directory must be a regular, non-symlink directory/u);

  // Dangling symlink/junction as cacheRoot itself
  const doomed = path.join(base, 'doomed-target');
  await mkdir(doomed);
  const danglingRoot = path.join(base, 'dangling-root');
  await symlink(doomed, danglingRoot, DIR_SYMLINK_TYPE);
  await rm(doomed, { recursive: true });
  await assert.rejects(pinnedCosign(danglingRoot), /dangling symbolic link/u);

  // Non-regular target binary inside a real mago-ski cache dir
  const targetCache = path.join(base, 'target-cache');
  const magoDir = path.join(targetCache, 'mago-ski');
  await mkdir(magoDir, { recursive: true });
  const assetName = currentPlatformAssetName();
  const dirTarget = path.join(magoDir, assetName);
  await symlink(outside, dirTarget, DIR_SYMLINK_TYPE);
  await assert.rejects(pinnedCosign(targetCache), /must be a regular, non-symlink file/u);

  if (CAN_SYMLINK_FILE) {
    const fileLinkCache = path.join(base, 'file-link-cache');
    const fileLinkDir = path.join(fileLinkCache, 'mago-ski');
    await mkdir(fileLinkDir, { recursive: true });
    const realFile = path.join(outside, 'fake-cosign');
    await writeFile(realFile, 'fake');
    await symlink(realFile, path.join(fileLinkDir, assetName), 'file');
    await assert.rejects(pinnedCosign(fileLinkCache), /must be a regular, non-symlink file/u);
  }
});

test('pinnedCosign rejects mismatched downloaded bytes without writing to cache', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('tampered-binary', { status: 200 }));
  const cacheRoot = await tempDir(t, 'mago-cosign-bad-dl-');
  await assert.rejects(pinnedCosign(cacheRoot), /does not match the official .* checksum/u);
  await assert.rejects(lstat(path.join(cacheRoot, 'mago-ski')), { code: 'ENOENT' });
});

test('verifySigstoreAttestationBundle validates inputs and always removes its scratch directory', async (t) => {
  const dir = await tempDir(t, 'mago-bundle-helper-');
  const fakeBinary = path.join(dir, 'cosign');
  await writeFile(fakeBinary, '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  const prefix = `mago-ski-helper-${randomBytes(6).toString('hex')}-`;
  const digestHex = 'a'.repeat(64);
  const baseOptions = {
    binaryPath: fakeBinary,
    bundleBytes: Buffer.from('{"mediaType":"test"}'),
    digestHex,
    predicateType: 'https://example.invalid/predicate/v1',
    identityRegexp: '^https://github\\.com/org/repo/',
    issuer: 'https://token.actions.githubusercontent.com',
    scratchPrefix: prefix,
  };

  const countScratchDirs = async (candidatePrefix: string) =>
    (await readdir(os.tmpdir())).filter((name) => name.startsWith(candidatePrefix)).length;

  await assert.rejects(verifySigstoreAttestationBundle({ ...baseOptions, digestHex: 'NOTHEX' }), /64 lowercase hex/u);
  await assert.rejects(verifySigstoreAttestationBundle({ ...baseOptions, identityRegexp: '' }), /identity and OIDC issuer/u);
  await assert.rejects(verifySigstoreAttestationBundle({ ...baseOptions, issuer: '' }), /identity and OIDC issuer/u);
  await assert.rejects(
    verifySigstoreAttestationBundle({ ...baseOptions, bundleBytes: Buffer.alloc(16 * 1024 * 1024 + 1) }),
    /too large/u,
  );
  for (const badPrefix of ['', '../escape', 'a/b', '.hidden']) {
    await assert.rejects(verifySigstoreAttestationBundle({ ...baseOptions, scratchPrefix: badPrefix }), /safe filename characters/u);
  }
  assert.equal(await countScratchDirs(prefix), 0);

  // Valid inputs hit assertPinnedCosignBinary on the fake binary and still clean up the scratch directory.
  await assert.rejects(verifySigstoreAttestationBundle(baseOptions), /checksum does not match/u);
  assert.equal(await countScratchDirs(prefix), 0);

  // Symlinked trusted root is also rejected while cleaning up the scratch directory.
  const dirLink = path.join(dir, 'root-link.json');
  const outside = await tempDir(t, 'mago-bundle-outside-');
  await symlink(outside, dirLink, DIR_SYMLINK_TYPE);
  await assert.rejects(
    verifySigstoreAttestationBundle({ ...baseOptions, trustedRootPath: dirLink }),
    /Sigstore trusted root must be a regular, non-symlink file/u,
  );
  assert.equal(await countScratchDirs(prefix), 0);
});
