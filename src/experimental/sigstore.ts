// Sigstore/Cosign adapter, kept from the skill-pki preview. Not on the Phase 1 critical path:
// the certificate verifier does not use it. It verifies blobs with a checksum-pinned Cosign binary.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants as fsConstants, type BigIntStats } from 'node:fs';
import { lstat, mkdir, mkdtemp, open, realpath, rm } from 'node:fs/promises';
import os, { endianness } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { realpathAllowingMissing, writeFileAtomic, writeNewFile } from '../fs-safe.ts';

export const COSIGN_PINNED_VERSION = 'v3.1.3';
// Pins come from the release checksum file, whose authentic public Sigstore bundle is tested offline.
export const COSIGN_BINARY_SHA256: Readonly<Record<string, string>> = Object.freeze({
  'darwin-arm64': '5cf948c2f4dfe59687bdd0b8523709067383e03982cc543475c8a7dc70e92a76',
  'darwin-x64': '2347488e5d5b25336644024dfeca5601b190e91197a71a917bda44744aff106c',
  'linux-arm': '3275e61b43a45aa56a6242b49475d8a01874a07469c08fc32d027ba554996e4c',
  'linux-arm64': 'c5d324e091826b0d7a78eb16fef316450b4eb9aaec045611c08ba06f5e73220a',
  'linux-ppc64le': '15619e924681c97e0fb4f79c0eb8ef5d29665a06fe6a25078500985aed79321b',
  'linux-riscv64': '9736177c6be33e4493304fc34feb8aa29209d531b3d40142d7e2a40bbe2f542f',
  'linux-s390x': '253b571ef9e1aef72ef56d74f464ef9fe5182dc83b1ab430bbffbc4c8e43e7fd',
  'linux-x64': '4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71',
  'win32-x64': '9fe59be0eca1271873ce019061335eb1ac419b7059202e797828467ddabe33be',
});

const execFileAsync = promisify(execFile);
const noFollow = fsConstants.O_NOFOLLOW ?? 0;
const hasNoFollow = typeof fsConstants.O_NOFOLLOW === 'number' && fsConstants.O_NOFOLLOW !== 0;
const nonBlock = fsConstants.O_NONBLOCK ?? 0;
const MAX_BINARY_BYTES = 256n * 1024n * 1024n;
const MAX_BUNDLE_BYTES = 16 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const SAFE_SCRATCH_PREFIX = /^[A-Za-z0-9][A-Za-z0-9._-]*$/u;

export class CosignVerificationError extends Error {
  readonly exitCode = 1;
  constructor(message = 'Cosign verification failed') {
    super(message);
    this.name = 'CosignVerificationError';
  }
}

function platformKey(platform: string = process.platform, arch: string = process.arch): string {
  if (platform === 'linux' && arch === 'ppc64' && endianness() === 'LE') return 'linux-ppc64le';
  return `${platform}-${arch}`;
}

async function hashFile(filePath: string): Promise<string> {
  let pre: BigIntStats | null = null;
  if (!hasNoFollow) {
    pre = await lstat(filePath, { bigint: true });
    if (pre.isSymbolicLink() || !pre.isFile()) throw new Error('Cosign binary must be a regular, non-symlink file');
  }
  const handle = await open(filePath, fsConstants.O_RDONLY | noFollow | nonBlock);
  try {
    const initial = await handle.stat({ bigint: true });
    if (!initial.isFile()) throw new Error('Cosign binary must be a regular file');
    if (pre && (pre.ino !== initial.ino || (pre.dev !== 0n && initial.dev !== 0n && pre.dev !== initial.dev))) {
      throw new Error('Cosign binary changed while being checked');
    }
    if (initial.size > MAX_BINARY_BYTES) throw new Error('Cosign binary exceeds the supported size limit');
    const hash = createHash('sha256');
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    let total = 0n;
    while (true) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += BigInt(bytesRead);
      if (total > MAX_BINARY_BYTES) throw new Error('Cosign binary exceeds the supported size limit');
      hash.update(buffer.subarray(0, bytesRead));
    }
    const final = await handle.stat({ bigint: true });
    if (total !== initial.size || initial.dev !== final.dev || initial.ino !== final.ino ||
      initial.size !== final.size || initial.mtimeNs !== final.mtimeNs || initial.ctimeNs !== final.ctimeNs) {
      throw new Error('Cosign binary changed while being checked');
    }
    return hash.digest('hex');
  } finally {
    await handle.close();
  }
}

/**
 * The environment for a verification: without the variables cosign and its libraries read as configuration
 * (COSIGN_*, SIGSTORE_*, TUF_*), which can replace the trust material or relax checks. Signing keeps them: it needs the
 * caller's identity token.
 */
export function verificationEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(env).filter(([name]) => !/^(COSIGN|SIGSTORE|TUF)_/iu.test(name)));
}

async function runProcess(binaryPath: string, args: string[], timeout: number, env: NodeJS.ProcessEnv = process.env): Promise<{ stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(binaryPath, args, {
      timeout, maxBuffer: 1024 * 1024, windowsHide: true, encoding: 'utf8', shell: false, env,
    });
    return { stdout, stderr };
  } catch (error) {
    const code = (error as { code?: unknown })?.code;
    throw new CosignVerificationError(`Pinned Cosign process failed (exit ${typeof code === 'number' ? code : 'unavailable'})`);
  }
}

export async function assertPinnedCosignBinary(binaryPath: string): Promise<string> {
  const platform = platformKey();
  const expected = COSIGN_BINARY_SHA256[platform];
  if (!expected) throw new Error(`Cosign ${COSIGN_PINNED_VERSION} has no pinned official checksum for ${platform}`);
  const requested = await lstat(binaryPath);
  if (requested.isSymbolicLink() || !requested.isFile()) throw new Error('Cosign binary must be a regular, non-symlink file');
  if (process.platform !== 'win32' && (requested.mode & 0o111) === 0) throw new Error('Cosign binary is not executable');
  const canonical = await realpath(binaryPath);
  if (await hashFile(canonical) !== expected) throw new Error(`Cosign binary checksum does not match the official ${COSIGN_PINNED_VERSION} pin`);
  const version = await runProcess(canonical, ['version'], 15_000);
  if (!/^GitVersion:\s+v3\.1\.3\s*$/mu.test(`${version.stdout}\n${version.stderr}`)) {
    throw new Error(`Cosign binary is not the pinned ${COSIGN_PINNED_VERSION} version`);
  }
  if (await hashFile(canonical) !== expected) throw new Error('Cosign binary changed during version validation');
  return canonical;
}

async function requireRegularFile(filePath: string, label: string): Promise<string> {
  const stats = await lstat(filePath);
  if (stats.isSymbolicLink() || !stats.isFile()) throw new Error(`${label} must be a regular, non-symlink file`);
  return await realpath(filePath);
}

export function buildCosignVerifyArgs(bundlePath: string, trustedRootPath: string, identity: string, issuer: string, payloadPath: string): string[] {
  return [
    'verify-blob', '--bundle', bundlePath, '--trusted-root', trustedRootPath,
    '--certificate-identity', identity, '--certificate-oidc-issuer', issuer, payloadPath,
  ];
}

async function runCosign(binaryPath: string, args: string[], timeout: number, env?: NodeJS.ProcessEnv): Promise<void> {
  const canonical = await assertPinnedCosignBinary(binaryPath);
  await runProcess(canonical, args, timeout, env);
  if (await hashFile(canonical) !== COSIGN_BINARY_SHA256[platformKey()]) {
    throw new CosignVerificationError('Pinned Cosign binary changed during the operation');
  }
}

export async function verifySigstoreBlob(options: {
  binaryPath: string;
  payloadPath: string;
  bundlePath: string;
  trustedRootPath: string;
  certificateIdentity: string;
  certificateOidcIssuer: string;
}): Promise<{ valid: true }> {
  const payload = await requireRegularFile(options.payloadPath, 'Sigstore payload');
  const bundle = await requireRegularFile(options.bundlePath, 'Sigstore bundle');
  const trustedRoot = await requireRegularFile(options.trustedRootPath, 'Sigstore trusted root');
  if (!options.certificateIdentity) throw new Error('A configured Sigstore certificate identity is required');
  if (!options.certificateOidcIssuer) throw new Error('A configured Sigstore OIDC issuer is required');
  await runCosign(options.binaryPath, buildCosignVerifyArgs(bundle, trustedRoot, options.certificateIdentity, options.certificateOidcIssuer, payload), 60_000, verificationEnv(process.env));
  return { valid: true };
}

export function buildCosignVerifyAttestationArgs(options: {
  bundlePath: string; trustedRootPath?: string; digestHex: string; predicateType: string; identityRegexp: string; issuer: string;
}): string[] {
  return [
    // Without a trusted root file, Cosign fetches Sigstore's through TUF, checked against the root built into Cosign.
    'verify-blob-attestation', '--bundle', options.bundlePath, ...(options.trustedRootPath === undefined ? [] : ['--trusted-root', options.trustedRootPath]),
    '--digest', options.digestHex, '--digestAlg', 'sha256', '--type', options.predicateType, '--check-claims=true',
    '--certificate-identity-regexp', options.identityRegexp, '--certificate-oidc-issuer', options.issuer,
  ];
}

/**
 * Verifies an in-toto attestation in a Sigstore bundle for a subject known only by its sha256 digest, against the given
 * trusted root (offline) or, without one, the one Cosign fetches through Sigstore's TUF repository: the signature, the
 * certificate chain, the transparency-log proof, the signer identity and that the statement names this digest. The
 * caller reads the statement from the same bundle bytes afterwards.
 */
export async function verifySigstoreAttestation(options: {
  binaryPath: string; bundlePath: string; trustedRootPath?: string; digestHex: string; predicateType: string; identityRegexp: string; issuer: string;
}): Promise<{ valid: true }> {
  const bundlePath = await requireRegularFile(options.bundlePath, 'Sigstore bundle');
  const trustedRootPath = options.trustedRootPath === undefined ? undefined : await requireRegularFile(options.trustedRootPath, 'Sigstore trusted root');
  if (!/^[0-9a-f]{64}$/u.test(options.digestHex)) throw new Error('subject digest must be 64 lowercase hex characters');
  if (!options.identityRegexp || !options.issuer) throw new Error('a certificate identity and OIDC issuer are required');
  await runCosign(options.binaryPath, buildCosignVerifyAttestationArgs({ ...options, bundlePath, ...(trustedRootPath === undefined ? {} : { trustedRootPath }) }), 120_000, verificationEnv(process.env));
  return { valid: true };
}

/**
 * Writes an attestation bundle into a private scratch directory (mode 0600, O_CREAT | O_EXCL | O_NOFOLLOW),
 * verifies it with pinned Cosign, and always removes the scratch directory before returning.
 */
export async function verifySigstoreAttestationBundle(options: {
  binaryPath: string;
  bundleBytes: Buffer;
  trustedRootPath?: string;
  digestHex: string;
  predicateType: string;
  identityRegexp: string;
  issuer: string;
  scratchPrefix?: string;
}): Promise<{ valid: true }> {
  if (!Buffer.isBuffer(options.bundleBytes)) throw new Error('Sigstore bundle bytes must be a Buffer');
  if (options.bundleBytes.length > MAX_BUNDLE_BYTES) throw new Error('the Sigstore bundle is too large');
  if (!/^[0-9a-f]{64}$/u.test(options.digestHex)) throw new Error('subject digest must be 64 lowercase hex characters');
  if (!options.identityRegexp || !options.issuer) throw new Error('a certificate identity and OIDC issuer are required');
  const prefix = options.scratchPrefix ?? 'mago-ski-bundle-';
  if (!SAFE_SCRATCH_PREFIX.test(prefix)) throw new Error('scratchPrefix must contain only safe filename characters');

  const scratch = await mkdtemp(path.join(os.tmpdir(), prefix));
  try {
    const copy = path.join(scratch, 'bundle.json');
    await writeNewFile(copy, options.bundleBytes, 0o600);
    return await verifySigstoreAttestation({
      binaryPath: options.binaryPath,
      bundlePath: copy,
      ...(options.trustedRootPath === undefined ? {} : { trustedRootPath: options.trustedRootPath }),
      digestHex: options.digestHex,
      predicateType: options.predicateType,
      identityRegexp: options.identityRegexp,
      issuer: options.issuer,
    });
  } finally {
    await rm(scratch, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 }).catch(() => {});
  }
}

/** A URL's body over HTTPS, at most `maxBytes`, within two minutes; an error names the host and the HTTP status. */
export async function fetchCapped(url: string, maxBytes: number, headers: Record<string, string> = {}): Promise<Buffer> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new Error('maxBytes must be a non-negative safe integer');
  }
  let currentUrl: URL;
  try {
    currentUrl = new URL(url);
  } catch {
    throw new Error('fetch URL must be a valid https:// URL');
  }
  if (currentUrl.protocol !== 'https:') {
    throw new Error(`refusing non-HTTPS URL protocol: ${currentUrl.protocol}`);
  }
  if (currentUrl.username || currentUrl.password) {
    throw new Error('refusing URL with embedded credentials');
  }

  let requestHeaders: Record<string, string> = { ...headers };
  const signal = AbortSignal.timeout(120_000);
  let response: Response;
  for (let redirects = 0; ; redirects += 1) {
    response = await fetch(currentUrl, { headers: requestHeaders, redirect: 'manual', signal });
    if (REDIRECT_STATUSES.has(response.status)) {
      await response.body?.cancel().catch(() => {});
      if (redirects >= MAX_REDIRECTS) {
        throw new Error(`${currentUrl.host} exceeded the maximum number of redirects`);
      }
      const location = response.headers.get('location');
      if (!location) {
        throw new Error(`${currentUrl.host} answered HTTP ${response.status} without a Location header`);
      }
      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new Error(`${currentUrl.host} redirected to an invalid URL`);
      }
      if (nextUrl.protocol !== 'https:') {
        throw new Error(`refusing redirect to non-HTTPS protocol: ${nextUrl.protocol}`);
      }
      if (nextUrl.username || nextUrl.password) {
        throw new Error('refusing redirect to URL with embedded credentials');
      }
      if (nextUrl.origin !== currentUrl.origin) {
        requestHeaders = Object.fromEntries(
          Object.entries(requestHeaders).filter(([name]) => {
            const lower = name.toLowerCase();
            return lower !== 'authorization' && lower !== 'proxy-authorization' && lower !== 'cookie';
          }),
        );
      }
      currentUrl = nextUrl;
      continue;
    }
    break;
  }

  if (response.url) {
    const finalUrl = new URL(response.url);
    if (finalUrl.protocol !== 'https:') {
      await response.body?.cancel().catch(() => {});
      throw new Error(`refusing non-HTTPS response URL protocol: ${finalUrl.protocol}`);
    }
  }

  if (!response.ok || response.body === null) {
    await response.body?.cancel().catch(() => {});
    throw new Error(`${currentUrl.host} answered HTTP ${response.status}`);
  }

  const contentLength = response.headers.get('content-length');
  if (contentLength !== null && /^[0-9]+$/u.test(contentLength.trim())) {
    if (BigInt(contentLength.trim()) > BigInt(maxBytes)) {
      await response.body.cancel().catch(() => {});
      throw new Error(`${currentUrl.host} sent more than ${maxBytes} bytes`);
    }
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.length;
    if (total > maxBytes) throw new Error(`${currentUrl.host} sent more than ${maxBytes} bytes`);
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks, total);
}

/** Release asset names (cosign-OS-ARCH) by platform key. */
export const COSIGN_ASSETS: Readonly<Record<string, string>> = Object.freeze({
  'darwin-arm64': 'darwin-arm64', 'darwin-x64': 'darwin-amd64', 'linux-arm': 'linux-arm', 'linux-arm64': 'linux-arm64', 'linux-ppc64le': 'linux-ppc64le',
  'linux-riscv64': 'linux-riscv64', 'linux-s390x': 'linux-s390x', 'linux-x64': 'linux-amd64', 'win32-x64': 'windows-amd64.exe',
});

/** Default cache root for the pinned Cosign binary: XDG_CACHE_HOME, LOCALAPPDATA on Windows, or ~/.cache. */
export function defaultCosignCacheRoot(
  env: NodeJS.ProcessEnv = process.env,
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform,
): string {
  if (env.XDG_CACHE_HOME) return env.XDG_CACHE_HOME;
  if (platform === 'win32' && env.LOCALAPPDATA) return env.LOCALAPPDATA;
  return path.join(home, '.cache');
}

async function lstatIfExists(filePath: string): Promise<BigIntStats | null> {
  try {
    return await lstat(filePath, { bigint: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') return null;
    throw error;
  }
}

async function checkCacheFolder(cacheRoot: string, create: boolean): Promise<string | null> {
  const canonicalRoot = await realpathAllowingMissing(cacheRoot);
  const folder = path.join(canonicalRoot, 'mago-ski');
  const reject = () => new Error('Cosign cache directory must be a regular, non-symlink directory');

  let stats = await lstatIfExists(folder);
  if (stats !== null && (stats.isSymbolicLink() || !stats.isDirectory())) throw reject();
  if (stats === null) {
    if (!create) return null;
    await mkdir(folder, { recursive: true, mode: 0o700 });
    stats = await lstatIfExists(folder);
    if (stats === null || stats.isSymbolicLink() || !stats.isDirectory()) throw reject();
  }

  const canonicalFolder = await realpath(folder);
  const expected = path.join(await realpath(canonicalRoot), 'mago-ski');
  if (process.platform === 'win32'
    ? canonicalFolder.toLowerCase() !== expected.toLowerCase()
    : canonicalFolder !== expected) {
    throw reject();
  }
  return canonicalFolder;
}

/**
 * The pinned Cosign, downloaded from its GitHub release once and kept in the user's cache folder (XDG_CACHE_HOME,
 * LOCALAPPDATA on Windows, or ~/.cache, then mago-ski/). Only bytes with the pinned checksum are kept, and
 * assertPinnedCosignBinary checks them again on every run.
 */
export async function pinnedCosign(cacheRoot = defaultCosignCacheRoot()): Promise<string> {
  const key = platformKey();
  const asset = COSIGN_ASSETS[key];
  const expected = COSIGN_BINARY_SHA256[key];
  if (!asset || !expected) throw new Error(`Cosign ${COSIGN_PINNED_VERSION} has no pinned release for ${key}; pass --cosign`);
  const assetName = `cosign-${COSIGN_PINNED_VERSION}-${asset}`;

  const existingFolder = await checkCacheFolder(cacheRoot, false);
  if (existingFolder !== null) {
    const existingTarget = path.join(existingFolder, assetName);
    const existing = await lstatIfExists(existingTarget);
    if (existing !== null && (existing.isSymbolicLink() || !existing.isFile())) {
      throw new Error('Cosign binary must be a regular, non-symlink file');
    }
    if (existing !== null && await hashFile(existingTarget).catch(() => null) === expected) {
      if (process.platform !== 'win32') {
        // A cached copy that lost its execute bit is repaired through a handle opened without following links.
        const handle = await open(existingTarget, fsConstants.O_RDONLY | noFollow | nonBlock);
        try {
          const opened = await handle.stat();
          if (!opened.isFile()) throw new Error('Cosign binary must be a regular, non-symlink file');
          if ((opened.mode & 0o111) === 0) await handle.chmod(0o755);
        } finally {
          await handle.close();
        }
      }
      return existingTarget;
    }
  }

  const bytes = await fetchCapped(`https://github.com/sigstore/cosign/releases/download/${COSIGN_PINNED_VERSION}/cosign-${asset}`, Number(MAX_BINARY_BYTES));
  if (createHash('sha256').update(bytes).digest('hex') !== expected) throw new Error(`the downloaded Cosign does not match the official ${COSIGN_PINNED_VERSION} checksum`);
  const folder = await checkCacheFolder(cacheRoot, true);
  if (folder === null) throw new Error('Cosign cache directory could not be created');
  const target = path.join(folder, assetName);
  await writeFileAtomic(target, bytes, 0o755);
  return target;
}
