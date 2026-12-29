// scanned-by (https://magofoundation.dev/attestation/scanned-by/v1): binds an external static scanner's raw report
// to a Skill's exact mago.skill-tree/v3 digest, with scanner version and UTC scan timestamp.
// Signing is done by GitHub's actions/attest (keyless Sigstore); this module builds the predicate and verifies a bundle.
// It records the external scanner's own labels verbatim; Mago SKI never claims a Skill is free of risk.
import { isUtf8 } from 'node:buffer';
import { createHash, X509Certificate } from 'node:crypto';
import path from 'node:path';
import { fetchCapped, pinnedCosign, verifySigstoreAttestationBundle } from './experimental/sigstore.ts';
import { readRegularFile } from './fs-safe.ts';
import { fulcioIdentity, GITHUB_OIDC_ISSUER, packageVersion, publisherOf, type Publisher } from './published-by.ts';
import { formatTimestamp } from './time.ts';
import { collectSkillTree } from './tree-digest.ts';

export const SCANNED_BY_PREDICATE_TYPE = 'https://magofoundation.dev/attestation/scanned-by/v1';
export const SUPPORTED_SCANNERS = ['skillspector'] as const;
export type SupportedScanner = (typeof SUPPORTED_SCANNERS)[number];

const IN_TOTO_STATEMENT_V1 = 'https://in-toto.io/Statement/v1';
const IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const MAX_REPORT_BYTES = 32 * 1024 * 1024;
const MAX_BUNDLE_BYTES = 16 * 1024 * 1024;
const MAX_ATTESTATIONS = 100;
const MAX_CRLF_HINT_BYTES = 2 * 1024 * 1024;
const CRLF_HINT = '; CRLF line endings detected (if checked out with Git on Windows, set git config core.autocrlf false and re-checkout)';
const UTC_ISO_SECONDS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u;
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/u;
const SCANNER_CLEAN_LABEL = 'SAFE';

export interface ScannedBySummary {
  /** Gated strictly on the scanner's completeness flag, never percentage coverage alone. */
  is_complete: boolean;
  /** Raw upstream label preserved verbatim (for example "SAFE", "CAUTION", or "DO_NOT_INSTALL"). */
  scanner_recommendation: string;
  max_severity: string;
  issue_count: number;
  /** Optional scanner score stored as metadata only; forbidden in admission rules. */
  score?: number;
}

export interface ScannedByScanner {
  name: string;
  version: string;
  mode: 'static';
  llm_requested: false;
}

export interface ScannedByPredicate {
  generator: { name: 'mago-ski'; version: string };
  scanner: ScannedByScanner;
  /** UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ) for freshness checks. */
  scanned_at: string;
  /** Relative POSIX `/` path and mago.skill-tree/v3 digest. */
  skill: { path: string; digest: string };
  report: { format: string; sha256: string };
  summary: ScannedBySummary;
}

export interface ParsedScannerReport {
  scanner: ScannedByScanner;
  scanned_at: string;
  report_format: string;
  summary: ScannedBySummary;
  execution_successful: boolean;
}

export interface PreparedScannedBy {
  predicate: ScannedByPredicate;
  subjectChecksums: string;
  findingDetected: boolean;
}

export interface ScannedByFacts {
  scanner: ScannedByScanner;
  scanned_at: string;
  report: { format: string; sha256: string };
  summary: ScannedBySummary;
  signer: Publisher;
}

export interface VerifyScannedByOptions {
  /** Without it, the repository's scanned-by attestations for this digest are fetched from GitHub (needs `repository`). */
  bundlePath?: string;
  /** Without it, Cosign fetches Sigstore's trusted root through TUF. */
  trustedRootPath?: string;
  /** Without it, the pinned Cosign is downloaded once into the user's cache folder. */
  cosignPath?: string;
  /** The attesting repository, `OWNER/NAME`; the signer's workflow must belong to it. */
  repository?: string;
  /** Optional workflow file inside it, e.g. `.github/workflows/scan.yml`. */
  workflow?: string;
  /** Optional numeric repository id. */
  repositoryId?: string;
  /** Optional scanner name filter, e.g. `skillspector`. */
  scanner?: string;
}

export interface VerifyScannedByResult {
  digest: string;
  facts: ScannedByFacts;
  predicate: ScannedByPredicate;
  publisher: Record<string, string>;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function parseJson(bytes: Buffer, label: string): unknown {
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(`${label} is not JSON`);
  }
}

function requireNonEmptyString(value: unknown, label: string, maxLength = 256): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    throw new Error(`${label} must be a non-empty string`);
  }
  if (/[\u0000-\u001f\u007f]/u.test(value)) {
    throw new Error(`${label} must not contain control characters`);
  }
  return value;
}

function normalizeUtcTimestamp(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`${label} must be an ISO-8601 timestamp`);
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u.test(value)) {
    throw new Error(`${label} must include a timezone offset (UTC or +/-HH:MM)`);
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`${label} is not a valid timestamp`);
  }
  return formatTimestamp(parsed);
}

/** True when the scan did not finish cleanly or the scanner's own label differs from "SAFE". */
export function hasScannerFinding(summary: ScannedBySummary): boolean {
  return !summary.is_complete || summary.scanner_recommendation !== SCANNER_CLEAN_LABEL;
}

/**
 * Parses a raw NVIDIA SkillSpector JSON report (`v2.14.0` schema) into scanner-agnostic facts.
 * - Rejects failed executions (`execution_successful !== true`).
 * - Rejects LLM-assisted runs (`metadata.llm_requested !== false`).
 * - Gates `is_complete` strictly on `analysis_completeness.is_complete`, never `coverage_percent`.
 */
export function parseSkillSpectorReport(bytes: Buffer, options: { now?: Date } = {}): ParsedScannerReport {
  const raw = parseJson(bytes, 'SkillSpector report');
  if (!isRecord(raw)) throw new Error('SkillSpector report must be a JSON object');

  if (raw.execution_successful !== true) {
    throw new Error('SkillSpector report did not complete successfully (execution_successful is not true)');
  }

  const metadata = raw.metadata;
  if (!isRecord(metadata)) throw new Error('SkillSpector report is missing metadata');
  if (metadata.llm_requested !== false) {
    throw new Error('SkillSpector report must be a static-only run (metadata.llm_requested must be false)');
  }
  const version = requireNonEmptyString(metadata.skillspector_version, 'metadata.skillspector_version', 64);

  const completeness = raw.analysis_completeness;
  if (!isRecord(completeness)) throw new Error('SkillSpector report is missing analysis_completeness');
  if (completeness.execution_successful !== undefined && completeness.execution_successful !== true) {
    throw new Error('SkillSpector report did not complete successfully (analysis_completeness.execution_successful is not true)');
  }
  // Never derive completeness from coverage_percent: v2.14.0 reports coverage_percent 100.0 even when is_complete is false.
  if (typeof completeness.is_complete !== 'boolean') {
    throw new Error('SkillSpector report is missing boolean analysis_completeness.is_complete');
  }

  const risk = raw.risk_assessment;
  if (!isRecord(risk)) throw new Error('SkillSpector report is missing risk_assessment');
  const scanner_recommendation = requireNonEmptyString(risk.recommendation, 'risk_assessment.recommendation', 64);
  const max_severity = requireNonEmptyString(risk.severity, 'risk_assessment.severity', 64);

  if (!Array.isArray(raw.issues)) {
    throw new Error('SkillSpector report is missing issues array');
  }

  let score: number | undefined;
  if (risk.score !== undefined && risk.score !== null) {
    if (typeof risk.score !== 'number' || !Number.isFinite(risk.score)) {
      throw new Error('risk_assessment.score must be a finite number when present');
    }
    score = risk.score;
  }

  const skillObj = isRecord(raw.skill) ? raw.skill : null;
  const scanned_at = skillObj?.scanned_at !== undefined && skillObj.scanned_at !== null
    ? normalizeUtcTimestamp(skillObj.scanned_at, 'skill.scanned_at')
    : formatTimestamp(options.now ?? new Date());

  const summary: ScannedBySummary = {
    is_complete: completeness.is_complete,
    scanner_recommendation,
    max_severity,
    issue_count: raw.issues.length,
    ...(score !== undefined ? { score } : {}),
  };

  return {
    scanner: {
      name: 'skillspector',
      version,
      mode: 'static',
      llm_requested: false,
    },
    scanned_at,
    report_format: 'skillspector-json',
    summary,
    execution_successful: true,
  };
}

/** Subject checksum line for actions/attest's `subject-checksums` input: `<hex>  skill:<path>`. */
export function scannedBySubjectChecksums(predicate: ScannedByPredicate): string {
  const name = `skill:${predicate.skill.path}`;
  if (/[\u0000-\u001f\u007f]/u.test(name)) {
    throw new Error(`Skill path ${JSON.stringify(predicate.skill.path)} contains a control character`);
  }
  return `${predicate.skill.digest.slice('sha256:'.length)}  ${name}\n`;
}

export interface PrepareScannedByOptions {
  scanner: string;
  reportPath: string;
  scannedAt?: Date;
}

/** Builds a scanned-by/v1 predicate and subject checksums from local Skill bytes and a raw scanner report. */
export async function prepareScannedBy(skillDir: string, root: string, options: PrepareScannedByOptions): Promise<PreparedScannedBy> {
  if (!(SUPPORTED_SCANNERS as readonly string[]).includes(options.scanner)) {
    throw new RangeError(`Unsupported scanner "${options.scanner}" (supported: ${SUPPORTED_SCANNERS.join(', ')})`);
  }

  const reportBytes = await readRegularFile(options.reportPath, 'Scanner report', MAX_REPORT_BYTES);
  const reportSha256 = `sha256:${createHash('sha256').update(reportBytes).digest('hex')}`;
  const parsed = parseSkillSpectorReport(reportBytes, { now: options.scannedAt });

  const tree = await collectSkillTree(skillDir);
  const skillPath = path.relative(path.resolve(root), path.resolve(skillDir)).split(path.sep).join('/') || '.';
  if (/[\u0000-\u001f\u007f]/u.test(skillPath)) {
    throw new Error(`Skill path ${JSON.stringify(skillPath)} contains a control character`);
  }

  const predicate: ScannedByPredicate = {
    generator: { name: 'mago-ski', version: packageVersion() },
    scanner: parsed.scanner,
    scanned_at: parsed.scanned_at,
    skill: { path: skillPath, digest: tree.digest },
    report: { format: parsed.report_format, sha256: reportSha256 },
    summary: parsed.summary,
  };

  return {
    predicate,
    subjectChecksums: scannedBySubjectChecksums(predicate),
    findingDetected: hasScannerFinding(parsed.summary),
  };
}

/* ********************************************  */
/*        Validation & Verification              */
/* ********************************************  */

function validateSummary(value: unknown): ScannedBySummary {
  if (!isRecord(value)) throw new Error('predicate.summary must be an object');
  if (typeof value.is_complete !== 'boolean') throw new Error('predicate.summary.is_complete must be a boolean');
  const scanner_recommendation = requireNonEmptyString(value.scanner_recommendation, 'predicate.summary.scanner_recommendation', 64);
  const max_severity = requireNonEmptyString(value.max_severity, 'predicate.summary.max_severity', 64);
  if (typeof value.issue_count !== 'number' || !Number.isSafeInteger(value.issue_count) || value.issue_count < 0) {
    throw new Error('predicate.summary.issue_count must be a non-negative integer');
  }
  const summary: ScannedBySummary = {
    is_complete: value.is_complete,
    scanner_recommendation,
    max_severity,
    issue_count: value.issue_count,
  };
  if (value.score !== undefined) {
    if (typeof value.score !== 'number' || !Number.isFinite(value.score)) {
      throw new Error('predicate.summary.score must be a finite number when present');
    }
    summary.score = value.score;
  }
  return summary;
}

/** Validates a scanned-by/v1 predicate read from a Sigstore statement. */
export function validateScannedByPredicate(value: unknown): ScannedByPredicate {
  if (!isRecord(value)) throw new Error('scanned-by predicate must be an object');

  const gen = value.generator;
  if (!isRecord(gen) || gen.name !== 'mago-ski') throw new Error('predicate.generator.name must be "mago-ski"');
  const genVersion = requireNonEmptyString(gen.version, 'predicate.generator.version', 64);

  const scanner = value.scanner;
  if (!isRecord(scanner)) throw new Error('predicate.scanner must be an object');
  const scannerName = requireNonEmptyString(scanner.name, 'predicate.scanner.name', 64);
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/u.test(scannerName)) throw new Error('predicate.scanner.name is invalid');
  const scannerVersion = requireNonEmptyString(scanner.version, 'predicate.scanner.version', 64);
  if (scanner.mode !== 'static') throw new Error('predicate.scanner.mode must be "static"');
  if (scanner.llm_requested !== false) throw new Error('predicate.scanner.llm_requested must be false');

  if (typeof value.scanned_at !== 'string' || !UTC_ISO_SECONDS.test(value.scanned_at) || Number.isNaN(Date.parse(value.scanned_at))) {
    throw new Error('predicate.scanned_at must be a UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ)');
  }

  const skill = value.skill;
  if (!isRecord(skill)) throw new Error('predicate.skill must be an object');
  const skillPath = requireNonEmptyString(skill.path, 'predicate.skill.path', 1024);
  if (skillPath.startsWith('/') || skillPath.includes('\\')) {
    throw new Error('predicate.skill.path must be a relative POSIX path');
  }
  if (typeof skill.digest !== 'string' || !SHA256_DIGEST.test(skill.digest)) {
    throw new Error('predicate.skill.digest must be a sha256 digest');
  }

  const report = value.report;
  if (!isRecord(report)) throw new Error('predicate.report must be an object');
  const reportFormat = requireNonEmptyString(report.format, 'predicate.report.format', 64);
  if (typeof report.sha256 !== 'string' || !SHA256_DIGEST.test(report.sha256)) {
    throw new Error('predicate.report.sha256 must be a sha256 digest');
  }

  const summary = validateSummary(value.summary);

  return {
    generator: { name: 'mago-ski', version: genVersion },
    scanner: { name: scannerName, version: scannerVersion, mode: 'static', llm_requested: false },
    scanned_at: value.scanned_at,
    skill: { path: skillPath, digest: skill.digest },
    report: { format: reportFormat, sha256: report.sha256 },
    summary,
  };
}

interface Statement {
  subject: { name?: unknown; digest?: { sha256?: unknown } }[];
  predicateType: unknown;
  predicate: unknown;
}

function isValidRepository(repository: string): boolean {
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u.test(repository)) return false;
  const [owner, name] = repository.split('/');
  return owner !== '.' && owner !== '..' && name !== '.' && name !== '..';
}

function isValidWorkflow(workflow: string): boolean {
  return /^\.github\/workflows\/[A-Za-z0-9_.\-/]+\.ya?ml$/u.test(workflow)
    && !workflow.split('/').some((segment) => segment === '' || segment === '.' || segment === '..');
}

function bundleParts(bundle: unknown): { statement: Statement; certificate: Buffer } {
  if (!isRecord(bundle)) throw new Error('the bundle holds no in-toto DSSE envelope');
  const envelope = bundle.dsseEnvelope;
  if (!isRecord(envelope) || typeof envelope.payload !== 'string' || envelope.payloadType !== IN_TOTO_PAYLOAD_TYPE) {
    throw new Error('the bundle holds no in-toto DSSE envelope');
  }
  const vm = isRecord(bundle.verificationMaterial) ? bundle.verificationMaterial : undefined;
  const cert = isRecord(vm?.certificate) ? vm.certificate : undefined;
  const chain = isRecord(vm?.x509CertificateChain) && Array.isArray(vm.x509CertificateChain.certificates)
    ? vm.x509CertificateChain.certificates
    : undefined;
  const firstCert = isRecord(chain?.[0]) ? chain[0] : undefined;
  const raw = cert?.rawBytes ?? firstCert?.rawBytes;
  if (typeof raw !== 'string') throw new Error('the bundle holds no signing certificate');
  const parsed = parseJson(Buffer.from(envelope.payload, 'base64'), 'the in-toto statement');
  if (!isRecord(parsed) || parsed._type !== IN_TOTO_STATEMENT_V1 || !Array.isArray(parsed.subject)) {
    throw new Error('the payload is not an in-toto v1 statement');
  }
  return { statement: parsed as unknown as Statement, certificate: Buffer.from(raw, 'base64') };
}

function treeHasCrlf(contents: ReadonlyMap<string, Buffer>): boolean {
  for (const bytes of contents.values()) {
    if (bytes.length > MAX_CRLF_HINT_BYTES || bytes.includes(0) || !isUtf8(bytes)) continue;
    if (bytes.toString('utf8').includes('\r\n')) return true;
  }
  return false;
}

const escapeRegexp = (text: string) => text.replace(/[\\^$.*+?()[\]{}|/]/gu, '\\$&');

async function githubScannedByAttestations(repository: string, digest: string): Promise<Buffer[]> {
  if (!isValidRepository(repository)) throw new RangeError('--repo must be OWNER/NAME');
  if (!SHA256_DIGEST.test(digest)) throw new RangeError('digest must be a sha256 digest');
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  const url = `https://api.github.com/repos/${repository}/attestations/${digest}?per_page=${MAX_ATTESTATIONS}&predicate_type=${encodeURIComponent(SCANNED_BY_PREDICATE_TYPE)}`;
  let body: Buffer;
  try {
    body = await fetchCapped(url, 64 * 1024 * 1024, {
      accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    });
  } catch (error) {
    if (/HTTP 404$/u.test((error as Error).message)) return [];
    throw new Error(`the attestation could not be fetched from GitHub: ${(error as Error).message}`);
  }
  const parsed = parseJson(body, 'the GitHub attestations answer');
  const list = isRecord(parsed) ? parsed.attestations : undefined;
  if (!Array.isArray(list)) throw new Error('the GitHub attestations answer has no list of attestations');
  if (list.length > MAX_ATTESTATIONS) throw new Error(`the GitHub attestations answer lists more than ${MAX_ATTESTATIONS} attestations`);
  return list.flatMap((item) => (isRecord(item) && isRecord(item.bundle) ? [Buffer.from(JSON.stringify(item.bundle))] : []));
}

async function verifyScannedByBundle(
  localDigest: string,
  bytes: Buffer,
  options: VerifyScannedByOptions,
  crlfHint = '',
): Promise<VerifyScannedByResult> {
  const digestHex = localDigest.slice('sha256:'.length);
  if (bytes.length > MAX_BUNDLE_BYTES) throw new Error('the Sigstore bundle is too large');
  const parts = bundleParts(parseJson(bytes, 'the Sigstore bundle'));

  // Fast pre-check before invoking Cosign. Cosign remains the cryptographic authority.
  if (!parts.statement.subject.some((subject) => subject?.digest?.sha256 === digestHex)) {
    throw new Error(`the attestation is for other bytes: it does not name this Skill's digest ${localDigest}${crlfHint}`);
  }
  const claimed = fulcioIdentity(parts.certificate);
  if (options.repository !== undefined && !(claimed.build_signer_uri ?? '').toLowerCase().startsWith(`https://github.com/${options.repository.toLowerCase()}/`)) {
    throw new Error(`the attestation was signed by ${claimed.build_signer_uri ?? 'an unknown signer'}, not by a workflow of ${options.repository}`);
  }
  if (options.workflow !== undefined && !(claimed.build_signer_uri ?? '').includes(`/${options.workflow}@`)) {
    throw new Error(`the attestation was signed by ${claimed.build_signer_uri ?? 'an unknown signer'}, not by ${options.workflow}`);
  }

  const workflow = options.workflow === undefined ? '\\.github/workflows/[^@]+' : escapeRegexp(options.workflow);
  await verifySigstoreAttestationBundle({
    binaryPath: options.cosignPath ?? await pinnedCosign(),
    bundleBytes: bytes,
    ...(options.trustedRootPath === undefined ? {} : { trustedRootPath: options.trustedRootPath }),
    digestHex,
    predicateType: SCANNED_BY_PREDICATE_TYPE,
    issuer: GITHUB_OIDC_ISSUER,
    identityRegexp: `^https://github\\.com/${options.repository === undefined ? '[^/]+/[^/]+' : escapeRegexp(options.repository)}/${workflow}@`,
    scratchPrefix: 'mago-ski-scan-bundle-',
  });

  const { statement, certificate } = parts;
  if (statement.predicateType !== SCANNED_BY_PREDICATE_TYPE) {
    throw new Error('the statement is not a scanned-by statement');
  }
  if (!statement.subject.some((subject) => subject?.digest?.sha256 === digestHex)) {
    throw new Error("the statement does not name this Skill's digest");
  }

  const predicate = validateScannedByPredicate(statement.predicate);
  if (predicate.skill.digest !== localDigest) {
    throw new Error(`the predicate digest (${predicate.skill.digest}) does not match this Skill's digest ${localDigest}${crlfHint}`);
  }
  if (options.scanner !== undefined && predicate.scanner.name !== options.scanner) {
    throw new Error(`the attestation is from scanner "${predicate.scanner.name}", not "${options.scanner}"`);
  }

  new X509Certificate(certificate); // structural parse check; Cosign verified the chain
  const publisher = fulcioIdentity(certificate);
  if (publisher.issuer !== GITHUB_OIDC_ISSUER) {
    throw new Error('the signing certificate was not issued for a GitHub Actions identity');
  }
  const normalised = publisherOf(publisher);
  const asciiLower = (value: string) => value.replace(/[A-Z]/gu, (c) => c.toLowerCase());
  const repoOf = (uri: string | undefined) => /^(https:\/\/github\.com\/[^/]+\/[^/]+)\/\.github\/workflows\//u.exec(uri ?? '')?.[1];
  for (const [field, uri] of [['signing workflow', publisher.build_signer_uri], ['top-level workflow', publisher.build_config_uri]] as const) {
    const repo = repoOf(uri);
    if (repo === undefined || asciiLower(repo) !== asciiLower(normalised.repository)) {
      throw new Error(`the ${field} (${uri ?? 'missing'}) is not a workflow of ${normalised.repository}, whose code ran`);
    }
  }
  if (options.repository !== undefined && asciiLower(normalised.repository) !== asciiLower(`https://github.com/${options.repository}`)) {
    throw new Error(`the signed code came from ${normalised.repository}, not ${options.repository}`);
  }
  if (options.workflow !== undefined && normalised.workflow !== options.workflow) {
    throw new Error(`the top-level workflow is ${normalised.workflow}, not ${options.workflow}`);
  }
  if (options.repositoryId !== undefined && publisher.source_repository_id !== options.repositoryId) {
    throw new Error(`the signer's repository id is ${publisher.source_repository_id ?? 'missing'}, not ${options.repositoryId}`);
  }

  return {
    digest: localDigest,
    predicate,
    publisher,
    facts: {
      scanner: predicate.scanner,
      scanned_at: predicate.scanned_at,
      report: predicate.report,
      summary: predicate.summary,
      signer: normalised,
    },
  };
}

/**
 * Verifies a scanned-by/v1 Sigstore bundle for a Skill directory's exact mago.skill-tree/v3 digest.
 * Throws when the bundle does not verify, is for another digest, or fails schema/signer checks.
 */
export async function verifyScannedBy(skillDir: string, options: VerifyScannedByOptions): Promise<VerifyScannedByResult> {
  if (options.repository !== undefined && !isValidRepository(options.repository)) {
    throw new RangeError('--repo must be OWNER/NAME');
  }
  if (options.workflow !== undefined && !isValidWorkflow(options.workflow)) {
    throw new RangeError('--workflow must be a path such as .github/workflows/scan.yml');
  }
  if (options.repositoryId !== undefined && !/^[0-9]{1,20}$/u.test(options.repositoryId)) {
    throw new RangeError('--repo-id must be the numeric repository id');
  }
  if (options.scanner !== undefined && !/^[a-z0-9][a-z0-9_-]{0,62}$/u.test(options.scanner)) {
    throw new RangeError('--scanner must be lower-case letters, digits, dashes or underscores');
  }
  if (options.bundlePath === undefined && options.repository === undefined) {
    throw new RangeError('--repo is required to fetch the attestation (or pass --bundle)');
  }

  const tree = await collectSkillTree(skillDir, { includeContents: true });
  const crlfHint = treeHasCrlf(tree.contents!) ? CRLF_HINT : '';
  if (options.bundlePath !== undefined) {
    const bundleBytes = await readRegularFile(options.bundlePath, 'Sigstore bundle', MAX_BUNDLE_BYTES);
    return await verifyScannedByBundle(tree.digest, bundleBytes, options, crlfHint);
  }

  const bundles = await githubScannedByAttestations(options.repository!, tree.digest);
  if (bundles.length === 0) {
    throw new Error(`GitHub lists no scanned-by attestation by ${options.repository} for this Skill's digest ${tree.digest}${crlfHint}`);
  }
  const reasons: string[] = [];
  for (const bytes of bundles) {
    try {
      return await verifyScannedByBundle(tree.digest, bytes, options, crlfHint);
    } catch (error) {
      reasons.push((error as Error).message);
    }
  }
  throw new Error(`none of the ${bundles.length} scanned-by attestations GitHub lists for this digest verifies: ${[...new Set(reasons)].slice(0, 3).join('; ')}`);
}
