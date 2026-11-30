// Root gate service core (E3 packet 6). Linux only. It owns the trust store, the admission store, the generation
// store and a per-digest certificate store, and answers hook adapters on a Unix socket. Production runs as root
// (`rootUid` 0); tests pass their own uid. Out of scope here: harness adapters.
//
// IDENTITY. Node has no peer credentials, so the request's `session` (`pid:<n>`) is only a pointer. The service reads
// the kernel's view of that pid (/proc: start time, exe) and requires exe to be in the configured allowlist of host
// binaries; the admission ref `<pid>:<startedBootMs>` is derived from those kernel facts, never from the request. A
// forged request is harmless: the service answers only allow/deny to the asker; a forged session-start for someone
// else's pid admits it with its true kernel start time (no history shed, no rights gained); an unknown pid or a
// non-host exe is denied. There is no session-end event in the contract, so dead sessions are reaped (see REAPING). Any local user can send decisions (socket 0666) and so
// can only affect their own answers; a user who can run an allowlisted binary can already start sessions of their own.
//
// PROCESSES ONLY. /proc/<tid> resolves for threads too, and a thread starts later than its process, which would shorten
// its generation set; processFacts() therefore requires Tgid == pid and rejects nested pid namespaces (NSpid with
// more than one entry; unsupported). A replaced host binary reads `<path> (deleted)` in /proc/<pid>/exe; that is
// accepted as `<path>` only when the suffix is exactly " (deleted)" and `<path>` is allowlisted (the process was
// started from that root-owned path; allowlisted paths must not be creatable by employees).
//
// REAPING. Sessions have no end event, so dead ones are reaped: every 60 s while started, at start, and before an
// admission when open sessions are at >= 90% of MAX_SESSIONS or the asking uid is at its cap. Full /proc sweeps are
// rate-limited to one per `sweepMinIntervalMs` (default 1000; all triggers share it); a rate-limited sweep keeps the
// last counts, so an admission at the cap is refused (fail closed) until the next sweep may run. Only ENOENT/ESRCH, a
// different start time, a non-process Tgid or a nested pid namespace mean dead; ANY OTHER read error (EACCES, EMFILE,
// ...) keeps the session (admission.ts: an isLive that throws keeps the session), counted for the uid it was admitted under. A session is live if
// /proc/<pid> is a process whose start time equals the ref's (refs are kernel-derived `pid:starttime`, which cannot
// recur within a boot, the only reason admission.ts reapSessions is safe here). Per-uid cap (default 256): a new
// admission is refused (`internal`) while that uid has that many open LIVE sessions, counted from each open
// session's pid uid in /proc at the last sweep plus admissions since; a re-sent session-start from a capped uid is
// refused too. Admissions run one at a time, so the cap is exact within one service process.
//
// DEPLOYMENT REQUIREMENTS (not enforced here): the socket and state directories' ancestors are not checked, so
// every ancestor must be root-owned and not writable by employees; the service must see the hosts' pid namespace
// (no containers between) and /proc without hidepid hiding other uids (an unreadable pid keeps its session open, so
// hiding pids only delays reaping), and RLIMIT_NOFILE (soft) of at least decision cap + 4 (admin) + 256 (margin for
// stores, certificates, installs): start() caps the decision connections at (soft limit - 260) and refuses to start
// when that leaves fewer than 16.
// ADAPTER CONTRACT (packet 9). A local user can always overload a world-accessible socket that has no peer credentials;
// the service-side limits below only reduce the blast radius. Therefore every harness adapter MUST treat a missing, late
// (its own deadline, shorter than the host's hook timeout), empty or malformed answer as DENY in enforce mode, by
// returning the host's explicit block response itself (e.g. exit code 2 for Codex), never by crashing or timing out.
// WORK LIMITS. An answered connection is closed as soon as its reply is flushed, whatever the client does, and frees its
// slot at once. A connection destroyed before its answer is ready cancels the remaining work (checked before assess and
// before certificates are read) and nothing is written. A uid (taken from /proc for the request's session pid) may have
// 8 decision requests in flight; the 9th gets gate-error `internal` before any expensive work. The uid charged is the
// owner of the NAMED pid, not the sender (unknowable without peer credentials), so one local user can exhaust another
// user's share while flooding; that only yields denials (adapter contract below). Verdicts are cached per
// (name, digest, trust-root version, revocation-list version) for at most 1 s of the service clock: an accepted
// revocation or trust root changes the key, so it applies to the very next check; a certificate that expires or becomes
// valid inside that second (or whose approver expires in it) can be seen up to 1 s late (the TTL bounds the EXPIRED/VERIFIED boundary); storing a
// certificate clears the cache.
// The decision connection cap is also lowered to /proc/sys/net/core/somaxconn when that is smaller (a larger cap cannot
// be queued by the kernel); production should raise net.core.somaxconn to at least the cap (default 1024).
// CONNECTIONS. Decision socket (0666) at its cap: the OLDEST connection that has not yet delivered a complete request
// line is destroyed and the newcomer accepted; connections whose request is being processed are never evicted (an answered
// connection no longer exists, see WORK LIMITS); if every connection is processing, the newcomer is closed. A reconnecting flood therefore cannot starve a client that sends
// its request promptly. The idle deadline (300 ms / 2 s admin) ends when the request line is complete; processing then
// has its own deadline (5 s / 60 s admin) after which the connection closes without a reply.
// The listen backlog is 4096 (the kernel clamps it to net.core.somaxconn): with Node's default 511 a flood of
// queued connects made legitimate connects wait for SYN retries (measured 14-17 of 20 answered; 20 of 20 at 4096).
// check() reads at most 16 certificate files per digest; storing a certificate keeps the 16 newest.
//
// DECISION LOG (decision-log.ts, `<stateDir>/log` unless `logDir`). Every decision answer is recorded with minimised fields; the
// session is a keyed hash (random per-service-instance salt, memory only) of the kernel-derived ref. In enforce mode an
// `allow` (VERIFIED) is returned only after its record is appended AND fsync'd; if that fails the answer is gate-error
// `internal`. Every other record is best-effort and a failure never changes the answer (deny stays deny; shadow never
// blocks). Failures only raise `degradedCount` and flip `log.state` to `degraded` in `status`. An unopened log is retried.
//
// READINESS. If startup could not open the stores, every decision is gate-error `trust-unavailable`. session-start
// needs only the admission store (so a session started while trust is stale is still recorded); skill events also
// need a ready trust store at decision time. A Skill that is not installed answers NO_CERTIFICATE.
//
// ORDERING (admission.ts caller contract): install = stage+verify+publish generation, store certificate, point the
// host-visible link at it, THEN read bootMs and publish to admission, so the stamp is never earlier than the
// generation's visibility. All admin operations run through one queue.
// HOST-VISIBLE SKILLS. Hosts load Skills from `managedDir` (Claude Code's managed Skill folder, Codex's admin root), never
// from the generation store. `<managedDir>/<name>` is a symlink to the current generation, replaced atomically (rename of
// a fresh link) on install and removed BEFORE the admission uninstall (admin uninstall and auto-uninstall on revoke), so
// the bytes a host can load are always a published, verified generation, and a removed Skill is hidden first. Anything
// else at `<managedDir>/<name>` (a real directory, a file) is refused, never replaced. Immutable generations stay on disk.
// Claude Code follows a symlinked Skill directory in its managed folder (/etc/claude-code/.claude/skills): verified live on
// 2.1.318 (-p mode), docs/spikes/claude-code-gate-live.md. Codex follows directory symlinks for admin scope (codex.ts).
// RATE LIMIT. Each uid (the owner of the named pid, as for WORK LIMITS) may make `maxRequestsPerSecPerUid` decision
// requests per second (burst 3x). Refused requests get gate-error `internal`, are counted in `status` (`log.rateLimited`)
// and are NOT logged, so a local user flooding the world-accessible socket cannot rotate older records out of the decision
// log faster than that rate allows for each uid it can name (default 10/s: about 4 KiB/s of records per named uid).
import { createHash, randomBytes } from 'node:crypto';
import { chmod, lstat, mkdir, readdir, readFile, readlink, rename, rm, symlink, unlink } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { isRecord, MAX_CANONICAL_JSON_BYTES, serializeCanonicalJson } from '../canonical-json.ts';
import { readRegularFile, writeFileAtomic } from '../fs-safe.ts';
import { validateDigest, validateSkillName } from '../names.ts';
import type { Mode } from '../policy.ts';
import { formatTimestamp } from '../time.ts';
import { evaluateCertificate, VERDICT_RANK, type Verdict } from '../verify.ts';
import { openDecisionLog, type DecisionLog } from './decision-log.ts';
import { MAX_SESSIONS, openAdmissionStore, type AdmissionStore, type MutationResult } from './admission.ts';
import { parseGateRequest, serializeGateResult, type GateRequest, type GateResult } from './contract.ts';
import { plainNameLine } from './adapters/codex-names.ts';
import { installSkill } from './generations.ts';
import { assertGatePlatform, bootId, bootMs, NotLiveError, nofileSoftLimit, processFacts, processInfo } from './proc.ts';
import { parseStrictJson, DEFAULT_STRICT_JSON_LIMITS } from './strict-json.ts';
import { readInbox } from './refresh.ts';
import { migrateFlatTrustStore, openTrustStore, type TrustStore } from './trust-store.ts';

export interface GateServiceConfig {
  /** Holds trust/, admission/, certs/ and staging/. */
  stateDir: string;
  generationsDir: string;
  /** Host-visible Skill folder (root-owned, not writable by employees): `<managedDir>/<name>` links to the current generation. */
  managedDir: string;
  /** Directory of the decision socket (`decision.sock`, mode 0666) and of the admin socket (`admin.sock`, 0600). */
  decisionSocketDir: string;
  adminSocketDir: string;
  rootFingerprint: string;
  mode: Mode;
  /** Absolute paths of the real host binaries (claude, codex); the host process's /proc/<pid>/exe must match exactly. */
  hostExes: readonly string[];
  /** Directories the service creates and checks must be owned by this uid: 0 in production, the test user's uid in tests. */
  rootUid: number;
  maxListAgeMs?: number;
  /** Tests: injectable wall clock for trust and certificate checks. */
  now?: () => Date;
  /** Idle limit for a request line: decision socket default 300 ms, admin socket default 2000 ms. */
  deadlineMs?: number;
  /** Decision socket connection cap (default 1024, lowered to the fd limit); the admin socket allows 4. */
  maxConnections?: number;
  /** Deadline for processing a complete request (default 5000 ms; admin socket 60000 ms). */
  processingMs?: number;
  /** Minimum time between full /proc sweeps (default 1000 ms). */
  sweepMinIntervalMs?: number;
  /** Tests: replaces the RLIMIT_NOFILE soft limit read from /proc/self/limits. */
  nofileLimit?: number;
  /** Tests: replaces the /proc reader used by sweeps. */
  processFacts?: typeof processFacts;
  /** Open live sessions allowed per uid (default 256). */
  maxSessionsPerUid?: number;
  /** Decision requests in flight per uid (default 8). */
  maxInflightPerUid?: number;
  /** Decision requests per second per uid, burst 3x (default 10); see RATE LIMIT. */
  maxRequestsPerSecPerUid?: number;
  /** Tests: replaces the /proc reader for a request's session pid. */
  processInfo?: typeof processInfo;
  /** Tests: replaces the reader of net.core.somaxconn (default /proc/sys/net/core/somaxconn; unreadable = no limit). */
  somaxconn?: () => Promise<number>;
  /** Root-only directory the customer's distribution drops `trust-root.json` and `revocations.json` into (see refresh.ts). */
  inboxDir?: string;
  /** Inbox check period (default 60000 ms); only used when inboxDir is set. */
  refreshIntervalMs?: number;
  /** Period of the reconcile that runs inside the admin queue whether or not an inbox is set (default 60000 ms). */
  reconcileIntervalMs?: number;
  /** Decision log directory (default `<stateDir>/log`), build/profile id written into every record, retention. */
  logDir?: string;
  buildId?: string;
  logMaxSegments?: number;
  logMaxSegmentBytes?: number;
  /** Tests: return true to make the next log append fail. */
  logFault?: () => boolean;
  /** Tests: fault hook passed to the admission store (see admission.ts). */
  admissionFault?: (op: 'read' | 'write') => string | undefined;
}

export type AdminResult = { ok: true; [key: string]: unknown } | { ok: false; error: string };

export interface GateService {
  start(): Promise<void>;
  stop(): Promise<void>;
  handleDecision(request: GateRequest, ctx?: { cancelled: boolean }): Promise<GateResult>;
  handleAdmin(command: unknown): Promise<AdminResult>;
  /** Socket paths, valid after start(). */
  readonly sockets: { decision: string; admin: string };
  /** Effective decision connection cap, valid after start(). */
  readonly decisionCap: number;
  /** Why the stores could not be opened at start(); undefined when they opened. The service stays up and answers trust-unavailable. */
  readonly startError: string | undefined;
}

const SESSION = /^pid:([1-9][0-9]{0,9})$/u;
const DELETED = ' (deleted)';
const MAX_CERT_BYTES = 256 * 1024;
const MAX_CERTS_PER_DIGEST = 16;
const ADMIN_LIMITS = { maxBytes: 12 * 1024 * 1024, maxDepth: 4, maxMembers: 8, maxStringLength: 6 * 1024 * 1024 };
const hex = (digest: string): string => validateDigest(digest).slice('sha256:'.length);
export const REMOVED_NAMES_FILE = '.mago-ski-removed-names.json';
export const REMOVED_NAMES_TYPE = 'mago-ski.gate.removed-names.v1';
export const REMOVED_NAMES_CAP = 4096;
const REMOVED_NAMES_READ_LIMIT = 1024 * 1024;
const REMOVED_LIMITS = { maxBytes: REMOVED_NAMES_READ_LIMIT, maxDepth: 4, maxMembers: REMOVED_NAMES_CAP + 4, maxStringLength: 1024 };
const MAX_SKILL_MD_BYTES = 64 * 1024;
const NAME_REFUSAL = (name: string): string => `SKILL.md must start its frontmatter with one plain line "name: ${name}" so every host names it the same`;
interface RemovedEntry { name: string; digest: string; kind: 'revoked' | 'uninstalled'; at: string }

function b64(value: unknown, label: string, max: number): Buffer {
  if (typeof value !== 'string') throw new Error(`${label} must be a base64 string`);
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value || bytes.length === 0 || bytes.length > max) throw new Error(`${label} is not valid base64 within the size limit`);
  return bytes;
}

function onlyKeys(c: Record<string, unknown>, keys: readonly string[]): void {
  if (c['v'] !== 1 || Object.keys(c).some((k) => k !== 'v' && k !== 'cmd' && !keys.includes(k)) || keys.some((k) => !Object.hasOwn(c, k)))
    throw new Error('command has missing or unknown fields');
}

/**
 * The trust store of one root: `<stateDir>/trust/<64 hex of the root fingerprint>` (design gate-new-root.md N1). Each root has
 * its own documents and its own rollback memory, so moving an instance to a new root never reads, changes or removes the
 * old root's state, and moving back finds it as it was.
 */
export function trustStoreDir(stateDir: string, rootFingerprint: string): string {
  const m = /^sha256:([0-9a-f]{64})$/u.exec(rootFingerprint);
  if (!m) throw new Error('root fingerprint must be sha256:<64 lower-case hex>');
  return path.join(stateDir, 'trust', m[1]!);
}

async function ownedDir(dir: string, uid: number, mode: number, strict: boolean): Promise<void> {
  await mkdir(dir, { mode }).catch((e) => { if ((e as NodeJS.ErrnoException)?.code !== 'EEXIST') throw e; });
  const info = await lstat(dir);
  if (info.isSymbolicLink() || !info.isDirectory()) throw new Error(`${dir} must be a real directory`);
  if (info.uid !== uid) throw new Error(`${dir} must be owned by uid ${uid}`);
  if ((info.mode & (strict ? 0o077 : 0o022)) !== 0) throw new Error(`${dir} has unsafe permissions`);
}

/** net.core.somaxconn; unreadable means no limit. */
async function readSomaxconn(): Promise<number> {
  const n = Number((await readFile('/proc/sys/net/core/somaxconn', 'utf8')).trim());
  return Number.isSafeInteger(n) && n > 0 ? n : Infinity;
}

async function listen(server: net.Server, file: string, mode: number): Promise<void> {
  const old = await lstat(file).catch(() => undefined);
  if (old) { if (!old.isSocket()) throw new Error(`${file} exists and is not a socket`); await unlink(file); }
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(file, 4096, () => { server.off('error', reject); resolve(); }); });
  // nosemgrep: mago-no-path-chown-chmod -- the service's own socket, just made by listen() in a root-owned socket folder
  await chmod(file, mode);
}

/** One request line per connection: read to the first newline (bounded, idle deadline), reply with one line, close. Anything else just closes. */
function serveOnce(live: Set<net.Socket>, limit: number, deadlineMs: number, processingMs: number, maxConnections: number, answer: (line: Buffer, ctx: { cancelled: boolean }) => Promise<string | undefined>): net.Server {
  const conns = new Set<net.Socket>();
  const pending = new Set<net.Socket>(); // no complete request line yet, oldest first
  return net.createServer({ allowHalfOpen: true }, (sock) => { // half-open: a client may end() right after its request and still get the reply
    if (conns.size >= maxConnections) {
      const oldest = pending.values().next().value as net.Socket | undefined;
      if (!oldest) { sock.destroy(); return; }
      conns.delete(oldest); pending.delete(oldest); live.delete(oldest); oldest.destroy();
    }
    conns.add(sock); pending.add(sock); live.add(sock);
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    const ctx = { cancelled: false };
    let timer = setTimeout(() => sock.destroy(), deadlineMs);
    sock.on('close', () => { ctx.cancelled = true; clearTimeout(timer); conns.delete(sock); pending.delete(sock); live.delete(sock); });
    sock.on('error', () => sock.destroy());
    sock.on('end', () => { if (!done) sock.destroy(); });
    sock.on('data', (chunk: Buffer) => {
      if (done) return; // later bytes (a second request) are ignored
      const nl = chunk.indexOf(0x0a);
      const head = nl < 0 ? chunk : chunk.subarray(0, nl);
      size += head.length;
      if (size > limit) { sock.destroy(); return; }
      chunks.push(head);
      if (nl < 0) return;
      done = true;
      pending.delete(sock);
      clearTimeout(timer);
      timer = setTimeout(() => sock.destroy(), processingMs);
      answer(Buffer.concat(chunks), ctx).then((reply) => {
        clearTimeout(timer);
        conns.delete(sock); // answered: the slot is free now, whatever the client does next
        if (sock.destroyed) return;
        if (reply === undefined) { sock.destroy(); return; }
        timer = setTimeout(() => sock.destroy(), 2000); // flush deadline for a client that never reads
        sock.end(`${reply}\n`, () => sock.destroy());
      }, () => sock.destroy());
    });
  });
}

export function createGateService(config: GateServiceConfig): GateService {
  const now = config.now ?? ((): Date => new Date());
  const mode = config.mode;
  const stateDir = path.resolve(config.stateDir);
  const certsDir = path.join(stateDir, 'certs');
  const stagingDir = path.join(stateDir, 'staging');
  const generationsDir = path.resolve(config.generationsDir);
  const managedDir = path.resolve(config.managedDir);
  let decisionCap = 0;
  const readFacts = config.processFacts ?? processFacts;
  const sweepMinMs = config.sweepMinIntervalMs ?? 1000;
  let lastSweep = -Infinity;
  const uidOf = new Map<string, number>(); // admitted ref -> uid, for sessions whose /proc state cannot be read
  const sockets = { decision: path.join(config.decisionSocketDir, 'decision.sock'), admin: path.join(config.adminSocketDir, 'admin.sock') };
  let trust: TrustStore | undefined;
  let admission: AdmissionStore | undefined;
  let ready = false;
  let startError: string | undefined;
  const servers: net.Server[] = [];
  const live = new Set<net.Socket>();
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(fn: () => Promise<T>): Promise<T> => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };

  /** Re-reads the clock and retries once: concurrent admissions can stamp slightly ahead of a reading taken earlier. */
  async function stamped(fn: (ms: number) => Promise<MutationResult>): Promise<MutationResult> {
    const r = await fn(await bootMs());
    return !r.ok && r.reason === 'clock-moved-backwards' ? fn(await bootMs()) : r;
  }

  // Admissions, sweeps and their counters run one at a time.
  let gate: Promise<unknown> = Promise.resolve();
  const exclusive = <T>(fn: () => Promise<T>): Promise<T> => { const run = gate.then(fn); gate = run.catch(() => {}); return run; };
  let openCount = 0;
  let perUid = new Map<number, number>();
  const perUidCap = config.maxSessionsPerUid ?? 256;

  /** Reap dead sessions and recount the live ones per uid; at most one sweep per sweepMinMs (a skipped one changes nothing). */
  async function sweep(): Promise<void> {
    if (!admission) return;
    const t = performance.now();
    if (t - lastSweep < sweepMinMs) return;
    lastSweep = t;
    const counts = new Map<number, number>();
    let total = 0;
    const r = await admission.reapSessions(async (ref) => { // runs outside the store lock
      const m = /^([1-9][0-9]*):([0-9]+)$/u.exec(ref);
      if (!m) return false;
      const dead = (): false => { uidOf.delete(ref); return false; };
      try {
        const f = await readFacts(Number(m[1]));
        if (f.startedBootMs !== Number(m[2])) return dead();
        uidOf.set(ref, f.uid);
        counts.set(f.uid, (counts.get(f.uid) ?? 0) + 1); total++;
        return true;
      } catch (e) {
        const code = (e as NodeJS.ErrnoException)?.code;
        if (code === 'ENOENT' || code === 'ESRCH' || e instanceof NotLiveError) return dead();
        total++; // unknown state: keep the session, and count it for the uid it was admitted under
        const u = uidOf.get(ref);
        if (u !== undefined) counts.set(u, (counts.get(u) ?? 0) + 1);
        return true;
      }
    });
    if (r.ok) { openCount = total; perUid = counts; }
  }

  const admitOnce = (ref: string, startedBootMs: number, uid: number): Promise<MutationResult> => exclusive(async () => {
    if (openCount >= MAX_SESSIONS * 0.9 || (perUid.get(uid) ?? 0) >= perUidCap) await sweep();
    if ((perUid.get(uid) ?? 0) >= perUidCap) return { ok: false, reason: 'session-limit' } as const;
    const r = await stamped((ms) => admission!.admitSession(ref, ms, { startedBootMs }));
    if (r.ok) { uidOf.set(ref, uid); openCount++; perUid.set(uid, (perUid.get(uid) ?? 0) + 1); }
    return r;
  });
  let reaper: NodeJS.Timeout | undefined;
  let refresher: NodeJS.Timeout | undefined;
  let reconciler: NodeJS.Timeout | undefined;

  /** Engine verdict for exactly this Skill name and digest under the trust context of this moment. */
  const verdictCache = new Map<string, { verdict: Verdict; at: number }>();
  const CACHE_TTL_MS = 1000;
  const CACHE_MAX = 4096;
  async function check(name: string, digest: string, ctx?: { cancelled: boolean }, fresh = false, known?: Awaited<ReturnType<TrustStore['current']>>): Promise<Verdict> {
    const at = now().getTime();
    const current = known ?? await trust!.current(now()); // one decision: one trust snapshot for all its digests
    if (!current.ready) return 'UNVERIFIABLE';
    const key = `${current.versions.trustRootVersion}|${current.versions.revocationsVersion}|${name}|${digest}`;
    const hit = verdictCache.get(key);
    if (!fresh && hit && at - hit.at >= 0 && at - hit.at < CACHE_TTL_MS) return hit.verdict;
    if (ctx?.cancelled) throw new Error('cancelled');
    const verdict = await compute(name, digest, current.context);
    if (verdictCache.size >= CACHE_MAX) verdictCache.clear();
    verdictCache.set(key, { verdict, at });
    return verdict;
  }

  async function compute(name: string, digest: string, context: Extract<Awaited<ReturnType<TrustStore['current']>>, { ready: true }>['context']): Promise<Verdict> {
    const dir = path.join(certsDir, name, hex(digest));
    const files = (await readdir(dir).catch((e: NodeJS.ErrnoException) => { if (e.code === 'ENOENT') return []; throw e; }))
      .filter((f) => /^[0-9a-f]{64}\.json$/u.test(f)).slice(0, MAX_CERTS_PER_DIGEST);
    let best: Verdict = 'NO_CERTIFICATE';
    for (const file of files) {
      const bytes = await readRegularFile(path.join(dir, file), 'certificate', MAX_CERT_BYTES);
      const verdict = evaluateCertificate(bytes, name, digest, context, now()).verdict;
      if (VERDICT_RANK[verdict] < VERDICT_RANK[best]) best = verdict;
    }
    return best;
  }

  const inflight = new Map<number, number>();
  const inflightCap = config.maxInflightPerUid ?? 8;
  const ratePerSec = config.maxRequestsPerSecPerUid ?? 10;
  const buckets = new Map<number, { tokens: number; at: number }>();
  let rateLimited = 0;
  /** Token bucket per uid: capacity 3x the rate, refilled continuously. */
  function takeToken(uid: number): boolean {
    const t = performance.now();
    const b = buckets.get(uid) ?? { tokens: ratePerSec * 3, at: t };
    b.tokens = Math.min(ratePerSec * 3, b.tokens + ((t - b.at) / 1000) * ratePerSec);
    b.at = t;
    buckets.set(uid, b);
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }
  const readInfo = config.processInfo ?? processInfo;

  const salt = randomBytes(32); // per service instance, never stored: logs from different boots cannot be joined by pid
  const logDir = path.resolve(config.logDir ?? path.join(stateDir, 'log'));
  let dlog: DecisionLog | undefined;
  let opening: Promise<DecisionLog> | undefined;
  let logHealthy = true;
  let degradedCount = 0;
  const unattributed: Record<string, number> = {}; // requests with no kernel-derived session: counted, never logged (flood-proof)
  const getLog = (): Promise<DecisionLog> => dlog ? Promise.resolve(dlog) : (opening ??= openDecisionLog(logDir, {
    rootUid: config.rootUid, now,
    ...(config.logMaxSegments !== undefined ? { maxSegments: config.logMaxSegments } : {}),
    ...(config.logMaxSegmentBytes !== undefined ? { maxSegmentBytes: config.logMaxSegmentBytes } : {}),
    ...(config.logFault ? { fault: config.logFault } : {}),
  }).then((l) => (dlog = l), (e) => { opening = undefined; throw e; }));

  interface Meta { ref: string | null; digests: string[]; versions: { trustRootVersion: number; revocationsVersion: number } | null; limited?: boolean }

  async function handleDecision(request: GateRequest, ctx: { cancelled: boolean } = { cancelled: false }): Promise<GateResult> {
    const t0 = performance.now();
    const meta: Meta = { ref: null, digests: [], versions: null };
    const result = await decide(request, ctx, meta);
    const enforce = mode !== 'shadow';
    const action = result.kind === 'ack' ? 'ack' : result.kind === 'verdict' && result.verdict === 'VERIFIED' ? 'allow' : enforce ? 'deny' : 'observe';
    const durable = action === 'allow' && enforce;
    if (meta.limited) { rateLimited++; return result; } // counted, never logged (see RATE LIMIT)
    if (meta.ref === null) {
      // Never an unlogged allow: verdicts only exist after a session was derived; refuse if that ever changes.
      if (action === 'allow') return { v: 1, request_id: request.request_id, kind: 'gate-error', code: 'internal', mode };
      const k = result.kind === 'gate-error' ? result.code : result.kind;
      unattributed[k] = (unattributed[k] ?? 0) + 1;
      return result;
    }
    try {
      const log = await getLog();
      let skill: string | null = null;
      try { skill = request.skill === undefined ? null : validateSkillName(request.skill); } catch { /* unusual value: not logged */ }
      await log.append({
        bootMs: await bootMs(), mode, action, event: request.event,
        session: meta.ref === null ? null : createHash('sha256').update(salt).update(meta.ref).digest('hex').slice(0, 16),
        skill, digests: meta.digests.filter((d) => { try { validateDigest(d); return true; } catch { return false; } }),
        trustRootVersion: meta.versions?.trustRootVersion ?? null, revocationsVersion: meta.versions?.revocationsVersion ?? null,
        result: result.kind === 'verdict' ? result.verdict : result.kind === 'ack' ? 'ack' : result.code,
        build: config.buildId ?? 'gate-service/v1', elapsedMs: Math.round(performance.now() - t0),
      }, durable);
      logHealthy = true;
    } catch {
      logHealthy = false; degradedCount++;
      if (durable) return { v: 1, request_id: request.request_id, mode, kind: 'gate-error', code: 'internal' }; // no allow without its record
    }
    return result;
  }

  async function decide(request: GateRequest, ctx: { cancelled: boolean }, meta: Meta): Promise<GateResult> {
    const base = { v: 1 as const, request_id: request.request_id, mode };
    const fail = (code: Extract<GateResult, { kind: 'gate-error' }>['code']): GateResult => ({ ...base, kind: 'gate-error', code });
    try {
      if (!ready || !trust || !admission) return fail('trust-unavailable');
      const pid = SESSION.exec(request.session)?.[1];
      let ref: string; let startedBootMs: number; let uid: number;
      try {
        if (!pid) throw new Error('bad session');
        const info = await readInfo(Number(pid));
        const exe = info.exe.endsWith(DELETED) ? info.exe.slice(0, -DELETED.length) : info.exe;
        if (!config.hostExes.includes(info.exe) && !config.hostExes.includes(exe)) throw new Error('not a host binary');
        startedBootMs = info.startedBootMs; uid = info.uid; ref = `${pid}:${startedBootMs}`; meta.ref = ref;
      } catch { return fail('no-session-record'); }

      // The token first: a cancelled request is still logged, so it must still be paid for (log flooding).
      if (!takeToken(uid)) { meta.limited = true; return fail('internal'); }
      if (ctx.cancelled) return fail('internal'); // the client is gone
      if ((inflight.get(uid) ?? 0) >= inflightCap) return fail('internal'); // cheap refusal: this uid already has its share in flight
      inflight.set(uid, (inflight.get(uid) ?? 0) + 1);
      try {
        return await decideAdmitted(request, ctx, base, fail, ref, startedBootMs, uid, meta);
      } finally {
        const left = (inflight.get(uid) ?? 1) - 1;
        if (left <= 0) inflight.delete(uid); else inflight.set(uid, left);
      }
    } catch { return fail('internal'); }
  }

  async function decideAdmitted(request: GateRequest, ctx: { cancelled: boolean }, base: { v: 1; request_id: string; mode: Mode },
    fail: (code: Extract<GateResult, { kind: 'gate-error' }>['code']) => GateResult, ref: string, startedBootMs: number, uid: number, meta: Meta): Promise<GateResult> {
    if (request.event === 'session-start') {
      const r = await admitOnce(ref, startedBootMs, uid);
      // A re-sent start for the same live process is fine; the result is an acknowledgement, never a verdict.
      return r.ok || r.reason === 'session-exists' ? { ...base, kind: 'ack' } : fail('internal');
    }
    const current = await trust!.current(now());
    if (!current.ready) return fail('trust-unavailable');
    meta.versions = current.versions;
    if (ctx.cancelled) return fail('internal');
    const a = await admission!.assess(ref, request.skill!, (n, d) => check(n, d, ctx, false, current));
    if (a.kind === 'verdict') meta.digests = a.digests;
    if (a.kind === 'verdict') return { ...base, kind: 'verdict', verdict: a.verdict };
    if (a.reason === 'no-session-record') return fail('no-session-record');
    if (a.reason === 'not-installed') return { ...base, kind: 'verdict', verdict: 'NO_CERTIFICATE' };
    return fail('internal'); // state-corrupt, bound-exceeded, io-busy, internal: contract.ts has no closer code
  }

  async function storeCertificate(name: string, digest: string, bytes: Buffer): Promise<void> {
    const dir = path.join(certsDir, name, hex(digest));
    await mkdir(dir, { recursive: true, mode: 0o755 });
    const file = path.join(dir, `${createHash('sha256').update(bytes).digest('hex')}.json`); // name = content hash: no overwrite with other bytes
    if (await lstat(file).then(() => true, () => false)) return;
    await writeFileAtomic(file, bytes, 0o444);
    // Keep the newest MAX_CERTS_PER_DIGEST: compute() reads no more, and a renewal must not hide behind expired ones.
    const all = (await readdir(dir)).filter((f) => /^[0-9a-f]{64}\.json$/u.test(f));
    if (all.length > MAX_CERTS_PER_DIGEST) {
      const dated = await Promise.all(all.map(async (f) => ({ f, t: (await lstat(path.join(dir, f))).mtimeMs })));
      dated.sort((a, b) => b.t - a.t);
      for (const { f } of dated.slice(MAX_CERTS_PER_DIGEST)) if (path.join(dir, f) !== file) await unlink(path.join(dir, f));
    }
    verdictCache.clear();
  }

  /** Points `<managedDir>/<name>` at generation `digest` (atomic rename of a fresh symlink), or removes it (`null`). */
  async function hostLink(name: string, digest: string | null): Promise<void> {
    const file = path.join(managedDir, name);
    if (digest === null) {
      const info = await lstat(file).catch((e: NodeJS.ErrnoException) => { if (e.code === 'ENOENT') return undefined; throw e; });
      if (!info) return;
      if (!info.isSymbolicLink()) throw new Error(`${file} is not a link made by the gate; refusing to remove it`);
      await unlink(file);
      return;
    }
    const tmp = path.join(managedDir, `.${name}.${randomBytes(8).toString('hex')}.tmp`);
    await symlink(path.join(generationsDir, name, hex(digest)), tmp);
    // rename over a symlink replaces it atomically; over a real directory it fails (EISDIR), which refuses the install.
    try { await rename(tmp, file); } catch (e) { await unlink(tmp).catch(() => {}); throw e; }
  }

  // REFRESH + RECONCILE (admin queue only; the periodic one too, design codex-profile.md E2, F1, F2, F6.4, F7.1). The inbox is
  // offered to the trust store; a rejected or unreadable inbox changes nothing and extends nothing. Reconcile then re-checks the
  // CURRENT generation of every installed Skill (cache bypassed). SERVABLE = VERIFIED, no nested SKILL.md, plain `name:` equal
  // to the install name. ENFORCE: a non-VERIFIED Skill is uninstalled (name recorded in the removed-names file first, no
  // fallback to an older generation); a VERIFIED but not servable one, or one whose evidence cannot be read, is HIDDEN (link
  // removed, install kept); when trust is not ready every installed Skill is hidden (fail closed), and re-linked once trust
  // is ready again, only if servable. Every uninstall, hide and restore is a durable decision-log record of event `reconcile`.
  // SHADOW: a REVOKED Skill is uninstalled as in enforce (a revocation uninstalls in every mode, F6.4); nothing else is
  // uninstalled or hidden: would-uninstall / would-hide are logged once and listed in status.
  // Reconcile also sweeps `managedDir` for entries with no install record (sweepUnrecorded): the folder is what hosts see.
  const refreshStatus: { atBootMs: number | null; result: string; reason?: string } = { atBootMs: null, result: 'never' };
  let autoUninstalled: { name: string; digest: string; verdict: string; bootMs: number }[] = [];
  let wouldUninstall: { name: string; digest: string; verdict: string }[] = [];
  let nameMismatch: string[] = [];
  let unrecorded: string[] = []; // managedDir entries with no install record that hosts can still see (see sweepUnrecorded)
  const hidden = new Map<string, string>(); // names hidden by reconcile in this process, with the reason
  const loggedWould = new Set<string>();
  const removedStatus = { count: 0, full: false, evicted: 0, error: null as string | null };
  let reconcileError: string | null = null; // last reconcile failure (decisions still deny per digest; this is visibility)

  const removedFile = path.join(managedDir, REMOVED_NAMES_FILE);
  async function readRemoved(): Promise<RemovedEntry[]> {
    let bytes: Buffer;
    try { bytes = await readRegularFile(removedFile, 'removed names', REMOVED_NAMES_READ_LIMIT); }
    catch (e) { if (['ENOENT', 'ENOTDIR'].includes((e as NodeJS.ErrnoException).code ?? '')) return []; throw e; }
    const raw = parseStrictJson(bytes, REMOVED_LIMITS);
    if (!isRecord(raw) || raw['type'] !== REMOVED_NAMES_TYPE || !Array.isArray(raw['entries'])) throw new Error('removed-names file is malformed');
    return raw['entries'].map((e): RemovedEntry => {
      if (!isRecord(e) || typeof e['name'] !== 'string' || typeof e['digest'] !== 'string' || typeof e['at'] !== 'string' || (e['kind'] !== 'revoked' && e['kind'] !== 'uninstalled'))
        throw new Error('removed-names entry is malformed');
      return { name: e['name'], digest: e['digest'], kind: e['kind'], at: e['at'] };
    });
  }
  async function writeRemoved(entries: RemovedEntry[]): Promise<void> {
    removedStatus.count = entries.length;
    await writeFileAtomic(removedFile, Buffer.from(serializeCanonicalJson({ type: REMOVED_NAMES_TYPE, entries }), 'utf8'), 0o644);
  }
  /** Records name and digest before the link is removed. Never throws (revocation never fails because of this file): a failure shows in status. */
  async function recordRemoved(name: string, digest: string, kind: RemovedEntry['kind']): Promise<void> {
    try {
      let entries = (await readRemoved()).filter((e) => !(e.name === name && e.digest === hex(digest)));
      entries.push({ name, digest: hex(digest), kind, at: formatTimestamp(now()) });
      if (entries.length > REMOVED_NAMES_CAP) { // full: the oldest entries go; blocking rests on the link, so only the message is lost
        const drop = entries.length - REMOVED_NAMES_CAP;
        entries = [...entries].sort((x, y) => (x.at < y.at ? -1 : x.at > y.at ? 1 : 0)).slice(drop);
        removedStatus.full = true; removedStatus.evicted += drop;
      }
      await writeRemoved(entries);
      removedStatus.error = null;
    } catch (e) { removedStatus.error = e instanceof Error ? e.message.slice(0, 200) : 'failed'; }
  }
  async function forgetRemoved(name: string): Promise<void> {
    try {
      const entries = await readRemoved();
      const kept = entries.filter((e) => e.name !== name);
      if (kept.length !== entries.length) await writeRemoved(kept);
      removedStatus.error = null;
    } catch (e) { removedStatus.error = e instanceof Error ? e.message.slice(0, 200) : 'failed'; }
  }

  /** One durable decision-log record of event `reconcile`; a failure is counted like any best-effort record. */
  async function logReconcile(result: string, skill: string | null, digest: string | null, versions?: { trustRootVersion: number; revocationsVersion: number }, action: 'observe' | 'deny' = mode === 'shadow' ? 'observe' : 'deny'): Promise<void> {
    try {
      const log = await getLog();
      await log.append({
        bootMs: await bootMs(), mode, action, event: 'reconcile', session: null, skill,
        digests: digest ? [digest] : [], trustRootVersion: versions?.trustRootVersion ?? null, revocationsVersion: versions?.revocationsVersion ?? null,
        result, build: config.buildId ?? 'gate-service/v1', elapsedMs: 0,
      }, true);
      logHealthy = true;
    } catch { logHealthy = false; degradedCount++; }
  }
  const logOnce = async (key: string, result: string, skill: string | null, digest: string | null): Promise<void> => {
    if (loggedWould.has(key)) return;
    loggedWould.add(key);
    await logReconcile(result, skill, digest);
  };

  /** Why a generation is not servable (nested SKILL.md, a name that is not the install name), or null. Reads the generation that is linked. */
  async function notServable(name: string, digest: string): Promise<string | null> {
    const dir = path.join(generationsDir, name, hex(digest));
    const nested = await nestedSkillFile(dir);
    if (nested !== null) return `nested SKILL.md at ${nested}`;
    return await plainName(dir) === name ? null : 'name-mismatch';
  }
  async function nestedSkillFile(dir: string): Promise<string | null> {
    for (const rel of await readdir(dir, { recursive: true })) if (path.basename(rel).toLowerCase() === 'skill.md' && rel !== 'SKILL.md') return rel;
    return null;
  }
  async function plainName(dir: string): Promise<string | null> {
    try { return plainNameLine(await readRegularFile(path.join(dir, 'SKILL.md'), 'SKILL.md', MAX_SKILL_MD_BYTES)); } catch { return null; }
  }
  /** Removes a generation this install just created (sealed read-only folders need their mode back first). */
  async function removeGeneration(name: string, digest: string): Promise<void> {
    const gen = path.join(generationsDir, name, hex(digest));
    // nosemgrep: mago-no-path-chown-chmod -- a generation inside the root-owned generation store, being removed
    for (const e of await readdir(gen, { recursive: true, withFileTypes: true }).catch(() => [])) if (e.isDirectory()) await chmod(path.join(e.parentPath, e.name), 0o755).catch(() => {});
    // nosemgrep: mago-no-path-chown-chmod -- a generation inside the root-owned generation store, being removed
    await chmod(gen, 0o755).catch(() => {});
    await rm(gen, { recursive: true, force: true });
    await rm(`${gen}.manifest.json`, { force: true });
  }
  async function linkedTo(name: string, digest: string): Promise<boolean> {
    try { return await readlink(path.join(managedDir, name)) === path.join(generationsDir, name, hex(digest)); } catch { return false; }
  }

  // Never throws: a failure is recorded in status; decisions still evaluate every digest, so this is defence in depth.
  // Every failure of the run is kept (one Skill that cannot be hidden does not stop the others, and is not cleared by them).
  async function reconcileInstalls(): Promise<{ name: string; digest: string; verdict: string }[]> {
    const failures: string[] = [];
    const gone: { name: string; digest: string; verdict: string }[] = [];
    try { await reconcileOnce(gone, failures); }
    catch (error) { failures.push(error instanceof Error ? error.message : 'reconcile failed'); }
    reconcileError = failures.length === 0 ? null : `${failures[0]!.slice(0, 200)}${failures.length > 1 ? ` (and ${failures.length - 1} more)` : ''}`;
    return gone;
  }

  /**
   * Host-visible entries of `managedDir` that no install record covers: a link left by an install that stopped between the
   * link and the record, a stale temp link, a link or folder someone else put there. Hosts list them like any Skill (a Codex
   * menu pick reaches the model with no hook), so reconcile looks at the folder itself, not only at the records. ENFORCE: a
   * link is removed and logged; a real folder is never removed by the gate, so it is reported. SHADOW: logged once, reported.
   */
  async function sweepUnrecorded(installed: ReadonlySet<string>, enforce: boolean, failures: string[]): Promise<void> {
    const left: string[] = [];
    for (const e of await readdir(managedDir, { withFileTypes: true })) {
      if (installed.has(e.name) || !(e.isSymbolicLink() || e.isDirectory())) continue; // plain files are not Skills
      if (!e.isSymbolicLink()) { left.push(e.name); failures.push(`${path.join(managedDir, e.name)} is a folder with no install record; the gate does not remove folders, so hosts can still load it`); continue; }
      if (!enforce) { left.push(e.name); await logOnce(`would-remove-unrecorded|${e.name}`, 'would-remove-unrecorded', e.name, null); continue; }
      try { await hostLink(e.name, null); await logReconcile('remove-unrecorded', e.name, null); }
      catch (error) { left.push(e.name); failures.push(error instanceof Error ? error.message : 'unlink failed'); }
    }
    unrecorded = left;
  }

  async function reconcileOnce(gone: { name: string; digest: string; verdict: string }[], failures: string[]): Promise<void> {
    wouldUninstall = [];
    if (!trust || !admission) return;
    const installed = await admission.installed();
    const current = await trust.current(now());
    const versions = current.ready ? current.versions : undefined;
    const enforce = mode !== 'shadow';
    const mismatched: string[] = [];
    const fail = (e: unknown, fallback: string): void => { failures.push(e instanceof Error ? e.message : fallback); };
    try { await sweepUnrecorded(new Set(installed.map((i) => i.name)), enforce, failures); } catch (e) { fail(e, 'managed folder scan failed'); }
    const hide = async (name: string, digest: string, reason: string): Promise<void> => {
      if (!enforce) { await logOnce(`would-hide|${name}|${digest}|${reason}`, `would-hide:${reason}`, name, digest); return; }
      await hostLink(name, null);
      if (hidden.get(name) !== reason) { hidden.set(name, reason); await logReconcile(reason.startsWith('trust-') ? `hide-all:${reason}` : `hide:${reason}`, name, digest, versions); }
    };
    if (!current.ready) { // fail closed: nothing can be evaluated, so nothing is served (enforce)
      for (const { name, digest } of installed) { try { await hide(name, digest, `trust-${current.reason}`); } catch (e) { fail(e, 'hide failed'); } }
      nameMismatch = [];
      return;
    }
    const one = async (name: string, digest: string): Promise<void> => {
      let verdict: Verdict;
      try { verdict = await check(name, digest, undefined, true); }
      catch { await hide(name, digest, 'evidence-unreadable'); return; } // unreadable evidence: hidden, not skipped
      if (verdict !== 'VERIFIED') {
        // A revocation uninstalls in every mode (codex-profile.md F6.4): it is a signed decision about this digest, not something
        // to try out. Every other verdict (expired, no longer matching) is only recorded in shadow mode.
        if (!enforce && verdict !== 'REVOKED') { wouldUninstall.push({ name, digest, verdict }); await logOnce(`would-uninstall|${name}|${digest}|${verdict}`, `would-uninstall:${verdict}`, name, digest); return; }
        await recordRemoved(name, digest, 'revoked'); // before the link goes
        await hostLink(name, null); // hide it from hosts first; a failure leaves the record in place and is reported as reconcileError
        const ms = await bootMs();
        if ((await admission!.uninstall(name, ms)).ok) {
          gone.push({ name, digest, verdict });
          hidden.delete(name);
          autoUninstalled = [...autoUninstalled, { name, digest, verdict, bootMs: ms }].slice(-100);
          await logReconcile(`uninstall:${verdict}`, name, digest, versions, 'deny'); // done, also in shadow mode
        }
        return;
      }
      let problem: string | null;
      try { problem = await notServable(name, digest); } catch { problem = 'unreadable'; }
      if (problem !== null) {
        mismatched.push(name);
        await hide(name, digest, problem.startsWith('nested') ? 'nested-skill-md' : problem);
        return;
      }
      if (enforce && (hidden.has(name) || !(await linkedTo(name, digest)))) { // servable again (trust recovered) or never linked: restore
        await hostLink(name, digest);
        hidden.delete(name);
        await logReconcile('restore', name, digest, versions);
      }
    };
    // One Skill that fails (a link that cannot be removed) is reported and does not stop the others.
    for (const { name, digest } of installed) { try { await one(name, digest); } catch (e) { fail(e, 'reconcile failed'); } }
    nameMismatch = mismatched;
  }

  async function refreshNow(): Promise<{ result: string; reason?: string; uninstalled: { name: string; digest: string; verdict: string }[] }> {
    let out: { result: string; reason?: string } = { result: 'no-inbox' };
    if (config.inboxDir && trust) {
      const inbox = await readInbox(path.resolve(config.inboxDir), config.rootUid);
      if (inbox.kind === 'absent') out = { result: 'no-files' };
      else if (inbox.kind === 'unsafe') out = { result: 'unsafe-inbox', reason: inbox.reason };
      else {
        const r = await trust.accept({ trustRootBytes: inbox.trustRootBytes, revocationsBytes: inbox.revocationsBytes }, now());
        out = r.ok ? { result: r.changed ? 'accepted' : 'unchanged' } : { result: 'rejected', reason: `${r.reason}: ${r.message}` };
      }
      refreshStatus.atBootMs = await bootMs(); refreshStatus.result = out.result;
      if (out.reason) refreshStatus.reason = out.reason; else delete refreshStatus.reason;
    }
    return { ...out, uninstalled: await reconcileInstalls() };
  }

  async function admin(raw: unknown): Promise<AdminResult> {
    if (!isRecord(raw) || typeof raw['cmd'] !== 'string') throw new Error('command must be an object with cmd');
    if (!ready || !trust || !admission) return { ok: false, error: `service is not ready${startError ? `: ${startError}` : ''}` };
    switch (raw['cmd']) {
      case 'status': {
        onlyKeys(raw, []);
        const c = await trust.current(now());
        const health = await admission.health(); // also retries a store that could not load at start
        return {
          ok: true, ready: ready && health === 'ready', mode, trust: c.ready ? 'ready' : c.reason, admission: health, root_fingerprint: config.rootFingerprint,
          revocationsExpiresAt: c.ready ? formatTimestamp(c.context.revocations.expiresAt) : null, // the remaining offline window
          log: { state: dlog && logHealthy ? 'ready' : 'degraded', degradedCount, unattributed: { ...unattributed }, rateLimited, ...(dlog?.status() ?? { segment: null, lastSeq: 0, chainBreaks: 0 }) },
          lastRefresh: { ...refreshStatus }, reconcileError, autoUninstalled, wouldUninstall, nameMismatch: [...nameMismatch], unrecorded: [...unrecorded], hidden: [...hidden.keys()],
          removedNames: { count: removedStatus.count, full: removedStatus.full, evicted: removedStatus.evicted, error: removedStatus.error },
        };
      }
      case 'accept-trust': {
        onlyKeys(raw, ['trust_root_b64', 'revocations_b64']);
        const r = await trust.accept({
          trustRootBytes: b64(raw['trust_root_b64'], 'trust_root_b64', MAX_CANONICAL_JSON_BYTES),
          revocationsBytes: b64(raw['revocations_b64'], 'revocations_b64', MAX_CANONICAL_JSON_BYTES),
        }, now());
        if (!r.ok) return { ok: false, error: `${r.reason}: ${r.message}` };
        await reconcileInstalls();
        return { ok: true, changed: r.changed };
      }
      case 'install': {
        onlyKeys(raw, ['skill_name', 'source_dir', 'certificate_b64']);
        const name = validateSkillName(raw['skill_name']);
        const source = raw['source_dir'];
        if (typeof source !== 'string' || !path.isAbsolute(source)) throw new Error('source_dir must be an absolute path');
        const cert = b64(raw['certificate_b64'], 'certificate_b64', MAX_CERT_BYTES);
        const current = await trust.current(now());
        if (!current.ready) return { ok: false, error: `trust not ready: ${current.reason}` };
        const r = await installSkill(source, stagingDir, {
          generationsRoot: generationsDir, skillName: name,
          certificates: [{ source: 'admin', bytes: cert }], context: current.context, now: now(), buildProfile: 'gate-service/v1',
        });
        if (!r.ok) return { ok: false, error: `${r.reason}: ${r.detail}` };
        const digest = r.manifest.treeDigest;
        // Name and nested-file checks (codex-profile.md C4, E3, E6, F6.2): on the generation that will be linked, before the
        // certificate is stored and before anything is linked. A generation this call created is removed again.
        const gen = path.join(generationsDir, name, hex(digest));
        let refusal: string | null = null;
        const nested = await nestedSkillFile(gen).catch(() => 'unreadable');
        if (nested !== null) refusal = `the Skill contains another SKILL.md at ${nested}; a nested Skill would be loaded without being approved`;
        else if (await plainName(gen) !== name) refusal = NAME_REFUSAL(name);
        if (refusal !== null) {
          if (r.created) await removeGeneration(name, digest).catch(() => {});
          return { ok: false, error: refusal };
        }
        await storeCertificate(name, digest, cert);
        const before = hidden.has(name) ? undefined : (await admission.installed()).find((i) => i.name === name)?.digest;
        await hostLink(name, digest); // hosts can load it from here on
        const p = await stamped((ms) => admission!.publish(name, digest, ms)); // after the generation is visible
        if (p.ok) { hidden.delete(name); await forgetRemoved(name); return { ok: true, digest, created: r.created }; }
        await hostLink(name, before ?? null).catch(() => {}); // not recorded: back to the version that was served, or hidden
        return { ok: false, error: `publish refused: ${p.reason}` };
      }
      case 'uninstall': {
        onlyKeys(raw, ['skill_name']);
        const name = validateSkillName(raw['skill_name']);
        const there = (await admission.installed()).find((i) => i.name === name);
        if (there) await recordRemoved(name, there.digest, 'uninstalled'); // before the link goes
        await hostLink(name, null); // hidden from hosts before the record changes
        const u = await admission.uninstall(name, await bootMs());
        hidden.delete(name);
        return u.ok ? { ok: true } : { ok: false, error: `uninstall refused: ${u.reason}` };
      }
      case 'prune-removed': { // drops removed-names entries older than N days (age only; blocking rests on the link)
        const keys = Object.hasOwn(raw, 'older_than_days') ? ['older_than_days'] : [];
        onlyKeys(raw, keys);
        const days = keys.length === 0 ? 90 : raw['older_than_days'];
        if (typeof days !== 'number' || !Number.isInteger(days) || days < 7) return { ok: false, error: 'older_than_days must be at least 7' };
        const cutoff = now().getTime() - days * 86_400_000;
        const entries = await readRemoved().catch(() => undefined);
        if (!entries) return { ok: false, error: 'removed-names file is unreadable or malformed' };
        const kept = entries.filter((e) => !(Date.parse(e.at) < cutoff));
        if (kept.length !== entries.length) await writeRemoved(kept);
        else removedStatus.count = entries.length;
        if (kept.length < REMOVED_NAMES_CAP) removedStatus.full = false;
        return { ok: true, pruned: entries.length - kept.length, remaining: kept.length };
      }
      case 'refresh': {
        onlyKeys(raw, []);
        if (!config.inboxDir) return { ok: false, error: 'no inbox configured' };
        const r = await refreshNow();
        const ok = r.result === 'accepted' || r.result === 'unchanged' || r.result === 'no-files';
        return ok ? { ok: true, result: r.result, uninstalled: r.uninstalled } : { ok: false, error: `${r.result}: ${r.reason ?? ''}` };
      }
      default: return { ok: false, error: 'unknown command' };
    }
  }

  const handleAdmin = (command: unknown): Promise<AdminResult> =>
    serial(() => admin(command)).catch((e: unknown) => ({ ok: false as const, error: e instanceof Error ? e.message : 'failed' }));

  return {
    sockets,
    get decisionCap() { return decisionCap; },
    get startError() { return startError; },
    handleDecision,
    handleAdmin,

    async start() {
      assertGatePlatform(); // before anything is created on disk
      try {
        await ownedDir(stateDir, config.rootUid, 0o700, true);
        for (const d of [stagingDir, certsDir]) await ownedDir(d, config.rootUid, d === certsDir ? 0o755 : 0o700, d !== certsDir);
        await ownedDir(managedDir, config.rootUid, 0o755, false);
        await ownedDir(generationsDir, config.rootUid, 0o755, false);
        await ownedDir(path.join(stateDir, 'trust'), config.rootUid, 0o700, true);
        // A store from before the per-root layout is carried over with its rollback memory, or the start fails closed
        // (gate-new-root.md N4): an empty per-root store would accept documents older than the ones already accepted.
        await migrateFlatTrustStore(path.join(stateDir, 'trust'), trustStoreDir(stateDir, config.rootFingerprint), config.rootFingerprint);
        trust = await openTrustStore(trustStoreDir(stateDir, config.rootFingerprint), { rootFingerprint: config.rootFingerprint, now: now(), ...(config.maxListAgeMs !== undefined ? { maxListAgeMs: config.maxListAgeMs } : {}) });
        admission = await openAdmissionStore(path.join(stateDir, 'admission'), { bootId: await bootId(), ...(config.admissionFault ? { fault: config.admissionFault } : {}) });
        ready = true;
        await getLog().catch(() => { logHealthy = false; });
        await exclusive(sweep).catch(() => {});
        reaper = setInterval(() => { void exclusive(sweep).catch(() => {}); }, 60_000);
        reaper.unref();
        reconciler = setInterval(() => { void serial(reconcileInstalls).catch(() => {}); }, config.reconcileIntervalMs ?? 60_000);
        reconciler.unref();
        await readRemoved().then((e) => { removedStatus.count = e.length; }, () => {});
        await serial(reconcileInstalls).catch(() => {}); // a restart with stale trust must hide at once
        if (config.inboxDir) {
          refresher = setInterval(() => { void serial(refreshNow).catch(() => {}); }, config.refreshIntervalMs ?? 60_000);
          refresher.unref();
        }
      } catch (e) { ready = false; startError = e instanceof Error ? e.message : String(e); } // stay up and answer trust-unavailable; status reports why
      const soft = config.nofileLimit ?? await nofileSoftLimit();
      if (!(soft - 260 >= 16)) throw new Error(`RLIMIT_NOFILE soft limit ${soft} is too low (need at least 276)`);
      const somax = await (config.somaxconn ?? readSomaxconn)().catch(() => Infinity);
      decisionCap = Math.min(config.maxConnections ?? 1024, soft - 260, somax);
      await ownedDir(config.decisionSocketDir, config.rootUid, 0o755, false);
      await ownedDir(config.adminSocketDir, config.rootUid, 0o700, true);
      const decision = serveOnce(live, DEFAULT_STRICT_JSON_LIMITS.maxBytes, config.deadlineMs ?? 300, config.processingMs ?? 5000, decisionCap, async (line, ctx) => {
        try { return serializeGateResult(await handleDecision(parseGateRequest(line), ctx)); } catch { return undefined; }
      });
      const adminServer = serveOnce(live, ADMIN_LIMITS.maxBytes, config.deadlineMs ?? 2000, config.processingMs ?? 60_000, 4, async (line) => {
        let result: AdminResult;
        try { result = await handleAdmin(parseStrictJson(line, ADMIN_LIMITS)); } catch (e) { result = { ok: false, error: e instanceof Error ? e.message : 'bad command' }; }
        return JSON.stringify({ v: 1, ...result });
      });
      servers.push(decision, adminServer);
      await listen(decision, sockets.decision, 0o666);
      await listen(adminServer, sockets.admin, 0o600);
    },

    async stop() {
      if (reaper) clearInterval(reaper);
      if (refresher) clearInterval(refresher);
      if (reconciler) clearInterval(reconciler);
      // Sockets first, then the log: no new request can arrive to append to a closed log.
      await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => { s.close(() => r()); for (const c of live) c.destroy(); })));
      await dlog?.close().catch(() => {});
    },
  };
}
