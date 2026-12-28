// mago-ski host verifier for Pi (https://github.com/earendil-works/pi).
//
// Load it as a Pi extension. Policy comes from MAGO_SKI_POLICY or ~/.mago-ski/policy.json,
// never from the project directory, because project files may be controlled by the code under review:
// a relative or in-project policy path is refused and the extension fails closed.
//
// Enforce mode: unverified Skills are not advertised to the model, `/skill:name` cannot load them,
// and the structured file tools refuse their files. Shell tools (bash, powershell) are checked
// best-effort by matching Skill paths in the command text. `find` and `ls` results have the names
// inside unverified Skills removed. Shadow mode allows everything and, when a
// decision log is configured, records what enforce mode would have blocked.
import type { ExtensionAPI, ExtensionContext } from '@earendil-works/pi-coding-agent';
import { existsSync } from 'node:fs';
import { lstat, readlink, realpath } from 'node:fs/promises';
import { homedir, hostname } from 'node:os';
import path from 'node:path';
import { isInside, readRegularFile } from '../../src/fs-safe.ts';
import {
  appendDecision, loadPolicy, loadPolicyTrust, trustFailureEvent, trustFailureRecord, verifyWithPolicy, type DecisionRecord, type Mode, type Policy,
} from '../../src/policy.ts';
import { formatTimestamp } from '../../src/time.ts';
import { CERTIFICATE_FILENAME, hashFile, sha256Hex } from '../../src/tree-digest.ts';
import { validateSkillName } from '../../src/names.ts';
import { unverifiable, type TrustContextResult, type VerificationResult } from '../../src/verify.ts';
import { piReadTarget, piReadVariants, piResolveToCwd } from './paths.ts';

export interface MagoSkiPiOptions {
  /** Policy file (absolute, or starting with "~/"); defaults to $MAGO_SKI_POLICY, then ~/.mago-ski/policy.json. Must be outside the project. */
  policyPath?: string;
  now?: () => Date;
}

interface PiSkill {
  name: string;
  filePath: string;
  baseDir: string;
}

interface Entry {
  name: string;
  /** Directory as Pi reports it, its absolute lexical form, and its canonical (symlink-free) form. */
  baseDir: string;
  lexDir: string;
  realDir: string;
  filePath: string;
  result: VerificationResult;
}

type Verdictish = VerificationResult['verdict'];
type Block = { block: true; reason: string } | undefined;

const SHELL_TOOLS = new Set(['bash', 'powershell']);
const FILE_TOOLS = new Set(['read', 'edit', 'write', 'grep', 'find', 'ls']);

const HOME_POLICY_DIR = '.mago-ski';

/** Where the policy comes from when nothing is configured. */
function homePolicyPath(): string {
  return path.join(homedir(), HOME_POLICY_DIR, 'policy.json');
}

/**
 * Resolves symlinks on the longest existing prefix, and follows a dangling link (whose target does not exist yet) to where
 * a write through it would land. Throws on errors other than ENOENT.
 */
async function canonical(target: string): Promise<string> {
  let current = path.resolve(target);
  const rest: string[] = [];
  let hops = 0;
  while (true) {
    try {
      return path.join(await realpath(current), ...rest.slice().reverse());
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error;
      const link = await readlink(current).catch(() => null);
      if (link !== null) {
        if (++hops > 40) throw Object.assign(new Error(`too many links: ${target}`), { code: 'ELOOP' });
        // Relative to the link's real folder: a linked parent must not move where the write lands.
        current = path.resolve(await realpath(path.dirname(current)), link);
        continue;
      }
      const parent = path.dirname(current);
      if (parent === current) return path.resolve(target);
      rest.push(path.basename(current));
      current = parent;
    }
  }
}

function expandHome(value: string): string {
  return value === '~' ? homedir()
    : value.startsWith('~/') || (process.platform === 'win32' && value.startsWith('~\\')) ? path.join(homedir(), value.slice(2))
    : value;
}

/**
 * Skill paths reach the model in Pi's Skill list and in `/skill:` blocks, but the certificate does
 * not cover the Skill directory, so a contributor can rename it. Beneath a base the user chose (the
 * working directory, the home directory) a path may use only the characters below; the base itself
 * only has to be free of control characters and quoting or markup characters.
 */
const PROMPT_PATH_PART = process.platform === 'win32' ? /^[A-Za-z0-9._/\\~@+-]*$/u : /^[A-Za-z0-9._/~@+-]*$/u;
const PROMPT_PATH_WIN_ROOT = /^[A-Za-z]:[\\/][A-Za-z0-9._/\\~@+-]*$/u;
const PROMPT_PATH_BASE = process.platform === 'win32' ? /^[^\p{C}\p{Zl}\p{Zp}<>"'`]+$/u : /^[^\p{C}\p{Zl}\p{Zp}<>"'`\\]+$/u;

/** Why a path must not be shown to the model, or null when it may be. `bases` are trusted prefixes. */
export function promptPathProblem(target: string, bases: string[] = []): string | null {
  if (target.length <= 1024 && target !== '' && (PROMPT_PATH_PART.test(target) || (process.platform === 'win32' && PROMPT_PATH_WIN_ROOT.test(target)))) return null;
  const targetCmp = process.platform === 'win32' ? target.replaceAll('/', '\\') : target;
  for (const base of bases) {
    const baseCmp = process.platform === 'win32' ? base.replaceAll('/', '\\') : base;
    const hasPrefix = targetCmp === baseCmp
      || targetCmp.startsWith(baseCmp.endsWith('/') ? baseCmp : `${baseCmp}/`)
      || (process.platform === 'win32' && targetCmp.startsWith(baseCmp.endsWith('\\') ? baseCmp : `${baseCmp}\\`));
    if (!path.isAbsolute(base) || !PROMPT_PATH_BASE.test(base) || !hasPrefix) continue;
    const rest = target.slice(base.length);
    if (target.length <= 1024 && PROMPT_PATH_PART.test(rest)) return null;
  }
  return 'the Skill directory path has characters outside A-Z a-z 0-9 . _ / ~ @ + - below your working or home directory (or is too long), and the certificate does not cover the path; rename or move the directory';
}

/** Same frontmatter handling and block format as Pi's own /skill: expansion. Throws on unsafe metadata. */
export function skillBlock(name: string, filePath: string, baseDir: string, content: string, args: string, trustedBases: string[] = []): string {
  validateSkillName(name);
  const problem = promptPathProblem(filePath, trustedBases) ?? promptPathProblem(baseDir, trustedBases);
  if (problem) throw new Error(problem);
  const body = content.replace(/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/u, '').trim();
  const block = `<skill name="${name}" location="${filePath}">\nReferences are relative to ${baseDir}.\n\n${body}\n</skill>`;
  return args ? `${block}\n\n${args}` : block;
}

/** A Skill's own path: its folder, or for a standalone Markdown Skill its file (whose baseDir is a shared parent folder). */
function skillKey(skill: PiSkill): string {
  return path.resolve(path.basename(skill.filePath) === 'SKILL.md' ? skill.baseDir : skill.filePath);
}

function dirsOf(entry: Entry): string[] {
  return entry.lexDir === entry.realDir ? [entry.lexDir] : [entry.lexDir, entry.realDir];
}

/**
 * Excluded paths that a tool could expose. The in-tree certificate is safe only when it is the
 * certificate that verified this Skill; otherwise its bytes are unchecked and may hold anything.
 */
function riskyExclusions(entry: Entry): string[] {
  const verifiedInTree = entry.result.certificateSource === path.join(entry.realDir, CERTIFICATE_FILENAME);
  return entry.result.excluded.filter((item) => !(item === CERTIFICATE_FILENAME && verifiedInTree));
}

export function createMagoSkiExtension(options: MagoSkiPiOptions = {}) {
  return function magoSki(pi: ExtensionAPI): void {
    const now = options.now ?? (() => new Date());
    let policy: Policy | null = null;
    /** Set when a policy file exists but cannot be loaded; the extension then fails closed. */
    let policyError: string | null = null;
    let loaded = false;
    let entries: Entry[] = [];
    /** Lexical Skill directories from the last run, recorded before any verification can fail. */
    let knownDirs: string[] = [];
    /** Enforce-mode latch: verification itself crashed, so every Skill path is treated as unverified. */
    let failedClosed = false;
    const lastLogged = new Map<string, Verdictish>();
    /** Skill directories already reported for an unsafe path, so the notice and log line appear once. */
    const reportedPaths = new Set<string>();

    /** The current failure of the trust documents, reported once per host while it lasts (null when trust loads). */
    let trustFailure: { key: string; event: string; reason: string; rootRevoked: boolean; noticed: boolean } | null = null;

    const mode = (): Mode => (policy ? policy.mode : 'enforce');
    const active = () => policy !== null || policyError !== null;
    // A revoked root key blocks in shadow mode too: it is a signed statement that the trust anchor is not sound.
    const enforcing = () => mode() === 'enforce' || trustFailure?.rootRevoked === true;

    /**
     * The policy decides the mode, so it must come from the host, never from the project. An explicit
     * path (option or $MAGO_SKI_POLICY) has to be absolute and must not resolve into the project,
     * unless it lives under ~/.mago-ski. Returns the reason it is refused, or null.
     */
    async function policyPathProblem(configured: string, ctx: ExtensionContext): Promise<string | null> {
      if (!path.isAbsolute(configured)) return 'the policy path must be absolute (or start with "~/"); a relative path would resolve against the project';
      const target = await canonical(configured);
      const hostDir = await canonical(path.join(homedir(), HOME_POLICY_DIR));
      if (isInside(hostDir, target)) return null;
      const home = await canonical(homedir());
      const roots = new Set<string>();
      for (const start of [ctx.cwd, process.cwd()]) {
        if (typeof start !== 'string' || start === '') continue;
        const cwd = await canonical(start);
        roots.add(cwd);
        // A policy anywhere in the same repository counts as the project's, even from a subdirectory.
        // The search stops at the home directory, so a dotfiles repository there does not claim it all.
        for (let dir = cwd; dir !== home; dir = path.dirname(dir)) {
          if (existsSync(path.join(dir, '.git'))) { roots.add(dir); break; }
          if (path.dirname(dir) === dir) break;
        }
      }
      for (const root of roots) if (isInside(root, target)) return `the policy file is inside the project (${root}); project files may be controlled by the code under review`;
      return null;
    }

    async function ensurePolicy(ctx: ExtensionContext): Promise<void> {
      if (loaded) return;
      loaded = true;
      const explicit = options.policyPath ?? (process.env.MAGO_SKI_POLICY || undefined);
      const policyPath = explicit === undefined ? homePolicyPath() : expandHome(explicit);
      try {
        if (explicit !== undefined) {
          const problem = await policyPathProblem(policyPath, ctx);
          if (problem) throw Object.assign(new Error(problem), { code: 'EPOLICYPATH' });
        }
        policy = await loadPolicy(policyPath);
      } catch (error) {
        // No policy at the default place means mago-ski is not set up here. A policy that was named (the option, or
        // MAGO_SKI_POLICY) and is missing is a broken setup: a mistyped path must not switch checking off.
        if ((error as NodeJS.ErrnoException)?.code === 'ENOENT' && explicit === undefined) {
          if (ctx.hasUI) ctx.ui.notify(`mago-ski: no policy at ${policyPath}; Skills are not being checked`, 'warning');
          return;
        }
        policyError = `cannot load policy ${policyPath}: ${(error as Error).message}`;
        if (ctx.hasUI) ctx.ui.notify(`mago-ski: ${policyError}. Blocking all Skills until fixed.`, 'error');
      }
    }

    async function log(record: Omit<DecisionRecord, 'timestamp' | 'host' | 'mode' | 'action'>, verified: boolean): Promise<void> {
      if (!policy?.decisionLogPath) return;
      const action = verified ? 'allow' : enforcing() ? 'block' : 'would-block';
      await appendDecision(policy.decisionLogPath, { timestamp: formatTimestamp(now()), host: hostname(), mode: mode(), action, ...record })
        .catch(() => {});
    }

    async function trustContext(): Promise<TrustContextResult> {
      if (!policy) return { ok: false, verdict: 'UNVERIFIABLE', reason: policyError ?? 'no policy' };
      let result: TrustContextResult;
      try {
        result = await loadPolicyTrust(policy, now());
      } catch (error) {
        result = { ok: false, verdict: 'UNVERIFIABLE', reason: (error as Error).message };
      }
      await noteTrust(result);
      return result;
    }

    /** One decision record when a trust failure starts or changes; none per Skill while it lasts. */
    async function noteTrust(result: TrustContextResult): Promise<void> {
      if (result.ok) {
        trustFailure = null;
        return;
      }
      const event = trustFailureEvent(result);
      const key = `${event}|${result.reason}`;
      if (trustFailure?.key === key) return;
      trustFailure = { key, event, reason: result.reason, rootRevoked: result.rootRevoked === true, noticed: false };
      if (policy?.decisionLogPath)
        await appendDecision(policy.decisionLogPath, trustFailureRecord(result, policy.mode, now())).catch(() => {});
    }

    /** Never throws: any failure becomes an UNVERIFIABLE entry for that Skill. */
    async function verifyEntry(skill: PiSkill, context: TrustContextResult): Promise<Entry> {
      const lexDir = skillKey(skill);
      const entry: Entry = {
        name: skill.name, baseDir: skill.baseDir, lexDir, realDir: lexDir, filePath: skill.filePath,
        result: unverifiable(lexDir, skill.name, 'verification did not complete', now()),
      };
      try {
        entry.realDir = await canonical(lexDir);
        if (path.basename(skill.filePath) !== 'SKILL.md') {
          entry.result = unverifiable(entry.realDir, skill.name, 'standalone Markdown Skills cannot be certified; use a directory with SKILL.md', now());
        } else if (!context.ok) {
          entry.result = unverifiable(entry.realDir, skill.name, context.reason, now(), context.verdict);
        } else {
          entry.result = await verifyWithPolicy(policy!, entry.realDir, { now: now(), skillName: skill.name, context: context.context });
        }
      } catch (error) {
        entry.result = unverifiable(entry.realDir, skill.name, `verification failed: ${(error as Error).message}`, now());
      }
      return entry;
    }

    function recordFor(entry: Entry, event: string, verdict: Verdictish = entry.result.verdict, reason = entry.result.reason) {
      return {
        event, skill: entry.name, skill_dir: entry.realDir, digest: entry.result.digest,
        certificate_id: entry.result.certificateId, verdict, reason,
      };
    }

    async function refresh(skills: PiSkill[], ctx: ExtensionContext): Promise<Entry[]> {
      const context = await trustContext();
      const fresh: Entry[] = [];
      for (const skill of skills) fresh.push(await verifyEntry(skill, context));
      entries = fresh;
      if (trustFailure) {
        // Reported once for the host: one notice when it starts or changes, and the status bar while it lasts.
        for (const entry of fresh) lastLogged.set(entry.lexDir, entry.result.verdict);
        if (ctx.hasUI) {
          if (!trustFailure.noticed) {
            trustFailure.noticed = true;
            const message = trustFailure.rootRevoked
              ? `mago-ski: ROOT KEY REVOKED - all Skills blocked, in shadow mode too. ${trustFailure.reason}`
              : `mago-ski ${enforcing() ? 'blocked' : 'would block (shadow)'} all Skills: trust documents unavailable - ${trustFailure.reason}`;
            ctx.ui.notify(message, trustFailure.rootRevoked || enforcing() ? 'error' : 'warning');
          }
          ctx.ui.setStatus('mago-ski', trustFailure.rootRevoked
            ? 'mago-ski: ROOT KEY REVOKED - all Skills blocked'
            : `mago-ski ${mode()}: trust unavailable - 0/${fresh.length} Skills VERIFIED`);
        }
        return fresh;
      }
      for (const entry of fresh) {
        if (lastLogged.get(entry.lexDir) === entry.result.verdict) continue;
        lastLogged.set(entry.lexDir, entry.result.verdict);
        await log(recordFor(entry, 'advertise'), entry.result.verdict === 'VERIFIED');
        if (entry.result.verdict !== 'VERIFIED' && ctx.hasUI) {
          const verb = enforcing() ? 'blocked' : 'would block (shadow)';
          ctx.ui.notify(`mago-ski ${verb} Skill "${entry.name}": ${entry.result.verdict} - ${entry.result.reason}`, enforcing() ? 'error' : 'warning');
        }
      }
      if (ctx.hasUI) {
        const ok = fresh.filter((entry) => entry.result.verdict === 'VERIFIED').length;
        ctx.ui.setStatus('mago-ski', `mago-ski ${mode()}: ${ok}/${fresh.length} Skills VERIFIED`);
      }
      return fresh;
    }

    async function reverify(entry: Entry): Promise<Entry> {
      const updated = await verifyEntry({ name: entry.name, baseDir: entry.baseDir, filePath: entry.filePath }, await trustContext());
      entries = entries.map((item) => (item === entry ? updated : item));
      return updated;
    }

    function byName(name: string): Entry | undefined {
      return entries.find((entry) => entry.name === name);
    }

    /** Skills a path is inside, matching the lexical and the canonical path against both Skill forms. */
    function containing(paths: string[]): Entry[] {
      return entries.filter((entry) => dirsOf(entry).some((dir) => paths.some((target) => isInside(dir, target) || isInside(dir.normalize('NFD'), target.normalize('NFD')))));
    }

    /** Skills inside a directory a tool would search. */
    function contained(paths: string[]): Entry[] {
      return entries.filter((entry) => dirsOf(entry).some((dir) => paths.some((target) => target !== dir && isInside(target, dir))));
    }

    /**
     * Rewrites the text of a `find` or `ls` result that listed an unverified Skill. Both tools print one
     * path (relative to `root`) per line plus an optional trailing notice. Names may contain newlines, so
     * a line is kept only if it names something that exists under `root` and is not in an unverified
     * Skill. Returns null when nothing had to be removed.
     */
    async function filterListing(text: string, root: string, unverified: Entry[], hit: Set<Entry>): Promise<{ text: string; list: string; removed: number } | null> {
      const notice = /\n\n(\[(?:\d+ (?:results|entries) limit reached(?:\. Use limit=\d+ for more(?:, or refine pattern)?)?|[\d.]+KB limit reached)(?:\. [\d.]+KB limit reached)?\])$/u.exec(text);
      const body = notice ? text.slice(0, notice.index) : text;
      if (body === '(empty directory)' || body === 'No files found matching pattern') return null;
      const kept: string[] = [];
      let removed = 0;
      for (const line of body.split('\n')) {
        const abs = path.join(root, line);
        let inSkill = false;
        if (line !== '') {
          try {
            await lstat(abs);
            const real = await canonical(abs);
            for (const entry of unverified) if (dirsOf(entry).some((dir) => isInside(dir, abs) || isInside(dir, real))) { inSkill = true; hit.add(entry); }
          } catch {
            inSkill = true; // not a real path (part of a name with a newline) or unreadable: do not pass it on
          }
        }
        if (inSkill) removed++;
        else kept.push(line);
      }
      if (removed === 0) return null;
      const hidden = `[mago-ski: ${removed} entr${removed === 1 ? 'y' : 'ies'} hidden because they belong to a Skill that is not verified]`;
      const list = kept.join('\n');
      return { text: [list, notice?.[1], hidden].filter((part) => part).join('\n\n'), list, removed };
    }

    /** Logs the decision; returns a block in enforce mode, undefined in shadow mode. */
    async function judge(entry: Entry, event: string, verdict: Verdictish, reason: string): Promise<Block> {
      // While the trust documents fail, the single host record stands for every Skill.
      if (!trustFailure) await log(recordFor(entry, event, verdict, reason), false);
      return enforcing() ? { block: true, reason: `mago-ski: Skill "${entry.name}" ${verdict}: ${reason}` } : undefined;
    }

    /** The spellings of Skill directories a command could use: absolute, `~/...`, and relative to the working directory. */
    function shellForms(dirs: Iterable<string>, cwd: string): Set<string> {
      const forms = new Set(dirs);
      for (const dir of [...forms]) {
        if (dir.startsWith(homedir())) forms.add(`~${dir.slice(homedir().length)}`);
        const relative = path.relative(cwd, dir);
        if (relative !== '' && !path.isAbsolute(relative)) forms.add(relative);
      }
      return forms;
    }

    async function checkShell(toolName: string, command: string, cwd: string): Promise<Block> {
      // Best-effort: shell commands can reach files in ways a string match cannot see.
      for (const entry of [...entries]) {
        const forms = shellForms([...dirsOf(entry), path.basename(entry.filePath) === 'SKILL.md' ? entry.baseDir : entry.filePath], cwd);
        if (![...forms].some((form) => command.includes(form))) continue;
        const current = entry.result.verdict === 'VERIFIED' ? await reverify(entry) : entry;
        if (current.result.verdict !== 'VERIFIED') {
          const blocked = await judge(current, `tool:${toolName}`, current.result.verdict, current.result.reason);
          if (blocked) return blocked;
        }
      }
      return undefined;
    }

    async function checkGrep(affected: Entry[]): Promise<Block> {
      for (const entry of affected) {
        if (entry.result.verdict !== 'VERIFIED') {
          const blocked = await judge(entry, 'tool:grep', entry.result.verdict, entry.result.reason);
          if (blocked) return blocked;
          continue;
        }
        const risky = riskyExclusions(entry);
        if (risky.length > 0) {
          const blocked = await judge(entry, 'tool:grep', 'UNAPPROVED_CHANGE',
            `the Skill has files excluded from its certificate (${risky.slice(0, 3).join(', ')}); grep could return them. Use read on specific files`);
          if (blocked) return blocked;
          continue;
        }
        const current = await reverify(entry);
        if (current.result.verdict !== 'VERIFIED') {
          const blocked = await judge(current, 'tool:grep', current.result.verdict, current.result.reason);
          if (blocked) return blocked;
          continue;
        }
        // Files can appear in excluded locations after the run started; check the fresh result too.
        const late = riskyExclusions(current);
        if (late.length > 0) {
          const blocked = await judge(current, 'tool:grep', 'UNAPPROVED_CHANGE',
            `the Skill has files excluded from its certificate (${late.slice(0, 3).join(', ')}); grep could return them. Use read on specific files`);
          if (blocked) return blocked;
        }
      }
      return undefined;
    }

    /**
     * Every path a file tool call could touch: Pi's own resolution of the argument (and, for read,
     * the filename variants Pi tries), a plain resolution as a fallback, and each one's canonical form.
     */
    async function toolTargets(toolName: string, rawPath: string, cwd: string): Promise<{ targets: string[]; piPath: string }> {
      const piPath = piResolveToCwd(rawPath, cwd);
      const lexicals = new Set([...(toolName === 'read' ? piReadVariants(piPath) : [piPath]), path.resolve(cwd, expandHome(rawPath))]);
      const targets = new Set<string>();
      for (const lexical of lexicals) {
        targets.add(lexical);
        // An unresolvable path (for example, permission denied) is still matched lexically.
        targets.add(await canonical(lexical).catch(() => lexical));
      }
      return { targets: [...targets], piPath };
    }

    async function checkFileTool(toolName: string, rawPath: string, cwd: string): Promise<Block> {
      const { targets, piPath } = await toolTargets(toolName, rawPath, cwd);
      const inside = containing(targets);

      if (toolName === 'grep') return await checkGrep([...inside, ...contained(targets).filter((entry) => !inside.includes(entry))]);

      const unverified = inside.find((entry) => entry.result.verdict !== 'VERIFIED');
      if (unverified) return await judge(unverified, `tool:${toolName}`, unverified.result.verdict, unverified.result.reason);
      let entry = inside[0];
      if (!entry) return undefined;
      if (toolName === 'edit' || toolName === 'write') {
        return await judge(entry, `tool:${toolName}`, 'UNAPPROVED_CHANGE', 'changing an approved Skill would invalidate its certificate');
      }
      if (toolName !== 'read') return undefined; // find and ls show names, not contents
      // Like the shell, grep and /skill: paths: the whole Skill and its trust are checked again, so a revocation, an expiry
      // or a change to another file of the Skill since the run started also stops a read.
      entry = await reverify(entry);
      if (entry.result.verdict !== 'VERIFIED') return await judge(entry, 'tool:read', entry.result.verdict, entry.result.reason);
      const opened = piReadTarget(piPath);
      const resolved = await canonical(opened).catch(() => opened);
      if (!isInside(entry.realDir, resolved)) {
        return await judge(entry, 'tool:read', 'UNAPPROVED_CHANGE', `${rawPath} leaves the Skill directory through a link`);
      }
      const relative = path.relative(entry.realDir, resolved).split(path.sep).join('/');
      const approved = entry.result.files?.find((file) => file.path === relative);
      if (!approved) return await judge(entry, 'tool:read', 'UNAPPROVED_CHANGE', `${relative} is not covered by the Skill's certificate`);
      try {
        const actual = await hashFile(resolved, relative);
        if (actual.sha256 !== approved.sha256) throw new Error(`${relative} changed after verification`);
      } catch (error) {
        entry.result = { ...entry.result, verdict: 'UNAPPROVED_CHANGE', reason: (error as Error).message, files: null };
        return await judge(entry, 'tool:read', 'UNAPPROVED_CHANGE', (error as Error).message);
      }
      return undefined;
    }

    /** Used only after verification itself crashed in enforce mode. Matches Skill dirs in every known form. */
    async function latchBlock(toolName: string, input: Record<string, unknown>, cwd: string): Promise<Block> {
      const reason = 'mago-ski: Skill verification failed earlier in this run; Skill files are blocked until it succeeds';
      if (SHELL_TOOLS.has(toolName)) {
        const command = String(input.command ?? '');
        const forms = shellForms(knownDirs, cwd);
        return [...forms].some((form) => command.includes(form)) ? { block: true, reason } : undefined;
      }
      const rawPath = typeof input.path === 'string' && input.path !== '' ? input.path : '.';
      const { targets } = await toolTargets(toolName, rawPath, cwd);
      const touches = knownDirs.some((dir) => targets.some((target) => isInside(dir, target) || isInside(target, dir)));
      return touches ? { block: true, reason } : undefined;
    }

    pi.on('session_start', async (_event, ctx) => {
      await ensurePolicy(ctx);
    });

    pi.on('before_agent_start', async (event, ctx) => {
      await ensurePolicy(ctx);
      if (!active()) return;
      knownDirs = event.systemPromptOptions.skills.map(skillKey);
      try {
        for (const dir of [...knownDirs]) {
          const real = await canonical(dir).catch(() => dir);
          if (!knownDirs.includes(real)) knownDirs.push(real);
        }
        const checked = await refresh(event.systemPromptOptions.skills, ctx);
        failedClosed = false;
        // Pi lists each Skill's path to the model; a verified Skill whose path is not plainly spelled stays out of the list.
        const unsafe = new Set<string>();
        for (const entry of checked) {
          const problem = promptPathProblem(entry.filePath, [ctx.cwd, homedir()]) ?? promptPathProblem(entry.baseDir, [ctx.cwd, homedir()]);
          if (!problem || entry.result.verdict !== 'VERIFIED') continue;
          unsafe.add(entry.lexDir);
          if (!reportedPaths.has(entry.lexDir)) {
            reportedPaths.add(entry.lexDir);
            await judge(entry, 'advertise', 'UNAPPROVED_CHANGE', problem);
            if (ctx.hasUI) ctx.ui.notify(`mago-ski ${enforcing() ? 'did not advertise' : 'would not advertise (shadow)'} Skill "${entry.name}": ${problem}`, enforcing() ? 'error' : 'warning');
          }
        }
        if (enforcing()) {
          const allowed = new Set(checked.filter((entry) => entry.result.verdict === 'VERIFIED' && !unsafe.has(entry.lexDir)).map((entry) => entry.lexDir));
          event.systemPromptOptions.skills = event.systemPromptOptions.skills.filter((skill) => allowed.has(skillKey(skill)));
        }
      } catch (error) {
        // Fail closed: an unexpected error must not leave unchecked Skills advertised or readable.
        if (enforcing()) {
          failedClosed = true;
          event.systemPromptOptions.skills = [];
        }
        if (ctx.hasUI) ctx.ui.notify(`mago-ski: verification failed (${(error as Error).message}); no Skills advertised`, 'error');
      }
    });

    pi.on('input', async (event, ctx) => {
      await ensurePolicy(ctx);
      if (!active() || !event.text.startsWith('/skill:')) return { action: 'continue' };
      const space = event.text.indexOf(' ');
      const name = space === -1 ? event.text.slice(7) : event.text.slice(7, space);
      const args = space === -1 ? '' : event.text.slice(space + 1).trim();
      const known = byName(name);
      if (!known) {
        // Not seen yet (first prompt of a session). Never let Pi expand it unchecked: turn it into a
        // plain request; the model can only use the Skill if it is advertised, and reads are checked.
        // Load trust first: a revoked root blocks in shadow mode too, even before the first agent run.
        if (!enforcing()) await trustContext();
        if (!enforcing()) return { action: 'continue' };
        return { action: 'transform', text: `Use the "${name}" skill.${args ? ` ${args}` : ''}` };
      }
      const entry = await reverify(known);
      if (entry.result.verdict === 'VERIFIED') {
        try {
          const bytes = await readRegularFile(entry.filePath, 'SKILL.md', 8 * 1024 * 1024);
          const approved = entry.result.files?.find((file) => file.path === 'SKILL.md');
          if (!approved || approved.sha256 !== sha256Hex(bytes)) throw new Error('SKILL.md changed after verification');
          return { action: 'transform', text: skillBlock(entry.name, entry.filePath, entry.baseDir, bytes.toString('utf8'), args, [ctx.cwd, homedir()]) };
        } catch (error) {
          const blocked = await judge(entry, 'skill-command', 'UNAPPROVED_CHANGE', (error as Error).message);
          if (!blocked) return { action: 'continue' };
          if (ctx.hasUI) ctx.ui.notify(blocked.reason, 'error');
          return { action: 'handled' };
        }
      }
      const blocked = await judge(entry, 'skill-command', entry.result.verdict, entry.result.reason);
      if (!blocked) return { action: 'continue' };
      if (ctx.hasUI) ctx.ui.notify(blocked.reason, 'error');
      return { action: 'handled' };
    });

    // find and ls print names, so names inside an unverified Skill are removed from what the model sees.
    pi.on('tool_result', async (event, ctx) => {
      if (!active() || event.isError || entries.length === 0) return undefined;
      if (event.toolName !== 'find' && event.toolName !== 'ls') return undefined;
      const input = event.input as Record<string, unknown>;
      const rawPath = typeof input.path === 'string' && input.path !== '' ? input.path : '.';
      const { targets, piPath } = await toolTargets(event.toolName, rawPath, ctx.cwd);
      // Every unverified Skill, not only those below the searched directory: a link inside it can lead to one elsewhere.
      const unverified = entries.filter((entry) => entry.result.verdict !== 'VERIFIED');
      if (unverified.length === 0) return undefined;
      const hit = new Set<Entry>();
      const below = new Set(contained(targets));

      const content = [...event.content];
      let list: string | undefined;
      let removed = 0;
      for (const [index, item] of content.entries()) {
        if (item.type !== 'text') continue;
        const filtered = await filterListing(item.text, piPath, unverified, hit);
        if (!filtered) continue;
        content[index] = { ...item, text: filtered.text };
        list = filtered.list;
        removed += filtered.removed;
      }
      if (removed === 0) return undefined;
      // Lines hidden for another reason (not a real path) are attributed to the unverified Skills below the searched directory.
      for (const entry of unverified) if (hit.has(entry) || (hit.size === 0 && below.has(entry))) await judge(entry, `tool:${event.toolName}`, entry.result.verdict, entry.result.reason);
      if (!enforcing()) return undefined;
      // The truncation record in `details` carries the unfiltered text too.
      const details = event.details as { truncation?: Record<string, unknown> } | undefined;
      return {
        content,
        ...(details?.truncation ? { details: { ...details, truncation: { ...details.truncation, content: list ?? '' } } } : {}),
      };
    });

    pi.on('tool_call', async (event, ctx) => {
      if (!active()) return undefined;
      const input = event.input as Record<string, unknown>;
      const toolName = event.toolName;
      if (!SHELL_TOOLS.has(toolName) && !FILE_TOOLS.has(toolName)) return undefined;
      if (failedClosed && enforcing()) return await latchBlock(toolName, input, ctx.cwd);
      if (entries.length === 0) return undefined;
      if (SHELL_TOOLS.has(toolName)) return await checkShell(toolName, typeof input.command === 'string' ? input.command : '', ctx.cwd);
      const rawPath = typeof input.path === 'string' && input.path !== '' ? input.path : '.';
      return await checkFileTool(toolName, rawPath, ctx.cwd);
    });
  };
}

export default createMagoSkiExtension();
