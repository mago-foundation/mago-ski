#!/usr/bin/env node
import { createHash } from 'node:crypto';
// GitHub Action runner. Trust comes from the protected base revision (policy, trust root,
// revocation list); Skills and certificates come from the pull request. A pull request can
// therefore add certificates but cannot change who is trusted to issue them.
import { appendFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import { isInside, realpathAllowingMissing } from '../../src/fs-safe.ts';
import { isMainModule } from '../../src/main-module.ts';
import {
  DiscoveryBudgetError, findSkillDirs, loadPolicy, loadPolicyTrust, tooDeepResult, trustFailureEvent, verifyWithPolicy, type Policy, type TrustFailureEvent,
} from '../../src/policy.ts';
import { unverifiable, type VerificationResult } from '../../src/verify.ts';
import { brandFooter } from './brand.ts';

export interface GitHubCheckOptions {
  /** Checkout that supplies trust: the PR base revision, or the workspace for push events. */
  policyRoot: string;
  /** Checkout under review. */
  workspace: string;
  /** Policy path relative to both checkouts. */
  policy: string;
  now?: Date;
}

/** The summary lists at most this many Skills (failures first); the rest are counted, not listed. */
export const MAX_SUMMARY_ROWS = 200;
/** Workflow annotations are capped too; GitHub shows only a handful per step anyway. */
export const MAX_ANNOTATIONS = 50;

export interface GitHubCheckResult {
  mode: Policy['mode'];
  /** Set when discovery exceeded its work budget; `results` then holds a single UNVERIFIABLE entry and no Skill was checked. */
  budgetExceeded?: string;
  /** Set when the trust documents failed (`root-revoked` or `trust-unavailable`); `results` then holds a single entry. */
  trustFailure?: TrustFailureEvent;
  results: VerificationResult[];
  exitCode: number;
  summary: string;
}

/** Names and paths come from the pull request; keep them inert inside a Markdown table cell. */
/** A short, stable fingerprint of text, so two cut names that differ after the cut print differently. */
function shortHash(value: string): string {
  return createHash('sha256').update(value).digest('hex').slice(0, 16);
}

export function markdownCell(value: string): string {
  return value
    // Controls, every space but U+0020, format and invisible characters, and the characters used as markers here
    // (⟨ ＄) are shown as code points, so two different names never print the same.
    // Plain spaces at the start or end, or doubled, would collapse in Markdown: shown too, as are blank glyphs (U+2800).
    // Also every non-ASCII symbol or punctuation mark (∕ ‐ ․ look like / - .), private-use and unassigned code points.
    .replace(/[\p{Cc}\p{Cf}\p{Cn}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u27e8\uff04\u2800\u3164\uffa0]|(?! )\p{Zs}|(?![\u0000-\u007f])[\p{P}\p{S}]/gu, (c) => `\u27e8U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}\u27e9`)
    // After that (so the marker's ⟨ is not shown as a code point itself): leading, trailing and doubled spaces.
    .replace(/^ +| +$| {2,}/gu, (spaces) => '\u27e8U+0020\u27e9'.repeat(spaces.length))
    // @ and : are escaped too, and www. written www\., so names such as www.evil.example or pay@evil.example never become links.
    // & too, so an entity such as &lrm; or &colon; cannot bring back what was removed or escaped.
    // $ starts math on GitHub; a backslash does not stop @ from linking there, so a word joiner follows it.
    // GitHub renders $…$ as math even when escaped: $ is shown as the full-width ＄.
    .replace(/\$/gu, '\uff04')
    // :name: is drawn as an emoji on GitHub: a word joiner after the opening colon keeps it text.
    .replace(/:(?=[A-Za-z0-9_+-]+:)/gu, ':\u2060')
    .replace(/[\\`*_[\]<>|#!~(){}:&]/gu, (char) => `\\${char}`)
    // A cell that starts like a list item (- x, + x, 1. x) would nest a list: its first character is escaped.
    .replace(/^([-+]|[0-9]{1,9}(?=[.)]))/u, (m) => (m.length === 1 ? `\\${m}` : `${m}\\`))
    .replace(/@/gu, '@\u2060')
    .replace(/www\./giu, (www) => `${www.slice(0, 3)}\\.`)
    .replace(/^([\s\S]{500})[\s\S]+$/u, (_, kept: string) => `${/[\ud800-\udbff]$/u.test(kept) ? kept.slice(0, -1) : kept} \\[cut, ${shortHash(value)}\\]`)
    // Names that look the same but are spelled differently are marked: NFD forms, and Latin mixed with Cyrillic or Greek (dеploy).
    .concat(value.normalize('NFC') === value ? '' : ' \u27e8not NFC\u27e9')
    // Letters that look like Latin ones (Cyrillic, Greek, Armenian, Cherokee, letter-like and number forms, full-width,
    // mathematical letters) are marked, also when a whole name uses them (сору next to copy).
    // Any non-ASCII letter or number is marked: look-alikes exist in every script (ㅇ, 〇, 一, small capitals, IPA).
    // With a short hash of the name: two names whose letters look alike (café, cafе́) still print differently.
    .concat(/(?![\u0000-\u007f])[\p{L}\p{N}\p{M}]/u.test(value) ? ` \u27e8non-ASCII letters, ${shortHash(value)}\u27e9` : '');
}

export function within(root: string, target: string, label: string): string {
  if (!isInside(root, target)) throw new Error(`${label} must stay inside ${root}`);
  return target;
}

/** Containment on resolved paths, so a symlink cannot point a policy path outside its checkout. */
export async function withinReal(root: string, target: string, label: string): Promise<string> {
  within(root, target, label);
  // The existing part of the path is resolved even when the last parts are missing: a link on the way still counts.
  const resolved = await realpathAllowingMissing(target);
  if (!isInside(await realpath(root), resolved)) throw new Error(`${label} must stay inside ${root} (it resolves to ${resolved})`);
  return target;
}

/**
 * Re-anchors a path from the policy checkout into the workspace checkout. A local run may place the base checkout inside the
 * workspace (`.mago-ski-base`), so "inside the workspace" is not enough: a path of the pull request that resolves into the
 * base checkout would have the check read the base revision's Skills or certificates instead of the pull request's.
 */
async function toWorkspace(policyRoot: string, workspace: string, target: string, label: string): Promise<string> {
  const relative = path.relative(policyRoot, within(policyRoot, target, label));
  const moved = await withinReal(workspace, path.join(workspace, relative), label);
  if (policyRoot !== workspace && isInside(await realpathAllowingMissing(policyRoot), await realpathAllowingMissing(moved)))
    throw new Error(`${label} must not resolve into the base checkout (${policyRoot})`);
  return moved;
}

export async function runGitHubCheck(options: GitHubCheckOptions): Promise<GitHubCheckResult> {
  const now = options.now ?? new Date();
  const policyRoot = path.resolve(options.policyRoot);
  const workspace = path.resolve(options.workspace);
  const policyPath = await withinReal(policyRoot, path.resolve(policyRoot, options.policy), 'policy');
  const base = await loadPolicy(policyPath);
  await withinReal(policyRoot, base.trustRootPath, 'trust_root');
  await withinReal(policyRoot, base.revocationsPath, 'revocations');
  if (base.recovery) await withinReal(policyRoot, base.recovery.rootEventsPath, 'root_events');
  if (base.recovery?.freshness) await withinReal(policyRoot, base.recovery.freshness.timestampPath, 'freshness timestamp');
  const certificateDirs: string[] = [];
  for (const dir of base.certificateDirs) certificateDirs.push(await toWorkspace(policyRoot, workspace, dir, 'certificate_dirs'));
  const skillDirs: string[] = [];
  for (const dir of base.skillDirs) skillDirs.push(await toWorkspace(policyRoot, workspace, dir, 'skill_dirs'));
  const policy: Policy = {
    ...base,
    certificateDirs,
    skillDirs,
    // CI has no persistent host state; rollback protection comes from the protected base revision.
    statePath: null,
    decisionLogPath: null,
  };
  if (policy.skillDirs.length === 0) throw new Error('Policy has no skill_dirs; list the directories that hold Skills');
  // Trust first: a pull request controls the Skill tree, so it must not be able to skip the trust check
  // (and a revoked root, which fails the check in every mode) by making discovery fail.
  const trust = await loadPolicyTrust(policy, now);
  if (!trust.ok) {
    // One summary line and no per-Skill rows. A revoked root fails the check in shadow mode too.
    const event = trustFailureEvent(trust);
    const fails = trust.rootRevoked || policy.mode === 'enforce';
    return {
      mode: policy.mode, trustFailure: event, results: [unverifiable(workspace, event, trust.reason, now, trust.verdict)],
      exitCode: fails ? 1 : 0,
      summary: [
        `### Mago SKI Approval Check: ${trust.rootRevoked ? 'root key revoked, every Skill blocked' : 'trust documents unavailable'} (${policy.mode} mode)`,
        '',
        `${markdownCell(trust.reason)}. No Skills were checked.`,
        '',
        trust.rootRevoked ? '_A revoked root key blocks in shadow mode too, until a rotate root event._'
          : policy.mode === 'shadow' ? '_Shadow mode: failures are reported but do not fail the check._' : '',
      ].join('\n'),
    };
  }
  let discovery;
  try {
    // A base checkout inside the workspace (a local run; the Action uses RUNNER_TEMP) holds no pull request Skills.
    discovery = await findSkillDirs(policy.skillDirs, undefined, policyRoot === workspace ? {} : { exclude: [policyRoot] });
  } catch (error) {
    if (!(error instanceof DiscoveryBudgetError)) throw error;
    // Bounded fail-closed report: nothing is verified and no per-Skill rows are produced.
    const result = unverifiable(workspace, 'skill discovery', error.message, now);
    return {
      mode: policy.mode, budgetExceeded: error.message, results: [result],
      exitCode: policy.mode === 'enforce' ? 1 : 0,
      summary: [
        `### Mago SKI Approval Check: Skill discovery budget exceeded (${policy.mode} mode)`,
        '',
        `${markdownCell(error.message)}. No Skills were checked.`,
        '',
        policy.mode === 'shadow' ? '_Shadow mode: failures are reported but do not fail the check._' : '',
      ].join('\n'),
    };
  }
  const { skillDirs: found, tooDeep } = discovery;
  const results: VerificationResult[] = [];
  for (const skillDir of found) results.push(await verifyWithPolicy(policy, skillDir, { now, context: trust.context }));
  for (const directory of tooDeep) results.push(tooDeepResult(directory, now));
  const failures = results.filter((result) => result.verdict !== 'VERIFIED');
  const ordered = [...failures, ...results.filter((result) => result.verdict === 'VERIFIED')];
  const rows = ordered.slice(0, MAX_SUMMARY_ROWS).map((result) => {
    const relative = path.relative(workspace, result.skillDir) || '.';
    return `| ${result.verdict === 'VERIFIED' ? 'pass' : 'fail'} | ${markdownCell(result.skillName)} | ${markdownCell(relative)} | ${result.verdict} | ${markdownCell(result.reason)} |`;
  });
  const summary = [
    `### Mago SKI Approval Check: ${results.length - failures.length}/${results.length} Skills verified (${policy.mode} mode)`,
    '',
    '| | Skill | Path | Verdict | Detail |',
    '|---|---|---|---|---|',
    ...rows,
    ...(ordered.length > MAX_SUMMARY_ROWS ? ['', `_${ordered.length - MAX_SUMMARY_ROWS} more Skills not listed (the table shows failures first, at most ${MAX_SUMMARY_ROWS} rows)._`] : []),
    '',
    failures.length > 0 && policy.mode === 'shadow' ? '_Shadow mode: failures are reported but do not fail the check._' : '',
  ].join('\n');
  return { mode: policy.mode, results, exitCode: failures.length > 0 && policy.mode === 'enforce' ? 1 : 0, summary };
}

/** Escapes the message part of a workflow command (after the `::`). */
export function escapeAnnotation(value: string): string {
  // Invisible, blank, private-use and unassigned characters (and ⟨ itself) are shown as ⟨U+XXXX⟩, as in the summary.
  return value.replace(/%/gu, '%25').replace(/\r/gu, '%0D').replace(/\n/gu, '%0A')
    .replace(/[\p{Cc}\p{Cf}\p{Cn}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u27e8\u2800\u3164\uffa0]|(?! )\p{Zs}|(?![\u0000-\u007f])[\p{P}\p{S}]/gu, (c) => `\u27e8U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}\u27e9`);
}

/**
 * Escapes a property value of a workflow command (`file=...`). Properties are separated by `,` and end at `::`, so a path
 * from the pull request must not be able to add a property or end the list: `:` and `,` are escaped as well.
 */
export function escapeAnnotationProperty(value: string): string {
  return escapeAnnotation(value).replace(/:/gu, '%3A').replace(/,/gu, '%2C');
}

/**
 * An annotation message from parts (each escaped on its own) joined by — and followed by marks added after escaping:
 * no name can print a separator or a mark, which in a name are shown as code points.
 */
export function annotationText(parts: readonly string[], marks: readonly string[] = []): string {
  const each = parts.map((part) => { const e = escapeAnnotation(part); return e.length > 600 ? `${e.slice(0, 600).replace(/%[0-9A-F]?$|\u27e8[^\u27e9]*$/u, '')} \u27e8cut, ${shortHash(e)}\u27e9` : e; });
  return `${each.join(' \u2014 ')}${marks.map((mark) => ` \u27e8${mark}\u27e9`).join('')}`;
}

/** One annotation line for a failing Skill. */
export function annotationLine(level: 'error' | 'warning', file: string | null, verdict: string, message: string, product = 'Mago SKI Approval Check', preEscaped = false): string {
  // A path that would print differently from itself (invisible or blank characters) names no file: GitHub would
  // attach the annotation to whatever file has the printed name.
  // Also a path with a space at the edge of a name: runners may trim it and attach the annotation elsewhere.
  const location = file === null || escapeAnnotation(file) !== file.replace(/%/gu, '%25') || /(?:^|\/) | (?:\/|$)/u.test(file) ? '' : `file=${escapeAnnotationProperty(file)},`;
  // The runner keeps about 4 KiB of a message: the start is what counts, so long messages are cut with a marker (never
  // inside a surrogate pair).
  const kept = message.slice(0, 1000).replace(/[\ud800-\udbff]$/u, '');
  const text = message.length > 1000 ? `${kept} …` : message;
  // Escaping can grow the text; the runner keeps about 4 KiB, so the escaped message is cut too (never inside a mark).
  let escaped = preEscaped ? message : escapeAnnotation(text);
  if (escaped.length > 3500) escaped = `${escaped.slice(0, 3500).replace(/%[0-9A-F]?$|\u27e8[^\u27e9]*$/u, '')} \u27e8cut, ${shortHash(escaped)}\u27e9`;
  return `::${level} ${location}title=${product}${verdict ? ` ${escapeAnnotationProperty(verdict)}` : ''}::${escaped}\n`;
}

async function main(): Promise<void> {
  const [policyRoot, workspace, policy] = process.argv.slice(2);
  if (!policyRoot || !workspace || !policy) throw new Error('usage: run.ts POLICY_ROOT WORKSPACE POLICY');
  const result = await runGitHubCheck({ policyRoot, workspace, policy });
  let annotations = 0;
  for (const entry of result.results) {
    if (entry.verdict === 'VERIFIED') continue;
    if (annotations >= MAX_ANNOTATIONS) {
      process.stdout.write(`::notice title=Mago SKI Approval Check::${MAX_ANNOTATIONS} annotations shown; see the job summary for the rest\n`);
      break;
    }
    annotations += 1;
    const level = result.mode === 'enforce' || result.trustFailure === 'root-revoked' ? 'error' : 'warning';
    const file = result.budgetExceeded || result.trustFailure ? null : path.relative(path.resolve(workspace), path.join(entry.skillDir, 'SKILL.md'));
    process.stdout.write(annotationLine(level, file, entry.verdict, `${entry.skillName}: ${entry.reason}`));
  }
  process.stdout.write(`${result.summary}\n`);
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `${result.summary}\n${brandFooter()}`);
  process.exitCode = result.exitCode;
}

if (isMainModule(import.meta.url)) {
  main().catch((error: unknown) => {
    process.stdout.write(`::error title=Mago SKI Approval Check::${escapeAnnotation((error as Error).message)}\n`);
    process.exitCode = 2;
  });
}
