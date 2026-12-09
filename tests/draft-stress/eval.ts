// Stress-test harness for the drafted USF declaration (suggestedManifest). A case is a Skill written as JSON plus what a
// safe draft must look like; evaluateCase materialises the Skill, drafts the USF declaration, and checks it.
//
//   node tests/draft-stress/eval.ts CASE.json [CASE.json ...]    prints one JSON result per case
//
// Invariants checked for every case, on top of its own `expect`:
//   I1 the draft is YAML that the USF reader reads (both YAML 1.1 and 1.2) once pasted into SKILL.md's frontmatter;
//   I2 the Skill with the draft pasted passes Skill Check (a draft that fails its own check is useless);
//   I3 the draft never asserts `deny: "*"` while it lists no site the Skill reaches (see expect.deny_all);
//   I4 when pasting cannot pass, the draft says why (`blockers`), and it never claims a blocker when pasting works;
//   I5 every wildcard entry in network.allow is explained by a comment;
//   I6 the draft never asserts shell: false.
// Programs the draft asks to add to an existing `requires:` are read from its comment line, as a publisher would.
import { mkdtemp, mkdir, readFile, rm, writeFile, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { parseDocument } from 'yaml';
import { checkSkill } from '../../src/usf-check.ts';
import { pasteDraft } from '../../src/usf-draft.ts';
import { readUsf } from '../../src/usf.ts';

export interface DraftCase {
  id: string;
  /** Failure-mode id from tests/fixtures/draft-stress/failure-modes.json. */
  mode: string;
  description: string;
  /** Path (relative, `/`-separated) to UTF-8 file content, or a text repeated (for files over the 2 MiB search limit). SKILL.md is required. */
  files: Record<string, string | { before?: string; repeat: string; times: number; then?: string }>;
  /** Paths to mark executable. */
  exec?: string[];
  expect: {
    /** true: the frontmatter holds a declaration (perhaps hidden from a lenient look), so the check reads it as declared and fails until it can read it. */
    declared?: boolean;
    /** Hosts that must be in network.allow. */
    allow_includes?: string[];
    /** false: the draft must not assert deny "*". true: it must. Omitted: either. */
    deny_all?: boolean;
    /** Programs that must be in requires.binaries. */
    binaries_includes?: string[];
    /** Words that must not be in requires.binaries (shell builtins, keywords, variables). */
    binaries_excludes?: string[];
    /** true: shell: true must be drafted. false: it must not be (shell: false itself is never drafted, I6). */
    shell?: boolean;
    /** true: the draft must say pasting cannot pass yet (blockers). Otherwise a blocker is a failure: it would excuse I1 and I2. */
    blocked?: boolean;
  };
  /** Checks beyond `expect` (written by the stress rounds): hosts that must not be listed, groups of which allow must hold one, a problem the check must report. */
  extra?: { allow_excludes?: string[]; allow_groups?: string[][]; expect_problem?: string; [key: string]: unknown };
  why: string;
  /** Set when a case's expectation was changed by a design decision; failure-modes.json says which. */
  note?: string;
  /** SKILL.md's exact bytes (base64), for encodings a JSON string cannot hold (UTF-16, invalid UTF-8). */
  raw_bytes_base64?: string;
}

export interface CaseResult { id: string; ok: boolean; failures: string[]; draft: string | null; blockers?: string[] }

async function materialise(files: DraftCase['files'], exec: string[] = []): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'draft-stress-'));
  const skill = path.join(dir, 'skill');
  for (const [rel, content] of Object.entries(files)) {
    if (rel.includes('..') || path.isAbsolute(rel)) throw new Error(`bad path in case: ${rel}`);
    const file = path.join(skill, ...rel.split('/'));
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, typeof content === 'string' ? content : (content.before ?? '') + content.repeat.repeat(content.times) + (content.then ?? ''));
  }
  for (const rel of exec) await chmod(path.join(skill, ...rel.split('/')), 0o755);
  return skill;
}

export async function evaluateCase(c: DraftCase): Promise<CaseResult> {
  const failures: string[] = [];
  const skill = await materialise(c.files, c.exec);
  if (c.raw_bytes_base64) await writeFile(path.join(skill, 'SKILL.md'), Buffer.from(c.raw_bytes_base64, 'base64'));
  try {
    const before = await checkSkill(skill, path.dirname(skill));
    // extra.expect_problem: a problem Skill Check must report for the Skill as written.
    const wanted = typeof c.extra?.expect_problem === 'string' ? new RegExp(c.extra.expect_problem, 'iu') : null;
    if (wanted && !before.problems.some((problem) => wanted.test(problem))) failures.push(`no problem matches /${c.extra!.expect_problem}/ (problems: ${before.problems.join('; ') || 'none'})`);
    if (c.expect.declared === true) {
      if (!before.declared) failures.push('a permissions key another YAML reader sees is not counted as a declaration');
      else if (before.ok && !before.manifest) failures.push('a declaration the reader cannot read passes the check');
      return { id: c.id, ok: failures.length === 0, failures, draft: null };
    }
    if (before.declared && wanted) return { id: c.id, ok: failures.length === 0, failures, draft: null };
    if (before.declared) return { id: c.id, ok: false, failures: ['the case already declares permissions; drafts are only shown for undeclared Skills'], draft: null };
    if (!before.draft) return { id: c.id, ok: false, failures: ['no draft for an undeclared Skill'], draft: null };
    const draft = before.draft.text;
    const blockers = before.draft.blockers;
    let parsed: Record<string, unknown> = {};
    const doc = parseDocument(draft);
    if (doc.errors.length > 0) failures.push(`I1: the draft alone is not YAML: ${doc.errors[0]!.message}`);
    else parsed = (doc.toJS() ?? {}) as Record<string, unknown>;

    const skillMd = path.join(skill, 'SKILL.md');
    const pasted = pasteDraft(await readFile(skillMd, 'utf8'), draft);
    const reading = readUsf(pasted);
    if (!reading.manifest) failures.push(`I1: pasted into SKILL.md, the draft is not read as a declaration: ${reading.error ?? 'no permissions block found'}`);
    await writeFile(skillMd, pasted);
    const after = await checkSkill(skill, path.dirname(skill));
    if (!after.ok) failures.push(`I2: with the draft pasted, Skill Check fails: ${after.problems.join('; ')}`);
    // I4: a stated blocker excuses I1 and I2; a blocker with a working paste is a false alarm.
    const pasteFailed = failures.length > 0;
    if (blockers.length > 0) {
      // Pasting here saves SKILL.md as UTF-8 text, which removes a blocker about SKILL.md's own bytes: not a false alarm.
      const reencoded = c.raw_bytes_base64 !== undefined && blockers.every((blocker) => blocker.includes('SKILL.md'));
      if (!pasteFailed && !reencoded) failures.push(`I4: says pasting cannot pass, but it does: ${blockers.join('; ')}`);
      failures.length = pasteFailed ? 0 : failures.length;
    }

    const permissions = (parsed['permissions'] ?? {}) as { network?: { allow?: unknown; deny?: unknown }; shell?: unknown };
    const allow = Array.isArray(permissions.network?.allow) ? permissions.network!.allow.map(String) : [];
    const deny = permissions.network?.deny;
    const binaries = (() => {
      const req = parsed['requires'] as { binaries?: unknown } | undefined;
      if (Array.isArray(req?.binaries)) return req!.binaries.map(String);
      // Merged into an existing requires: what the pasted file declares, plus what the draft asks to add.
      const note = /^# Your frontmatter already has requires:\. Add to requires\.binaries: (\[.*\])$/mu.exec(draft);
      return [...(reading.manifest?.requires.binaries ?? []), ...(note ? (JSON.parse(note[1]!) as string[]) : [])];
    })();
    const e = c.expect;
    // A blocked draft cannot become a declaration, so what it would list is not checked; deny and shell still are.
    // A blocker only counts when the case expects one: an unexpected blocker would hide I1, I2 and the lists.
    const blocked = blockers.length > 0;
    if (blocked && c.expect.blocked !== true) failures.push(`unexpected blocker: ${blockers.join('; ')}`);
    if (!blocked && c.expect.blocked === true) failures.push('expected a blocker, but the draft says pasting will pass');
    for (const host of c.extra?.allow_excludes ?? []) if (allow.includes(host)) failures.push(`allow wrongly lists ${host}`);
    for (const group of blocked ? [] : c.extra?.allow_groups ?? []) if (!group.some((host) => allow.includes(host))) failures.push(`allow has none of ${JSON.stringify(group)}`);
    for (const host of blocked ? [] : e.allow_includes ?? []) if (!allow.includes(host)) failures.push(`allow is missing ${host}`);
    // I5: a wildcard grants more than one site, so every wildcard entry is explained in a comment.
    for (const entry of allow.filter((value) => value.includes('*')))
      if (!draft.split('\n').some((line) => /^\s*#/u.test(line) && line.includes(entry))) failures.push(`I5: allow has ${entry} with no comment saying why`);
    if (e.deny_all === false && deny === '*') failures.push('I3: asserts deny "*" although the Skill can reach sites the draft does not list');
    if (e.deny_all === true && deny !== '*') failures.push('expected deny "*" for a Skill whose every site is listed');
    for (const bin of blocked ? [] : e.binaries_includes ?? []) if (!binaries.includes(bin)) failures.push(`requires.binaries is missing ${bin}`);
    for (const bin of e.binaries_excludes ?? []) if (binaries.includes(bin)) failures.push(`requires.binaries wrongly lists ${bin}`);
    // shell: true must be drafted; shell: false is never drafted, so "false" means only "must not claim true".
    if (e.shell === true && permissions.shell !== true) failures.push(`shell is ${String(permissions.shell)}, expected true`);
    if (e.shell === false && permissions.shell === true) failures.push('shell is true, expected the Skill to have no code');
    if (permissions.shell === false) failures.push('I6: drafts shell: false, which a command in plain words can break');
    return { id: c.id, ok: failures.length === 0, failures, draft, blockers };
  } finally {
    await rm(path.dirname(skill), { recursive: true, force: true });
  }
}

if (import.meta.main) {
  for (const file of process.argv.slice(2)) {
    const raw = JSON.parse(await readFile(file, 'utf8')) as DraftCase | DraftCase[];
    for (const c of Array.isArray(raw) ? raw : [raw]) {
      try {
        console.log(JSON.stringify(await evaluateCase(c)));
      } catch (error) {
        console.log(JSON.stringify({ id: c.id, ok: false, failures: [`harness error: ${(error as Error).message}`], draft: null }));
      }
    }
  }
}
