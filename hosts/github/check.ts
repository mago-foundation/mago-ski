#!/usr/bin/env node
// Runner for the free Skill check Action (check/action.yml). No keys, no accounts, no network: it reads the
// repository, compares each Skill's USF manifest with its files, and on pull requests lists what the change adds.
// The pass/fail result depends only on the pull request's own files; the base revision only feeds the list of additions.
import { appendFile, lstat, realpath, stat } from 'node:fs/promises';
import path from 'node:path';
import { isInside } from '../../src/fs-safe.ts';
import { isMainModule } from '../../src/main-module.ts';
import { findSkillDirs, samePath } from '../../src/policy.ts';
import { isSkillMdName } from '../../src/tree-digest.ts';
import { checkSkill, describeAdditions, type SkillCheck } from '../../src/usf-check.ts';
import { createHash } from 'node:crypto';
import { annotationLine, annotationText, escapeAnnotation, markdownCell, MAX_ANNOTATIONS, MAX_SUMMARY_ROWS, withinReal } from './run.ts';

/** A list for one summary line, cut between items (never inside a name), saying how many were left out. */
function listCell(values: readonly string[], max = 480): string {
  // — and … are printed only here: in a name they are shown as code points, so a name never reads as an empty list
  // or as the end of one.
  if (values.length === 0) return '\u2014';
  const shown: string[] = [];
  let length = 0;
  for (const value of values) {
    // A comma in a name is shown as a code point, so one name never reads as two list items.
    const cell = markdownCell(value).replace(/,/gu, '\u27e8U+002C\u27e9');
    if (shown.length > 0 && length + cell.length + 2 > max) break;
    shown.push(cell);
    length += cell.length + 2;
  }
  return values.length > shown.length ? `${shown.join(', ')} \u2026and ${values.length - shown.length} more` : shown.join(', ');
}

/** Bytes of job summary written at most (GitHub's limit is 1 MiB). */
const MAX_SUMMARY_BYTES = 900 * 1024;
import { brandFooter } from './brand.ts';

export interface SkillCheckRunOptions {
  /** Checkout under review. */
  workspace: string;
  /** Where to look for Skills, relative to the workspace. */
  searchPath: string;
  /** Checkout of the pull request's base revision, when there is one. */
  baseRoot?: string;
  /** Fail Skills without a readable USF manifest. */
  requireManifest?: boolean;
}

export interface SkillCheckRun {
  checks: SkillCheck[];
  additions: Map<string, string[]>;
  /** Set when the run could not check the repository at all. */
  error?: string;
  exitCode: number;
  summary: string;
  /** Entries for folders discovery could not search (counted apart from Skills). */
  notSearched?: ReadonlySet<SkillCheck>;
  /** Labels of entries discovery reports (printed after the name). */
  labels?: ReadonlyMap<SkillCheck, string>;
}

async function isDirectory(target: string): Promise<boolean> {
  try {
    return (await stat(target)).isDirectory(); // a linked folder (path: .claude/skills -> ../.agents/skills) counts
  } catch {
    return false;
  }
}

export async function runSkillCheck({ workspace, searchPath, baseRoot, requireManifest = false }: SkillCheckRunOptions): Promise<SkillCheckRun> {
  const root = path.resolve(workspace);
  const additions = new Map<string, string[]>();
  const failed = (error: string): SkillCheckRun => ({
    checks: [], additions, error, exitCode: 2, summary: `### Mago SKI Skill Check: could not run\n\n${markdownCell(error)}\n`,
  });

  let skillDirs: string[];
  let tooDeep: string[];
  let searchRoot: string;
  try {
    searchRoot = await withinReal(root, path.resolve(root, searchPath), 'path');
    if (!(await isDirectory(searchRoot))) return failed(`the path input ${searchPath} is not a folder; point it at the folder that holds the Skills`);
    ({ skillDirs, tooDeep } = await findSkillDirs([searchRoot]));
  } catch (error) {
    // DiscoveryBudgetError, a path outside the workspace, or an unreadable folder. skill_dirs is the Approval Check's word.
    if (error instanceof Error) return failed(error.message.replace(/narrow skill_dirs/gu, 'point the path input at a narrower folder').replace(/skill_dirs/gu, 'the path input'));
    throw error;
  }
  if (skillDirs.length === 0 && tooDeep.length === 0) return failed(`no Skill (a folder with SKILL.md) was found under ${searchPath}`);

  const toPosix = (value: string) => value.split(path.sep).join('/');
  const pathKey = (value: string) => (process.platform === 'win32' || process.platform === 'darwin' ? value.toLowerCase() : value);
  const checks: SkillCheck[] = [];
  const linked: string[] = [];
  // Linked folders are never followed (decision linked-folders-not-followed): one leading inside the searched path
  // was searched there already; one leading elsewhere is named in the summary. A Skill reached twice is checked once.
  const realSearch = await realpath(searchRoot).catch(() => searchRoot);
  const seen = new Set<string>();
  const baseExists = baseRoot !== undefined && (await isDirectory(path.resolve(baseRoot)));
  // A link's target counts as searched only when the walk went there: inside the path, and not through node_modules or .git.
  const searched = (real: string) => isInside(realSearch, real) && !/(?:^|[\\/])(?:node_modules|\.git)(?:[\\/]|$)/u.test(path.relative(realSearch, real));
  // Real folders the walk found (node_modules and .git Skills too): a link to one is checked there, whatever its name.
  const walked = new Set<string>();
  for (const skillDir of skillDirs) if (!(await lstat(skillDir).catch(() => null))?.isSymbolicLink()) walked.add(pathKey(await realpath(skillDir).catch(() => skillDir)));
  for (const skillDir of skillDirs) {
    const real = await realpath(skillDir).catch(() => skillDir);
    const realKey = pathKey(real);
    if (seen.has(realKey)) continue;
    if (walked.has(realKey) && (await lstat(skillDir).catch(() => null))?.isSymbolicLink()) continue;
    // A linked folder (with or without SKILL.md) is never checked through the link: its target is checked where it is.
    const hasSkillMd = await lstat(path.join(skillDir, 'SKILL.md')).then(() => true, () => false);
    if ((await lstat(skillDir).catch(() => null))?.isSymbolicLink()) {
      // Inside the path: checked where it is. Elsewhere with a SKILL.md: a Skill this check cannot read, which fails
      // (the check below refuses a linked root). Elsewhere without one: named in the summary.
      if (searched(real)) continue;
      if (!hasSkillMd) { linked.push(toPosix(path.relative(root, skillDir))); continue; }
    }
    seen.add(realKey);
    if (!hasSkillMd) continue;
    const check = await checkSkill(skillDir, root, { requireManifest });
    check.dir = toPosix(check.dir) || '.';
    checks.push(check);
    // A base checkout that is missing describes nothing (not every Skill as new).
    if (baseRoot !== undefined && baseExists) {
      const baseDir = path.join(path.resolve(baseRoot), check.dir);
      // The base is only described, never trusted; a Skill missing there is new.
      const base = (await isDirectory(baseDir)) ? await checkSkill(baseDir, path.resolve(baseRoot)) : null;
      // A base copy that cannot be read says nothing about what changed.
      additions.set(check.dir, base !== null && base.profile === null ? ['the base copy of this Skill could not be read, so changes are not listed'] : describeAdditions(base, check));
    }
  }
  if (checks.length === 0 && tooDeep.length === 0) return failed(`no Skill was checked under ${searchPath}: only linked folders were found, which are not followed${linked.length > 0 ? ` (${linked.slice(0, 5).map((name) => JSON.stringify(name)).join(', ')}${linked.length > 5 ? ` \u2026and ${linked.length - 5} more` : ''})` : ''}; point the path input at the real folder`);
  const skillsChecked = checks.length;
  // Headings of entries discovery reports carry a label after — (which no name prints: in a name it is a code point).
  const labels = new Map<SkillCheck, string>();
  for (const directory of tooDeep) {
    checks.push({
      format: 'owasp.usf/v1.0', dir: toPosix(path.relative(root, directory.replace(/\u0000[0-9]+$/u, ''))) || '.', ok: false, profile: null, manifest: null, declared: false, manifestError: null, undeclaredHosts: [],
      problems: [/(?:^|[\\/])SKILL\.md$/u.test(directory) ? 'SKILL.md here is a folder' : isSkillMdName(path.basename(directory)) ? `${JSON.stringify(path.basename(directory))} is read as SKILL.md on case-insensitive file systems (macOS, Windows); rename it to SKILL.md` : directory.includes('\uFFFD') ? 'the name of this folder is not UTF-8 text, so it could not be searched for Skills; rename it' : 'this folder was not searched (too deeply nested, or it could not be opened); Skills below it were not checked'], notes: [], draft: null,
    });
  }

  for (const check of checks.slice(skillsChecked)) {
    const directory = tooDeep[checks.indexOf(check) - skillsChecked]!;
    const repeat = /\u0000([0-9]+)$/u.exec(directory);
    if (/(?:^|[\\/])SKILL\.md$/u.test(directory)) labels.set(check, 'a folder named SKILL.md');
    else if (repeat) labels.set(check, `another name that is not UTF-8 (${repeat[1]})`);
    else labels.set(check, isSkillMdName(path.basename(directory)) ? 'a file' : 'a folder');
  }
  for (const check of checks) if (check.dir === '') check.dir = '.';
  const failures = checks.filter((check) => !check.ok);
  const notSearched = new Set(checks.slice(skillsChecked));
  const ordered = [...failures, ...checks.filter((check) => check.ok)];
  const shown = ordered.slice(0, MAX_SUMMARY_ROWS);
  const lines = [
    `### Mago SKI Skill Check: ${skillsChecked - failures.filter((f) => !notSearched.has(f)).length}/${skillsChecked} Skills pass${checks.length > skillsChecked ? `; ${checks.length - skillsChecked} not searched` : ''}`,
    '',
    '_Shows what each Skill\'s files contain, and, for Skills that declare their needs in an OWASP Universal Skill Format manifest, whether the declaration covers it. It does not say a Skill is safe._',
    '',
  ];
  // Before the Skill sections, so a cut summary keeps it.
  if (linked.length > 0) lines.push(`_Linked folders that lead outside the searched path are not followed, so Skills inside them were not checked: ${listCell(linked)}._`, '');
  for (const check of shown) {
    lines.push(`#### ${check.ok ? 'pass' : 'fail'}: ${markdownCell(check.dir)}${labels.has(check) ? ` \u2014 ${labels.get(check)} not searched` : ''}`, '');
    // At most 20 problems per Skill: the first are what matters, and the rest are counted.
    for (const problem of check.problems.slice(0, 20)) lines.push(`- ${markdownCell(problem)}`);
    if (check.problems.length > 20) lines.push(`- and ${check.problems.length - 20} more problems`);
    if (check.profile) {
      const p = check.profile;
      const stopped = !p.complete && p.not_searched.unreadable.length === 0 && p.not_searched.ignored.length === 0;
      lines.push(`- Websites in its files: ${listCell(p.web_hosts)}${stopped ? ' \u2014 the scan stopped at a limit, so there may be more' : ''}`);
      lines.push(`- Scripts and shell code: ${listCell(p.scripts.map((s) => `${s.path} (${s.reason})`))}`);
      if (p.programs.length > 0) lines.push(`- Programs named in shell code: ${listCell(p.programs)}`);
      lines.push(`- Declared in USF: ${check.manifest ? 'yes' : check.declared ? 'unreadable' : 'no'}`);
    }
    const added = labels.has(check) ? undefined : additions.get(check.dir); // only under a Skill's own heading
    if (added && added.length > 0) {
      lines.push('', 'This change:');
      for (const line of added) lines.push(`- ${markdownCell(line)}`);
    }
    // Notes are their own list, not part of "This change".
    if (check.notes.length > 0) lines.push('', 'Notes:', ...check.notes.slice(0, 20).map((note) => `- ${markdownCell(note)}`), ...(check.notes.length > 20 ? [`- and ${check.notes.length - 20} more notes`] : []));
    if ((check.profile !== null && !check.declared) || (!check.ok && check.manifest !== null)) {
      if (check.draft) {
        lines.push('', check.manifest === null
          ? 'To declare what was found, add this USF declaration to the SKILL.md frontmatter, or run `mago-ski check --write-declaration` on the Skill\'s folder to write it there. Only observable capabilities (`permissions.network.allow`, `permissions.shell`, `requires.binaries`) are drafted; existing frontmatter fields (such as `name` and `description`) stay untouched, and author, metadata, and integrity fields (`version`, `author`, `files`, `tools`, `signature`) are left to you. Review it first: it lists what the files contain, not what the Skill should be allowed to do.'
          : 'To accept what the files now show, replace `permissions:` in the SKILL.md frontmatter with this updated USF declaration, or run `mago-ski check --write-declaration` on the Skill\'s folder. Review it first: it adds what the files contain, not what the Skill should be allowed to do.');
        // An updated declaration keeps the author's comments: invisible characters are shown as code points, and the
        // fence is longer than any run of backticks in it, so the text cannot close it.
        const text = check.draft.text.replace(/[\p{Cc}\p{Cf}\p{Cn}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]|(?! )\p{Zs}/gu, (c) => (c === '\n' ? c : `\u27e8U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}\u27e9`));
        const fence = '`'.repeat(Math.max(3, ...[...text.matchAll(/`+/gu)].map((run) => run[0].length + 1)));
        lines.push('', `${fence}yaml`, text, fence);
        if (check.draft.blockers.length > 0) lines.push('', 'Pasting it will not pass yet:', ...check.draft.blockers.map((blocker) => `- ${markdownCell(blocker)}`));
      }
    }
    lines.push('');
  }
  if (ordered.length > MAX_SUMMARY_ROWS) lines.push(`_${ordered.length - MAX_SUMMARY_ROWS} more entries (Skills, or files and folders not searched) not listed; failures are listed first._`, '');
  // GitHub drops a job summary over 1 MiB; stay well under it, cutting at a line.
  let summary = lines.join('\n');
  if (Buffer.byteLength(summary) > MAX_SUMMARY_BYTES) {
    summary = Buffer.from(summary).subarray(0, MAX_SUMMARY_BYTES).toString('utf8').replace(/\n[^\n]*$/u, '').replace(/\uFFFD+$/u, '');
    // A Skill's section cut in part could mislead (a block without its warnings, a block cut in half): drop it whole.
    const lastSection = summary.lastIndexOf('\n#### ');
    if (lastSection > 0) summary = summary.slice(0, lastSection);
    const shown = (summary.match(/^#### /gmu) ?? []).length;
    summary += `\n\n_The summary was cut at its size limit: ${Math.max(0, checks.length - shown)} of ${checks.length} entries (Skills and folders not searched) are not shown (failures come first). Run \`mago-ski check\` locally for the rest._`;
  }
  return { checks, additions, exitCode: failures.length > 0 ? 1 : 0, summary, notSearched, labels };
}

/**
 * The Action's inputs: an empty path is the repository root (only line breaks around it are dropped, as a YAML block
 * scalar adds them); require-manifest is true or false in any letter case, and empty means false.
 */
export function readInputs(rawPath: string | undefined, rawRequire: string | undefined): { searchPath: string; requireManifest: boolean } {
  const searchPath = rawPath === undefined || rawPath.trim() === '' ? '.' : rawPath.replace(/^[\r\n]+|[\r\n]+$/gu, '');
  const require = (rawRequire === undefined || rawRequire.trim() === '' ? 'false' : rawRequire).trim().toLowerCase();
  if (require !== 'true' && require !== 'false') throw new Error(`the require-manifest input must be true or false, not ${JSON.stringify(rawRequire).slice(0, 40)}`);
  return { searchPath, requireManifest: require === 'true' };
}

/** The workflow-command lines for a run's failing entries (at most MAX_ANNOTATIONS, then a notice). */
export async function skillCheckAnnotations(result: SkillCheckRun, workspace: string): Promise<string[]> {
  const out: string[] = [];
  if (result.error) out.push(`::error title=Mago SKI Skill Check::${escapeAnnotation(result.error)}\n`);
  const realWorkspace = await realpath(workspace).catch(() => path.resolve(workspace));
  for (const check of result.checks) {
    if (check.ok) continue;
    if (out.length >= MAX_ANNOTATIONS) { out.push(`::notice title=Mago SKI Skill Check::${MAX_ANNOTATIONS} annotations shown; see the job summary for the rest\n`); break; }
    // A folder discovery could not search has no SKILL.md to point at; otherwise its own SKILL.md (a tracked link
    // too), when the folder itself is reached without links.
    let file: string | null = null;
    if (!result.notSearched?.has(check)) {
      const realFolder = await realpath(path.join(workspace, check.dir)).catch(() => null);
      if (realFolder !== null && samePath(realFolder, path.join(realWorkspace, check.dir))) {
        const posixDir = check.dir.split(path.sep).join('/');
        file = posixDir === '.' ? 'SKILL.md' : `${posixDir}/SKILL.md`;
      }
    }
    // Each problem, then the folder, escaped on their own and joined by —; marks as in the summary follow.
    const text = [...check.problems, `in ${check.dir}`].join('');
    const marks = [
      ...(result.labels?.has(check) ? [`${result.labels.get(check)} not searched`] : []),
      ...(text !== text.normalize('NFC') ? ['not NFC'] : []),
      ...(/(?![\u0000-\u007f])[\p{L}\p{N}\p{M}]/u.test(text) ? [`non-ASCII letters, ${createHash('sha256').update(text).digest('hex').slice(0, 16)}`] : []),
    ];
    out.push(annotationLine('error', file, '', annotationText([...check.problems, `in ${check.dir}`], marks), 'Mago SKI Skill Check', true));
  }
  return out;
}

async function main(): Promise<void> {
  const [workspace, rawPath, rawRequire, baseRoot] = process.argv.slice(2);
  if (!workspace) throw new Error('usage: check.ts WORKSPACE PATH true|false [BASE_ROOT]');
  const { searchPath, requireManifest } = readInputs(rawPath, rawRequire);
  const result = await runSkillCheck({ workspace, searchPath, requireManifest, ...(baseRoot ? { baseRoot } : {}) });
  for (const line of await skillCheckAnnotations(result, workspace)) process.stdout.write(line);
  process.stdout.write(`${result.summary}\n`);
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `${result.summary}\n${brandFooter()}`);
  process.exitCode = result.exitCode;
}

if (isMainModule(import.meta.url)) {
  main().catch((error: unknown) => {
    process.stdout.write(`::error title=Mago SKI Skill Check::${escapeAnnotation((error as Error).message)}\n`);
    process.exitCode = 2;
  });
}
