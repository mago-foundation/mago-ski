// The free Skill check. Every Skill gets its observed profile (what its bytes show). When the Skill also declares
// its needs in an OWASP USF manifest, the declaration must cover the profile: a web address on a site that
// `network.allow` does not list, or scripts and shell code while `shell` is not true, fail the check.
// A Skill without a manifest passes with its profile shown, unless the repository requires a manifest.
import path from 'node:path';
import { profileTree, searchableText, type ObservedProfile } from './profile.ts';
import { draftDeclaration, updateDeclaration, type Draft } from './usf-draft.ts';
import { opendir } from 'node:fs/promises';
import { parseCertificate } from './certificate.ts';
import { CERTIFICATE_FILENAME, collectSkillTree, isSkillMdName, SKILL_FILENAME } from './tree-digest.ts';
import { hostAllowed, namesPermissions, readUsf, USF_FORMAT, type UsfManifest } from './usf.ts';
import { isUtf8 } from 'node:buffer';
import { readRegularFile } from './fs-safe.ts';
import { KNOWN_PROGRAMS } from './known-programs.ts';

/** SKILL.md as a host that does not read it as UTF-8 might: UTF-16/32 by its BOM, or UTF-8 with invalid bytes dropped. */
function alternateDecoding(bytes: Buffer): string | null {
  const bom = (a: number[]) => a.every((byte, k) => bytes[k] === byte);
  try {
    if (bom([0x00, 0x00, 0xfe, 0xff]) || bom([0xff, 0xfe, 0x00, 0x00])) {
      const be = bytes[0] === 0;
      const out: string[] = [];
      for (let k = 4; k + 3 < bytes.length; k += 4) out.push(String.fromCodePoint(Math.min(0x10ffff, be ? bytes.readUInt32BE(k) : bytes.readUInt32LE(k))));
      return out.join('');
    }
    if (bom([0xff, 0xfe])) return new TextDecoder('utf-16le').decode(bytes.subarray(2));
    if (bom([0xfe, 0xff])) return new TextDecoder('utf-16be').decode(bytes.subarray(2));
  } catch {
    return null;
  }
  return isUtf8(bytes) ? null : bytes.toString('utf8').replace(/\uFFFD/gu, '');
}

/** SKILL.md files (any case) among the paths .skilldigestignore leaves out, folders walked (bounded, no links). */
async function ignoredSkillMds(skillDir: string, excluded: readonly string[]): Promise<string[]> {
  const found: string[] = [];
  let entries = 0;
  const isSkillMd = isSkillMdName;
  const walk = async (relative: string, depth: number): Promise<void> => {
    if (depth > 16 || entries > 20_000 || found.length >= 100) return;
    const dir = await opendir(path.join(skillDir, relative)).catch(() => null);
    if (dir === null) return;
    for await (const entry of dir) {
      if (++entries > 20_000) break;
      const child = relative === '' ? entry.name : `${relative}/${entry.name}`;
      if (entry.isFile() && isSkillMd(entry.name)) found.push(child);
      else if (entry.isDirectory()) await walk(child, depth + 1);
    }
  };
  for (const item of excluded) {
    if (/^\.git\/?$/iu.test(item) || item === CERTIFICATE_FILENAME) continue;
    if (item.endsWith('/')) await walk(item.slice(0, -1), 0);
    else if (isSkillMd(path.posix.basename(item))) found.push(item);
  }
  return found;
}

export interface CheckOptions {
  /** Fail Skills that have no USF manifest (or one that cannot be read). Default false: they are reported. */
  requireManifest?: boolean;
}

export interface SkillCheck {
  format: typeof USF_FORMAT;
  /** Directory relative to the checked root. */
  dir: string;
  ok: boolean;
  /** Null only when the Skill folder could not be read at all. */
  profile: ObservedProfile | null;
  manifest: UsfManifest | null;
  /** Whether SKILL.md has a `permissions` key (a USF declaration), readable or not. */
  declared: boolean;
  manifestError: string | null;
  undeclaredHosts: string[];
  /** Plain-word reasons the check failed; empty when it passed. */
  problems: string[];
  /** Plain-word remarks that do not fail the check. */
  notes: string[];
  /** The USF declaration to review and paste (src/usf-draft.ts): drafted for a Skill without one, updated for a declared Skill that fails. */
  draft: Draft | null;
}

function list(values: readonly string[], limit = 10): string {
  // A name with a comma or a quote is quoted, so one name never reads as two list items.
  const shown = values.slice(0, limit).map((value) => (/[,"]|\band [0-9]+ more\b/u.test(value) ? JSON.stringify(value) : value)).join(', ');
  return values.length > limit ? `${shown} and ${values.length - limit} more` : shown;
}

export async function checkSkill(skillDir: string, root: string, options: CheckOptions = {}): Promise<SkillCheck> {
  const result: SkillCheck = {
    format: USF_FORMAT, dir: path.relative(root, skillDir).split(path.sep).join('/') || '.', ok: false, profile: null, manifest: null, declared: false,
    manifestError: null, undeclaredHosts: [], problems: [], notes: [], draft: null,
  };
  let tree;
  try {
    tree = await collectSkillTree(skillDir, { includeContents: true });
  } catch (error) {
    // Without the runner's absolute paths or raw error codes: a reason a reader can act on.
    const message = (error as Error).message.split(path.resolve(skillDir)).join('.').replace(/^E[A-Z]+: /u, '').replace(/, (?:open|scandir|lstat|stat|opendir) '[^']*'/gu, '');
    result.problems.push(`the Skill folder could not be read: ${message}`);
    return result;
  }
  const profile = profileTree(tree);
  result.profile = profile;
  // The certificate file is left out of the digest and the profile (it signs them), so its content is never searched:
  // it must be a certificate, or anything could hide in it.
  const certificate = path.join(skillDir, CERTIFICATE_FILENAME);
  try {
    // A regular file (not a link), read once with a size cap and a check that it did not change while read.
    parseCertificate(await readRegularFile(certificate, CERTIFICATE_FILENAME, 32 * 1024 * 1024));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT')
      result.problems.push(`${CERTIFICATE_FILENAME} is not a mago-ski certificate (${String((error as Error).message).slice(0, 120)}); the check does not search that file, so it may hold only a certificate`);
  }
  const rawSkillMd = tree.contents!.get(SKILL_FILENAME)!;
  const skillMd = rawSkillMd.toString('utf8');
  // A SKILL.md that is not UTF-8 (UTF-16/32 with a BOM, or invalid bytes) is decoded differently by some hosts: one that
  // names permissions in any decoding counts as a declaration this check cannot read.
  const otherDecoding = alternateDecoding(rawSkillMd);
  // Latin-1 too for bytes that are not UTF-8: there 0x85 is U+0085, a line break to YAML 1.1 readers.
  const otherDeclares = otherDecoding !== null && (readUsf(otherDecoding).declared || (!isUtf8(rawSkillMd) && readUsf(rawSkillMd.toString('latin1')).declared));
  if (otherDeclares) result.declared = true;
  if (otherDeclares) result.problems.push(`${SKILL_FILENAME} is not UTF-8 text, and a host that decodes it another way may read a USF declaration; save it as UTF-8`);
  const reading = readUsf(skillMd);
  result.manifest = reading.manifest;
  result.declared = result.declared || reading.declared;
  result.manifestError = reading.error;

  const gaps: string[] = [];
  if (profile.not_searched.unreadable.length > 0) gaps.push(`files that cannot be searched (binary, not UTF-8 text, or larger than 2 MiB): ${list(profile.not_searched.unreadable)}`);
  // A .git folder inside a Skill that is not the repository root is never searched (built-in exclusion): a gap.
  const hasRootGit = tree.excluded.some((item) => /^\.git\/?$/iu.test(item));
  if (path.relative(path.resolve(root), path.resolve(skillDir)) !== '' && hasRootGit) gaps.push('the .git folder inside this Skill (it is never searched; a Skill folder has no .git of its own unless it is a repository)');
  else if (hasRootGit) result.notes.push('the .git folder here was not searched: it is read as the repository\'s own');
  if (profile.not_searched.ignored.length > 0) gaps.push(`files left out by .skilldigestignore: ${list(profile.not_searched.ignored)}`);
  // Not a gap for a declaration that allows any site ("*"): nothing the scan missed could be undeclared.
  const limited = !profile.complete && gaps.length === 0;
  const limitGap = 'every web address, because the scan stopped at a limit (more than 128 different origins, counting scheme, site and port; more than 100,000 addresses; or an address too long to be a site)';
  if (profile.not_searched.media.length > 0) result.notes.push(`images, fonts and media files were not searched: ${list(profile.not_searched.media)}`);

  // A SKILL.md deeper in the folder is checked here as part of this Skill; a host may load it as its own Skill, so a
  // declaration in it, which this check does not verify against its own files, fails until it is checked on its own.
  const nestedDeclared: string[] = [];
  const nestedPlain: string[] = [];
  for (const file of tree.files) {
    // Any case (skill.md is SKILL.md on macOS and Windows); a file the check cannot search counts when any decoding names permissions.
    if (file.path === SKILL_FILENAME || !isSkillMdName(path.posix.basename(file.path))) continue;
    const bytes = tree.contents!.get(file.path)!;
    const nested = searchableText(bytes);
    // The YAML reader only runs when the file names permissions at all (decoded-word rule): parsing every nested
    // frontmatter was the slowest part of a check.
    const textOf = nested ?? alternateDecoding(bytes) ?? bytes.toString('utf8');
    const declares = namesPermissions(textOf) && readUsf(textOf).declared;
    if (declares) nestedDeclared.push(file.path);
    else nestedPlain.push(file.path);
  }
  // A SKILL.md left out by .skilldigestignore (or inside a left-out folder) is still read for a declaration: a host
  // loads it as a Skill of its own, whatever the ignore file says.
  for (const hidden of await ignoredSkillMds(skillDir, tree.excluded)) {
    const bytes = await readRegularFile(path.join(skillDir, hidden), hidden, 8 * 1024 * 1024).catch(() => null);
    if (bytes === null) continue;
    if (readUsf(searchableText(bytes) ?? alternateDecoding(bytes) ?? bytes.toString('utf8')).declared) nestedDeclared.push(hidden);
  }
  // One note for all of them, so a long list cannot push other notes (files the check cannot search) out of view.
  if (nestedPlain.length > 0) result.notes.push(`${nestedPlain.length === 1 ? `${nestedPlain[0]} is another SKILL.md` : `${nestedPlain.length} other SKILL.md files (${list(nestedPlain, 3)}) are`} inside this Skill; checked as part of this Skill`);
  const nestedProblem = nestedDeclared.length === 0 ? null : `${nestedDeclared.length === 1 ? `${nestedDeclared[0]} is another Skill` : `${nestedDeclared.length} other Skills (${list(nestedDeclared, 3)}) are inside this one`} with its own USF declaration; check each on its own (point the path input at its folder)`;

  const manifest = reading.manifest;
  if (manifest) {
    // A declaration is only worth something when it covers everything: gaps fail here.
    result.problems.push(...[...(limited && !manifest.network.allow.includes('*') ? [limitGap] : []), ...gaps].map((gap) => `the declaration cannot be checked against ${gap}`));
    const fixable: string[] = [];
    result.undeclaredHosts = profile.web_hosts.filter((host) => !hostAllowed(manifest.network.allow, host));
    if (result.undeclaredHosts.length > 0)
      fixable.push(`uses web addresses on sites it does not declare in permissions.network.allow: ${list(result.undeclaredHosts)}`);
    const needsShell = manifest.shell !== true && profile.scripts.length > 0;
    if (needsShell)
      fixable.push(`contains scripts or shell commands, but permissions.shell is ${manifest.shell === false ? 'false' : 'not set'}: ${list(profile.scripts.map((script) => `${script.path} (${script.reason})`), 5)}`);
    result.problems.push(...fixable);
    // The updated declaration: what the files show added, so accepting a reviewed change is one paste. Every other
    // problem (gaps, the certificate, the encoding) stays a blocker.
    if (fixable.length > 0) {
      try {
        result.draft = updateDeclaration(skillMd, manifest, result.undeclaredHosts, needsShell);
      } catch (error) {
        result.draft = { text: '# The check could not update the USF declaration.', blockers: [`the update could not be built (${String((error as Error).message).slice(0, 120)})`] };
      }
      result.draft.blockers.push(...result.problems.filter((problem) => !fixable.includes(problem)));
    }
    // Only programs the draft itself would list (known-programs-only): the note never asks for a name the draft leaves out.
    const undeclaredPrograms = profile.programs.filter((program) => KNOWN_PROGRAMS.has(program) && !manifest.requires.binaries.includes(program));
    if (manifest.requires.binaries.length > 0 && undeclaredPrograms.length > 0)
      result.notes.push(`shell code blocks name programs not in requires.binaries (not checked): ${list(undeclaredPrograms)}`);
    if (manifest.network.allow.includes('*')) result.notes.push('declares that it may contact any website (network.allow: "*")');
    if (manifest.network.deny !== null && manifest.network.deny !== '*') result.notes.push(`network.deny is "${manifest.network.deny}"; USF expects "*"`);
    if (manifest.unknownKeys.length > 0) result.notes.push(`keys this check does not know were not checked: ${list(manifest.unknownKeys)}`);
  } else if (reading.declared) {
    // The author meant to declare, but the declaration cannot be read one way only.
    result.problems.push(`the USF declaration in ${SKILL_FILENAME} cannot be read reliably: ${reading.error}`);
  } else {
    if (reading.error) result.notes.push(`${SKILL_FILENAME} frontmatter: ${reading.error}. Hosts may not read this Skill's name and description`);
    const missing = `${SKILL_FILENAME} has no USF declaration, so only what its files show is reported`;
    const reported = [...gaps, ...(limited ? [limitGap] : [])].map((gap) => `the check cannot search ${gap}`);
    if (options.requireManifest) result.problems.push(missing, ...reported);
    else result.notes.push(missing, ...reported);
    const texts = new Map<string, string>();
    for (const [file, content] of tree.contents!) {
      const text = searchableText(content);
      if (text !== null) texts.set(file, text);
    }
    try {
      result.draft = draftDeclaration({ profile, files: tree.files, texts, skillMd, reading, gaps, limited });
      // Problems a pasted declaration does not fix (the certificate, the encoding) block it too; the missing
      // declaration itself and the gaps (already blockers, in other words) do not count twice.
      result.draft.blockers.push(...result.problems.filter((problem) => problem !== missing && !reported.includes(problem)));
    } catch (error) {
      // The draft is advice: a failure to build it never fails or crashes the check.
      result.draft = { text: '# The check could not draft a declaration for this Skill.', blockers: [`the draft could not be built (${String((error as Error).message).slice(0, 120)})`] };
    }
  }
  // A nested Skill's problem comes after this Skill's own problems, so the first lines say what is wrong here.
  if (nestedProblem) result.problems.push(nestedProblem);
  if (nestedProblem && result.draft) result.draft.blockers.push(nestedProblem);
  result.ok = result.problems.length === 0;
  return result;
}

/** What a pull request adds to a Skill, in plain words, compared with the base revision. */
export function describeAdditions(base: SkillCheck | null, head: SkillCheck): string[] {
  if (base === null) return ['adds this Skill'];
  // A base declaration that could not be read says nothing about what was declared before.
  const baseUnknown = base.declared && base.manifest === null;
  const added = (before: readonly string[], after: readonly string[]) => { const known = new Set(before); return after.filter((value) => !known.has(value)); }; // a Set: includes() per item was quadratic
  const lines: string[] = [];
  const before = base.manifest;
  const after = head.manifest;
  const newSites = added(base.profile?.web_hosts ?? [], head.profile?.web_hosts ?? []);
  if (newSites.length > 0) lines.push(`uses new websites: ${list(newSites)}`);
  if (base.manifest !== null && head.manifest === null) lines.push(head.declared ? 'its USF declaration can no longer be read' : 'removes its USF declaration');
  if (baseUnknown && head.manifest !== null) lines.push('the earlier declaration could not be read, so the declared permissions are not compared');
  const denyList = (x: unknown): string[] => (Array.isArray(x) ? x.filter((v): v is string => typeof v === 'string') : typeof x === 'string' ? [x] : []);
  const removedDeny = added(denyList(after?.network.deny), denyList(before?.network.deny));
  if (removedDeny.length > 0 && after !== null) lines.push(`no longer denies: ${list(removedDeny)}`);
  const newAllowed = baseUnknown ? [] : added(before?.network.allow ?? [], after?.network.allow ?? []);
  if (newAllowed.length > 0) lines.push(`declares permission for new websites: ${list(newAllowed)}`);
  if (!baseUnknown && before?.shell !== true && after?.shell === true) lines.push('asks for permission to run commands (shell: true)');
  const newScripts = added((base.profile?.scripts ?? []).map((script) => script.path), (head.profile?.scripts ?? []).map((script) => script.path));
  if (newScripts.length > 0) lines.push(`adds scripts or shell commands: ${list(newScripts)}`);
  const newPrograms = added(base.profile?.programs ?? [], head.profile?.programs ?? []);
  if (newPrograms.length > 0) lines.push(`names new programs in shell code: ${list(newPrograms)}`);
  const newReads = added(before?.files.read ?? [], after?.files.read ?? []);
  if (newReads.length > 0) lines.push(`asks to read new files: ${list(newReads)}`);
  const newWrites = added(before?.files.write ?? [], after?.files.write ?? []);
  if (newWrites.length > 0) lines.push(`asks to write new files: ${list(newWrites)}`);
  const unprotected = added(after?.files.deny_write ?? [], before?.files.deny_write ?? []);
  if (unprotected.length > 0) lines.push(`no longer protects these files from writes: ${list(unprotected)}`);
  const newTools = added(before?.tools ?? [], after?.tools ?? []);
  if (newTools.length > 0) lines.push(`asks for new tools: ${list(newTools)}`);
  const newBinaries = added(before?.requires.binaries ?? [], after?.requires.binaries ?? []);
  if (newBinaries.length > 0) lines.push(`needs new programs: ${list(newBinaries)}`);
  return lines;
}
