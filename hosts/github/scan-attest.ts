#!/usr/bin/env node
// Runner for the decoupled scan-attest Action (scan-attest/action.yml): binds an external static scanner
// report to a Skill's exact mago.skill-tree/v3 digest, writing the scanned-by/v1 predicate and subject list
// that actions/attest signs with the repository's own GitHub identity. Default is attest-only (exits 0 even
// when findings or incomplete analysis are reported); --fail-on-finding refuses to sign on a finding.
// Note: publish/action.yml stays 100% pure (published-by/v1 only, zero scanner code).
import { appendFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { isInside } from '../../src/fs-safe.ts';
import { isMainModule } from '../../src/main-module.ts';
import { prepareScannedBy, type ScannedByPredicate } from '../../src/scanned-by.ts';
import { brandFooter } from './brand.ts';
import { escapeAnnotation, markdownCell, withinReal } from './run.ts';

export interface ScanAttestRunOptions {
  workspace: string;
  skillDir: string;
  scanner: string;
  report: string;
  outDir: string;
  failOnFinding: boolean;
  runnerTemp?: string;
  scannedAt?: Date;
}

export interface ScanAttestRunResult {
  exitCode: number;
  summary: string;
  predicate?: ScannedByPredicate;
  findingDetected?: boolean;
}

/** Parses the fail-on-finding input strictly as true or false (empty defaults to false). */
export function parseFailOnFinding(raw: string | undefined): boolean {
  const value = (raw === undefined || raw.trim() === '' ? 'false' : raw).trim().toLowerCase();
  if (value !== 'true' && value !== 'false') {
    throw new Error(`the fail-on-finding input must be true or false, not ${JSON.stringify(raw).slice(0, 40)}`);
  }
  return value === 'true';
}

/**
 * Resolves the report file path and requires it to stay inside `workspace` or (when provided) `runnerTemp`,
 * following symlinks on parent directories so a link cannot escape either allowed root.
 */
async function resolveReportPath(workspace: string, report: string, runnerTemp?: string): Promise<string> {
  const root = path.resolve(workspace);
  const candidateFromWorkspace = path.resolve(root, report);
  if (isInside(root, candidateFromWorkspace)) {
    return await withinReal(root, candidateFromWorkspace, 'report');
  }
  if (runnerTemp) {
    const tempRoot = path.resolve(runnerTemp);
    const candidateFromTemp = path.resolve(tempRoot, report);
    if (isInside(tempRoot, candidateFromTemp)) {
      return await withinReal(tempRoot, candidateFromTemp, 'report');
    }
  }
  throw new Error(
    runnerTemp
      ? `report must stay inside ${root} or ${path.resolve(runnerTemp)}`
      : `report must stay inside ${root}`,
  );
}

export async function runScanAttest(options: ScanAttestRunOptions): Promise<ScanAttestRunResult> {
  const root = path.resolve(options.workspace);
  const skillPath = await withinReal(root, path.resolve(root, options.skillDir), 'skill-dir');
  const reportPath = await resolveReportPath(root, options.report, options.runnerTemp);

  const { predicate, subjectChecksums, findingDetected } = await prepareScannedBy(skillPath, root, {
    scanner: options.scanner,
    reportPath,
    ...(options.scannedAt ? { scannedAt: options.scannedAt } : {}),
  });

  const scannerName = markdownCell(predicate.scanner.name);
  const scannerVersion = markdownCell(predicate.scanner.version);
  const recLabel = JSON.stringify(predicate.summary.scanner_recommendation);
  const completeness = predicate.summary.is_complete ? 'complete' : 'incomplete';
  const rows = [
    '| Field | Value |',
    '|---|---|',
    `| Skill | ${markdownCell(predicate.skill.path)} |`,
    `| Digest (\`mago.skill-tree/v3\`) | \`${predicate.skill.digest}\` |`,
    `| Scanner | ${scannerName} ${scannerVersion} (${markdownCell(predicate.scanner.mode)}, \`llm_requested: false\`) |`,
    `| Scanned at | \`${predicate.scanned_at}\` |`,
    `| Report (${markdownCell(predicate.report.format)}) | \`${predicate.report.sha256}\` |`,
    `| Analysis completeness | ${completeness} |`,
    `| Scanner recommendation (${scannerName} label) | ${markdownCell(recLabel)} |`,
    `| Max severity (${scannerName} label) | ${markdownCell(predicate.summary.max_severity)} |`,
    `| Issue count | ${predicate.summary.issue_count} |`,
    ...(predicate.summary.score !== undefined ? [`| Score (metadata only, not used in admission rules) | ${predicate.summary.score} |`] : []),
  ];

  const disclaimer = `_Records what the external scanner reported for these exact bytes. It does not say a Skill is safe._`;

  if (options.failOnFinding && findingDetected) {
    return {
      exitCode: 1,
      predicate,
      findingDetected,
      summary: [
        `### Mago SKI Scan Attest: nothing was signed (fail-on-finding)`,
        '',
        disclaimer,
        '',
        ...rows,
        '',
        `_Nothing was signed because \`fail-on-finding\` is \`true\` and the ${scannerName} report is ${completeness} or has recommendation label ${markdownCell(recLabel)}._`,
        '',
      ].join('\n'),
    };
  }

  await mkdir(options.outDir, { recursive: true, mode: 0o700 });
  await writeFile(path.join(options.outDir, 'predicate.json'), `${JSON.stringify(predicate)}\n`, { mode: 0o600 });
  await writeFile(path.join(options.outDir, 'subjects.txt'), subjectChecksums, { mode: 0o600 });

  return {
    exitCode: 0,
    predicate,
    findingDetected,
    summary: [
      `### Mago SKI Scan Attest: 1 scanned-by/v1 statement to sign`,
      '',
      disclaimer,
      '',
      ...rows,
      '',
    ].join('\n'),
  };
}

async function main(): Promise<void> {
  const [workspace, skillDir, scanner, report, rawFailOnFinding, outDir] = process.argv.slice(2);
  if (!workspace || !skillDir || !scanner || !report || !outDir) {
    throw new Error('usage: scan-attest.ts WORKSPACE SKILL_DIR SCANNER REPORT true|false OUT_DIR');
  }
  const failOnFinding = parseFailOnFinding(rawFailOnFinding);
  const result = await runScanAttest({
    workspace,
    skillDir,
    scanner,
    report,
    outDir,
    failOnFinding,
    ...(process.env.RUNNER_TEMP ? { runnerTemp: process.env.RUNNER_TEMP } : {}),
  });
  process.stdout.write(`${result.summary}\n`);
  if (process.env.GITHUB_STEP_SUMMARY) {
    await appendFile(process.env.GITHUB_STEP_SUMMARY, `${result.summary}\n${brandFooter()}`);
  }
  process.exitCode = result.exitCode;
}

if (isMainModule(import.meta.url)) {
  main().catch((error: unknown) => {
    process.stdout.write(`::error title=Mago SKI Scan Attest::${escapeAnnotation((error as Error).message)}\n`);
    process.exitCode = 2;
  });
}
