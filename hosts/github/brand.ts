#!/usr/bin/env node
// The Mago SKI footer every Action adds to its job summary, and the published-by badge the publish Action offers.
// Version and project link come from package.json. A badge states its claim ("published-by owner/repo"), never a
// judgement such as "verified" or "safe".
import { appendFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { isMainModule } from '../../src/main-module.ts';

export const BRAND = 'Mago SKI';

interface PackageJson { version?: string; repository?: { url?: string } }

export function brandFooter(): string {
  const { version, repository } = createRequire(import.meta.url)('#package.json') as PackageJson;
  const home = repository?.url?.replace(/^git\+/u, '').replace(/\.git$/u, '');
  const name = home ? `[${BRAND}](${home})` : BRAND;
  return `\n---\n<sub>${name} ${version ?? ''}, the Skill Key Infrastructure</sub>\n`;
}

// Owner and repository names on GitHub: letters, digits, '-', '_' and '.'.
const REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;

// shields.io static badges use '-' as a separator and '_' as a space, so both are doubled to stay literal.
function shieldsText(text: string): string {
  return encodeURIComponent(text.replaceAll('-', '--').replaceAll('_', '__'));
}

/** Markdown for a README badge that links to the repository's attestations. */
export function publishedByBadge(repository: string, serverUrl: string): string {
  if (!REPOSITORY.test(repository)) throw new Error(`not an owner/repository name: ${JSON.stringify(repository)}`);
  if (!/^https:\/\/[^\s()]+$/u.test(serverUrl)) throw new Error(`not an https server URL: ${JSON.stringify(serverUrl)}`);
  const claim = `published-by ${repository}`;
  const image = `https://img.shields.io/badge/${shieldsText(BRAND)}-${shieldsText(claim)}-blue`;
  return `[![${BRAND}: ${claim}](${image})](${serverUrl.replace(/\/+$/u, '')}/${repository}/attestations)`;
}

/** Summary section after signing: the badge when the attestation was stored, then the footer. */
export function badgeSummary(attestOutcome: string, repository: string, serverUrl: string): string {
  if (attestOutcome !== 'success') return brandFooter();
  return [
    `### Badge for your README`,
    '',
    'It states who published the Skills and links to this repository\'s attestations:',
    '',
    '```markdown',
    publishedByBadge(repository, serverUrl),
    '```',
    brandFooter(),
  ].join('\n');
}

async function main(): Promise<void> {
  const summary = badgeSummary(process.env.MAGO_ATTEST_OUTCOME ?? '', process.env.GITHUB_REPOSITORY ?? '', process.env.GITHUB_SERVER_URL ?? '');
  process.stdout.write(summary);
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, summary);
}

if (isMainModule(import.meta.url)) {
  main().catch((error: unknown) => {
    // The badge is a convenience: a problem here never fails a publish that already signed.
    process.stdout.write(`::warning title=${BRAND} badge::${(error as Error).message.replace(/[\r\n%]/gu, ' ')}\n`);
  });
}
