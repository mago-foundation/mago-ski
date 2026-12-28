import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, readFile, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { CAN_SYMLINK_FILE, DIR_SYMLINK_TYPE, tempDir, writeSkill } from './helpers.ts';

// One CLI round trip per 0.5.0 command: exit codes, flags and the --log file.
const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const run = (args: string[]) => {
  const r = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
};
const RULES = 'admission_version: mago.admission/v0\ndefault: REQUIRE_REVIEW\nrules:\n  - id: no-shell\n    when: { capabilities: { shell: true } }\n    action: BLOCK\n    reason: "no shell  here"\n';

test('0.5.0 commands: check, admit (with --log), admission check, attestation; flags they do not take are refused', async (t) => {
  const dir = await tempDir(t);
  const skill = await writeSkill(dir, 'demo', { 'SKILL.md': '---\nname: demo\ndescription: d\n---\nUse https://x.example\n' });
  const rules = path.join(dir, 'rules.yaml');
  await writeFile(rules, RULES);

  const checked = run(['check', skill]);
  assert.equal(checked.code, 0, checked.stderr);
  assert.equal(run(['check', skill, '--require-manifest']).code, 1);
  assert.equal(run(['digest', skill, '--explain']).code, 0);

  const log = path.join(dir, 'admit.jsonl');
  const admitted = run(['admit', skill, '--rules', rules, '--log', log]);
  assert.equal(JSON.parse(admitted.stdout).action, 'REQUIRE_REVIEW');
  assert.equal((await readFile(log, 'utf8')).split('\n').filter(Boolean).length, 1);
  const link = path.join(dir, 'link.jsonl');
  if (CAN_SYMLINK_FILE) {
    await symlink(path.join(dir, 'elsewhere.jsonl'), link);
  } else {
    const elsewhereDir = path.join(dir, 'elsewhere-dir');
    await mkdir(elsewhereDir);
    await symlink(elsewhereDir, link, DIR_SYMLINK_TYPE);
  }
  assert.notEqual(run(['admit', skill, '--rules', rules, '--log', link]).code, 0); // a link is refused, never followed

  assert.equal(run(['admission', 'check', rules]).code, 0);
  for (const help of [['attestation', '--help'], ['admission', '--help']]) assert.equal(run(help).code, 0);

  // Usage errors exit 2, not 1 (NOT_VERIFIED) or silently ignored
  assert.equal(run(['attestation', 'verify', skill]).code, 2);
  assert.equal(run(['admit', skill, '--rules', rules, '--require-manifest']).code, 2);
  assert.equal(run(['verify', skill, '--explain']).code, 2);
});
