# Scan Attest Action (`scan-attest`)

A decoupled composite GitHub Action (**Mago SKI Scan Attest**, `mago-foundation/mago-ski/scan-attest`) that binds an already-generated external static scanner report to a Skill's [`mago.skill-tree/v3`](../spec/skill-tree-v3.md) digest as a signed [`scanned-by/v1`](../spec/scanned-by-v1.md) Sigstore attestation.

**Pure `skill-publish` boundary:** [`mago-foundation/skill-publish`](publish.md) stays 100% pure — it only creates `published-by/v1` attestations with Mago SKI's single runtime dependency (`yaml`) and zero scanner logic. `scan-attest` is a separate, optional layer you invoke only when you want to attest external scanner results.

It records what an external scanner reported about these exact bytes. It does not state that a Skill is safe, trusted, verified, or secure.

## Inputs and outputs

| Kind | Name | Required | Default | Description |
|---|---|---|---|---|
| Input | `skill-dir` | Yes | — | Path to the Skill directory (must resolve inside the workspace) |
| Input | `scanner` | Yes | — | Scanner adapter name (currently `skillspector`) |
| Input | `report` | Yes | — | Path to the scanner's JSON report file (inside workspace or `RUNNER_TEMP`) |
| Input | `fail-on-finding` | No | `'false'` | When `'true'`, exit `1` without signing if the scan is incomplete or the scanner's recommendation is not `"SAFE"` |
| Output | `bundle-path` | — | — | Path to the signed Sigstore bundle |
| Output | `attestation-url` | — | — | URL of the stored attestation on GitHub |

By default (`fail-on-finding: 'false'`), the Action is **attest-only**: it signs findings (including incomplete scans or `"CAUTION"` / `"DO_NOT_INSTALL"` labels) so downstream verifiers and [`mago.admission/v0`](../spec/admission-v0.md) policies see the exact scanner result.

## Security guardrails

- Refuses to run on `pull_request`, `pull_request_target`, and `workflow_run` events (matching `skill-publish`).
- Validates `skill-dir` and `report` with `readRegularFile` (rejects symlinks and directory traversal).
- Runs on **Linux, macOS, and Windows** runners.

## 2-job example workflow (with NVIDIA SkillSpector)

Keep the untrusted scanner in an unprivileged first job (no `id-token: write`, no `attestations: write`), pass only its JSON report artifact to the second job, and run pure `skill-publish` alongside decoupled `scan-attest`.

```yaml
# Copy-pasteable template: see examples/workflows/skillspector-publish-and-attest.yml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<pinned-sha>
        with:
          persist-credentials: false
      - name: Run static SkillSpector scan
        run: uvx --python 3.12 skillspector==2.14.0 scan ./skills/my-skill --no-llm --format json --output report.json
      - uses: actions/upload-artifact@<pinned-sha>
        with:
          name: skillspector-report
          path: report.json

  publish-and-attest:
    needs: scan
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - uses: actions/checkout@<pinned-sha>
        with:
          persist-credentials: false
      - uses: actions/download-artifact@<pinned-sha>
        with:
          name: skillspector-report
      - uses: mago-foundation/skill-publish@v0.6.1
        with:
          path: ./skills/my-skill
      - uses: mago-foundation/mago-ski/scan-attest@v0.6.1
        with:
          skill-dir: ./skills/my-skill
          scanner: skillspector
          report: report.json
```

See the full SHA-pinned example at [`examples/workflows/skillspector-publish-and-attest.yml`](../../examples/workflows/skillspector-publish-and-attest.yml).

## Verifying

```sh
mago-ski attestation verify ./skills/my-skill \
  --type scanned-by \
  --scanner skillspector \
  --repo acme/skills \
  --repo-id 123456789
```

For offline checks, add `--bundle`, `--trusted-root`, and `--cosign`. To enforce scanner findings or freshness bounds (`max_age_days`), pass `--scanned-by BUNDLE` (repeatable) to `mago-ski admit`.

Note: SkillSpector is an independent third-party open-source scanner by NVIDIA. Referencing it here describes technical interoperability only and does not imply partnership, endorsement, or sponsorship.
