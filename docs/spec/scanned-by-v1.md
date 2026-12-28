# Scanned-by attestation v1 (`scanned-by/v1`)

Status: draft, implemented by mago-ski 0.6.0 and later (`src/scanned-by.ts`). Predicate type URI: `https://magofoundation.dev/attestation/scanned-by/v1`.

A `scanned-by/v1` attestation binds one external static scanner's report to one exact Skill tree digest ([`mago.skill-tree/v3`](skill-tree-v3.md)). It records which scanner (name and version) ran in static mode, when it scanned, the SHA-256 of the raw report bytes, and a compact summary of the scanner's own output.

It is an independent, decoupled attestation layer. It does **not** alter [`published-by/v1`](../hosts/publish.md) (which stays pure and scanner-free), and it does **not** state that a Skill is safe, trusted, verified, or secure. In [`mago.admission/v0`](admission-v0.md), a `scanned-by/v1` attestation can only **tighten** a decision — it can never admit a Skill on its own.

## Envelope

An [in-toto Statement v1](https://in-toto.io/Statement/v1) signed inside a Sigstore bundle (for example via GitHub's `actions/attest` in a separate CI job):

- `subject`: one entry naming `skill:<path>` (POSIX `/` separators) with `digest.sha256` equal to the Skill's [`mago.skill-tree/v3`](skill-tree-v3.md) digest (without the `sha256:` prefix).
- `predicateType`: `https://magofoundation.dev/attestation/scanned-by/v1`.

## Predicate

```json
{
  "generator": { "name": "mago-ski", "version": "0.6.0" },
  "scanner": {
    "name": "skillspector",
    "version": "2.14.0",
    "mode": "static",
    "llm_requested": false
  },
  "scanned_at": "2026-12-28T09:07:52Z",
  "skill": {
    "path": "skills/demo",
    "digest": "sha256:<64 hex>"
  },
  "report": {
    "format": "skillspector-json",
    "sha256": "sha256:<64 hex>"
  },
  "summary": {
    "is_complete": true,
    "scanner_recommendation": "SAFE",
    "max_severity": "LOW",
    "issue_count": 0,
    "score": 0
  }
}
```

| Field | Rule |
|---|---|
| `generator` | `{ name: "mago-ski", version: "<semver>" }` |
| `scanner.name` | Lowercase identifier of the external scanner (currently `"skillspector"`) |
| `scanner.version` | Exact upstream scanner version string reported by the tool |
| `scanner.mode` | `"static"` only |
| `scanner.llm_requested` | Must be `false`; runs that requested an LLM are refused |
| `scanned_at` | UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`), used for freshness bounds (OWASP AST07) |
| `skill.path` | Relative path to the Skill directory using POSIX `/` separators |
| `skill.digest` | The Skill's [`mago.skill-tree/v3`](skill-tree-v3.md) digest (`sha256:<64 hex>`) |
| `report.format` | Report format identifier (for SkillSpector: `"skillspector-json"`) |
| `report.sha256` | `sha256:<64 hex>` of the raw report file bytes |
| `summary.is_complete` | Whether the scanner completed its analysis without gaps (gated strictly on the scanner's completeness flag, never a coverage percentage) |
| `summary.scanner_recommendation` | Verbatim upstream label emitted by the scanner (for example `"SAFE"`, `"CAUTION"`, or `"DO_NOT_INSTALL"` from SkillSpector). Preserved as the scanner's own label |
| `summary.max_severity` | Highest severity reported by the scanner |
| `summary.issue_count` | Number of issues in the report |
| `summary.score` | Optional upstream numeric score, recorded as **metadata only** (admission rules forbid score thresholds) |

## Supported scanner adapters

### `skillspector` (`skillspector-json`)

`parseSkillSpectorReport` reads a static JSON report produced by [NVIDIA SkillSpector](https://github.com/NVIDIA/skillspector) (tested with `skillspector==2.14.0`, `--no-llm --format json`):

- Requires `execution_successful === true`.
- Refuses any report where `metadata.llm_requested !== false`.
- Sets `summary.is_complete` strictly from `analysis_completeness.is_complete` — **never** from `coverage_percent` (SkillSpector `2.14.0` can report `coverage_percent: 100.0` while `analysis_completeness.is_complete` is `false`).
- Preserves `risk_assessment.recommendation` verbatim in `summary.scanner_recommendation`, `risk_assessment.severity` in `summary.max_severity`, `issues.length` in `summary.issue_count`, and optional `risk_assessment.score` as metadata only.
- Normalizes `skill.scanned_at` (when present) to UTC `YYYY-MM-DDTHH:MM:SSZ`, or uses the explicit `scannedAt` / current UTC time.

Listing SkillSpector is purely factual interoperability; it does not imply partnership, endorsement, or sponsorship by NVIDIA.

## Generating and verifying

Generate predicate and subject checksums locally (for example, before signing in CI):

```sh
mago-ski scan-attest SKILL_DIR \
  --scanner skillspector \
  --report report.json \
  --out ./out \
  [--root .] \
  [--fail-on-finding]
```

This writes `predicate.json` and `subjects.txt` into `--out`. By default it is **attest-only** and exits `0` even when findings are present (so CI can sign the finding verbatim). With `--fail-on-finding`, it exits `1` when `!summary.is_complete` or `summary.scanner_recommendation !== "SAFE"`.

Verify a `scanned-by/v1` Sigstore bundle against the exact Skill bytes on disk:

```sh
mago-ski attestation verify SKILL_DIR \
  --type scanned-by \
  --repo OWNER/NAME \
  [--workflow .github/workflows/scan.yml] \
  [--repo-id 123456789] \
  [--scanner skillspector] \
  [--bundle bundle.sigstore.json] \
  [--trusted-root trusted_root.json] \
  [--cosign ./cosign]
```

Verification enforces the same Cosign/Sigstore checks as `published-by/v1`: bundle size cap, OIDC issuer (`https://token.actions.githubusercontent.com`), signing and top-level workflow repository match, subject digest equal to the local `mago.skill-tree/v3` digest, and strict predicate schema validation.

## Security invariants

1. **Scanner-agnostic and decoupled:** `mago-foundation/skill-publish` never executes a scanner or parses scanner output.
2. **Digest binding:** A `scanned-by/v1` bundle signed for another `mago.skill-tree/v3` digest is always rejected.
3. **Tighten-only in admission rules:** In [`mago.admission/v0`](admission-v0.md), `scanned_by` conditions can only raise a decision (for example to `FLAG`, `REQUIRE_REVIEW`, or `BLOCK`) — never admit a Skill.
4. **Freshness (OWASP AST07):** `scanned_at` lets admission rules enforce `max_age_days`; future timestamps do not satisfy freshness.
5. **No self-reported verdicts:** Self-declared `scan_status` or `risk_tier` inside a Skill manifest is never trusted in place of a verified `scanned-by/v1` attestation.
