# Skill Publish Action: keyless published-by attestations

A Skill author's release workflow can state, with the repository's own GitHub identity, which exact Skill bytes it published. Nobody has to create or keep a key. On public repositories the statement is recorded in the public Sigstore transparency log, which nobody, including the Mago Foundation, can edit. The statement is verified against public Sigstore infrastructure, not against a Mago server.

A published-by attestation says who published these bytes, from which repository, workflow and commit. It does not say that the Skill is safe.

## Set up

```yaml
# .github/workflows/publish-skills.yml
name: publish skills
on:
  push:
    branches: [main]   # or, to sign only releases: release: {types: [published]}
permissions:
  contents: read
  id-token: write       # lets actions/attest request a short-lived signing certificate
  attestations: write   # lets it store the attestation on GitHub
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: mago-foundation/skill-publish@v0.6.0
```

`mago-foundation/skill-publish` is the GitHub Marketplace listing; it runs `mago-foundation/mago-ski/publish` at the same release, which you can also use directly.

Inputs: `path` and `require-manifest`, as in the [Skill Check Action](skill-check.md). Outputs: `bundle-path` (the Sigstore bundle) and `attestation-url`.

What it does:

1. It runs the Skill Check on every Skill. If any Skill fails, nothing is signed.
2. It writes one in-toto statement. Its subjects are the Skills' tree digests ([skill-tree v3](../spec/skill-tree-v3.md)), and its predicate (`https://magofoundation.dev/attestation/published-by/v1`) records each Skill's path, the SHA-256 of its `SKILL.md`, its USF declaration as read (or why there is none), and its [observed profile](../spec/observed-profile-v2.md).
3. It signs the statement with GitHub's [`actions/attest`](https://github.com/actions/attest) (pinned by commit). On public repositories this uses the public-good Sigstore instance; on private repositories it uses GitHub's own instance (GitHub Enterprise Cloud).

Run it on release, or on pushes to a protected branch, so that the signing workflow cannot be changed by an unreviewed pull request. The Action refuses to run on `pull_request`, `pull_request_target` and `workflow_run` events. Pin it to a full commit SHA rather than a tag.

## Badge

After the attestation is stored, the job summary shows a badge to paste into the Skill repository's README:

```markdown
[![Mago SKI: published-by acme/skills](https://img.shields.io/badge/Mago%20SKI-published--by%20acme%2Fskills-blue)](https://github.com/acme/skills/attestations)
```

The badge states the claim, who published, and links to the repository's attestations, where anyone can download a bundle and check it. It does not say a Skill is verified or safe, and it does not check anything by itself: the attestation for the version you have is what counts. The image is served by shields.io.

## Verifying

Anyone can check an attestation for the bytes they have, in one command:

```sh
npx @mago-foundation/mago-ski attestation verify ./skills/release-notes \
  --repo acme/skills --workflow .github/workflows/publish-skills.yml --repo-id 123456789
```

With only `--repo` (and the optional `--workflow` and `--repo-id`), the command fetches what it needs:

- the repository's published-by attestations for this Skill's tree digest, from GitHub's attestations API (`/repos/OWNER/NAME/attestations/sha256:DIGEST`). Each one is checked in full; the first that passes is reported. No token is needed for public repositories; `GITHUB_TOKEN` or `GH_TOKEN`, when set, is sent to `api.github.com` only, for its higher rate limit;
- Sigstore's trusted root, which Cosign fetches through Sigstore's TUF repository and checks against the root built into Cosign;
- Cosign v3.1.3, downloaded once from its GitHub release into `~/.cache/mago-ski` (or `$XDG_CACHE_HOME/mago-ski`; on Windows, `%LOCALAPPDATA%\mago-ski` when `XDG_CACHE_HOME` is unset) and kept only when its SHA-256 matches the official release checksum. Auto-download covers Linux, macOS and Windows x64 (`win32-x64`); pass `--cosign` on other platforms.

The output's `fetched` list says which of these came from the network. To check offline, pass them yourself: `--bundle` (the Action's `bundle-path` output, or `gh attestation download`), `--trusted-root` (after one online run, Cosign keeps the TUF-checked one at `~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`) and `--cosign`.

The command:

- recomputes the Skill's tree digest from the bytes;
- runs Cosign v3.1.3 (its SHA-256 must match the official release) against the trusted root. Cosign checks the signature, the certificate chain, the transparency-log proof, that the signer is a GitHub Actions workflow of `--repo` (and `--workflow`), that the statement is a published-by statement, and that it names this digest;
- reads the signer's identity from the certificate: repository, numeric repository id, owner id, workflow, commit, ref, trigger and runner. `--repo` must match both the signing workflow's repository and the repository whose code ran (with a reusable workflow from another repository they differ, and the attestation is refused, with or without `--repo`; `admit` applies the same rule), and `--workflow` the top-level workflow. `--repo-id` pins the numeric id. The id survives renames, and a fork or a new repository with the same name cannot have it;
- recomputes the observed profile and the declaration, and reports any difference from what the publisher recorded.

Result: `PUBLISHED_BY` (exit 0) with the facts, `RECORD_MISMATCH` (exit 1) when the record does not match the bytes, or `NOT_VERIFIED` (exit 1) with the reason.

## Limits

- Runs on Linux, macOS and Windows runners. Digests hash raw file bytes without CRLF/LF normalization; on Windows, check out with `git config core.autocrlf false` (or pin line endings in `.gitattributes`) so bytes match Linux and macOS checkouts.
- `--repo` is compared with the workflow identity as GitHub spells it, case included. Prefer `--repo-id`.
- A compromised publisher account or workflow can still publish. Reviews, revocation and the organisation's [admission rules](../spec/admission-v0.md) (preview) limit how far that reaches.
- The statement records what the files contained; it says nothing about whether the Skill is safe.
