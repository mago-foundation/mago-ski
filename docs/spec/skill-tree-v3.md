# Skill tree digest: `mago.skill-tree/v3`

Status: draft, implemented by mago-ski 0.6.0 and later (supersedes [`mago.skill-tree/v2`](skill-tree-v2.md)). Test vectors: [`tests/vectors/trees.json`](../../tests/vectors/trees.json).

The tree digest identifies the exact contents of a Skill directory across Linux, macOS and Windows. A certificate or `published-by` attestation commits to one tree digest.

## Which files are covered

Start at the Skill root (the directory that holds `SKILL.md`) and walk it recursively.

- Every regular file is covered, except:
  - an ordinary file or directory named `.git` at the root (matched ASCII case-insensitively on all platforms; entry-type validation runs before exclusions, so a root `.git` symbolic link, FIFO, socket, or device is rejected; nested `.git` entries stay covered);
  - the regular file `.mago-ski-cert.json` at the root (the in-tree certificate);
  - paths listed in `.skilldigestignore` at the root (below).
- `.skilldigestignore` itself is covered when present.
- `SKILL.md` at the root is required and always covered. A tree without it is not a Skill and has no digest.
- These make the whole tree **unverifiable** (the digest is not computed):
  - symbolic links (including NTFS symbolic links and directory junctions on Windows), sockets, FIFOs, devices;
  - a path component that is not valid UTF-8, is not in Unicode NFC, is empty, `.` or `..`, contains `/`, `\`, `:` or a control character, ends with a dot or space, or is a reserved Windows device name;
  - two paths that are equal after NFKC normalization and lowercasing (they would collide on case-insensitive file systems);
  - more than 20,000 files, 50,000 entries, depth 64, 64 MiB per file, 256 MiB total, or 4,096 bytes per relative path;
  - a file that changes while it is being read.
- Empty directories and filesystem metadata (owner, timestamps, permissions, POSIX execute bits) are not covered.

## `.skilldigestignore`

UTF-8 text, at most 64 KiB and 256 patterns. Blank lines and lines starting with `#` are skipped. Each other line is one relative POSIX path:

- `name/` excludes the directory `name` and everything under it;
- `name` excludes a file or directory with that exact relative path.

Globs (`* ? [ ] !`), absolute paths, `.` or `..` segments, backslashes, the ignore file itself and `SKILL.md` are rejected.

## Host rules for excluded paths

Excluded paths (root `.git`, `.mago-ski-cert.json`, and paths listed in `.skilldigestignore`) are never approved.

- Hosts must not serve excluded paths, stage them into a runtime Skill directory, or expose them to tools as Skill content.
- The Pi host refuses to read any file inside a Skill that is not in the certificate's file list and refuses `grep` over any Skill that contains excluded files.
- Tools or hosts that unpack a Skill from an archive must strip or reject excluded paths before staging — especially a root `.git` directory, because an unverified `.git/config` (`core.fsmonitor`, `core.hooksPath`) or hook can execute code whenever `git` runs inside that directory even if the host never reads it as Skill content (see Git's advisory for CVE-2024-32465).

## Per-file record

For each covered file:

| Field | Value |
|---|---|
| `path` | Relative path, `/`-separated, UTF-8, NFC |
| `size` | Byte length |
| `sha256` | Lowercase hex SHA-256 of the raw bytes (no line-ending normalization) |

## Digest

1. Sort records by the UTF-8 bytes of `path` (byte order, not locale order).
2. Build `{"files": [...records], "profile": "mago.skill-tree/v3"}`.
3. Serialize as canonical JSON: object keys sorted, no insignificant whitespace, safe integers only, string escaping per [RFC 8785 Section 3.2.2.2](https://www.rfc-editor.org/rfc/rfc8785#section-3.2.2.2) (unescaped UTF-8 outside `U+0000`–`U+001F`, `"`, and `\`; no `\/` escaping; no HTML escaping of `&`, `<`, `>`, or `U+2028`/`U+2029`; reject lone surrogates), and one trailing LF (`0x0a`). Unlike pure RFC 8785 JCS, `mago.skill-tree/v3` appends one trailing LF.
4. The digest is `sha256:` followed by the lowercase hex SHA-256 of those bytes.

Because the digest is computed from the record list, anyone holding a certificate's file list can recompute and check its digest, and a host can verify a single file by comparing its hash with one record.

## Changes from `mago.skill-tree/v2`

- Removed the POSIX `exec` boolean from per-file records. Digests now depend only on relative paths, byte lengths and raw file bytes, so Linux, macOS, Windows (NTFS) and WSL DrvFs mounts produce the same digest for the same bytes.
- POSIX mode bits are not an execution boundary (`sh script.sh` ignores them); script detection in [observed profile v2](observed-profile-v2.md) relies purely on file bytes and names.

## Notes on line endings

Digests hash raw octets without CRLF/LF normalization. On Windows, Git's `core.autocrlf=true` rewrites LF to CRLF on checkout, which changes the file bytes and therefore the digest. When checking out Skills on Windows to verify, approve or publish them, keep the repository bytes unchanged (for example `git config core.autocrlf false`, or pin line endings in `.gitattributes`).
