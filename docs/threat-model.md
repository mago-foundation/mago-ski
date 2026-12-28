# Threat model

mago-ski answers one question: **is the Skill this agent is about to use the exact version someone in my organization approved, and is that approval still valid?** It does not decide whether a Skill is safe or benign.

## What it protects against

| Threat | How |
|---|---|
| **Silent update ("rug pull")**: a Skill that was fine is changed, possibly by one sentence, and the agent picks up the new version | The tree digest ([`mago.skill-tree/v3`](spec/skill-tree-v3.md)) covers every byte of covered files across Linux, macOS and Windows; excluded files are not approved. Any change to covered bytes, including prose-only changes with identical capabilities, gives `UNAPPROVED_CHANGE` until someone approves the new version |
| **Unreviewed Skills**: a Skill installed outside any review process (`npx skills`, copied into `~/.agents/skills`, auto-updated) | No certificate, `NO_CERTIFICATE`. The Pi host does not advertise it and refuses its files in enforce mode |
| **Rogue or over-reaching approver**: someone signs with a key the organization never authorized, or an authorized team approves outside its area | Hosts trust only the pinned root. Approver keys must be in the root-signed trust root, and scopes limit which Skill names each key may approve: `UNTRUSTED_SIGNER` |
| **Compromised approver key** | Revoking the key invalidates every certificate it signed: `REVOKED`. This takes effect on each host once it has the updated revocation list (see *Revocation timing* below) |
| **Bad version discovered after approval** | Revoking the digest: `REVOKED` |
| **Stale trust**: keeping a host on an old revocation list or trust root | Revocation lists expire (30 days by default). The host state file rejects older versions: `UNVERIFIABLE` (rollback) |
| **Swap after verification**: a file replaced between the check and its use | The Pi host re-hashes each Skill file on read against the certificate's file list, expands `/skill:` from the bytes it verified, and re-verifies before `grep` and shell commands that touch a Skill |
| **Hiding the instructions from the digest**: `.skilldigestignore` listing `SKILL.md` | Rejected. `SKILL.md` is always covered, and certificates without it are `UNVERIFIABLE` |
| **Exposing uncovered files**: `.git`, ignored files, or an unused in-tree certificate file in a verified Skill | The Pi host refuses `read` of any file not in the certificate and refuses `grep` over Skills that have excluded files. The in-tree certificate counts as safe only when it is the certificate that verified the Skill |
| **Symlinks**: a linked Skill directory, a linked `SKILL.md`, or a link inside a Skill pointing elsewhere | Digests reject symlinks. Discovery (CLI, GitHub Action) reports linked Skills as `UNVERIFIABLE` instead of skipping them, and fails rather than skipping Skills deeper than its search limit. The Pi host matches tool paths both before and after resolving links |
| **Names outside the digest**: a contributor renames a verified Skill's directory, or names files inside an unverified Skill, so that the text reaches the model | The directory path is not covered by the certificate. The Pi host shows a Skill's path to the model only if it is plainly spelled (see the [Pi host](hosts/pi.md)), and removes entries of unverified Skills from `find` and `ls` results |
| **Path aliases**: `@/path`, `file://` URLs, Unicode spaces or filename variants that Pi's tools resolve to a Skill file | The Pi host resolves tool paths the same way Pi's tools do before matching them |
| **Verification errors** | The Pi host fails closed in enforce mode: a Skill that cannot be checked is `UNVERIFIABLE`, and if checking crashes outright, file and shell tools that touch any Skill path are blocked |
| **Pull request trusting itself**: a PR adds its own root or approver | The GitHub Action reads policy, trust root and revocation list from the protected base revision |
| **Compromised root key** (with a v2 policy and a recovery set) | Any `revoke_threshold` recovery keys revoke the root by a signed root event: hosts that read it block every Skill, in shadow mode too. `rotate_threshold` recovery keys and the new root then replace it, without editing host policies. The thief cannot undo or forge either event. Limits: [What each leak allows](spec/root-recovery-v1.md#what-each-leak-allows) |
| **Frozen host** (fed old documents to hide a revoke, with `freshness` on) | A short-lived timestamp names the exact current files; once the newest one expires (24 hours by default), the host trusts nothing until it gets current files |
| **Tampered documents** | Canonical JSON with exact fields and Ed25519 signatures over DSSE: a changed document fails verification. Malformed documents and invalid signatures are `UNVERIFIABLE`; a change caught by an earlier check (for example a different Skill name or signer) reports that check's verdict instead |

## What it does not protect against

- **Malicious first versions and fooled reviewers.** A certificate records a decision; it does not make the decision correct. Review quality is the organization's job.
- **Prompt injection at runtime.** A verified Skill can still be steered by untrusted data it reads (the confused-deputy problem). mago-ski decides admission only: it does not evaluate tool calls, returned data or intent after a Skill is loaded, and no part of mago-ski depends on a runtime enforcement product.
- **Shell commands that reach Skill files indirectly.** In Pi, `bash` and `powershell` are checked by matching Skill paths in the command text. Relative paths after `cd`, globs, variables or encoded paths can evade it. In enforce mode, the guarantees that hold are: unverified Skills are not advertised, `/skill:` cannot load them, and the structured file tools (`read`, `grep`, `edit`, `write`, `find`, `ls`) refuse their files. `find` and `ls` may still list file names inside verified Skills; in an unverified Skill they are removed from the results (a `bash` `ls` or `find` is not filtered). Names of files a verified Skill excludes from its certificate can still appear.
- **Other code in the agent process.** A hostile Pi extension, MCP server or custom tool runs with the same permissions as mago-ski and can read files directly or change the Skill list after mago-ski filters it. Load mago-ski last and only trusted extensions.
- **A compromised host.** Root or same-user malware can change files, the policy, the state file or the extension itself. This includes racing directory replacement between path resolution and reading; the digest re-checks file identity, but a same-user attacker controls the file system.
- **A compromised root key without a recovery set.** With a v1 policy (or a v2 policy without `recovery`), everything chains to the root key, and recovering from a leak means editing every host's policy. Set up [root recovery](spec/root-recovery-v1.md). With it, `rotate_threshold` leaked recovery keys can still take over, and without `freshness` a thief who holds the root key and controls delivery to a host can keep it on an old log.
- **Files excluded from the digest** (`.skilldigestignore`, root `.git`) are not approved. Hosts must not serve them, stage them or expose them as Skill content. The Pi host refuses to read them from a Skill and refuses `grep` over Skills with excluded files, but external tools (such as `git` invoked inside an unpacked archive containing `.git/`) may still act on them unless the installer strips or rejects them before staging (see CVE-2024-32465 and [skill-tree v3](spec/skill-tree-v3.md#host-rules-for-excluded-paths)).
- **Company gate on macOS and Windows.** The CLI, Pi host, Skill Check Action, Skill Publish Action, Approval Check Action and `attestation verify` support Linux, macOS and Windows (`mago.skill-tree/v3`). The company gate (`mago-ski gate …`, for Claude Code and Codex) remains Linux only.
- **Line-ending rewrites on checkout.** Digests hash raw file bytes without normalizing CRLF/LF. Checking out a Skill with `core.autocrlf=true` on Windows changes the bytes on disk and causes `UNAPPROVED_CHANGE` or attestation mismatches until the checkout preserves the original bytes (`core.autocrlf=false`).

## Accepted risks

Findings from security reviews that were kept on purpose. A review that raises one again should say what changed.

| Risk | Why it is kept |
|---|---|
| **`verifySkill` reads `SKILL.md` twice** (once for the digest, once for the name), so a file swapped in between gives a different name | It fails closed: a name that does not match the certificate is refused. Discovery stops at the outer `SKILL.md`, whose digest covers any nested one |
| **Gate: one user can spend the decision socket's rate limit for others** | Telling users apart needs the connecting process's credentials (`SO_PEERCRED`), which Node does not provide. Changing this means a native addon or a different socket design |
| **Gate: revoked Skill generations stay readable on disk** until they are pruned | Sessions admitted before the revocation may still read them. Every new use is refused, in every mode |
| **Gate: the host binary is matched by path, not by inode** | An inode check would refuse every host after a normal upgrade. A process that fakes the path can only be the user's own, which [What it does not protect against](#what-it-does-not-protect-against) already covers |
| **Codex: a user can rename `~/.codex`** to get around `--lock-user-skill-folders` | Listed in the [Codex guide](hosts/codex.md#what-codex-leaves-to-your-organisation); `gate doctor` reports it. Preventing it needs control of the home directory, which the organisation has, not mago-ski |

## Revocation timing

Revocation is not instant everywhere. A host acts on a revocation once it reads the updated list. Until then it accepts its current list for as long as that list is unexpired, so the list's lifetime (30 days by default, set with `--expires`) is the longest a revoked certificate can still pass. Shorten it for high-risk organizations and republish often (`revoke refresh`). The host state file stops a host from being moved back to an older list. In CI there is no state file; the Action reads the list from the protected base revision, so a revocation applies to pull requests once it is merged there. With `freshness` in a v2 policy, the bound drops to the timestamp's `max_lifetime` (24 hours by default): a host that is not given the new list stops trusting the old one when its timestamp expires.

## Assumptions

- The root private key is offline and only its holder can sign trust documents.
- Approver private keys are kept by the people they name; `approve` refuses a key stored inside the Skill directory, and refuses a Skill that contains private-key material in a recognizable format (PEM, PKCS#8, OpenSSH and SSH2 private keys, PGP private key blocks, PuTTY `.ppk` files and age secret keys). This is a best-effort check for accidents, not a general secret scanner.
- The host policy, trust documents and state file are writable only by the user or administrator, not by the code under review. Neither the Pi host nor the CLI reads policy from the project directory (the CLI uses `--policy`, `MAGO_SKI_POLICY` or `~/.mago-ski/policy.json`). The policy may place `decision_log` and `state_file` only inside its own directory.
- Clocks are roughly correct (5 minutes of skew is tolerated for issue times).
