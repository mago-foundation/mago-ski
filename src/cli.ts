#!/usr/bin/env node
import { isUtf8 } from 'node:buffer';
import { createHash } from 'node:crypto';
import { mkdir, lstat } from 'node:fs/promises';
import path from 'node:path';
import { addApprover, approveSkill, initRoot, removeApprover, renewTrustRoot, updateRevocations } from './admin.ts';
import { parseCertificate } from './certificate.ts';
import { diffSkillTrees } from './diff.ts';
import { checkSkill, type SkillCheck } from './usf-check.ts';
import { applyDeclaration } from './usf-draft.ts';
import { verifyPublishedBy, type VerifyPublishedByOptions } from './published-by.ts';
import { prepareScannedBy, verifyScannedBy, type VerifyScannedByOptions } from './scanned-by.ts';
import { AdmissionRulesError, evaluate, parseRules, replay, type AdmissionRecord, type Facts } from './admission.ts';
import { collectSkillFacts } from './admission-evidence.ts';
import { appendToRegularFile, readRegularFile, writeFileAtomic } from './fs-safe.ts';
import { generateKeyPair, validateKeyId } from './keys.ts';
import {
  appendDecision, decisionRecord, defaultPolicyPath, effectiveMode, findSkillDirs, forbiddenApproverKeys, loadPolicy, loadPolicyTrust, tooDeepResult,
  trustFailureEvent, trustFailureRecord, verifyWithPolicy, type Policy,
} from './policy.ts';
import {
  adoptTrustDocuments, appendRootEvent, buildRecoverySet, currentRootState, describeRootEvent, initRootEventLog, prepareRootEvent,
  recoverySetJson, showRootEvent, signPolicyTimestamp, signRootEvent,
} from './recovery-admin.ts';
import { isMainModule } from './main-module.ts';
import { formatTimestamp } from './time.ts';
import { collectSkillTree, pathsNotCovered, TREE_PROFILE } from './tree-digest.ts';
import { verifyTrustRoot } from './trust-root.ts';
import { resolveSkillName, unverifiable, type VerificationResult } from './verify.ts';
import { createRequire } from 'node:module';
import type { AskAdmin } from './gate/admin-client.ts';
import type { Host } from './gate/instance.ts';
import type { DoctorOptions, InitOptions } from './gate/setup.ts';

const usage = `mago-ski — organization-approved Skill certificates,
           enforced on the agent host

USAGE
  mago-ski <command> [options]

KEYS AND TRUST  (root key holder)
  keygen                 Create an Ed25519 key pair
  root init              Create the trust root and revocation list
  root add-approver      Add or replace an approver
  root remove-approver   Remove an approver
  root renew             Extend the trust root's lifetime
  root show              Verify and print a trust root
  root adopt             Re-sign trust documents with a new root key
  revoke key             Revoke an approver key
  revoke digest          Revoke one approved Skill version
  revoke refresh         Re-sign the revocation list

ROOT RECOVERY  (recovery key holders, timestamp job)
  recovery init          Build the policy's recovery set
  root-events init|prepare-revoke|prepare-rotate|show|sign|append
                         Propose, check, sign and append root events
  timestamp sign         Sign the freshness timestamp

APPROVING SKILLS  (reviewer)
  approve SKILL_DIR      Issue a certificate for a Skill

CHECKING SKILLS
  verify SKILL_DIR       Check one Skill, print its verdict
  verify-all             Check every Skill in the policy
  digest SKILL_DIR       Print a Skill's tree digest
  check SKILL_DIR        Show what a Skill's files contain and check its USF declaration
  scan-attest SKILL_DIR  Prepare a scanned-by/v1 attestation predicate from a static scanner report
  attestation verify SKILL_DIR
                         Check a published-by or scanned-by attestation for a Skill's exact bytes

ADMISSION RULES  (organisation; preview: hosts do not enforce them yet)
  admit SKILL_DIR        Decide whether a Skill is admitted under a rule file
  admission check RULES  Check a rule file
  admission diff OLD NEW Show which logged decisions a new rule file would change
  diff                   Compare two versions of a Skill
  inspect CERTIFICATE    Print a certificate's contents
  policy check           Check a policy the way a host does

COMPANY GATE (Linux, run as root)
  gate init              Write the gate's config, unit and host settings
  gate run               Run the gate service in the foreground (systemd)
  gate trust             Give the running gate the trust documents
  gate install           Install an approved Skill through the gate
  gate uninstall         Remove a Skill from the gate
  gate refresh           Re-read the inbox's trust documents
  gate prune-removed     Drop old entries from the Codex removed-names file
  gate status            Show the running gate's state
  gate doctor            Check an installation, read-only
  Run "mago-ski gate" for the details.

POLICY
  --policy FILE, else $MAGO_SKI_POLICY, else
  ~/.mago-ski/policy.json (never the current directory)

VERDICTS
  VERIFIED  UNAPPROVED_CHANGE  NO_CERTIFICATE
  UNTRUSTED_SIGNER  REVOKED  EXPIRED  UNVERIFIABLE

EXIT CODES
  0  success, or VERIFIED
  1  any other verdict, or re-certification required
     (gate: a doctor FAIL, or the service refused the request)
  2  usage or input error (gate: also a transport error)

Run "mago-ski <command> --help" for a command's options,
and "mago-ski --version" for the version.

A certificate records who approved an exact Skill
version. It does not certify that the Skill is safe.`;

const DURATION_NOTE = 'Durations are a number plus d, h or m, for example 90d, 12h or 30m.';


/* ******************************************************************************************  */
/** Per-command help: `mago-ski <command> --help`. Keys are "command" or "command subcommand". */
/* ******************************************************************************************  */
const COMMAND_HELP: Record<string, string> = {
  keygen: `Usage: mago-ski keygen --private-key FILE --public-key FILE

Creates an Ed25519 key pair for a root key or an approver key.

  --private-key 	FILE	where to write the private key (created with mode 600; must not exist yet)
  --public-key 		FILE	where to write the public key

Keep private keys secret and outside every Skill directory; keygen refuses to write inside one.
Prints the key id (sha256:...), which identifies the key in trust roots and revocations.`,

/* ******************************************************************************************  */
/** Per-command: gate (the company gate, Linux, root)                                          */
/* ******************************************************************************************  */
  gate: `Usage: mago-ski gate <command> [options]      (Linux only)

The company gate is a root service that installs approved Skills and answers the Claude Code and Codex hooks.
Each host (claude-code, codex) has its own instance, named by host.

  init        Write the instance config, hook config, systemd unit and the host's managed settings
  run         Run the service in the foreground (what the systemd unit starts)
  trust       Send the trust root and revocation list to the running gate
  install     Install an approved Skill (a folder and its certificate) through the gate
  uninstall   Remove a Skill from the gate
  refresh     Make the gate re-read its inbox of trust documents
  prune-removed  Drop old entries from the Codex removed-names file
  status      Show the running gate's state
  doctor      Read-only checks of one installation

Every command except status and doctor needs root ("sudo mago-ski gate ..."); status needs root too, because the
admin socket is 0600. Run "mago-ski gate <command> --help" for a command's options.

Exit codes: 0 success; 1 a doctor FAIL, or the gate answered that it refused; 2 usage, input or transport error.

Codex enforcement depends on organisation controls; read docs/hosts/codex.md before enabling enforce.`,

  'gate init': `Usage: mago-ski gate init --host claude-code|codex --root-fingerprint ID [options]

Writes everything an instance needs and creates its folders. Run it again to change the mode or the host binary.
It does not run systemctl; it prints the commands to run.

  --host H                  claude-code or codex
  --root-fingerprint ID     the organisation's root key id (sha256:<64 hex>), as printed by "root init"
  --mode shadow|enforce     default shadow (decisions are logged, nothing is blocked). enforce also applies Claude Code's
                            managed locks to every user of this machine. Codex enforce depends on organisation controls
                            (docs/hosts/codex.md).
  --host-exe PATH           the real host binary (repeatable). Default: claude or codex on the invoking user's login PATH
                            (SUDO_USER) or root's PATH. It must be a root-owned ELF binary.
  --inbox DIR               a folder the gate reads trust-root.json and revocations.json from
  --user-home DIR           Codex: a user's home the profile covers (repeatable). Default: every home in /etc/passwd with
                            uid 1000 or above and a login shell. Each home's Skill roots get deny_read, and its
                            .codex/skills/.system moves to <home>/.codex/mago-ski-backup/system-<UTC>.
  --codex-home DIR          Codex: a non-default CODEX_HOME the profile covers (repeatable)
  --no-deny-read            Codex: leave deny_read out of requirements.toml
  --lock-user-skill-folders Codex: make ~/.agents, ~/.agents/skills and ~/.codex/skills empty, root-owned and immutable
                            (chattr +i) in every listed home. Stops if the attribute cannot be set.
  --new-root                move an installed gate to a new root key (after a root rotation). Needed whenever
                            --root-fingerprint differs from the installed one; without it init refuses. The old root's
                            stored documents are kept, unused. Then restart the service and run gate trust with the
                            documents signed by the new root.
  --force                   move aside (to <file>.mago-ski-bak-<time>) host files that mago-ski did not write, then replace them
  --print                   print every file that would be written and write nothing (no root needed)
  --json                    machine-readable output

Writes (root-owned): /etc/mago-ski/gate/<host>.json, <host>-hook.json, <host>.manifest.json, shared.manifest.json,
/etc/systemd/system/mago-ski-gate@.service and mago-ski-gate@<host>.service.d/paths.conf, and the host's settings
(Claude Code: /etc/claude-code/managed-settings.json; Codex: /etc/codex/requirements.toml and
/etc/codex/managed_config.toml). Creates the state,
generations and managed Skill folders.

Refuses when the installed package, the node that runs the hooks or a host binary could be edited by a user: an
editable hook would let a user bypass the gate. Node must be installed system-wide (a per-user nvm or volta node is refused).
Exit 0 written; 2 refused or failed.`,

  'gate run': `Usage: mago-ski gate run --host claude-code|codex

Runs the gate service for one instance in the foreground, from /etc/mago-ski/gate/<host>.json. This is what the systemd
unit starts. Stops on SIGTERM or SIGINT. If the stores cannot be opened the service stays up and not ready (status says
why; the reason is printed once to stderr). Exits 1 when the service cannot start at all.`,

  'gate trust': `Usage: mago-ski gate trust --host H --trust-root FILE --revocations FILE

Sends the organisation's trust root and revocation list to the running gate (the admin socket). Run it after init, and
whenever either document is renewed (or use an inbox: gate init --inbox DIR, then gate refresh).
Exit 0 accepted or unchanged; 1 the gate refused them (the reason is printed); 2 usage or transport error.`,

  'gate install': `Usage: mago-ski gate install --host H SKILL_DIR --certificate FILE [--name NAME]

Installs an approved Skill version through the running gate: the gate verifies the folder against the certificate,
publishes it and links it into the host's managed Skill folder. NAME defaults to the folder's name.
Prints the digest and the managed path. Exit 0 installed; 1 the gate refused; 2 usage or transport error.`,

  'gate uninstall': `Usage: mago-ski gate uninstall --host H NAME

Hides the Skill from the host and removes it from the gate's records. Exit 0; 1 the gate refused; 2 usage or transport error.`,

  'gate refresh': `Usage: mago-ski gate refresh --host H

Makes the gate re-read its inbox (trust-root.json and revocations.json) now. Needs an instance made with --inbox;
otherwise it prints "no inbox configured" and exits 2. Exit 0; 1 the gate refused; 2 usage or transport error.`,

  'gate prune-removed': `Usage: mago-ski gate prune-removed --host codex [--older-than-days N]

The gate records the Skills it removed in <managed folder>/.mago-ski-removed-names.json (at most 4096 entries; the oldest
go first). This drops entries older than N days (default 90, at least 7), so the file stays below its cap. Blocking rests
on the removed link, so pruning only loses the clear message for an old name.
Exit 0; 1 the gate refused; 2 usage or transport error.`,

  'gate status': `Usage: mago-ski gate status --host H [--json]

Asks the running gate for its state: mode, readiness, trust, revocation-list expiry and decision-log health.
Needs root (the admin socket is 0600). Exit 0; 1 the gate answered that it is not ready; 2 usage or transport error.`,

  'gate doctor': `Usage: mago-ski gate doctor --host H [--json]

Read-only checks of one installation: platform, instance config, host binaries, hook entry and node, folders, the host's
settings (the exact content gate init would write), the service, trust, mode, and two kernel settings. Prints one line per
check: PASS, FAIL, SKIP or WARN. SKIP and WARN never fail the run. Without root the service and trust checks are skipped.
Exit 0 when nothing FAILs; 1 when a check FAILs; 2 usage error.`,

/* ******************************************************************************************  */
/** Per-command: root                                                                          */
/* ******************************************************************************************  */
  root: `Usage: mago-ski root <init | add-approver | remove-approver | renew | show> [options]

Manages the organization's signed trust root (who may approve which Skills).
Run "mago-ski root <subcommand> --help" for details.`,

  /* *************************************** */
  /* 		Per-command "root" -> "root init"    */
  /* *************************************** */
  'root init': `Usage: mago-ski root init --root-key FILE --trust-root OUT --revocations OUT [options]

Creates version 1 of the signed trust root (no approvers yet) and an empty signed revocation list.

  --root-key FILE              the root private key (keep it offline)
  --trust-root OUT             where to write trust-root.json (must not exist yet)
  --revocations OUT            where to write revocations.json (must not exist yet)
  --trust-root-expires DUR     trust root lifetime (default 365d)
  --revocations-expires DUR    revocation list lifetime (default 30d; republish before it expires)

Prints root_fingerprint: put it in every host policy as "root_fingerprint".
${DURATION_NOTE}`,

  /* ******************************************** */
  /* 		Per-command "root" -> "root add-approver  */
  /* ******************************************** */
  'root add-approver': `Usage: mago-ski root add-approver --root-key FILE --trust-root FILE --public-key FILE --name LABEL --scope PATTERN [--scope ...] --expires DUR [options]

Adds (or replaces) an approver and re-signs the trust root with the next version.

  --root-key FILE              the root private key
  --trust-root FILE            the current trust root (updated in place unless --out is given)
  --public-key FILE            the approver's public key
  --name LABEL                 a readable name, shown in verdicts
  --scope PATTERN              Skill names this approver may approve; repeat for several.
                               "*" = every Skill, "docs-*" = names starting with docs-, otherwise an exact name
  --expires DUR                how long the approver key stays valid
  --out FILE                   write the new trust root here instead
  --trust-root-expires DUR     also set a new trust root lifetime
  --policy FILE                refuse keys that hold or held another role in this organisation (recommended)
${DURATION_NOTE}`,

  /* ************************************************* */
  /*		Per-command "root" -> "root remove-approver"   */
    /* *********************************************** */
  'root remove-approver': `Usage: mago-ski root remove-approver --root-key FILE --trust-root FILE --key-id ID [--out FILE] [--trust-root-expires DUR]

Removes an approver and re-signs the trust root. Certificates from that approver stop verifying once hosts read
the new trust root. If the key may be compromised, also revoke it with "mago-ski revoke key".`,

  /*		Per-command "root" -> "root renew"   */
  'root renew': `Usage: mago-ski root renew --root-key FILE --trust-root FILE --expires DUR [--out FILE]

Re-signs the trust root with a new expiry and the same approvers.`,

  /* ************************************** */
  /*		Per-command "root" -> "root show"   */
  /* ************************************** */
  'root show': `Usage: mago-ski root show --trust-root FILE --root-fingerprint ID

Verifies a trust root against the pinned root fingerprint and prints its version, expiry and approvers.`,

/* ******************************************************************************************  */
/** Per-command: revoke                                                                        */
/* ******************************************************************************************  */
  revoke: `Usage: mago-ski revoke <key | digest | refresh> [options]

Updates the organization's signed revocation list. Run "mago-ski revoke <subcommand> --help" for details.`,

  /* *************************************** */
  /*		Per-command "revoke" -> "revoke key" */
  /* *************************************** */
  'revoke key': `Usage: mago-ski revoke key --root-key FILE --revocations FILE --key-id ID --reason TEXT [--expires DUR] [--out FILE]

Revokes an approver key: every certificate it signed stops verifying once hosts read the new list.

  --key-id ID       the approver's key id (sha256:...)
  --reason TEXT     shown in verdicts
  --expires DUR     lifetime of the new list (default 30d)
${DURATION_NOTE}`,

  /* ****************************************** */
  /*		Per-command "revoke" -> "revoke digest" */
  /* ****************************************** */
  'revoke digest': `Usage: mago-ski revoke digest --root-key FILE --revocations FILE --digest sha256:... --reason TEXT [--expires DUR] [--out FILE]

Revokes one approved Skill version (its tree digest), whoever signed it.
${DURATION_NOTE}`,

  /* ******************************************* */
  /*		Per-command "revoke" -> "revoke refresh" */
  /* ******************************************* */
  'revoke refresh': `Usage: mago-ski revoke refresh --root-key FILE --revocations FILE [--expires DUR] [--out FILE]

Re-signs the revocation list with the next version and a new expiry, without changing its entries.
Hosts refuse an expired list, so refresh it before it expires (default lifetime 30d).`,

/* ******************************************************************************************  */
/** Per-command: approve                                                                       */
/* ******************************************************************************************  */
  approve: `Usage: mago-ski approve SKILL_DIR --key FILE --expires DUR --reason TEXT [options]

Issues a certificate for the exact current bytes of a Skill, signed with your approver key.

  --key FILE           your approver private key (must be outside the Skill directory)
  --expires DUR        how long the approval is valid
  --reason TEXT        what you reviewed; stored in the certificate
  --name NAME          Skill name (default: "name" in SKILL.md, else the directory name)
  --previous CERT|DIG  the previously approved certificate or digest, for the update history
  --out FILE           where to write the certificate (default: SKILL_DIR/.mago-ski-cert.json)
  --expect-digest DIG  the digest you reviewed (sha256:...); refuses to sign if the Skill changed since

Refuses a Skill that contains a private key. A certificate records who approved which exact version;
it does not certify that the Skill is safe.
${DURATION_NOTE}`,

/* ******************************************************************************************  */
/** Per-command: verify                                                                        */
/* ******************************************************************************************  */
  verify: `Usage: mago-ski verify SKILL_DIR [--policy FILE] [--name NAME] [--certificate FILE] [--json]

Checks one Skill against the policy's trust root and revocation list, and prints its verdict.

  --policy FILE        policy file (default: $MAGO_SKI_POLICY, which must be absolute, else ~/.mago-ski/policy.json;
                       never a file in the current directory, which the code under review may control)
  --name NAME          Skill name to check (default: "name" in SKILL.md, else the directory name)
  --certificate FILE   also try this certificate
  --json               print the result as JSON

Exit code 0 when VERIFIED, 1 for any other verdict, 2 for usage or input errors.`,
  
  /* ******************************************* */
  /*		Per-command "verify" -> "verify-all"     */
  /* ******************************************* */
  'verify-all': `Usage: mago-ski verify-all [--policy FILE] [--json]

Checks every Skill found under the policy's skill_dirs and prints one line per Skill and a summary.
Exits 1 if any Skill is not VERIFIED, in shadow mode too (shadow mode affects hosts, not this exit code).`,

/* ******************************************************************************************  */
/** Per-command: digest                                                                        */
/* ******************************************************************************************  */
  attestation: `Usage: mago-ski attestation verify SKILL_DIR [--type published-by|scanned-by] [--repo OWNER/NAME] [--bundle FILE] [--trusted-root FILE] [--cosign FILE]

Checks a published-by or scanned-by attestation for a Skill. Run mago-ski attestation verify --help for the options.`,
  'scan-attest': `Usage: mago-ski scan-attest SKILL_DIR --scanner skillspector --report FILE --out DIR [--root DIR] [--fail-on-finding]

Prepares a scanned-by/v1 predicate (predicate.json) and subject checksums (subjects.txt) binding a static
external scanner report to a Skill's exact mago.skill-tree/v3 digest. Stores the scanner's own labels
verbatim; it does not state that a Skill is safe.

  --scanner NAME     scanner adapter name (supported: skillspector)
  --report FILE      path to the raw scanner report file
  --out DIR          output directory for predicate.json and subjects.txt
  --root DIR         base directory for the relative POSIX skill path (default: parent of SKILL_DIR)
  --fail-on-finding  exit 1 when the scan is incomplete or the scanner label is not "SAFE"

By default (attest-only), exits 0 so downstream signing records the finding.`,
  admission: `Usage: mago-ski admission <check | diff> [options]

  check RULES                      lint an admission rule file
  diff OLD NEW --against-log FILE  list the logged decisions NEW would change

Run mago-ski admission check --help or mago-ski admission diff --help for details.`,
  'attestation verify': `Usage: mago-ski attestation verify SKILL_DIR [--type published-by|scanned-by] --repo OWNER/NAME
                                   [--workflow .github/workflows/FILE.yml] [--repo-id ID] [--scanner NAME]
                                   [--bundle FILE] [--trusted-root FILE] [--cosign FILE]

Checks a published-by attestation (default) or a scanned-by/v1 attestation (--type scanned-by) for the
Skill's exact current bytes. With only --repo it fetches what it needs: the repository's attestations
for this digest from GitHub (GITHUB_TOKEN or GH_TOKEN, when set, raises the rate limit), Sigstore's
trusted root through TUF (by Cosign), and the pinned Cosign (downloaded once into ~/.cache/mago-ski,
kept only when its checksum matches). With --bundle, --trusted-root and --cosign it fetches nothing.

For published-by, it recomputes the observed profile and USF declaration and reports any difference.
For scanned-by, it validates the predicate schema, UTC timestamp, static-only scanner metadata and
digest match, and prints the scanner's own recorded labels. It does not say that the Skill is safe.

  --type TYPE          published-by (default) or scanned-by
  --repo OWNER/NAME    the repository that must have signed (as GitHub spells it)
  --bundle FILE        the Sigstore bundle (the Action's bundle-path); default: fetched from GitHub
  --trusted-root FILE  Sigstore trusted root JSON, for an offline check; default: fetched through TUF
  --cosign FILE        Cosign v3.1.3; its SHA-256 must match the official release checksum; default: downloaded
  --workflow PATH      also require this workflow file
  --repo-id ID         also require this numeric repository id (survives renames; a fork or a new
                       repository with the same name has a different id)
  --scanner NAME       for --type scanned-by, also require this scanner name (e.g. skillspector)

Exit 0 when the attestation verifies, 1 when it does not, 2 for usage errors.`,

  admit: `Usage: mago-ski admit SKILL_DIR --rules FILE [--policy FILE] [--published-by BUNDLE] [--scanned-by BUNDLE ...]
                         [--base DIR [--base-published-by BUNDLE]] [--trusted-root FILE --cosign FILE] [--log FILE]

Decides whether the Skill is admitted under an admission rule file (mago.admission/v0). The decision is a
pure function of the facts, the rules and the time: no model and no network.

The facts are computed here: the observed profile and USF declaration from the bytes; a review, when
--policy names an organisation policy whose trust root has a valid certificate for these exact bytes; the
publisher, when --published-by holds a published-by bundle that verifies for these bytes (offline, with
--trusted-root and --cosign); external scanner facts, when one or more --scanned-by bundles verify for
these exact bytes (tightener-only: never a reason to admit). --base names the reviewed version this one
updates (its folder), for non-escalating update rules.

  --log FILE   append the decision and its facts as one JSON line, for "mago-ski admission diff"

Prints the action (ALLOW, LOG_ONLY, FLAG, REQUIRE_REVIEW or BLOCK), the rule that decided it, and what
evidence is missing. Exit 0 when admitted (ALLOW, LOG_ONLY, FLAG), 1 when not, 2 for usage errors.`,

  'admission check': `Usage: mago-ski admission check RULES

Parses and checks an admission rule file: unknown keys, duplicate rule ids, BLOCK and REQUIRE_REVIEW
rules without a reason, ALLOW rules built on capability or scanned_by conditions (they can only make a
decision stricter), score thresholds in scanned_by rules, and ALLOW rules that would admit every Skill.
Prints the rule ids and the file's digest.
Exit 0 when the file is valid, 1 when it is not.`,

  'admission diff': `Usage: mago-ski admission diff OLD NEW --against-log FILE

Re-evaluates every decision in a log written by "mago-ski admit --log" under both rule files, each at the
time it was made, and lists the decisions whose action would change. Run it before switching rules.
Exit 0 when nothing changes, 1 when something would, 2 for usage errors.`,

  check: `Usage: mago-ski check SKILL_DIR [--require-manifest] [--write-declaration]

Prints the Skill's observed profile (mago.observed-profile/v2: websites, scripts and shell code, programs
named in shell code, files not searched) and, when SKILL.md declares its needs in an OWASP Universal Skill
Format manifest, whether the declaration covers the profile. The same check as the Skill Check Action.
It states what the files contain; it does not say that a Skill is safe.

  --require-manifest   fail when SKILL.md has no readable USF declaration
  --write-declaration  write the USF declaration the check shows into SKILL.md: the drafted one for a Skill
                       without a declaration, the updated one (sites and shell: true added, comments and
                       other keys kept) for a declared Skill that fails. Review it with git diff before you
                       commit it. Nothing is written when it would not pass; then not_written says why.

Exit 0 when the check passes, 1 when it fails, 2 for usage or input errors.`,

  digest: `Usage: mago-ski digest SKILL_DIR [--explain]

Prints the Skill's tree digest (sha256:...). --explain also lists every covered file, its size and
hash, and the paths excluded from the digest.`,

/* ******************************************************************************************  */
/** Per-command: diff                                                                          */
/* ******************************************************************************************  */
  diff: `Usage: mago-ski diff --base DIR --candidate DIR

Compares two versions of a Skill: changed files and Markdown sections, line-ending differences, and added
or removed network origins. Exits 1 when the digest changed, since that always needs a new certificate.`,

/* ******************************************************************************************  */
/** Per-command: inspect                                                                       */
/* ******************************************************************************************  */
  inspect: `Usage: mago-ski inspect CERTIFICATE

Prints a certificate's Skill, digest, approver, dates and reason. Checks structure only; use
"mago-ski verify" to check its signature against your trust root.`,

/* ******************************************************************************************  */
/** Per-command: root recovery                                                                 */
/* ******************************************************************************************  */
  'root adopt': `Usage: mago-ski root adopt --root-key FILE --from-root-fingerprint ID --trust-root FILE --revocations FILE [options]

After a rotate root event: re-signs the trust root and revocation list with the new root key. Every approver and
revocation entry is kept, and each document gets the next version. Both files are updated in place.

  --root-key FILE                the new root private key (the rotate event's new root)
  --from-root-fingerprint ID     the root key the current documents are signed by
  --trust-root-expires DUR       new trust root lifetime (default 365d)
  --revocations-expires DUR      new revocation list lifetime (default 30d)

The current documents may have been signed by a leaked key: review the printed approvers before publishing.
${DURATION_NOTE}`,

  recovery: `Usage: mago-ski recovery init --public-key FILE [--public-key ...] --rotate-threshold N --revoke-threshold N

Prints the "recovery" block for a mago.policy/v2 policy: the recovery keys' fingerprints and both thresholds.
Recovery keys only sign root events. Keep each one offline, with a different person, never next to the root key.
1 <= revoke-threshold <= rotate-threshold <= number of keys; 3 keys, rotate 2, revoke 1 is a good default.`,

  'recovery init': `Usage: mago-ski recovery init --public-key FILE [--public-key ...] --rotate-threshold N --revoke-threshold N

Prints the "recovery" block for a mago.policy/v2 policy: the recovery keys' fingerprints and both thresholds.
Recovery keys only sign root events. Keep each one offline, with a different person, never next to the root key.
1 <= revoke-threshold <= rotate-threshold <= number of keys; 3 keys, rotate 2, revoke 1 is a good default.`,

  'root-events': `Usage: mago-ski root-events <init | prepare-revoke | prepare-rotate | show | sign | append> [options]

Manages the root event log: signed, numbered events that revoke or replace the root key.
Run "mago-ski root-events <subcommand> --help" for details.`,

  'root-events init': `Usage: mago-ski root-events init --out FILE

Writes an empty root event log. Publish it next to the trust root: a policy with "recovery" needs the file to exist.`,

  'root-events prepare-revoke': `Usage: mago-ski root-events prepare-revoke --policy FILE --signer-public FILE [--signer-public ...] --reason TEXT --out FILE

Writes an unsigned proposal to revoke the active root key. Hosts that read the event block every Skill, in shadow
mode too, until a rotate event. List every recovery key that will sign (at least revoke_threshold of them).

  --policy FILE          the organization's policy (names the root event log)
  --signer-public FILE   public key of a recovery key that will sign; repeat for several
  --reason TEXT          shown in every host's block message (at most 1024 characters)
  --out FILE             the proposal file (must not exist yet)`,

  'root-events prepare-rotate': `Usage: mago-ski root-events prepare-rotate --policy FILE --new-root-public FILE --signer-public FILE [...] --reason TEXT --out FILE [options]

Writes an unsigned proposal to replace the root key, and optionally the recovery set or the timestamp key.
It must be signed by rotate_threshold keys of the current recovery set, the new set's rotate_threshold keys,
the new root key, and the new timestamp key if one is given.

  --policy FILE                  the organization's policy (names the root event log)
  --new-root-public FILE         the new root public key (may be the current root to change only the other keys)
  --signer-public FILE           public key of a recovery key that will sign; repeat for several
  --new-recovery-public FILE     a key of the new recovery set; repeat for each (default: keep the current set)
  --rotate-threshold N           the new set's rotate threshold (required with --new-recovery-public)
  --revoke-threshold N           the new set's revoke threshold (required with --new-recovery-public)
  --new-timestamp-public FILE    a new timestamp key
  --reason TEXT                  why (at most 1024 characters)
  --out FILE                     the proposal file (must not exist yet)`,

  'root-events show': `Usage: mago-ski root-events show PROPOSAL [--policy FILE]

Prints what a proposal does (action, number, root key, new keys, reason), who has signed and who still must.
With --policy, also checks that it is the next event of the published log. Run it before you sign, and compare
the output with what was agreed through a channel other than the one that delivered the proposal.`,

  'root-events sign': `Usage: mago-ski root-events sign PROPOSAL --key FILE [--policy FILE]

Adds your signature to a proposal, in place, and prints the event you signed and who still has to sign. Refuses a
key the event does not list. With --policy, refuses a proposal that is not the next event of the published log.
Check the event with "mago-ski root-events show" first: your signature covers everything in it.`,

  'root-events append': `Usage: mago-ski root-events append PROPOSAL --policy FILE

Adds a fully signed proposal to the policy's root event log, after checking the whole new log exactly as a host
would. Prepare proposals against the published log, never a private copy: two events with the same number are a
fork, and hosts fail closed on a fork.`,

  timestamp: `Usage: mago-ski timestamp sign --policy FILE --key FILE [--expires DUR] [--version N]

Signs the policy's freshness timestamp: the digests of the root event log, trust root and revocation list as they
are now, with the next version. Run it from an automated job every 6 hours with a 24h lifetime, and publish the
timestamp together with the documents it names.

  --key FILE       the active timestamp private key (keep it away from the root key)
  --expires DUR    lifetime (default 24h; at most the policy's freshness max_lifetime)
  --version N      the version to use, when the current timestamp file cannot be read`,

  'timestamp sign': `Usage: mago-ski timestamp sign --policy FILE --key FILE [--expires DUR] [--version N]

Signs the policy's freshness timestamp: the digests of the root event log, trust root and revocation list as they
are now, with the next version. Run it from an automated job every 6 hours with a 24h lifetime, and publish the
timestamp together with the documents it names.

  --key FILE       the active timestamp private key (keep it away from the root key)
  --expires DUR    lifetime (default 24h; at most the policy's freshness max_lifetime)
  --version N      the version to use, when the current timestamp file cannot be read`,

  policy: `Usage: mago-ski policy check [--policy FILE] [--json]

Loads the policy, walks the root event log, checks the timestamp if "freshness" is set, verifies the trust root and
revocation list against the active root, and prints the active keys and thresholds. Never writes the host state.
Exits 0 when everything checks, 1 otherwise: use it to gate a policy rollout.`,

  'policy check': `Usage: mago-ski policy check [--policy FILE] [--json]

Loads the policy, walks the root event log, checks the timestamp if "freshness" is set, verifies the trust root and
revocation list against the active root, and prints the active keys and thresholds. Never writes the host state.
Exits 0 when everything checks, 1 otherwise: use it to gate a policy rollout.`,
};

/* ******************************************************************************************  */
/* Utility functions for the CLI. */
const require = createRequire(import.meta.url);
type PackageJson = { version?: string };
function readVersion(): string {
    try {
      const pkg = require('#package.json') as PackageJson;
      return pkg.version ?? 'unknown';
    } 
    catch {
      return 'unknown';
    }
  }

/* Usage error thrown for when users misuse the CLI. */
class UsageError extends Error { }

/* Parsed command-line arguments. */
interface Parsed {
  positional: string[];             /// Positional arguments, in order.
  flags: Map<string, string[]>;     /// Flags with values.
  booleans: Set<string>;            /// Boolean flags with no value.
}

/* The actual boolean flags that should take no value. */
const BOOLEAN_FLAGS = new Set(['--require-manifest', '--write-declaration', '--fail-on-finding', '--json', '--explain', '--help', '--force', '--print', '--no-deny-read', '--lock-user-skill-folders', '--new-root']);
/* Only `gate init` takes these; everywhere else they are refused, as before 0.4.0. */
const GATE_INIT_ONLY = new Set(['--force', '--print', '--no-deny-read', '--lock-user-skill-folders', '--new-root']);
/* Accepted only by commands that list them (--json and --help stay accepted everywhere). */
const LISTED_ONLY = new Set([...GATE_INIT_ONLY, '--require-manifest', '--write-declaration', '--fail-on-finding', '--explain']);

/* flags Map: A map of flags to their values. */
function addFlag(flags: Map<string, string[]>, flag: string, value: string): void {
  const values = flags.get(flag) ?? [];
  values.push(value);
  flags.set(flag, values);
}

/* Parses command-line arguments into a Parsed object. */
function parseArgs(args: string[]): Parsed {
  const parsed : Parsed = {
    positional: [],
    flags: new Map(),
    booleans: new Set()
  };

  for (let index = 0; index < args.length; index++) {
    const arg = args[index]!;

    /* 1. If it's a boolean flag, add it to the set of booleans. */
    if (BOOLEAN_FLAGS.has(arg))
      parsed.booleans.add(arg);

    /* 2. If it starts with --, it's a flag with a value. */
    else if (arg.startsWith('--')) {
      const value = args[index + 1];
      
      /* 3. If the value is missing or starts with --, throw an error. */
      if (value === undefined || value.startsWith('--') || value === '')
        throw new UsageError(`Missing value for ${arg}`);

      addFlag(parsed.flags, arg, value);
      index += 1;
    }
    else
      parsed.positional.push(arg);
  }
  
  return parsed;
}

/* Validation function */
function allow(
  parsed: Parsed, 
  allowed: string[] = [], 
  positional: number | { min?: number; max?: number } = 0, 
  repeatable: string[] = []
): void {

  /* Check flags for validity and repeatability. */
  for (const [flag, values] of parsed.flags) {
    if (!allowed.includes(flag))
      throw new UsageError(`Unsupported option ${flag}`);

    if (values.length > 1 && !repeatable.includes(flag))
      throw new UsageError(`${flag} may be given only once`);
  }

  /* Check boolean flags for validity. */
  for (const flag of parsed.booleans)
    if (!allowed.includes(flag) && (LISTED_ONLY.has(flag) || !BOOLEAN_FLAGS.has(flag)))
      throw new UsageError(`Unsupported option ${flag}`);

  /* Check positional arguments count. */
  const count = parsed.positional.length;
  const { min, max } = typeof positional === 'number'
    ? {
      min: positional,
      max: positional
    } : positional;
    
    /* Exact? */
    if (min !== undefined && min === max && count !== min)
      throw new UsageError(`Expected exactly ${min} positional argument(s), got ${count}`);
    /* Under minimum? */
    if (min !== undefined && count < min)
      throw new UsageError(`Expected at least ${min} positional argument(s), got ${count}`);
    /* Over maximum? */
    if (max !== undefined && count > max)
      throw new UsageError(`Expected at most ${max} positional argument(s), got ${count}`);
  }

/* First value of a flag, or throw if missing. */
function one(parsed: Parsed, flag: string): string {
  const value = parsed.flags.get(flag)?.[0];

  if (!value) 
    throw new UsageError(`${flag} is required`);

  return value;
}

/* ******************************************************************************************  */
/* Optional first value of a flag, or undefined if missing. */
function optional(parsed: Parsed, flag: string): string | undefined {
  return parsed.flags.get(flag)?.[0];
}

/* Prints a value as JSON to stdout. */
function print(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function printResult(result: VerificationResult, json: boolean): void {
  if (json) {
    const { files: _files, ...rest } = result;
    process.stdout.write(`${JSON.stringify(rest)}\n`);
    return;
  }
  const mark = result.verdict === 'VERIFIED' ? 'ok' : 'FAIL';
  // A VERIFIED line must not read as "everything in this folder is approved" when the Skill excludes files from its digest.
  const notCovered = result.verdict === 'VERIFIED' ? pathsNotCovered(result.excluded) : [];
  const note = notCovered.length > 0 ? `  (${notCovered.length} path${notCovered.length === 1 ? '' : 's'} not covered by the certificate: ${shownPaths(notCovered)})` : '';
  // The name can be a folder's name when SKILL.md could not be read, and a reason can quote paths: neither may carry a
  // line break or a terminal escape that would draw a second, made-up result line.
  process.stdout.write(`${mark.padEnd(4)} ${result.verdict.padEnd(17)} ${terminalSafe(result.skillName)}  ${terminalSafe(result.reason)}${note}\n`);
}

/** Text from a Skill or its folder, for one terminal line: control, line-separator and bidirectional characters are escaped. */
export function terminalSafe(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu, (c) => `\\u${c.codePointAt(0)!.toString(16).padStart(4, '0')}`);
}

/** Up to three paths, escaped for the terminal (the names come from the Skill). */
function shownPaths(paths: readonly string[]): string {
  return `${paths.slice(0, 3).map(terminalSafe).join(', ')}${paths.length > 3 ? ', ...' : ''}`;
}

function notCoveredNote(paths: readonly string[]): string {
  return `${paths.length} path${paths.length === 1 ? ' is' : 's are'} excluded from the digest by .skilldigestignore (${shownPaths(paths)}).`;
}
/* ******************************************************************************************  */

async function runRoot(
  sub: string | undefined, 
  parsed: Parsed, 
  now: Date
): Promise<number> {
  if (sub === 'init') {
    allow(parsed, ['--root-key', '--trust-root', '--revocations', '--trust-root-expires', '--revocations-expires'], 0);
    const result = await initRoot({
      rootKeyPath: one(parsed, '--root-key'), 
      trustRootOut: one(parsed, '--trust-root'), 
      revocationsOut: one(parsed, '--revocations'), 
      now,
      trustRootExpires: optional(parsed, '--trust-root-expires'), 
      revocationsExpires: optional(parsed, '--revocations-expires'),
    });

    print({
      status: 'ROOT_INITIALIZED', 
      root_fingerprint: result.rootKeyId, 
      trust_root: result.trustRoot, 
      revocations: result.revocations,
      next: 'Store the root private key offline. Put root_fingerprint in each host policy.'
    });
    return 0;
  }

  if (sub === 'add-approver') {
    allow(parsed, ['--root-key', '--trust-root', '--out', '--public-key', '--name', '--scope', '--expires', '--trust-root-expires', '--policy'], 0, ['--scope']);
    const policyFile = optional(parsed, '--policy');
    const forbidden = policyFile === undefined ? undefined : await forbiddenApproverKeys(await loadPolicy(policyFile), now);
    const result = await addApprover({
      rootKeyPath: one(parsed, '--root-key'), 
      trustRootPath: one(parsed, '--trust-root'), 
      out: optional(parsed, '--out'), 
      now,
      trustRootExpires: optional(parsed, '--trust-root-expires'), 
      publicKeyPath: one(parsed, '--public-key'),
      name: one(parsed, '--name'), 
      scopes: parsed.flags.get('--scope') ?? [], 
      expires: one(parsed, '--expires'),
      ...(forbidden ? { forbidden } : {}),
    });
    
    print({ 
      status: 'APPROVER_ADDED', 
      key_id: result.keyId, 
      trust_root_version: result.version, 
      trust_root: result.path 
    });
    return 0;
  }

  if (sub === 'remove-approver') {
    allow(parsed, ['--root-key', '--trust-root', '--out', '--key-id', '--trust-root-expires'], 0);
    const result = await removeApprover({
      rootKeyPath: one(parsed, '--root-key'), 
      trustRootPath: one(parsed, '--trust-root'), 
      out: optional(parsed, '--out'), 
      now,
      trustRootExpires: optional(parsed, '--trust-root-expires'), 
      keyId: validateKeyId(one(parsed, '--key-id'), '--key-id'),
    });
    print({ 
      status: 'APPROVER_REMOVED', 
      trust_root_version: result.version, 
      trust_root: result.path 
    });
    return 0;
  }
  
  if (sub === 'renew') {
    allow(parsed, ['--root-key', '--trust-root', '--out', '--expires'], 0);
    const result = await renewTrustRoot({
      rootKeyPath: one(parsed, '--root-key'),
      trustRootPath: one(parsed, '--trust-root'),
      out: optional(parsed, '--out'),
      now,
      expires: one(parsed, '--expires'),
    });
    print({
      status: 'TRUST_ROOT_RENEWED',
      trust_root_version: result.version,
      trust_root: result.path,
      expires_at: formatTimestamp(result.expiresAt),
    });
    return 0;
  }

  if (sub === 'show') {
    allow(parsed, ['--trust-root', '--root-fingerprint'], 0);
    const trustRoot = verifyTrustRoot(await readRegularFile(one(parsed, '--trust-root'), 'Trust root', 4 * 1024 * 1024),
      validateKeyId(one(parsed, '--root-fingerprint'), '--root-fingerprint'), now);
    print({
      version: trustRoot.version, issued_at: formatTimestamp(trustRoot.issuedAt), expires_at: formatTimestamp(trustRoot.expiresAt),
      root_fingerprint: trustRoot.root.keyId,
      approvers: trustRoot.approvers.map((entry) => ({ name: entry.name, key_id: entry.keyId, scopes: entry.scopes, expires_at: formatTimestamp(entry.expiresAt) })),
    });
    return 0;
  }

  if (sub === 'adopt') {
    allow(parsed, ['--root-key', '--from-root-fingerprint', '--trust-root', '--revocations', '--trust-root-expires', '--revocations-expires'], 0);
    const result = await adoptTrustDocuments({
      rootKeyPath:        one(parsed, '--root-key'),
      fromRootKeyId:      validateKeyId(one(parsed, '--from-root-fingerprint'), '--from-root-fingerprint'),
      trustRootPath:      one(parsed, '--trust-root'),
      revocationsPath:    one(parsed, '--revocations'),
      now,
      trustRootExpires:   optional(parsed, '--trust-root-expires'),
      revocationsExpires: optional(parsed, '--revocations-expires'),
    });
    print({
      status: 'TRUST_DOCUMENTS_ADOPTED',
      root_key_id: result.trustRoot.root.keyId,
      trust_root_version: result.trustRootVersion,
      revocations_version: result.revocationsVersion,
      approvers: result.trustRoot.approvers.map((entry) => ({ name: entry.name, key_id: entry.keyId, scopes: entry.scopes, expires_at: formatTimestamp(entry.expiresAt) })),
      next: 'Review the approvers above (the old key may have been misused), then publish both files.',
    });
    return 0;
  }

  throw new UsageError('Unknown root command; use init, add-approver, remove-approver, renew, show or adopt');
}

async function runRevoke(
  sub: string | undefined, 
  parsed: Parsed, now: Date
): Promise<number> {
  
  const common = ['--root-key', '--revocations', '--out', '--expires'];
  const base = { rootKeyPath: '', revocationsPath: '', now } as const;
  
  if (sub !== 'key' && sub !== 'digest' && sub !== 'refresh') 
    throw new UsageError('Unknown revoke command; use key, digest or refresh');

  if (sub === 'key') 
    allow(parsed, [...common, '--key-id', '--reason'], 0);

  if (sub === 'digest') 
    allow(parsed, [...common, '--digest', '--reason'], 0);

  if (sub === 'refresh') 
    allow(parsed, common, 0);
  
  const result = await updateRevocations({
    ...base,
    rootKeyPath: one(parsed, '--root-key'),
    revocationsPath: one(parsed, '--revocations'),
    ...(optional(parsed, '--out') ? { out: one(parsed, '--out') } : {}),
    ...(optional(parsed, '--expires') ? { expires: one(parsed, '--expires') } : {}),
    ...(sub === 'key' ? { revokeKey: validateKeyId(one(parsed, '--key-id'), '--key-id'), reason: one(parsed, '--reason') } : {}),
    ...(sub === 'digest' ? { revokeDigest: one(parsed, '--digest'), reason: one(parsed, '--reason') } : {}),
  });
  
  print({ 
    status: sub === 'refresh' ? 'REVOCATIONS_REFRESHED' : 'REVOKED', 
    revocations_version: result.version, 
    expires_at: formatTimestamp(result.expiresAt), 
    revocations: result.path 
  });
  return 0;
}

async function runAdmit(parsed: Parsed, now: Date): Promise<number> {
  allow(parsed, ['--rules', '--policy', '--published-by', '--scanned-by', '--base', '--base-published-by', '--trusted-root', '--cosign', '--log'], 1, ['--scanned-by']);
  let rules;
  try {
    rules = parseRules((await readRegularFile(one(parsed, '--rules'), 'Rule file', 256 * 1024)).toString('utf8'));
  } catch (error) {
    if (error instanceof AdmissionRulesError) throw new UsageError(error.message);
    throw error;
  }
  const policyPath = optional(parsed, '--policy');
  const policy = policyPath ? await loadPolicy(policyPath) : undefined;
  const trustedRootPath = optional(parsed, '--trusted-root');
  const cosignPath = optional(parsed, '--cosign');
  if ((trustedRootPath === undefined) !== (cosignPath === undefined)) throw new UsageError('--trusted-root and --cosign go together');
  const sigstore = trustedRootPath && cosignPath ? { trustedRootPath, cosignPath } : undefined;
  const base = optional(parsed, '--base');
  if (base === undefined && optional(parsed, '--base-published-by') !== undefined) throw new UsageError('--base-published-by needs --base');
  const scannedBy = parsed.flags.get('--scanned-by');
  const evidence = (bundle: string | undefined, scans?: string[]) => ({
    ...(policy ? { policy } : {}),
    ...(bundle ? { publishedBy: bundle } : {}),
    ...(scans && scans.length > 0 ? { scannedBy: scans } : {}),
  });
  let facts: Facts;
  try {
    facts = {
      skill: await collectSkillFacts(parsed.positional[0]!, evidence(optional(parsed, '--published-by'), scannedBy), sigstore, now),
      base: base === undefined ? null : await collectSkillFacts(base, evidence(optional(parsed, '--base-published-by')), sigstore, now),
    };
  } catch (error) {
    if (error instanceof RangeError) throw new UsageError(error.message);
    throw error;
  }
  const decision = evaluate(rules, facts, now);
  const logPath = optional(parsed, '--log');
  if (logPath) {
    const record: AdmissionRecord = { decided_at: now.toISOString(), rules_digest: rules.digest, facts, decision };
    // The same line escaping and file checks as the decision log (no links, no pipes, Unicode line breaks escaped).
    const line = JSON.stringify(record).replace(/[\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/gu, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
    await appendToRegularFile(logPath, `${line}\n`, 'Admission log');
  }
  print({
    skill: facts.skill.name, digest: facts.skill.digest, ...decision,
    evidence: {
      reviewed_by: facts.skill.reviewed_by,
      published_by: facts.skill.published_by,
      scanned_by: facts.skill.scanned_by,
      declaration: facts.skill.declaration !== null,
      base: facts.base?.digest ?? null,
    },
    rules_digest: rules.digest,
  });
  return decision.admitted ? 0 : 1;
}

/** Loads the policy named by --policy, else the host default. The checkout being verified never chooses its own root. */
async function loadCliPolicy(
  parsed: Parsed
) {
  
  const explicit = optional(parsed, '--policy');
  let policyPath: string;
  
  try {
    policyPath = explicit ?? defaultPolicyPath();
  } 
  catch (error) {
    throw new UsageError((error as Error).message);
  }
  
  try {
    return await loadPolicy(policyPath);
  } 
  catch (error) {
    const missing = error as NodeJS.ErrnoException;
    if (!explicit && missing?.code === 'ENOENT') {
      throw new UsageError(`No policy at ${policyPath}. Pass --policy FILE, or set MAGO_SKI_POLICY to an absolute path`);
    }
    // Only when the policy file itself is missing; a missing trust root or other input keeps its own error.
    if (missing?.code === 'ENOENT' && missing.path === path.resolve(policyPath)) {
      throw new UsageError(`Policy file not found: ${path.resolve(policyPath)}`);
    }
    throw error;
  }
}

function integerFlag(parsed: Parsed, flag: string): number | undefined {
  const value = optional(parsed, flag);
  if (value === undefined) return undefined;
  if (!/^[0-9]{1,6}$/u.test(value)) throw new UsageError(`${flag} must be a positive integer`);
  return Number(value);
}

async function requiredPolicy(parsed: Parsed): Promise<Policy> {
  one(parsed, '--policy');
  return await loadCliPolicy(parsed);
}

async function runRecovery(sub: string | undefined, parsed: Parsed): Promise<number> {
  if (sub !== 'init') throw new UsageError('Unknown recovery command; use init');
  allow(parsed, ['--public-key', '--rotate-threshold', '--revoke-threshold'], 0, ['--public-key']);
  const rotate = integerFlag(parsed, '--rotate-threshold');
  const revoke = integerFlag(parsed, '--revoke-threshold');
  if (rotate === undefined || revoke === undefined) throw new UsageError('--rotate-threshold and --revoke-threshold are required');
  const keys = parsed.flags.get('--public-key') ?? [];
  if (keys.length === 0) throw new UsageError('--public-key is required');
  const set = await buildRecoverySet({ publicKeyPaths: keys, rotateThreshold: rotate, revokeThreshold: revoke });
  print({ recovery: recoverySetJson(set), next: 'Put "recovery" in each host policy (policy_version "mago.policy/v2"), with "root_events" naming an empty log.' });
  return 0;
}

async function runRootEvents(sub: string | undefined, parsed: Parsed, now: Date): Promise<number> {
  if (sub === 'init') {
    allow(parsed, ['--out'], 0);
    print({ status: 'ROOT_EVENTS_INITIALIZED', root_events: await initRootEventLog(one(parsed, '--out')) });
    return 0;
  }
  if (sub === 'prepare-revoke' || sub === 'prepare-rotate') {
    const common = ['--policy', '--signer-public', '--reason', '--out'];
    if (sub === 'prepare-revoke') allow(parsed, common, 0, ['--signer-public']);
    else allow(parsed, [...common, '--new-root-public', '--new-recovery-public', '--rotate-threshold', '--revoke-threshold', '--new-timestamp-public'], 0, ['--signer-public', '--new-recovery-public']);
    const policy = await requiredPolicy(parsed);
    const prepared = await prepareRootEvent({
      policy,
      action:                 sub === 'prepare-revoke' ? 'revoke' : 'rotate',
      reason:                 one(parsed, '--reason'),
      signerPublicPaths:      parsed.flags.get('--signer-public') ?? [],
      out:                    one(parsed, '--out'),
      now,
      newRootPublicPath:      optional(parsed, '--new-root-public'),
      newRecoveryPublicPaths: parsed.flags.get('--new-recovery-public'),
      rotateThreshold:        integerFlag(parsed, '--rotate-threshold'),
      revokeThreshold:        integerFlag(parsed, '--revoke-threshold'),
      newTimestampPublicPath: optional(parsed, '--new-timestamp-public'),
    });
    print({
      status: 'ROOT_EVENT_PREPARED', proposal: prepared.path, sequence: prepared.event.sequence, action: prepared.event.action,
      root_key_id: prepared.event.rootKeyId, must_be_signed_by: prepared.required,
      next: 'Each listed key holder runs "mago-ski root-events sign PROPOSAL --key FILE"; then "mago-ski root-events append".',
    });
    return 0;
  }
  if (sub === 'show') {
    allow(parsed, ['--policy'], 1);
    const policy = optional(parsed, '--policy') ? await loadCliPolicy(parsed) : undefined;
    const result = await showRootEvent({ proposalPath: parsed.positional[0]!, policy, now });
    print({ event: describeRootEvent(result.event), signatures: result.signed, still_missing: result.missing, ...(policy ? { extends_log: true } : {}) });
    return 0;
  }
  if (sub === 'sign') {
    allow(parsed, ['--key', '--policy'], 1);
    const policy = optional(parsed, '--policy') ? await loadCliPolicy(parsed) : undefined;
    const result = await signRootEvent({ proposalPath: parsed.positional[0]!, keyPath: one(parsed, '--key'), policy, now });
    print({ status: 'ROOT_EVENT_SIGNED', signed_by: result.keyId, event: describeRootEvent(result.event), signatures: result.signed, still_missing: result.missing });
    return 0;
  }
  if (sub === 'append') {
    allow(parsed, ['--policy'], 1);
    const policy = await requiredPolicy(parsed);
    const result = await appendRootEvent({ policy, proposalPath: parsed.positional[0]!, now });
    print({
      status: 'ROOT_EVENT_APPENDED', root_events: result.path, sequence: result.event.sequence, action: result.event.action,
      active_root_key_id: result.walk.activeRootKeyId, root_revoked: result.walk.revoked !== null,
      next: result.walk.revoked
        ? 'Publish the log now. Hosts that read it block every Skill until a rotate event.'
        : 'Publish the log. Then sign a trust root and revocation list with the active root ("mago-ski root adopt") and re-sign the timestamp.',
    });
    return 0;
  }
  throw new UsageError('Unknown root-events command; use init, prepare-revoke, prepare-rotate, show, sign or append');
}

async function runTimestamp(sub: string | undefined, parsed: Parsed, now: Date): Promise<number> {
  if (sub !== 'sign') throw new UsageError('Unknown timestamp command; use sign');
  allow(parsed, ['--policy', '--key', '--expires', '--version'], 0);
  const policy = await requiredPolicy(parsed);
  const result = await signPolicyTimestamp({
    policy, keyPath: one(parsed, '--key'), now, expires: optional(parsed, '--expires'), version: integerFlag(parsed, '--version'),
  });
  print({
    status: 'TIMESTAMP_SIGNED', timestamp: result.path, version: result.timestamp.version,
    expires_at: formatTimestamp(result.timestamp.expiresAt), root_events_count: result.timestamp.rootEvents.count,
    trust_root_version: result.timestamp.trustRoot.version, revocations_version: result.timestamp.revocations.version,
  });
  return 0;
}

async function runPolicyCheck(sub: string | undefined, parsed: Parsed, now: Date): Promise<number> {
  if (sub !== 'check') throw new UsageError('Unknown policy command; use check');
  allow(parsed, ['--policy'], 0);
  const policy = await loadCliPolicy(parsed);
  const trust  = await loadPolicyTrust(policy, now, { recordVersions: false });
  const root   = policy.recovery ? await currentRootState(policy, now).catch(() => null) : null;
  const report: Record<string, unknown> = {
    status:           trust.ok ? 'OK' : trust.rootRevoked ? 'ROOT_REVOKED' : 'TRUST_UNAVAILABLE',
    policy:           policy.path,
    mode:             policy.mode,
    effective_mode:   effectiveMode(policy.mode, trust),
    root_fingerprint: policy.rootKeyId,
    recovery:         policy.recovery !== null,
  };
  if (root) {
    report.active_root_key_id = root.activeRootKeyId;
    report.root_events        = root.count;
    report.recovery_set       = recoverySetJson(root.recovery);
    report.timestamp_key_id   = root.timestampKeyId;
    if (root.revoked) report.revoked_by_event = root.revoked.sequence;
  }
  if (trust.ok) {
    report.trust_root_version  = trust.context.trustRoot.version;
    report.revocations_version = trust.context.revocations.version;
    report.trust_root_expires_at = formatTimestamp(trust.context.trustRoot.expiresAt);
    report.revocations_expires_at = formatTimestamp(trust.context.revocations.expiresAt);
    report.approvers = trust.context.trustRoot.approvers.length;
    if (trust.context.root?.timestamp) {
      report.timestamp_version    = trust.context.root.timestamp.version;
      report.timestamp_expires_at = formatTimestamp(trust.context.root.timestamp.expiresAt);
    }
  } else {
    report.verdict = trust.verdict;
    report.reason  = trust.reason;
  }
  // Without a state file a host remembers nothing between runs, so an older, still valid trust root, revocation list,
  // root event log or timestamp is accepted again. The policy loads, so this is said here, where a setup is checked.
  report.rollback_protection = policy.statePath !== null;
  print(report);
  if (policy.statePath === null)
    process.stderr.write('warning: the policy has no state_file, so this host does not remember the versions it has seen: an older, still valid trust root or revocation list would be accepted again. Add "state_file" to the policy.\n');
  return trust.ok ? 0 : 1;
}

async function runVerify(
  parsed: Parsed, 
  now: Date
): Promise<number> {
  
  allow(parsed, ['--policy', '--name', '--certificate'], 1);
  
  const policy = await loadCliPolicy(parsed);
  const skillDir = parsed.positional[0]!;
  const trust = await loadPolicyTrust(policy, now);
  if (!trust.ok) {
    // A trust failure affects every Skill: one record for the host, not one per Skill.
    const name = optional(parsed, '--name') ?? await resolveSkillName(skillDir).catch(() => path.basename(path.resolve(skillDir)));
    await appendDecision(policy.decisionLogPath, trustFailureRecord(trust, policy.mode, now));
    printResult(unverifiable(path.resolve(skillDir), name, trust.reason, now, trust.verdict), parsed.booleans.has('--json'));
    return 1;
  }
  const result = await verifyWithPolicy(policy, skillDir, {
    now,
    context: trust.context,
    ...(optional(parsed, '--name') ? { skillName: one(parsed, '--name') } : {}),
    ...(optional(parsed, '--certificate') ? { certificate: one(parsed, '--certificate') } : {}),
  });

  await appendDecision(policy.decisionLogPath, decisionRecord(result, policy.mode, 'cli-verify'));
  printResult(result, parsed.booleans.has('--json'));
  return result.verdict === 'VERIFIED' ? 0 : 1;
}

async function runVerifyAll(
  parsed: Parsed, 
  now: Date
): Promise<number> {
  
  allow(parsed, ['--policy'], 0);
  const policy = await loadCliPolicy(parsed);
  
  if (policy.skillDirs.length === 0) 
    throw new UsageError('Policy has no skill_dirs to scan');
  
  const { skillDirs, tooDeep } = await findSkillDirs(policy.skillDirs);
  const trust = await loadPolicyTrust(policy, now);
  if (!trust.ok) {
    // Reported once for the host instead of once per Skill, so it is not buried among identical lines.
    const event = trustFailureEvent(trust);
    await appendDecision(policy.decisionLogPath, trustFailureRecord(trust, policy.mode, now));
    if (parsed.booleans.has('--json'))
      process.stdout.write(`${JSON.stringify({ event, verdict: trust.verdict, reason: trust.reason, skills: skillDirs.length + tooDeep.length })}\n`);
    else
      process.stdout.write(`FAIL ${event.toUpperCase()}  ${trust.reason}\n0/${skillDirs.length + tooDeep.length} Skills VERIFIED (mode: ${effectiveMode(policy.mode, trust)})\n`);
    return 1;
  }
  
  let failures = 0;
  const results: VerificationResult[] = [];
  for (const skillDir of skillDirs) {
    results.push(await verifyWithPolicy(policy, skillDir, { now, context: trust.context }));
  }
  
  for (const directory of tooDeep) 
    results.push(tooDeepResult(directory, now));
  
  for (const result of results) {
    if (result.verdict !== 'VERIFIED')
      failures += 1;

    await appendDecision(policy.decisionLogPath, decisionRecord(result, policy.mode, 'cli-verify-all'));
    printResult(result, parsed.booleans.has('--json'));
  }
  
  if (!parsed.booleans.has('--json'))
    process.stdout.write(`${results.length - failures}/${results.length} Skills VERIFIED (mode: ${policy.mode})\n`);
  
  return failures === 0 ? 0 : 1;
}

/* ******************************************************************************************  */
/* `mago-ski gate ...`: the gate modules load only when used.  */
/* ******************************************************************************************  */

/* Test seams: production passes none (base "/", root uid 0, the real platform, the real admin client). */
export interface GateCliSeams extends Pick<InitOptions, 'base' | 'rootUid' | 'platform' | 'installRoot' | 'nodePath' | 'envPath' | 'checkExec' | 'resolveHostExe' | 'chattr' | 'isImmutable'> {
  /** The calling uid (default process.getuid()). */
  uid?: number;
  ask?: AskAdmin;
  /** `gate run` stops when this settles (default: SIGTERM or SIGINT). */
  stop?: Promise<void>;
  doctor?: Pick<DoctorOptions, 'somaxconn' | 'procMounts' | 'codexVersion' | 'isImmutable'>;
}

const GATE_SUBS = ['init', 'run', 'trust', 'install', 'uninstall', 'refresh', 'prune-removed', 'status', 'doctor'];

/* Only the listed boolean flags are accepted (--help is handled before). */
function onlyBooleans(parsed: Parsed, accepted: string[]): void {
  for (const flag of parsed.booleans)
    if (!accepted.includes(flag))
      throw new UsageError(`Unsupported option ${flag}`);
}

function gateHost(parsed: Parsed): Host {
  const host = one(parsed, '--host');
  if (host !== 'claude-code' && host !== 'codex')
    throw new UsageError('--host must be claude-code or codex');
  return host;
}

async function runGate(sub: string | undefined, parsed: Parsed, seams: GateCliSeams): Promise<number> {
  if (!sub || !GATE_SUBS.includes(sub))
    throw new UsageError(`Unknown gate command: ${sub ?? '(none)'}. Run "mago-ski gate --help".`);
  const { assertGatePlatform } = await import('./gate/proc.ts');
  assertGatePlatform(seams.platform);

  const isRoot = (seams.uid ?? process.getuid?.() ?? -1) === (seams.rootUid ?? 0);
  const needRoot = (): void => {
    if (!isRoot)
      throw new Error('the gate is administered as root; run this with sudo');
  };
  const json = parsed.booleans.has('--json');
  const out = (line: string): void => { process.stdout.write(`${line}\n`); };
  const setup = await import('./gate/setup.ts');
  const inst = await import('./gate/instance.ts');
  const { askAdmin, checkAdminSocket } = await import('./gate/admin-client.ts');
  /* The real client first checks that the admin socket folder and the socket are root's (item 5). */
  const ask: AskAdmin = seams.ask ?? (async (socketPath, command, deadlineMs) => {
    await checkAdminSocket(path.dirname(socketPath), seams.rootUid ?? 0);
    return await askAdmin(socketPath, command, deadlineMs);
  });
  const base = seams.base ?? '/';
  const uid = seams.rootUid ?? 0;
  /* The instance config; a missing one is a usage error (exit 2) with the command that makes it. */
  const loadInstance = async (host: Host) => {
    try {
      return await inst.readInstanceConfig(inst.instancePaths(host, base).instance, uid);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === 'ENOENT')
        throw new Error(inst.missingInstanceMessage(host));
      throw error;
    }
  };

  switch (sub) {
    case 'init': {
      allow(parsed, ['--host', '--root-fingerprint', '--mode', '--host-exe', '--inbox', '--user-home', '--codex-home', '--force', '--print', '--no-deny-read', '--lock-user-skill-folders', '--new-root'], 0, ['--host-exe', '--user-home', '--codex-home']);
      onlyBooleans(parsed, ['--force', '--print', '--json', '--no-deny-read', '--lock-user-skill-folders', '--new-root']);
      const mode = optional(parsed, '--mode');
      if (mode !== undefined && mode !== 'shadow' && mode !== 'enforce')
        throw new UsageError('--mode must be shadow or enforce');
      const printOnly = parsed.booleans.has('--print');
      if (!printOnly) needRoot();
      const inbox = optional(parsed, '--inbox');
      const plan = await setup.planInit({
        host: gateHost(parsed), rootFingerprint: one(parsed, '--root-fingerprint'),
        ...(mode ? { mode } : {}), ...(parsed.flags.get('--host-exe') ? { hostExes: parsed.flags.get('--host-exe')! } : {}),
        ...(inbox ? { inbox } : {}),
        ...(parsed.flags.get('--user-home') ? { userHomes: parsed.flags.get('--user-home')! } : {}),
        ...(parsed.flags.get('--codex-home') ? { codexHomes: parsed.flags.get('--codex-home')! } : {}),
        ...(parsed.booleans.has('--no-deny-read') ? { noDenyRead: true } : {}),
        ...(parsed.booleans.has('--lock-user-skill-folders') ? { lockUserSkillFolders: true } : {}),
        ...(parsed.booleans.has('--new-root') ? { newRoot: true } : {}),
        ...(seams.chattr ? { chattr: seams.chattr } : {}), ...(seams.isImmutable ? { isImmutable: seams.isImmutable } : {}),
        ...(seams.base !== undefined ? { base: seams.base } : {}), ...(seams.rootUid !== undefined ? { rootUid: seams.rootUid } : {}),
        ...(seams.platform ? { platform: seams.platform } : {}), ...(seams.installRoot ? { installRoot: seams.installRoot } : {}),
        ...(seams.nodePath ? { nodePath: seams.nodePath } : {}), ...(seams.envPath ? { envPath: seams.envPath } : {}),
        ...(seams.checkExec !== undefined ? { checkExec: seams.checkExec } : {}),
        ...(seams.resolveHostExe ? { resolveHostExe: seams.resolveHostExe } : {}),
      });
      if (printOnly) {
        if (json)
          print(plan.files.map((f) => ({ path: f.path, mode: f.mode.toString(8).padStart(4, '0'), content: f.content })));
        else
          for (const f of plan.files)
            out(`# ${f.path} (mode ${f.mode.toString(8).padStart(4, '0')})\n${f.content}`);
        for (const problem of plan.problems)
          process.stderr.write(`warning: ${problem}\n`);
        for (const foreign of plan.foreign)
          process.stderr.write(`note: ${foreign} exists and was not written by mago-ski; init would refuse unless --force is given\n`);
        if (plan.rootChange)
          process.stderr.write(`note: init would move this gate from root ${plan.rootChange.from} to ${plan.rootChange.to}\n`);
        for (const a of plan.actions)
          process.stderr.write(a.kind === 'move-system' ? `note: init would move ${a.from} to ${a.to}\n` : `note: init would lock the user Skill folders of ${a.home} (empty, root-owned, chattr +i)\n`);
        return plan.problems.length > 0 ? 1 : 0; // init would refuse these: everything is printed first, then the exit code says so
      }
      for (const a of plan.actions)
        if (!json) out(a.kind === 'move-system' ? `will move ${a.from} -> ${a.to}` : `will lock the user Skill folders of ${a.home} (empty, root-owned, chattr +i)`);
      const result = await setup.applyInit(plan, { force: parsed.booleans.has('--force'), base, rootUid: uid, ...(seams.chattr ? { chattr: seams.chattr } : {}), ...(seams.isImmutable ? { isImmutable: seams.isImmutable } : {}) });
      if (json)
        print({ host: plan.host, mode: plan.mode, ...(plan.rootChange ? { root_change: plan.rootChange } : {}), host_exes: plan.hostExes, written: result.written, created: result.dirs, moved_aside: result.backups, moved_system: result.movedSystem, locked: result.locked, next: plan.next });
      else {
        for (const b of result.backups) out(`moved ${b.from} -> ${b.to}`);
        for (const d of result.dirs) out(`created ${d}`);
        for (const w of result.written) out(`wrote ${w}`);
        for (const m of result.movedSystem) out(`moved ${m.from} -> ${m.to}`);
        for (const l of result.locked) out(`locked ${l}`);
        out(`host binaries: ${plan.hostExes.join(', ')}`);
        if (plan.rootChange) out(`root: moved from ${plan.rootChange.from} to ${plan.rootChange.to}. The old root's stored documents are kept and no longer used. After the restart, nothing is accepted until gate trust sends the new root's documents${plan.mode === 'enforce' ? '; until then every Skill is blocked' : ''}.`);
        out(`mode: ${plan.mode}${plan.mode === 'shadow' ? ' (nothing is blocked; re-run with --mode enforce to enforce)' : ''}`);
        if (plan.host === 'codex' && plan.mode === 'enforce') out(setup.CODEX_ENFORCE_NOTE);
        out('next:');
        for (const n of plan.next) out(`  ${n}`);
      }
      return 0;
    }

    case 'run': {
      allow(parsed, ['--host'], 0);
      onlyBooleans(parsed, []);
      needRoot();
      const host = gateHost(parsed);
      const p = inst.instancePaths(host, base);
      const cfg = await loadInstance(host);
      if (cfg.host !== host)
        throw new Error(`${p.instance} is for host ${cfg.host}`);
      const { createGateService } = await import('./gate/service.ts');
      const service = createGateService(inst.instanceToServiceConfig(cfg, uid));
      try {
        await service.start();
      } catch (error) {
        process.stderr.write(`mago-ski gate: cannot start: ${(error as Error)?.message ?? 'failed'}\n`);
        await service.stop().catch(() => {}); // a listener that did start must not keep the process alive
        return 1;
      }
      if (service.startError)
        process.stderr.write(`mago-ski gate: running but not ready: ${service.startError}\n`);
      process.stderr.write(`mago-ski gate: ${host} (${cfg.mode}) listening on ${service.sockets.decision}\n`);
      await (seams.stop ?? new Promise<void>((resolve) => { process.once('SIGTERM', () => resolve()); process.once('SIGINT', () => resolve()); }));
      await service.stop();
      return 0;
    }

    case 'doctor': {
      allow(parsed, ['--host'], 0);
      onlyBooleans(parsed, ['--json']);
      const checks = await setup.doctor(gateHost(parsed), {
        base, rootUid: uid, ...(seams.ask ? { ask: seams.ask } : {}),
        ...(seams.uid !== undefined ? { uid: seams.uid } : {}),
        ...(seams.platform ? { platform: seams.platform } : {}), ...(seams.installRoot ? { installRoot: seams.installRoot } : {}),
        ...(seams.nodePath ? { nodePath: seams.nodePath } : {}), ...(seams.envPath ? { envPath: seams.envPath } : {}),
        ...(seams.checkExec !== undefined ? { checkExec: seams.checkExec } : {}),
        ...(seams.doctor ?? {}),
      });
      if (json)
        print(checks);
      else
        for (const c of checks) out(`${c.result} ${c.check}: ${c.detail}`);
      return checks.some((c) => c.result === 'FAIL') ? 1 : 0;
    }
  }

  // The remaining commands talk to the running service's admin socket.
  const talk = async (host: Host, command: Record<string, unknown>) => {
    const cfg = await loadInstance(host);
    if (cfg.host !== host)
      throw new Error(`the instance config is for host ${cfg.host}`);
    return { cfg, reply: await ask(`${cfg.admin_socket_dir}/admin.sock`, command) };
  };
  const refused = (error: string): number => {
    process.stderr.write(`mago-ski gate: the gate refused: ${error}\n`);
    return 1;
  };
  const b64 = async (file: string, label: string): Promise<string> => (await readRegularFile(file, label, 4 * 1024 * 1024)).toString('base64');

  switch (sub) {
    case 'trust': {
      allow(parsed, ['--host', '--trust-root', '--revocations'], 0);
      onlyBooleans(parsed, []);
      needRoot();
      const { reply } = await talk(gateHost(parsed), {
        cmd: 'accept-trust', trust_root_b64: await b64(one(parsed, '--trust-root'), 'Trust root'), revocations_b64: await b64(one(parsed, '--revocations'), 'Revocation list'),
      });
      if (!reply.ok) return refused(reply.error);
      out(reply['changed'] === false ? 'trust: unchanged' : 'trust: accepted');
      return 0;
    }
    case 'install': {
      allow(parsed, ['--host', '--certificate', '--name'], 1);
      onlyBooleans(parsed, []);
      needRoot();
      const dir = path.resolve(parsed.positional[0]!);
      const name = optional(parsed, '--name') ?? path.basename(dir);
      const { cfg, reply } = await talk(gateHost(parsed), {
        cmd: 'install', skill_name: name, source_dir: dir, certificate_b64: await b64(one(parsed, '--certificate'), 'Certificate'),
      });
      if (!reply.ok) return refused(reply.error);
      out(`installed ${name} digest=${String(reply['digest'])} path=${path.join(cfg.managed_dir, name)}`);
      return 0;
    }
    case 'uninstall': {
      allow(parsed, ['--host'], 1);
      onlyBooleans(parsed, []);
      needRoot();
      const { reply } = await talk(gateHost(parsed), { cmd: 'uninstall', skill_name: parsed.positional[0]! });
      if (!reply.ok) return refused(reply.error);
      out(`uninstalled ${parsed.positional[0]}`);
      return 0;
    }
    case 'prune-removed': {
      allow(parsed, ['--host', '--older-than-days'], 0);
      onlyBooleans(parsed, []);
      needRoot();
      const raw = optional(parsed, '--older-than-days');
      if (raw !== undefined && !/^[0-9]{1,5}$/u.test(raw))
        throw new UsageError('--older-than-days must be a whole number of days');
      const { reply } = await talk(gateHost(parsed), { cmd: 'prune-removed', ...(raw !== undefined ? { older_than_days: Number(raw) } : {}) });
      if (!reply.ok) return refused(reply.error);
      out(`pruned ${String(reply['pruned'])} removed name(s); ${String(reply['remaining'])} remain`);
      return 0;
    }
    case 'refresh': {
      allow(parsed, ['--host'], 0);
      onlyBooleans(parsed, []);
      needRoot();
      const { reply } = await talk(gateHost(parsed), { cmd: 'refresh' });
      if (!reply.ok) {
        if (reply.error === 'no inbox configured') {
          process.stderr.write('mago-ski gate: no inbox configured (re-run gate init with --inbox DIR)\n');
          return 2;
        }
        return refused(reply.error);
      }
      out(`refresh: ${String(reply['result'])}`);
      return 0;
    }
    default: { // status
      allow(parsed, ['--host'], 0);
      onlyBooleans(parsed, ['--json']);
      if (!isRoot)
        throw new Error('gate status needs root: the admin socket is readable only by root; run this with sudo');
      const { reply } = await talk(gateHost(parsed), { cmd: 'status' });
      if (!reply.ok) return refused(reply.error);
      const exit = reply['ready'] === true ? 0 : 1;
      if (json) {
        print(reply);
        return exit;
      }
      const log = (reply['log'] ?? {}) as Record<string, unknown>;
      out(`mode: ${String(reply['mode'])}`);
      out(`ready: ${String(reply['ready'])}`);
      out(`trust: ${String(reply['trust'])}`);
      out(`revocation list valid until: ${String(reply['revocationsExpiresAt'])}`);
      out(`decision log: ${String(log['state'])}`);
      // Shown only when present: what hosts can still see although it should not be served.
      const names = (v: unknown): string[] => (Array.isArray(v) ? v.map((x) => (typeof x === 'string' ? x : String((x as Record<string, unknown> | null)?.['name']))) : []);
      if (typeof reply['reconcileError'] === 'string') out(`reconcile error: ${reply['reconcileError']}`);
      if (names(reply['unrecorded']).length > 0) out(`no install record (hosts can load these): ${names(reply['unrecorded']).join(', ')}`);
      if (names(reply['wouldUninstall']).length > 0) out(`would uninstall in enforce mode (expired or no longer matching): ${names(reply['wouldUninstall']).join(', ')}`);
      return exit;
    }
  }
}

export async function runCli(
  argv: string[] = process.argv.slice(2), 
  now: Date = new Date(),
  gateSeams: GateCliSeams = {}
): Promise<number> {

  if (argv[0] === '--version' || argv[0] === '-V' || argv[0] === 'version') {
    process.stdout.write(`mago-ski ${readVersion()}\n`);
    return 0;
  }
  
  // "mago-ski help verify" is the same as "mago-ski verify --help".
  if (argv[0] === 'help' && argv.length > 1) 
    argv = [...argv.slice(1), '--help'];
  
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    process.stdout.write(`${usage}\n`);
    return 0;
  }
  
  const [command, maybeSub] = argv;
  if (command === 'gate' && argv.length === 1) {
    process.stdout.write(`${COMMAND_HELP['gate']}\n`);
    return 0;
  }
  if (argv.slice(1).some((arg) => arg === '--help' || arg === '-h')) {
    const sub = maybeSub && !maybeSub.startsWith('-') ? `${command} ${maybeSub}` : undefined;
    const text = (sub && COMMAND_HELP[sub]) ?? COMMAND_HELP[command!];
    
    if (!text) 
      throw new UsageError(`Unknown command: ${command}`);
    
    process.stdout.write(`${text}\n`);
    return 0;
  }

  const hasSub = ['root', 'revoke', 'recovery', 'root-events', 'timestamp', 'policy', 'gate', 'attestation', 'admission'].includes(command!);
  const parsed = parseArgs(argv.slice(hasSub ? 2 : 1));
  switch (command) {
    case 'keygen': {
      allow(parsed, ['--private-key', '--public-key'], 0);
      
      const pair = await generateKeyPair(one(parsed, '--private-key'), one(parsed, '--public-key'));
      print({ status: 'KEY_CREATED', key_id: pair.keyId, private_key: pair.privatePath, public_key: pair.publicPath });
      
      process.stderr.write('Keep the private key secret and outside any Skill directory.\n');
      return 0;
    }

    case 'root':
      return await runRoot(maybeSub, parsed, now);
    case 'revoke':
      return await runRevoke(maybeSub, parsed, now);
    case 'recovery':
      return await runRecovery(maybeSub, parsed);
    case 'root-events':
      return await runRootEvents(maybeSub, parsed, now);
    case 'timestamp':
      return await runTimestamp(maybeSub, parsed, now);
    case 'policy':
      return await runPolicyCheck(maybeSub, parsed, now);
    case 'gate':
      return await runGate(maybeSub, parsed, gateSeams);
    case 'approve': {
      allow(parsed, ['--key', '--expires', '--reason', '--name', '--previous', '--out', '--expect-digest'], 1);
      const result = await approveSkill({
        skillDir: parsed.positional[0]!, 
        approverKeyPath: one(parsed, '--key'), 
        now, 
        expires: one(parsed, '--expires'),
        reason: one(parsed, '--reason'),
        ...(optional(parsed, '--name') ? { name: one(parsed, '--name') } : {}),
        ...(optional(parsed, '--previous') ? { previous: one(parsed, '--previous') } : {}),
        ...(optional(parsed, '--out') ? { out: one(parsed, '--out') } : {}),
        ...(optional(parsed, '--expect-digest') ? { expectDigest: one(parsed, '--expect-digest') } : {}),
      });

      print({
        status: 'CERTIFICATE_ISSUED', 
        skill: result.skillName, 
        digest: result.digest, 
        certificate_id: result.certificateId,
        expires_at: formatTimestamp(result.expiresAt), 
        certificate: result.path,
        ...(result.notCovered.length > 0 ? { not_covered: result.notCovered } : {}),
      });
      if (result.notCovered.length > 0)
        process.stderr.write(`warning: ${notCoveredNote(result.notCovered)} This approval does not cover them: they can change without invalidating it.\n`);

      return 0;
    }
    
    case 'verify':
      return await runVerify(parsed, now);
    case 'verify-all':
      return await runVerifyAll(parsed, now);
    case 'digest': {
      allow(parsed, ['--explain'], 1);
      
      const tree = await collectSkillTree(parsed.positional[0]!);
      if (parsed.booleans.has('--explain'))
        print({ profile: TREE_PROFILE, digest: tree.digest, root: tree.root, total_bytes: tree.totalBytes, files: tree.files, excluded: tree.excluded });
      else
        process.stdout.write(`${tree.digest}\n`);
      return 0;
    }
    
    case 'scan-attest': {
      allow(parsed, ['--scanner', '--report', '--out', '--root', '--fail-on-finding'], 1);
      const skillDir = path.resolve(parsed.positional[0]!);
      const scanner = one(parsed, '--scanner');
      const reportPath = one(parsed, '--report');
      const outDir = path.resolve(one(parsed, '--out'));
      const rootDir = path.resolve(optional(parsed, '--root') ?? path.dirname(skillDir));
      const failOnFinding = parsed.booleans.has('--fail-on-finding');
      let prepared;
      try {
        prepared = await prepareScannedBy(skillDir, rootDir, { scanner, reportPath, scannedAt: now });
      } catch (error) {
        if (error instanceof RangeError) throw new UsageError(error.message);
        throw error;
      }
      await mkdir(outDir, { recursive: true });
      const predicatePath = path.join(outDir, 'predicate.json');
      const subjectsPath = path.join(outDir, 'subjects.txt');
      await writeFileAtomic(predicatePath, Buffer.from(`${JSON.stringify(prepared.predicate, null, 2)}\n`, 'utf8'), 0o644);
      await writeFileAtomic(subjectsPath, Buffer.from(prepared.subjectChecksums, 'utf8'), 0o644);
      print({
        status: 'SCANNED_BY_PREPARED',
        scanner: prepared.predicate.scanner.name,
        scanner_version: prepared.predicate.scanner.version,
        scanned_at: prepared.predicate.scanned_at,
        skill: prepared.predicate.skill,
        report: prepared.predicate.report,
        summary: prepared.predicate.summary,
        finding_detected: prepared.findingDetected,
        predicate_path: predicatePath,
        subjects_path: subjectsPath,
      });
      return failOnFinding && prepared.findingDetected ? 1 : 0;
    }

    case 'attestation': {
      if (maybeSub !== 'verify') throw new UsageError('Usage: mago-ski attestation verify SKILL_DIR [--type published-by|scanned-by] --repo OWNER/NAME [--bundle FILE] [--trusted-root FILE] [--cosign FILE]');
      allow(parsed, ['--type', '--bundle', '--trusted-root', '--cosign', '--repo', '--workflow', '--repo-id', '--scanner'], 1);
      const kind = optional(parsed, '--type') ?? 'published-by';
      if (kind !== 'published-by' && kind !== 'scanned-by') {
        throw new UsageError('--type must be published-by or scanned-by');
      }
      if (kind === 'published-by' && optional(parsed, '--scanner') !== undefined) {
        throw new UsageError('--scanner is only valid with --type scanned-by');
      }
      // Missing options are usage errors (exit 2), read before the try that turns failures into NOT_VERIFIED.
      const repo = kind === 'published-by' ? one(parsed, '--repo') : optional(parsed, '--repo');
      if (kind === 'scanned-by' && repo === undefined && optional(parsed, '--bundle') === undefined) {
        throw new UsageError('--repo is required to fetch the attestation (or pass --bundle)');
      }
      const fetched = [
        ...(optional(parsed, '--bundle') ? [] : ['bundle (GitHub attestations API)']),
        ...(optional(parsed, '--trusted-root') ? [] : ['trusted root (Sigstore TUF, by Cosign)']),
        ...(optional(parsed, '--cosign') ? [] : ['cosign (pinned v3.1.3, cached or downloaded)']),
      ];
      if (kind === 'scanned-by') {
        const options: VerifyScannedByOptions = {};
        if (repo !== undefined) options.repository = repo;
        for (const [key, flag] of [['bundlePath', '--bundle'], ['trustedRootPath', '--trusted-root'], ['cosignPath', '--cosign'], ['workflow', '--workflow'], ['repositoryId', '--repo-id'], ['scanner', '--scanner']] as const) {
          const value = optional(parsed, flag);
          if (value !== undefined) options[key] = value;
        }
        let verified;
        try {
          verified = await verifyScannedBy(parsed.positional[0]!, options);
        } catch (error) {
          if (error instanceof RangeError) throw new UsageError(error.message);
          print({ result: 'NOT_VERIFIED', reason: (error as Error).message });
          return 1;
        }
        print({
          result: 'SCANNED_BY',
          digest: verified.digest,
          scanner: verified.facts.scanner,
          scanned_at: verified.facts.scanned_at,
          report: verified.facts.report,
          summary: verified.facts.summary,
          signer: verified.publisher,
          fetched,
        });
        return 0;
      }
      const options: VerifyPublishedByOptions = { repository: repo! };
      for (const [key, flag] of [['bundlePath', '--bundle'], ['trustedRootPath', '--trusted-root'], ['cosignPath', '--cosign'], ['workflow', '--workflow'], ['repositoryId', '--repo-id']] as const) {
        const value = optional(parsed, flag);
        if (value !== undefined) options[key] = value;
      }
      let facts;
      try {
        facts = await verifyPublishedBy(parsed.positional[0]!, options);
      } catch (error) {
        if (error instanceof RangeError) throw new UsageError(error.message);
        print({ result: 'NOT_VERIFIED', reason: (error as Error).message });
        return 1;
      }
      print({ result: facts.differences.length === 0 ? 'PUBLISHED_BY' : 'RECORD_MISMATCH', digest: facts.digest, publisher: facts.publisher, differences: facts.differences, declaration: facts.recorded.declaration, profile: facts.recorded.profile, fetched });
      return facts.differences.length === 0 ? 0 : 1;
    }

    case 'admit':
      return await runAdmit(parsed, now);

    case 'admission': {
      if (maybeSub === 'check') {
        allow(parsed, [], 1);
        let rules;
        try {
          rules = parseRules((await readRegularFile(parsed.positional[0]!, 'Rule file', 256 * 1024)).toString('utf8'));
        } catch (error) {
          if (!(error instanceof AdmissionRulesError)) throw error;
          print({ valid: false, error: error.message });
          return 1;
        }
        print({ valid: true, digest: rules.digest, default: rules.default, rules: rules.rules.map((rule) => `${rule.id}: ${rule.action}`) });
        return 0;
      }
      if (maybeSub === 'diff') {
        allow(parsed, ['--against-log'], 2);
        const load = async (file: string) => {
          try {
            return parseRules((await readRegularFile(file, 'Rule file', 256 * 1024)).toString('utf8'));
          } catch (error) {
            if (error instanceof AdmissionRulesError) throw new UsageError(`${file}: ${error.message}`);
            throw error;
          }
        };
        const [previous, next] = [await load(parsed.positional[0]!), await load(parsed.positional[1]!)];
        const lines = (await readRegularFile(one(parsed, '--against-log'), 'Decision log', 256 * 1024 * 1024)).toString('utf8').split('\n').filter(Boolean);
        const records = lines.map((line, index) => {
          try {
            return JSON.parse(line) as AdmissionRecord;
          } catch {
            throw new UsageError(`log line ${index + 1} is not JSON`);
          }
        });
        const flips = replay(previous, next, records);
        print({ decisions: records.length, changed: flips.length, flips: flips.map((flip) => ({ decided_at: flip.decided_at, skill: flip.skill, digest: flip.digest, from: `${flip.before.action} (${flip.before.rule_id})`, to: `${flip.after.action} (${flip.after.rule_id})` })) });
        return flips.length === 0 ? 0 : 1;
      }
      throw new UsageError('Usage: mago-ski admission check RULES | mago-ski admission diff OLD NEW --against-log FILE');
    }

    case 'check': {
      allow(parsed, ['--require-manifest', '--write-declaration'], 1);
      const skillDir = path.resolve(parsed.positional[0]!);
      const options = { requireManifest: parsed.booleans.has('--require-manifest') };
      const show = (check: SkillCheck, extra: Record<string, unknown> = {}) => { const { format: _format, dir: _dir, ...rest } = check; print({ skill_dir: skillDir, usf_format: check.format, ...rest, ...extra }); };
      const skillMdPath = path.join(skillDir, 'SKILL.md');
      const write = parsed.booleans.has('--write-declaration');
      // Read before the check: the file is replaced only if it is still these bytes when the new one is in place.
      const before = write ? await readRegularFile(skillMdPath, 'SKILL.md', 8 * 1024 * 1024).catch(() => null) : null;
      // A folder that is a git repository (.git with HEAD and objects/) is the root, as the repository is in the Action:
      // its own .git is not a gap (a note says it was not searched). Any other .git stays a gap.
      const isRepository = await lstat(path.join(skillDir, '.git', 'HEAD')).then((s) => s.isFile(), () => false) && await lstat(path.join(skillDir, '.git', 'objects')).then((s) => s.isDirectory(), () => false);
      const root = isRepository ? skillDir : path.dirname(skillDir);
      const result = await checkSkill(skillDir, root, options);
      if (!write) { show(result); return result.ok ? 0 : 1; }
      const refusal = before === null ? 'SKILL.md is not a regular file this command can read'
        : !isUtf8(before) ? 'SKILL.md is not UTF-8 text'
        : result.draft === null ? (result.ok ? 'the Skill passes with its USF declaration; there is nothing to write' : `${result.manifest ? 'an updated USF declaration would not fix this' : 'there is no USF declaration to write'}: ${result.problems[0] ?? 'see problems'}`)
        : result.draft.blockers.length > 0 ? `the USF declaration would not pass yet: ${result.draft.blockers[0]}` : null;
      if (refusal !== null || before === null || result.draft === null) { show(result, { written: null, not_written: refusal }); return result.ok && result.draft === null ? 0 : 1; }
      const mode = (await lstat(skillMdPath)).mode & 0o777;
      await writeFileAtomic(skillMdPath, Buffer.from(applyDeclaration(before.toString('utf8'), result.draft.text)), mode, { expectSha256: `sha256:${createHash('sha256').update(before).digest('hex')}` });
      const after = await checkSkill(skillDir, root, options);
      show(after, { written: 'SKILL.md' });
      return after.ok ? 0 : 1;
    }

    case 'diff': {
      if (parsed.positional.length > 0)
        throw new UsageError(`diff takes the two directories as options: mago-ski diff --base ${parsed.positional[0]} --candidate ${parsed.positional[1] ?? 'DIR'}`);
      allow(parsed, ['--base', '--candidate'], 0);
      
      const result = await diffSkillTrees(one(parsed, '--base'), one(parsed, '--candidate'));
      print(result);
      const skipped = [...new Set([...result.not_compared.base, ...result.not_compared.candidate])];
      if (skipped.length > 0)
        process.stderr.write(`warning: ${notCoveredNote(skipped)} They were not compared.\n`);
      
      return result.recertification_required ? 1 : 0;
    }
    case 'inspect': {
      allow(parsed, [], 1);
      
      const certificate = parseCertificate(await readRegularFile(parsed.positional[0]!, 'Certificate', 8 * 1024 * 1024));
      print({
        certificate_id: certificate.id, 
        skill: certificate.skillName, 
        digest: certificate.digest, 
        approver_key_id: certificate.approverKeyId,
        issued_at: formatTimestamp(certificate.issuedAt), 
        expires_at: formatTimestamp(certificate.expiresAt), 
        reason: certificate.reason,
        previous_digest: certificate.previousDigest, 
        file_count: certificate.files.length,
        note: 'Structure only. Run mago-ski verify to check the signature against your trust root.',
      });
      return 0;
    }
    default:
      throw new UsageError(`Unknown command: ${command}`);
  }
}

if (isMainModule(import.meta.url)) {
  runCli().then((code) => {
    process.exitCode = code;
  }, 
  (error: unknown) => {
    process.stderr.write(`mago-ski: ${(error as Error)?.message ?? 'operation failed'}\n`);
    
    if (error instanceof UsageError) 
      process.stderr.write('Run "mago-ski --help" for usage.\n');
    process.exitCode = 2;
  });
}
