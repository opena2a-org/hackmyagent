---
type: fixed
breaking: true
---
#### Breaking: `check` refuses a skill whose signature block does not verify

- `hackmyagent check <package>` runs SKILL-001, the signature check, on each
  skill file of the package it downloads. Before, a skill file whose signature
  block was there and did not verify got the same medium finding as a skill
  with no signature, and on a package, repository or archive that `check`
  fetched the finding was left out of the report, so the run ended with 0. Now
  a block that is there and does not verify is a high finding, and `check`
  ends with 1. `secure` and `check <directory>` report the same finding as
  high.
- A skill file with no signature block stays a medium finding. A block that
  verifies under a key that is not among your trusted signer keys stays medium
  too, and the finding names the setting that holds them,
  `OPENA2A_TRUSTED_SIGNERS`. Trusted keys are read from your user store and
  that setting, never from the tree that is scanned.
- SKILL-001 is now reported for the skill files of a fetched package,
  repository or archive as it is for a local directory, in any folder of the
  tree. A fetched tree with an unsigned skill file therefore shows one medium
  finding for each such file where it showed none, and its score counts them.
- `check @publisher/skill` for a name npm does not have reads the publisher's
  DNS record and the built-in blocklist and fetches nothing of the skill. The
  report now says so in one line, `Signature: not checked. Nothing of the
  skill was fetched, so there was no signature to verify.`, and `--json`
  carries `signature: { checked: false, reason: "nothing-fetched", detail }`.
  The exit codes of this route are the ones it had.
- With `--nanomind`, a skill file whose signature block does not verify is
  read by the analyst's coverage sweep as before, and the per-finding analyst
  stage is asked about the same findings as before: the signature verdict is
  no reason to read a file less or to report another finding lower.
- `docs/commands.md` and `docs/SECURITY_CHECKS.md` say the same. Verified by
  `__tests__/cli/check-skill-signature-refused.test.ts`,
  `__tests__/hardening/skill-001-failed-block-is-high.test.ts` and
  `__tests__/nanomind-core/skill-signature-verdict-narrows-no-work.test.ts`.
