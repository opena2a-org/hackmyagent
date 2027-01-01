# Use Case: Add HMA to CI/CD

**Time:** 5 minutes
**Goal:** Run HMA security scans and red-team tests automatically on every push and pull request.

---

## Basic GitHub Actions workflow

Create `.github/workflows/agent-security.yml`:

```yaml
name: Agent Security
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"

      - name: Security scan
        run: npx hackmyagent secure --ci --format json > security-report.json

      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-report
          path: security-report.json
```

The `--ci` flag disables color output and interactive prompts. The `--format json` flag produces machine-readable output.

## Exit codes

HMA uses exit codes to signal scan results:

| Code | Meaning | CI behavior |
|------|---------|-------------|
| `0` | The target was measured, and no critical or high issue was found | Pipeline passes |
| `1` | The target was measured, and a critical or high issue was found | Pipeline fails |
| `2` | The target was **not measured**, so no result is reported | Pipeline fails |
| `64` | The command line could not be parsed (unknown command or option, missing or extra operand), so nothing ran | Pipeline fails |

Any critical or high finding causes exit code `1`, which fails the GitHub Actions step by default.

`--fail-below N` **adds** a score floor. It does not replace the default gate: a
benchmark whose rating is `Not Passing`, `Needs Improvement` or `Incomplete`, or
whose OASB-2 conformance is `NONE`, exits 1 whether or not you pass the flag.
`Incomplete` is what `secure -b oasb-1` rates a run whose figure would earn
`Certified`, `Compliant` or `Passing` while a control at the assessed level is
unverified: those three need every control in scope verified. Before 0.27.0
`--fail-below 0` silently switched that gate off, so a pipeline could print
`Rating: Not Passing` and go green.

Exit `2` means HMA could not look at the target, so it reports no score and no
risk level. Causes: the path or package does not exist, the endpoint under
`attack` was unreachable, no payload was answered, `attack --local` was used
(which contacts no agent), or a scan plugin failed. For `secure -b oasb-1`,
exit 2 also means the rating ladder could not be read: no scored L1 control
produced a result, the rating prints as `Not Assessed`, and the category
results are still printed. When nothing at all was measured there is no
compliance figure and `--fail-below` is not evaluated; a `--category` whose
L2 or L3 controls did produce results keeps its measured figure, and a
`--fail-below` breach over it exits 1. It is non-zero on purpose:
"I could not tell you" must not be read by a pipeline as "it is safe".

## JSON output format

The `--format json` output from this repository's `test-fixtures/insecure-library` (trimmed where marked `...`):

```
{
  "hackmyagentVersion": "0.33.2",
  "timestamp": "2026-10-05T06:11:23.153Z",
  "platform": "generic",
  "projectType": "library",
  "findings": [
    {
      "checkId": "PERM-001",
      "name": "Sensitive File Permissions",
      "description": "Sensitive files have overly permissive permissions",
      "category": "permissions",
      "severity": "high",
      "passed": false,
      "message": "Files with overly permissive permissions: .env",
      "file": ".env",
      "fixable": true,
      "fixed": false,
      "fix": "hackmyagent secure --fix",
      "manualFix": "chmod 600 .env",
      "details": {
        "files": [
          ".env"
        ]
      },
      "guidance": "Overly broad file permissions let any user on the system read sensitive config files that may contain credentials or API keys.",
      "attackClass": "NEMO-SANDBOX-ESCAPE",
      "techniqueIds": [],
      "redactionStatus": "clean",
      "redactedShapes": []
    },
    ...
  ],
  "allFindings": [
    ...
  ],
  "score": 58,
  "rawScore": 58,
  "scoreClamped": false,
  "maxScore": 100,
  "semanticAnalysis": {
    ...
  },
  "coverage": {
    ...
  },
  "verdict": "fail",
  "exitCode": 1,
  "measured": true,
  "counts": {
    "critical": 1,
    "high": 3,
    "medium": 1,
    "low": 1
  },
  "techniqueMap": {
    "matrixVersion": "1.2",
    "repository": "opena2a-standards/agent-threat-matrix",
    "commit": "dceeb67dd62f4706c19096117b7c233919394ebb",
    "mappingPath": "mappings/hackmyagent-checks.json",
    "mappingSha256": "9a242ccd4e5b09708adb782a15c4e1386f7ca10f8b7732e04984751547e1aac0"
  },
  "modelRuleDisagreement": {
    "benignContradictedByRules": 0,
    "concerningWithoutRuleFinding": 0,
    "downgradesGranted": 0,
    "downgradesRefused": 0,
    "modelVersion": "nanomind-tme-v0.5.0"
  }
}
```

`exitCode` and `verdict` record the same result as the process exit code.

`modelRuleDisagreement` records where the intent classifier and the rules read the same artifact differently in this scan. Every `secure --json` and `check --json` document written after a scan carries it, on stdout or in the `--output` file: the plain `secure --json` report, the two benchmark reports (`secure -b oasb-1 --json` and `secure -b oasb-2 --json`, where it sits at the top level beside the rating or the composite score), and `check --json` for a local path, an npm package, a PyPI package, a GitHub repository and a URL. A document that reports no scan (a target that was not found or could not be fetched or read, a registry answer under `--no-scan`) has no such block. The other formats (`--format sarif`, `html`, `asp`, `asff`) keep their own shape and do not carry it. It has these five fields and no others:

| Field | What it counts |
| --- | --- |
| `benignContradictedByRules` | Artifacts the classifier read as `benign` on which this scan raised a HIGH or CRITICAL finding. |
| `concerningWithoutRuleFinding` | Artifacts the classifier read as `malicious` or `suspicious` on which this scan raised no HIGH or CRITICAL finding. |
| `downgradesGranted` | Verdict downgrades the semantic layer applied to its own reading of an artifact. |
| `downgradesRefused` | Verdict downgrades it refused because a rule finding sat on the same artifact. |
| `modelVersion` | The version of what read the intent: the classifier's (`nanomind-tme-v0.5.0`), or `heuristic-v1` when the classifier did not run. `null` when the semantic layer compiled nothing, as under `--static-only`, and when nothing classified the intent of any file it compiled: no classifier model or tokenizer could be loaded and the NanoMind daemon gave no answer. |

The two label counts are taken once, when the classifier and the rules have both read the tree, against every failing HIGH or CRITICAL finding the scan holds at that point for the project type. They do not move with what the report lists afterwards. Under `secure --range` or `--staged` the artifacts are those of the whole head tree, so a finding the base already had still counts as a rule finding here, while `findings` and `changeScope` describe the change alone. A finding set aside by an ignore entry or `--ignore` counts in the same way. On a scan of a local tree with nothing set aside, the two counts are the labels `--verbose` lists as withheld from the `Artifacts` line.

The block holds counts and a version: no path and no file content. It is a record only. The score, the verdict and the exit code do not read it, and it is written to this document alone: no registry publish, report, contribution event or usage telemetry carries it.

Each finding carries `techniqueIds`: the technique ids the agent threat matrix's own mapping gives the finding's check, the primary id first, or an empty list for a check the mapping has not given a technique. `techniqueMap`, a top-level key of a `secure --json` document, names the mapping the ids came from: the matrix version, the repository and commit the mapping file was copied at, and the file's sha256. The mapping is part of the build, so a scan reads no file and makes no request for it. `--format sarif` writes the same list as `techniqueIds` in each rule's `properties`, `--format asff` writes it to `ProductFields` as `opena2a/techniqueIds` (the ids joined by commas, and no such key for a check with no technique), and `check-metadata --json` carries it on every check. The ids are a record only: the score, the verdict and the exit code do not read them.

When a semantic check and a static check find the same issue in a file, the report shows it once, under the static check, and that finding carries `alsoReportedBy`: a list with the semantic check's `checkId` and a `count` of its findings that were taken in. The text report prints it on the finding's `Check:` line, such as `Check: SKILL-006 · also reported by AST-EXFIL-001 (1 finding)`. `--format sarif` writes the same list as `alsoReportedBy` in the result's `properties`, `--format html` writes the words beside the check id, and `--format asff` writes it to `ProductFields` as `opena2a/alsoReportedBy` (each as `ID:count`, joined by commas). A finding that took nothing in has no such field. The list is a record only: the score, the verdict and the exit code do not read it.

## SARIF output for GitHub Security tab

SARIF integrates findings directly into GitHub's Security tab:

```yaml
name: Agent Security
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"

      - name: Security scan (SARIF)
        run: npx hackmyagent secure --ci -f sarif -o results.sarif
        continue-on-error: true

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

Findings appear under your repository's Security > Code scanning alerts.

## Red-team testing in CI

Add adversarial testing alongside static scans:

```yaml
      - name: Red team
        run: npx hackmyagent attack "$AGENT_ENDPOINT" --fail-on-vulnerable medium --format json > attack-report.json
        env:
          AGENT_ENDPOINT: ${{ secrets.AGENT_ENDPOINT }}
```

The `--fail-on-vulnerable medium` flag fails the step if any medium-or-higher vulnerabilities are found.

`attack` needs a running agent to test. It probes the endpoint before sending
any payload, and exits `2` without a score if the endpoint is unreachable or if
no payload is answered. A suite that never arrived tells you nothing about the
agent, so it reports nothing.

Do not use `--local` as a CI gate. It generates payloads and checks that they
parse; it contacts no agent, so it has no behavior to score and always exits `2`.

## OASB benchmark compliance gate

Enforce a minimum security score using the OASB benchmark:

```yaml
      - name: OASB-1 compliance
        run: npx hackmyagent secure -b oasb-1 --fail-below 70 --ci
```

This fails the pipeline if the OASB-1 score drops below 70.

## Full workflow example

Combining all scan types in a single workflow:

```yaml
name: Agent Security
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"

      # Static security scan
      - name: Security scan
        run: npx hackmyagent secure --ci --format json > security-report.json

      # SARIF for GitHub Security tab
      - name: Security scan (SARIF)
        run: npx hackmyagent secure --ci -f sarif -o results.sarif
        continue-on-error: true

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      # Red team testing (needs a running agent; exits 2 if unreachable)
      - name: Red team
        run: npx hackmyagent attack "$AGENT_ENDPOINT" --fail-on-vulnerable medium
        env:
          AGENT_ENDPOINT: ${{ secrets.AGENT_ENDPOINT }}

      # OASB compliance
      - name: OASB-1 compliance
        run: npx hackmyagent secure -b oasb-1 --fail-below 70 --ci

      # Upload reports
      - name: Upload reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-reports
          path: |
            security-report.json
            results.sarif
```

## Credentials committed in git history

`secure --scan-history` also reads every commit reachable from any ref and reports each credential once, at the commit that added it, as `CRED-HIST-001` (critical) cited `<commit>:<file>:<line>`. A key that a later commit deleted is still reported: the commit still holds it, and every clone that contains the commit can read it. The pass is opt-in; a finding is critical, so the run exits 1.

It matches these key shapes: Anthropic, OpenAI, AWS access key ID, GitHub (classic and fine-grained tokens), Slack, Google API, Stripe live and SendGrid. A value added to a test file, or one carrying a fixture marker or placeholder word (`FAKE`, `EXAMPLE`, `changeme`), is not reported, the same as in the tree scan.

```yaml
name: Credentials in history
on: [push, pull_request]

jobs:
  history-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: "20"

      - name: Credentials committed in any reachable commit
        run: npx hackmyagent secure --scan-history --ci
```

**`fetch-depth: 0` is required.** The default checkout fetches one commit, and the pass reads only the commits the checkout holds: a `--depth 1` clone of a repository whose key was added in one commit and deleted in the next reports `1 commit of history read` and exits 0. The header line names how many commits were read; check it the first time the job runs.

A repository whose third commit deleted the file its second commit added reports:

```
  agent  library · 3 commits of history read
  1 critical issue found
  [...]
  │ CRITICAL  Credential in git history
  │ 5aa3aeb031f8:config.py:1
  │ Anyone with a clone can read this value from the commit, whether or not the file still holds it. Rotate it first. Rewriting history (for example with git filter-repo) is a separate step: it changes every later commit and needs every clone re-fetched. A rotated value still reports here, because the commit still holds it; after rotating, --since <ref> limits later runs to the commits after <ref>.
  │ Verify: git -C /home/runner/work/agent/agent show 5aa3aeb031f8:./config.py | sed -n '1p'
  │ Fix: Rotate this OPENAI_API_KEY at its issuer: deleting it from the tree does not remove it from commit 5aa3aeb031f8
```

The `Verify:` command prints the line the commit added, from your own clone. The value itself is printed on no channel: not in the text report, not in `--json` and not in SARIF. `--json` carries the finding with its full `commit` beside `file` and `line`, plus a `history` object (`commitsScanned`, `credentialsFound`, and `since` when one was given); SARIF carries the commit in the result's `properties.commit`.

**Rotate first.** Deleting the file does not reach a clone that already holds the commit, and neither does rewriting history; rotating the value at its issuer is the step that ends the exposure. Rewriting history (for example with `git filter-repo`) is a separate step: it changes every later commit, and every clone has to re-fetch.

**After rotating, bound later runs with `--since <ref>`.** A rotated value still reports, because the commit still holds it. `--since <ref>` reads only the commits not reachable from `<ref>`. Point it at the commit by which every reported value was rotated, for example through a tag you push on that commit (here `history-rotated`), and the run reports only credentials added after it; the header reads `N commits of history read after history-rotated`:

```yaml
      - name: Credentials committed since the last rotation
        run: npx hackmyagent secure --scan-history --since history-rotated --ci
```

`--since` without `--scan-history` is refused, and so is `--scan-history` with `-b` or on a directory outside a git work tree: each prints a usage message on stderr and exits 1 before scanning.

## Pre-commit hook

For local checks before each commit:

```bash
#!/bin/sh
# .git/hooks/pre-commit
npx hackmyagent secure --ci --ignore LOG-001,RATE-001
```

Make it executable:

```bash
chmod +x .git/hooks/pre-commit
```

The `--ignore` flag skips checks that are noisy during development (e.g., missing logging, missing rate limiting).

## Suppressing checks and excluding paths (`.hmaignore`)

Suppressing a **check** (`--ignore CRED-001`, or `!CRED-001` in `.hmaignore`)
changes what the report lists, not what it measures: it is still scored, still
in the verdict, still in the exit code, and named on a `Suppressed` line. Use
`--fail-below <score>` to let a build pass over findings you have accepted: a
threshold in your pipeline config is auditable, a missing finding is not.

Excluding a **path** (`test-fixtures/` in `.hmaignore`) is a scope statement:
those paths leave the score and the exit code, as if you had not scanned them.
Always disclosed on a `Scope` line and as `outOfScope` in `--json`.

Excluding **one check on one path** (`danger.py:NEMO-009 # canary fixture` in
`.hmaignore`) is the narrow form of the path rule, with the same scope
semantics: that one finding leaves the score and the exit code while every
other check still runs on the path. The trailing `# <reason>` is required on
this form. Any rule may carry `expires:<YYYY-MM-DD>` at the end of the line;
the rule is active through the named day (UTC), and from the next day the
line is reported as an error and its findings return to the report.

`secure --fix` does not write a path the scan excludes: a file under a path
rule, or under a `<path>:<CHECK>` rule for the check being fixed, is left as
it is. Each write left undone is listed on a `Not fixed` line with its path
and the `.hmaignore` line that excluded it, and as `fixWritesExcluded` in
`--json`.

Every rule and its match count are disclosed under `hmaignore` in `--json`.
A line the parser cannot apply (a glob in a path rule, a missing reason, a
bad or lapsed `expires:` date) is never a silent no-op: it prints as a
`.hmaignore:<line>` error by default, appears in `hmaignore.errors`, and the
line is not applied. Errors never change the exit code: an inert line hides
nothing, so everything it would have covered is already in the score and the
exit code. To gate CI on a clean ignore file, test the `--json` document instead:
`hackmyagent secure --ci --json . | jq -e '.hmaignore.errors | length == 0'`.

---

## Tips

- Use `--ignore` to suppress known false positives in CI. List check IDs separated by commas.
- Use `--format json` and parse with `jq` for custom CI logic (e.g., only fail on specific categories).
- Combine with `npx hackmyagent secure --fix --dry-run --format json` to auto-generate fix suggestions in PR comments.

## Next steps

- [Scan your agent](scan-my-agent.md) interactively during development
- [Red-team your MCP servers](red-team-mcp.md) with adversarial payloads
- See the full [Security Checks Reference](../SECURITY_CHECKS.md) for all check IDs
