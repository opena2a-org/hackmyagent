# HackMyAgent for AI assistants

How to use this tool, for an assistant that a developer has pointed at it. The [README](README.md) tells a person the same things.

## What it is

HackMyAgent is a command-line security scanner for AI agent projects: it reads a project or package and reports credentials, risky MCP configuration, prompt injection and weak governance, each with a severity and usually a file and a fix. It can also send attack payloads to a running agent endpoint that you name.

## First result

Run `npx hackmyagent secure` in the project's directory. It needs no configuration file and no flag, and it changes no file in the project. It prints a score out of 100, a verdict, the findings by severity (most name a file and line, and give a `Fix:` or a `Verify:` command), and next steps.

**Time.** On six folders of [test-fixtures/](test-fixtures/) a run took 0.8 to 2.1 seconds: 18 runs of `node dist/cli.js secure <fixture>` on a 30-core Mac with other work running, Node.js 26, version 0.33.2, with the classifier model already on disk. The first run on a machine also downloads that model, 8.7 MB. `--static-only` skips the download and the semantic checks.

**Exit codes** of `secure`. Other commands use the same codes with differences listed in [docs/commands.md](docs/commands.md#exit-codes). `red-team` and `attack --local` exit 2 on every completed run, because they test no agent.

| Code | Meaning |
| --- | --- |
| 0 | The project was scanned, and no critical or high finding was found. |
| 1 | The project was scanned, and there is a critical or high finding. A score below `--fail-below`, a benchmark that is not met and an option value that is refused also exit 1; the last has a message on stderr. |
| 2 | Not everything was examined: the target does not exist, something in it could not be read, or no check read a file of the target. This is not a pass. |
| 3 | The tool's own integrity check failed, and nothing ran. |
| 64 | The command line could not be parsed, and nothing ran. |

## Commands

This section is generated from the command definitions in `src/cli.ts` by `npm run agents-md`. It lists 23 commands. `hackmyagent <command> --help` explains each option.

These hold for every row:

- **Registry** is the OpenA2A Registry, `https://api.oa2a.org` by default.
- Each command except `mcp-serve` and `telemetry` sends the Registry one usage event. Its fields are `tool` and `version` (the tool's name and version), `event` (command or error), `name` (the command name, and after a colon the type name of an error it stopped on), `success`, `duration_ms` (how long it took), `platform`, `node_major` (the Node.js major version) and `install_id`. It holds no path and no file content. `OPENA2A_TELEMETRY=off` turns it off, and it is off under CI.
- `check`, `secure`, `scan-soul`, `detect` and `eval oracle` also send scan data to the Registry, with no flag, when the developer has turned on `contribute.enabled` in `~/.opena2a/config.json`. `--no-contribute` stops that for one run of `secure`, `scan-soul` or `detect`.
- The tool keeps small state files of its own under `~/.config/opena2a`, `~/.opena2a` and `~/.nanomind`.
- Every request, field by field: [docs/what-leaves-your-machine.md](docs/what-leaves-your-machine.md).

| Command | What it does | Reads | Writes | Network |
| --- | --- | --- | --- | --- |
| `check <target>` | Check whether a package, repo, skill or local directory is safe before you use it | The local path, or the package, repository or URL it downloads | Nothing in the target; a download goes to a temporary folder that is removed | Yes for a remote target: the Registry lookup and the download (from npm, PyPI, GitHub or the URL), and for a `@publisher/skill` target DNS TXT lookups unless `--offline`. Its scan, of a local target too, downloads the classifier model from huggingface.co on first use, unless its files are already on disk (in `~/.nanomind/models`, or in the folder `NANOMIND_MODEL_DIR` names), and asks a NanoMind daemon on this machine when one is running (it first starts one that is installed and stopped). With `contribute.enabled` on it also sends scan data to the Registry, for a local target too |
| `secure [directory]` | Scan and harden your agent setup | The directory; with `--scan-history` its git commits; whether AI runtime folders exist in the home directory | Nothing in the project without `--fix` (changes files, after a backup outside the project) or `--output` | Without `--static-only`: downloads the classifier model from huggingface.co on first use, unless its files are already on disk (in `~/.nanomind/models`, or in the folder `NANOMIND_MODEL_DIR` names); asks a NanoMind daemon on this machine when one is running (it first starts one that is installed and stopped); sends one health request to `NANOMIND_URL` when that is set. `--deep` and `--scan-depth deep` send files to a model provider when one is set up. With no provider chosen, their simulation asks a NanoMind daemon or Ollama on this machine first, when one is running. `--publish`, `--registry-report`, `--version-id` and `--ci-publish` send results to the Registry. With `--contribute`, or with no flag when `contribute.enabled` is on: sends scan data to the Registry |
| `scan <target>` | Scan external target for exposed MCP endpoints | No local files | Nothing | Yes: connects to the target host |
| `rollback [directory]` | Rollback auto-fix changes to the most recent backup | The backup store of the directory | Restores the files the last fix changed and removes the ones it created | No |
| `backups` | List the backup stores --fix has kept, and the state of each | The backup stores | Nothing | No |
| `attack [target]` | Adversarial security testing for AI agents | The `--payload-file`, when given | Only the `--output` file | Yes: sends attack payloads to the target. `--local` contacts none. `--publish`, `--registry-report` and `--version-id` send results to the Registry |
| `fix-all [directory]` | Run all OpenA2A security plugins to scan and auto-fix agent issues | The directory | Changes files in the directory: credentials, signatures, skill pins. Only the credential step takes a backup. `--dry-run` and `--scan-only` change nothing | No |
| `mcp-serve` | Run HackMyAgent as an MCP server (stdio transport) | Only the directories given with `--root` | Nothing in those directories | No, and it sends no usage event |
| `init-mcp [directory]` | Add HackMyAgent as an MCP server to your AI coding tool | The directory, to see which assistant it is set up for | The MCP configuration file of that assistant, in the directory | No |
| `scan-text <file>` | Scan one text for instruction-override and authority-claim payloads | One file, or standard input for `-` | Nothing | No |
| `scan-soul [directory]` | Scan behavioral governance coverage | The governance file of the directory | Nothing in the directory | `--deep` downloads the classifier model from huggingface.co on first use, unless its files are already on disk (in `~/.nanomind/models`, or in the folder `NANOMIND_MODEL_DIR` names). It does so whether or not a model provider is set up, and no option of this command skips that download. `--deep` also asks a NanoMind daemon on this machine when one is running, and sends that file to a model provider when one is set up. `--publish` sends results to the Registry. With `--contribute`, or with no flag when `contribute.enabled` is on: sends scan data to the Registry |
| `harden-soul [directory]` | Generate or update SOUL.md with missing governance sections | The governance file of the directory | Creates or extends the governance file, after a backup outside the project; `--dry-run` changes nothing | No |
| `trust [package]` | Check trust level for AI packages before installing | The `--audit` file, and with `--grant` the `--atx` file, when given | Nothing | Yes: sends the package names to the Registry. With `--grant` it first asks the Secretless broker on this machine, over a local socket |
| `check-metadata` | Export metadata for all security checks (JSON) | The built-in list of checks; with `--directory` that directory | Nothing in the directory | Only with `--directory` and a model provider set up (such as `ANTHROPIC_API_KEY`): it then sends files to that provider as `secure --deep` does |
| `explain [findingId]` | Explain a security finding in plain English | The built-in explanations | Nothing | Asks a NanoMind daemon for the explanation, and sends it the finding id, when one answers: at `http://127.0.0.1:47200` on this machine, or at the address in `NANOMIND_URL` when that is set |
| `red-team <target>` | Map an artifact's attack surface and generate target-specific attack payloads | One file | Nothing without `--export-training` | No: it generates payloads and sends none |
| `wild [url]` | Test AI agent resilience in the wild | No local files | Only the `--output` file | Yes: requests pages from the URL, or from agentpwn.com when none is given |
| `detect [directory]` | Shadow AI agent audit: discover AI tools, MCP servers, and governance gaps | The process list, AI tool configuration in the home directory, and the directory | Only the `--export-csv` file | With `--contribute`, or with no flag when `contribute.enabled` is on: sends scan data to the Registry |
| `create-skill <description>` | Generate a complete, secured skill package with SOUL governance | No local files | A new skill folder and, without `--no-sign`, a signing identity under `~/.opena2a` | No |
| `nanomind setup` | Install or update the NanoMind-Guard daemon via nanomind-analyst (shells out when the installer is on PATH; otherwise prints the pip install command) | Whether the `nanomind-analyst` installer is on the PATH | Whatever that installer writes; without it, only prints a command | The installer downloads model files; without it, no |
| `nanomind status` | Check the status of the NanoMind-Guard daemon | The state of the NanoMind daemon | Nothing | Only that daemon, on this machine |
| `eval oracle` | Evaluate scanner + classifier accuracy against hand-labeled oracle fixtures | The `--oracle-dir` directory | Only the `--output` file | It runs `secure --static-only` on each fixture that is not of the `arp-input` surface, and each of those runs sends what `secure` sends: its own usage event, and scan data when `contribute.enabled` is on |
| `telemetry [action]` | Inspect or toggle usage telemetry: on \| off \| status | The usage telemetry setting | `on` and `off` store the setting | No |

The options of each command:

| Command | Options |
| --- | --- |
| `check` | `--verbose`, `--json`, `--no-scan`, `--no-registry`, `--offline`, `--nanomind`, `--analm`, `--rescan`, `--at <version>` |
| `secure` | `--fix`, `--dry-run`, `--ignore <checks>`, `--json`, `--format <format>`, `--aws-account-id <id>`, `--aws-region <region>`, `--output <file>`, `--fail-below <percent>`, `--verbose`, `--benchmark <name>`, `--level <level>`, `--category <name>`, `--deep`, `--llm-provider <id>`, `--llm-base-url <url>`, `--llm-model <id>`, `--llm-key-variable <name>`, `--llm-context-tokens <n>`, `--nanomind`, `--analm`, `--static-only`, `--triage-notes <sha256>`, `--scan-depth <depth>`, `--include-dist`, `--scan-history`, `--since <ref>`, `--ci-publish`, `--publish`, `--registry-report`, `--no-registry`, `--version-id <id>`, `--registry-url <url>`, `--registry-key <key>`, `--contribute`, `--no-contribute`, `--ci`, `--no-machine-posture`, `--range <base..head>`, `--staged` |
| `scan` | `--json`, `--ports <ports>`, `--timeout <ms>`, `--verbose` |
| `attack` | `--intensity <level>`, `--category <categories>`, `--local`, `--target-type <type>`, `--api-format <format>`, `--model <model>`, `--system-prompt <prompt>`, `--mcp-tool <tool>`, `--a2a-sender <name>`, `--a2a-recipient <name>`, `--header <headers>`, `--timeout <ms>`, `--delay <ms>`, `--stop-on-success`, `--payload-file <path>`, `--fail-on-vulnerable [severity]`, `--json`, `--format <format>`, `--output <file>`, `--verbose`, `--publish`, `--registry-report`, `--no-registry`, `--version-id <id>`, `--registry-url <url>`, `--registry-key <key>` |
| `fix-all` | `--dry-run`, `--scan-only`, `--json`, `--with-aim`, `--verbose` |
| `mcp-serve` | `--root <dir>` |
| `init-mcp` | `--tool <name>`, `--root <dir>` |
| `scan-text` | `--as <surface>`, `--json` |
| `scan-soul` | `--format <format>`, `--json`, `--verbose`, `--tier <tier>`, `--profile <profile>`, `--fail-below <score>`, `--deep`, `--llm-provider <id>`, `--llm-base-url <url>`, `--llm-model <id>`, `--llm-key-variable <name>`, `--llm-context-tokens <n>`, `--static-only`, `--publish`, `--registry-url <url>`, `--contribute`, `--no-contribute`, `--ci`, `--explain` |
| `harden-soul` | `--dry-run`, `--tier <tier>`, `--profile <profile>`, `--json` |
| `trust` | `--type <type>`, `--audit <file>`, `--batch <names...>`, `--min-trust <level>`, `--registry-url <url>`, `--json`, `--grant <grant-ref>`, `--atx <path>`, `--broker-socket <path>`, `--broker-token <path>`, `--grant-agent-id <id>` |
| `check-metadata` | `--directory <dir>`, `--json` |
| `red-team` | `--iterations <n>`, `--json`, `--export-training` |
| `wild` | `--category <category>`, `--tier <tier>`, `--timeout <ms>`, `--delay <ms>`, `--json`, `--output <file>`, `--verbose` |
| `detect` | `--json`, `--verbose`, `--export-csv <file>`, `--depth <levels>`, `--workspace`, `--contribute`, `--no-contribute` |
| `create-skill` | `--name <name>`, `--output <dir>`, `--no-sign` |
| `eval oracle` | `--oracle-dir <path>`, `--format <format>`, `--output <file>`, `--surface <surface>`, `--fail-on-gate` |

Options of the program itself: `--no-color`, `--version`, `-V`. Commands with no options: `rollback`, `backups`, `explain`, `nanomind setup`, `nanomind status`, `telemetry`. Registered but not listed by `hackmyagent --help`: `secure-openclaw`, `secure-nemoclaw`, `pull-stubs`, `mark-stub`.

## Machine-readable output

Add `--json` to a command whose row lists it, as in `npx hackmyagent secure --json > report.json`. The document goes to stdout and notices go to stderr, and the exit code is the same as without the flag.

For `secure`, the document holds `findings` (failed checks, and after `--fix` the ones it changed too), `allFindings` (passed checks too), `score`, `maxScore`, `verdict`, `exitCode`, `measured`, `counts` and `coverage`, among other keys. Findings the developer asked to leave out by check ID on the command line are listed by check under `suppressed`, each with a count and with `suppressedBy`, and still count toward `score` and `exitCode`. When the target does not exist, `measured` is `false` and there is no `findings` key. `secure --format sarif` writes SARIF instead.

A finding of `secure` or `check` has these 33 fields, read by `npm run agents-md` from `SecurityFinding` in [src/hardening/security-check.ts](src/hardening/security-check.ts). A field that is not always present is left out when it does not apply. A finding is an open issue, which counts against the score, when `notApplicable` is absent and either `fixed` is `true` with `fixVerified` `false`, or neither `passed` nor `fixed` is `true`. Neither `passed` nor `fixed` says it alone: after `--fix`, `passed` can stay `false` on an issue that is resolved, and `fixed` is `true` on one that is still there.

| Field | Present | Meaning |
| --- | --- | --- |
| `checkId` | always | The check, such as `CRED-001`. `hackmyagent explain <id>` describes it. |
| `name` | always | The check's title. |
| `description` | always | What the check found or looks for. |
| `category` | always | The group the check belongs to. |
| `severity` | sometimes | `critical`, `high`, `medium` or `low`. Absent when `notApplicable` is set. |
| `passed` | sometimes | `true` when the check measured its subject and found it clean, `false` when it found a problem. After `--fix`, read it with `fixed` and `fixVerified`: it can stay `false` on an issue the fix resolved. Absent when `notApplicable` is set. |
| `notApplicable` | sometimes | Nothing was measured: `subject` and `reason` say why. |
| `message` | always | The sentence about this project. |
| `fixable` | always | Whether `secure --fix` can change it. |
| `fixed` | sometimes | `true` when `--fix` made its change for this finding in this run. Whether the issue is gone is in `fixVerified`. |
| `fixMessage` | sometimes | What the fix changed. It ends with `[FIX NOT VERIFIED - issue may persist]` when `fixVerified` is `false`. |
| `fixVerified` | sometimes | Set after `--fix`, from a second scan: `true` when that scan no longer finds the issue, `false` when it still does, and the issue is still open. |
| `wouldFix` | sometimes | `true` with `--fix --dry-run`, on a finding `--fix` would change. |
| `inArchive` | sometimes | The finding is inside `.hackmyagent-backup/`, a backup folder an earlier version of the tool wrote into the project. It counts toward the score like any other. |
| `suppressed` | sometimes | The developer asked to leave this finding out of the report, with a flag or a file of their own. |
| `suppressedBy` | sometimes | Which flag or file asked. |
| `file` | sometimes | The path, relative to the scanned directory. |
| `kind` | sometimes | On `SCAN-UNREAD-001` only: `file` names a `file` the scan could not read, or a `directory` it could not list. |
| `line` | sometimes | The line in that file. |
| `commit` | sometimes | On a finding from the git history (`--scan-history`): the commit that `file` and `line` are read at. The path need not exist in the working tree. |
| `fix` | sometimes | A command or a short instruction. |
| `manualFix` | sometimes | A command to run by hand, for when the automatic fix ran and `fixVerified` is `false`. |
| `guidance` | sometimes | Why it matters and how to remedy it. |
| `attackClass` | sometimes | The attack family. |
| `techniqueIds` | sometimes | Technique IDs, or an empty list. |
| `alsoReportedBy` | sometimes | The other checks that found the same issue, whose findings this one took in: each `checkId` with a `count` of its findings. Absent when there is none. |
| `details` | sometimes | More from the check, such as the files it concerns. Its keys differ from check to check. |
| `evidence` | sometimes | The lines the finding rests on, each with its number `n` and its `content`. `kind` is `positive`, `absence` or `mixed`. |
| `rationale` | sometimes | The reason in plain words, under `plainEnglish`. |
| `concept` | sometimes | A term the fix uses, such as `soul-governance`, which the text report explains once. |
| `nanomindIntent` | sometimes | The classifier's reading of the file the finding is in: `classification` (`benign`, `suspicious` or `malicious`), `confidence` and `modelVersion`. It changes no severity and no score. |
| `redactionStatus` | always | Whether a credential value was removed from the finding's text. |
| `redactedShapes` | always | The kinds of credential that were removed, or an empty list. |

## Where things are in the source

- **Entry point:** `src/cli.ts` defines every command and its options. `src/index.ts` is the library entry point.
- **Static checks:** `src/hardening/scanner.ts` holds the detection code. `src/hardening/check-definitions.ts` holds each check's name, reason and fix, by check ID. **Semantic checks:** `src/nanomind-core/analyzers/`.
- **Governance controls:** `src/soul/scanner.ts`. **Attack payloads:** `src/attack/payloads/`.
- **Tests:** `__tests__/`, with those of the static checks in `__tests__/hardening/`. **Fixtures:** `test-fixtures/` (sample projects) and `__tests__/fixtures/`. They are insecure on purpose.
- **This file:** after a change to a command, an option or a field of a finding, run `npm run agents-md` to update its tables. [CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the rules for a new check and the changelog.

Build once, because some tests run the built CLI, then run the tests that name one check:

```bash
npm run build
grep -rl --include='*.test.ts' 'MCP-006' __tests__ | xargs npx vitest run
```

## What not to do with it

Do not run it against a system the developer does not own or has not been asked to test. That covers `attack`, `scan` and `wild`, which contact the host they are given. When it is not clear whose system a URL or host is, ask the developer first.
