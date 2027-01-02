# What leaves your machine

Every request HackMyAgent makes is a row on this page: the command that makes it, where it goes, whether a run with no flags and no settings makes it, the switch that turns it on or off, the fields it carries, and what comes back.

The rows are written from the code that builds and sends each request. A test, `__tests__/docs/outbound-page.test.ts`, reads the list of sender functions kept in `__tests__/registry/outbound-payload-census.test.ts` and fails when one of them is not in the [sender table](#sender-functions) at the end of this page.

## Words used in the rows

- **Registry** is the OpenA2A Registry. Its base URL is `https://api.oa2a.org` unless the row says what replaces it. A URL given with `--registry-url` must be `https://`, or `http://` on localhost, `127.0.0.1` or `[::1]`.
- **Default** is what happens with no flag, no setting and no environment variable of yours.
- **The contribution setting** is `contribute.enabled` in `~/.opena2a/config.json` (the folder is `$OPENA2A_HOME` when that is set). It is off until you turn it on, by setting it in that file or with `opena2a config contribute on` from opena2a-cli. No command of this tool turns it on.
- **The project name** is sent only by rows among R7 to R13: the publish, the narrative, the reports and the CI submission. A contribution event (R4) carries no project name and no folder name. In the rows that send it, it is read by one rule: the `name` in `package.json` at the top of the scanned folder. When that file is missing, cannot be parsed or has no `name`, the name sent is **the scanned folder's own name**. No other file is read for it, except by `--ci-publish` (R13). Only a folder with no name of its own, the filesystem root, has no name to send, and then the request is not made.
- **A single-file target** (`secure <file>`) has no `package.json` under it. `--publish` and `--registry-report` send the file's own name as the project name. Its contribution event (R4) carries no name: not the file's, and not that of the temporary folder the file was copied into for the scan.
- **The project version** is the `version` in that same `package.json`, and is left out when there is none.
- **A finding's title** is the fixed name of the check. **A finding's message** is the sentence the check wrote about your project, and it can name a file, a line, a server or a setting.

A `secure` run that ends with exit code 2 (an input it found could not be read, or the deep layer did not finish) sends none of R4, R5 and R7 to R13. It prints one line naming what was withheld.

## Requests made by default

| Row | Command | Endpoint | Default | Switch | Fields sent | What comes back |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | every command | `POST https://api.oa2a.org/api/v1/registry/telemetry/v1/event`; `OPENA2A_TELEMETRY_URL` replaces the URL | on; off under CI and under a test runner | `OPENA2A_TELEMETRY=off` for one run, `hackmyagent telemetry off` for this machine | `tool`, `version`, `install_id`, `event`, `name`, `success`, `duration_ms`, `platform`, `node_major` | the answer is not read |
| R2 | `check <target>` for an npm, PyPI or GitHub target, and for a `skill:` or `mcp:` target | `GET <Registry>/api/v1/trust/query`; `REGISTRY_URL` replaces the base URL | on | `--no-registry` or `--offline`, for npm, PyPI and GitHub targets | query: `name`, `includeProfile=true`, `includeDeps=true`; header: `User-Agent: hackmyagent/<version>` | the Registry's record for that name |
| R3 | `check skill:<name>`, `check mcp:<name>` | `GET <Registry>/api/v1/trust/narrative`; `REGISTRY_URL` replaces the base URL | on for these targets | none | query: `type`, `name`, `version`; header: `User-Agent: hackmyagent/<version>` | the stored narrative for that name and version, or nothing |
| R14 | `check <target>` for a remote target | the npm registry (through `npm pack`), `https://pypi.org/pypi/<name>/json` and the file it names, `https://github.com/<owner>/<repo>.git` (through `git clone`), or the URL you gave | on | `--no-scan`, with the limits below | the package, repository or URL you named | the files that are then scanned on your machine |
| R15 | `check @publisher/skill` | DNS TXT lookups, through your system resolver | on for this kind of target | `--offline` | up to eight host names made from the publisher name | the TXT records of those names |
| R16 | `secure`, `check` and the other scans that run the semantic layer | `https://huggingface.co/opena2a/nanomind-security-classifier` at one pinned commit, and the content host it redirects to | on, until the three model files are cached | `--static-only`, or `NANOMIND_MODEL_DIR` naming a folder that already holds the files | three file names; nothing about your project | the model files, checked against pinned sizes and SHA-256 values |
| R17 | `wild` with no URL | `GET` requests to `https://agentpwn.com` | on for this command | give another URL as the argument | header: `User-Agent: HackMyAgent-WildScanner/1.0 (security-testing)` | the pages, which are scanned on your machine |

### R1: usage event

Sender: `track`. One event per command, sent once the command has finished, with a 2 second limit. Field by field:

- `tool`: `hackmyagent`. `version`: the version of the tool.
- `install_id`: an identifier shaped like a UUID, made from a SHA-256 hash of the machine identifier of your operating system, or of the host name, platform and Node.js major version where no machine identifier can be read, or a random UUID where neither can be read. It is kept in `~/.config/opena2a/telemetry.json` (under `$XDG_CONFIG_HOME` when that is set) and sent with every event.
- `event`: `command`, or `error` when the command stopped on an error it did not handle.
- `name`: the command name, for example `secure`. On an `error` event the name of the error's type (for example `TypeError`) follows it after a colon; the error's message is not sent.
- `success`, `duration_ms`: whether the command did its job, and how long it ran.
- `platform`, `node_major`: for example `darwin` and `22`.

The README's [Telemetry](../README.md#telemetry) section lists when this is off without a switch (CI services, test runners) and how to print each event before it is sent.

### R2 and R3: what `check` asks the Registry

`check` asks the Registry about the target before it scans, without the contribution setting and without a prompt.

- **`name`** is the target as you typed it: the npm name, the PyPI name without its `pip:` or `pypi:` prefix, `<owner>/<repo>` for a GitHub target, the name after `skill:` or `mcp:`.
- R2 allows 15 seconds, R3 allows 5.
- R3's `type` is `skill` or `mcp`, and its `version` is the value of `--at`, or `latest`.
- For a `skill:` or `mcp:` target, `--no-registry` and `--offline` do not stop R2 or R3.
- A local path or a URL, given without one of those two prefixes, makes neither request.

### R14: what `check` downloads

- **npm target:** `npm pack <name>` is started, and npm fetches the package from the registry your npm is set to use.
- **PyPI target:** one `GET` to `https://pypi.org/pypi/<name>/json`, then one `GET` to the distribution URL in that answer.
- **GitHub target:** `git clone --depth 1 --single-branch https://github.com/<owner>/<repo>.git`.
- **URL target:** a git URL is cloned the same way. Any other URL gets a `HEAD` request, then a `GET`, both following redirects.

`--no-scan` skips the download for a PyPI or GitHub target. For an npm target it skips the download when the Registry has a record or the lookup failed; when the Registry has no record, or `--no-registry` is also given, the package is still downloaded and scanned. A URL target is always downloaded.

### R15: DNS lookups for a skill identifier

A target of the form `@publisher/skill` that is not an npm package is checked against the publisher's DNS. The names looked up are `<publisher>.dev`, `.com`, `.io` and `.org`, and `_hackmyagent.` before each of them. The names are tried in turn, and the lookup stops at the first one whose TXT record names the publisher. `--offline` skips it; `--no-registry` alone does not.

### R16: model download

[NanoMind semantic analysis](commands.md#nanomind-semantic-analysis) says what is printed before the first request, how a proxy is used, and how to supply the files yourself.

## Requests made only when you ask

| Row | Command | Endpoint | Default | Switch | Fields sent | What comes back |
| --- | --- | --- | --- | --- | --- | --- |
| R4 | `secure`, `scan-soul`, `detect` | `POST <Registry>/api/v1/contribute`; with the contribution setting on, `GET <Registry>/health` is asked before it | off | `--contribute` for one run, or the contribution setting; `--no-contribute` turns it off for a run, and so does `--ci` unless `--contribute` is also given | `contributorToken`, `submittedAt`, and per event: `type`, `tool`, `toolVersion`, `timestamp`, `scanSummary` | only the status is read, and of the health answer its `status` field |
| R5 | `secure`, `check` for any target it scans, and the hidden `secure-openclaw` and `secure-nemoclaw` | `POST <Registry>/api/v1/nanomind/telemetry`; `REGISTRY_URL` replaces the base URL | off | the contribution setting (not the `--contribute` flag); `--no-contribute` turns it off for a run, and so does `--ci` unless `--contribute` is also given; `secure --static-only` skips the layer | `toolId`, and per file read by the semantic layer: `contentType`, `contentHash`, `classification`, `confidence`, `verdict`, `modelVersion`, `timestamp` | only the status is read |
| R6 | `check <target>` for an npm or GitHub target, or a git URL | `POST <Registry>/api/v1/trust/publish`; `REGISTRY_URL` replaces the base URL | off | the contribution setting, in a terminal, outside CI; `--no-registry` or `--offline` turns it off for a run | `name`, `version`, `ecosystem`, `score`, `maxScore`, `projectType`, `tool`, `toolVersion`, `scanTimestamp`, and per finding: `checkId`, `name`, `severity`, `passed`, `category`, and `message`, always empty | only success or failure is read |
| R7 | `secure --publish`, `scan-soul --publish`, `attack <url> --publish`, `secure --registry-report`, `attack <url> --registry-report` | `POST <Registry>/api/v1/registry/community/request-scan-token` | off | the flag; `--no-registry` cancels `--publish` | `packageName`, `version` | `scanToken`, `tokenId`, `expiresIn` |
| R8 | `secure --publish`, `scan-soul --publish`, `attack <url> --publish` | `POST <Registry>/api/v1/trust/publish` | off | `--publish`; `--no-registry` cancels it on `secure` and `attack` | the [publish fields](#r7-r8-and-r9-publish) | `profileUrl`, `consensusStatus`, `publishId` |
| R9 | the same commands as R8 | `POST <Registry>/api/v1/registry/community/scan-result` | off | made when R8 gets a 404, or no usable answer | a shorter form of the R8 fields | `scanId`, `profileUrl`, `status` |
| R10 | `secure --publish`, on a skill or an MCP project | `POST <Registry>/api/v1/trust/narrative` | off | `--publish` | the [narrative fields](#r10-narrative), with the file, line and length of each hardcoded secret | `cached`, `generatedAt` |
| R11 | `secure --registry-report`, `attack <url> --registry-report` | `POST <Registry>/api/v1/registry/community/scan-result` | off | `--registry-report` | the [report fields](#r11-and-r12-reports) | `status`, `message` |
| R12 | `secure --version-id <id>`, `attack <url> --version-id <id>` | `POST <Registry>/internal/scan-result` | off | `--version-id` with `--registry-key` or `REGISTRY_API_KEY` | the [report fields](#r11-and-r12-reports), and an `Authorization` header | only the status is read |
| R13 | `secure --ci-publish` | `POST <Registry>/api/v1/registry/ci/scan-result` | off | `--ci-publish` with `CI_SCAN_HMAC_SECRET` set | the [CI fields](#r13-ci-submission), with the URL of the git remote `origin` | `valid`, `trustImpact` |
| R18 | `trust <package>`, `trust --batch`, `trust --audit <file>` | `GET <Registry>/api/v1/trust/query`, or `POST <Registry>/api/v1/trust/batch` | on for this command | running the command | the package names, and the type given with `--type` | the Registry's record for each name |
| R19 | `secure --deep`, `scan-soul --deep`, `secure --scan-depth deep` | `POST https://api.anthropic.com/v1/messages` | off | the flag, and `ANTHROPIC_API_KEY` set | the text of the files analysed, with credential values removed, and the key in a header | the model's answer |
| R20 | `attack <url>`, `scan <target>`, `wild <url>` | the target you name | off | running the command | attack payloads, connection attempts, or page requests | the target's replies, which are judged on your machine |
| R21 | `pull-stubs`, `mark-stub` (maintainer commands, not in the help) | `GET` and `PATCH <Registry>/internal/aria/hma-stubs` | off | running the command with `INTERNAL_API_KEY` set | `status` filter; on a write: `status`, `reason`, `evidence` | the stub records |

In R4 (for `secure` and `scan-soul`), R7 to R13 and R21 the base URL is `--registry-url`, else `REGISTRY_URL`, else `https://api.oa2a.org`. `secure` runs R11, R12 and R13 only with text output, and runs R4 and the publish (R7, R8, R9, R10) with text or JSON output; with `--format sarif`, `html` or `asff` it makes none of R4 and R7 to R13. It refuses `--publish`, `--registry-report`, `--version-id`, `--ci-publish` and `--contribute` together with `-b`, `--range` or `--staged`.

### R4: contribution events

Senders: `handleContribution` decides whether the run contributes. `buildLocalScanEvent` builds the event of a `secure` run and of a `scan-soul` run, and `detectContributionEvent` builds the event of a `detect` run. `queueAndMaybeFlush` sends the event in one of the two ways below: `queueEvent` puts it in the queue, `flushQueue` sends what is queued, and `submitBatch` makes the `POST`. `buildScanEvent` builds the same event with a `package` added to it, for a package the tool downloaded or found installed: the name it is given, and the version and ecosystem read from the folder it is given. No command calls `buildScanEvent`, and it is exported for programs that use this package as a library. `submitContribution` queues the event it is given and at once sends what that event's tool has queued for that Registry, after the health request; no command calls it either, and it is exported for the same use. `handleSoulContribution` is a name the census still lists: no function of that name is in the source, and `scan-soul` contributes through `handleContribution`.

A run that contributes sends its event in that same run, in one of two ways.

**With the contribution setting on**, the event is written to the queue, `~/.opena2a/contribute-queue.json` (in your home folder, also when `$OPENA2A_HOME` is set), and then sent:

- `GET <Registry>/health` is asked first, with a 3 second limit. It carries no fields, and its answer is kept for five minutes, so a run within five minutes of another does not ask again.
- When the answer is healthy, one `POST`, with a 10 second limit, carries this run's event and every event of this tool still waiting in the queue for the same Registry. When the Registry accepts it, the events it carried are removed from the queue.
- When the health answer is not healthy, or the `POST` fails, the events stay in the queue. A later run adds its event to the queue and makes neither request until the next attempt is due: 5 minutes after the first failure, then 1 hour, 8 hours, and then daily. The first run after that sends every event still queued.
- When the last failed attempt is more than seven days old, the events this tool still has in the queue for that Registry are removed without being sent, and the run then queues and sends its own event.
- The queue file is shared by every OpenA2A tool on this machine. It never holds more than 100 events in all: when one more is added, the oldest is dropped. An event of another tool, or one queued for another Registry, is neither sent nor removed by this tool.

**With `--contribute` and the contribution setting not on**, one `POST` carries this run's event alone. No health request is made before it, nothing is written to the queue, the `contributor-salt` file is neither read nor made, and a send that fails is not tried again. Events already in the queue stay there, unsent.

The request body:

- `contributorToken`: one of two values.
  - With the contribution setting on: a SHA-256 hash of your host name, your user name and a random value kept in `~/.opena2a/contributor-salt`, a file made the first time the token is needed. It is the same in every batch from this account on this machine.
  - With `--contribute` and the contribution setting not on: a fixed word, the same for everyone.
- `submittedAt`: the time of sending.
- `events`: the events being sent. Each has:
  - `type`: `scan_result`. `tool`: `hackmyagent`. `toolVersion`. `timestamp`: the time of the scan.
  - `scanSummary`: `passed`, `critical`, `high`, `medium`, `low`, `score`, `verdict` and `durationMs`. `totalChecks` is sent by `scan-soul` (the controls it evaluated) and by a `secure` run that kept a record of the checks it completed; `detect` sends none, and its `passed` is always 0. A `secure` run adds `exitCode`, adds `rawScore` and `scoreClamped` when the run has them, and adds `suppressed` and `outOfScope` when a check was set aside: one row per check you set aside, with `checkId`, `name`, `category`, `severity`, `count` and `suppressedBy` (the kind of flag or ignore entry, not its text).

No finding message, file path or file content is in an event, and no name of yours: not the project's, not the scanned folder's, not a file's.

`detect` always sends to `https://api.oa2a.org`. A `detect` run that lists a workspace, or cannot read its target, builds no event and sends nothing.

### R5: classifier stats

Sender: `queueClassificationStat`. For each file the semantic layer reads, one entry is kept in memory. When the scan ends, one request posts at most 100 of them, with a 5 second limit.

- `toolId`: `hackmyagent@<version>`.
- `contentType`: the kind of file, such as `skill` or `mcp_config`.
- `contentHash`: the SHA-256 hash of the file's full text. The text itself is not sent. A hash is the same for the same text on every machine, so the Registry can tell that two submissions read an identical file.
- `classification`, `confidence`, `verdict`, `modelVersion`: what the classifier said about the file.
- `timestamp`: the time of sending.

This request is made only when the contribution setting is on. `--contribute` does not turn it on for a run. `--no-contribute` turns it off for a run, and so does `--ci` unless `--contribute` is also given. For `check` the files are those of the package or repository it downloaded, or of the local path.

### R6: `check` share, and its resend

Senders: `shareCheckScan`, `publishToRegistry`, `publishScan`, `queuePendingScan`.

`check` shares a scan when all of these hold: the contribution setting is on, standard input is a terminal, the run is not in CI mode, and the target is an npm package, a GitHub repository or a git URL. A PyPI target, a local path and a downloaded file are not shared. With `--no-registry` or `--offline`, `check` sends neither this share nor the queued ones (below).

Field by field:

- `name`: the npm name, `<owner>/<repo>`, or the host and path of the git URL without its user name, password, query string and fragment.
- `version`: the `version` in the `package.json` at the top of the downloaded package or cloned repository, without a leading `v` or `=`. It is left out when that file is missing or cannot be parsed, when it states no version, when the version is not a digit followed by at most 255 letters, digits, `.`, `+` or `-`, and when the file is a link to a file outside the downloaded tree.
- `ecosystem`: `npm` for an npm package, `github` for a GitHub repository and for a git URL on any host.
- `score`, `maxScore`, `projectType`, `tool`, `toolVersion`, `scanTimestamp`.
- `findings`: one entry per finding, passed or failed, except findings about your local setup (git, permissions, environment, logging, editor configuration, lock file, Dockerfile). Each entry has `checkId`, `name` (the title), `severity`, `passed`, `category` and `message`. `message` is always the empty text: the sentence the check wrote about the scanned package is not sent.

**Resend.** A share that fails is written, with the same fields, to `~/.opena2a/hma-pending-scans.json`, which keeps the last 20. The next `check` run that shares sends each queued entry again before its own, to the same endpoint, and keeps the ones that fail again. An entry an earlier version queued with its findings is sent without a `version` and an `ecosystem`, and with every `message` empty. An entry written by an earlier version without its findings is removed and not sent, and the run says so. With `--no-registry` or `--offline` no queued entry is sent or removed: they stay in the file.

### R7, R8 and R9: publish

Senders: `publishScanResults` runs the three requests, `requestScanToken` sends R7, `buildPublishPayload` builds the R8 body, `reportPublishResult` sends R8 and R9.

**R7** carries `packageName` (the project name) and `version` (the project version). For `attack` the name is the target URL without its user name, password, query string and fragment, and there is no version. When R7 fails or the Registry does not know the name, the publish goes on without a token.

**R8** carries:

- `name`: the project name, by the rule at the top of this page, so the scanned folder's own name when `package.json` gives none. For `attack`, the target URL as in R7.
- `version`: the project version.
- `score`, `maxScore`, `verdict`, `tool`, `toolVersion`, `scanTimestamp`; `rawScore` and `scoreClamped` when the score was capped by the verdict.
- `findings`: one entry per finding, passed or failed, with `checkId`, `name` (the title), `severity`, `passed`, `category`, and `attackClass` for an attack payload. No finding message, file path or line is in an entry.
- `subReports`: counts only. For `secure`: `totalChecks`, `failedChecks`. For `scan-soul`: `score`, `rawScore`, `scoreClamped`, `conformance`, `agentTier`, `totalControls`, `totalPassed`. For `attack`: `riskScore`, `riskRating`, `totalPayloads`, `successfulAttacks`, `blockedAttacks`.
- `contentHash`: a SHA-256 hash of the name, version, verdict and the four severity counts.
- `treeHash` (`secure` and `scan-soul`): a SHA-256 hash made from the relative path and the content hash of every file under the scanned folder, outside `.git`, `node_modules`, `__pycache__`, `.venv`, `dist` and `build`. The paths and contents are not sent. The hash is the same for the same tree on every machine.
- `secure` only: `criticalCount`, `highCount`, `mediumCount`, `lowCount`, `measured`, `exitCode`, `coverage` (whether the run was measured, files examined, files in total), `schemaVersion`, and `suppressed` and `outOfScope` rows as in R4.
- When `~/.opena2a/keys/` holds a key pair: `signature`, `publicKey`, and `agentId` when that folder has one. When `HMA_SCANNER_SIGNING_KEY` is set: `source`, `nonce`, `signedAt`, `signature`, `publicKey`.
- Header `X-Scan-Token`, when R7 returned a token.

**R9** is a second request to the older endpoint. It is made when R8 answers 404, and also when R8 gives no usable answer: a network error, no answer within 10 seconds, or a success answer whose body is not JSON. It is not made when R8 answers with any other error status; the publish then fails with that status. R9 carries `packageName`, `scanId` (made from the time of sending), `status`, `completedAt`, the four severity counts, `vulnerabilities` (the failed findings as `id`, `severity`, `title`), `rawReport` (the `subReports` of R8), and the token and signature as headers.

### R10: narrative

Sender: `wireNarrativePublish`. After the publish, whether or not it was accepted, `secure --publish` sends one more request when the scanned folder has a `SKILL.md` at its top, or is an MCP project with a `package.json` at its top. Any other project makes no R10 request. A `SKILL.md` or `package.json` that is a link to a file outside the scanned folder is not read and R10 is not made.

- `artifactType` (`skill` or `mcp`), `packageName` (the project name), `packageVersion` (the project version, or `0.0.0`), `schemaVersion`, `scanRunId` (a random UUID).
- `summary`: the `description` from the front matter of `SKILL.md`, or from `package.json`, up to 4096 characters; without one, `Skill: <name>` or `MCP: <name>`.
- `hardcodedSecrets`: one entry for each credential finding of the scan, with:
  - `file` and `line`: the file path and line the finding names.
  - `totalChars`: the length of the secret's value.
  - `type` and `typeLabel`: the kind of credential, for example a GitHub token.
  - `maskedValue`: the label followed by `[REDACTED]`, or an empty string when the finding holds no value. No character of the value is sent, and `shownChars` is 0.
  - `shipsInArtifact`, `severity`, and a fixed rotation URL or command for that kind of credential.
- `skill` (for a skill): `skillName` (the `name` in the front matter, else the names of the scanned folder and of its parent folder; for a single-file target that is the temporary folder), `activationPhrases` (read from the front matter or from an `Activates on:` or `Triggers:` line), `permissions` (each capability the file declares or uses, by name), `externalServices` (host names the file names as destinations), `persistence`, `toolCallsObserved`, and a fixed list of questions.
- `mcp` (for an MCP project): `mcpName` (the `name` in `package.json`, else the project name), `tools` (an empty list), `pathScope`, `network`, `persistence`, `auth` (a kind such as `api key`, never a value), `sideEffects`, and a fixed list of questions.
- `verdictReasoning`: sentences built from the fields above. A high or critical secret adds its kind, file and line; a permission mismatch adds the permission's name.
- `nextSteps`: suggested commands that contain the project name and version.
- Header `Authorization: Bearer <OPENA2A_REGISTRY_TOKEN>`, when that variable is set.

### R11 and R12: reports

Senders: `buildCommunityReport` and `buildCommunityAttackReport` build the R11 body, `reportCommunityResult` sends it after R7; `buildScanReport` and `buildAttackReport` build the R12 body, `reportScanResult` sends it.

- **R11** carries `packageName` (the project name, or for `attack` the target URL as in R7), `version`, `scanId` and `completedAt` (from the end of the scan), `status`, the four severity counts, `contentHash` (a hash of those fields), `vulnerabilities`, and `rawReport`.
- **R12** carries `versionId` (the value you gave) in place of a name, the same `scanId`, `completedAt`, `status`, counts, `vulnerabilities` and `rawReport`, `observedCapabilities` (`filesystem`, `network`, `shell_exec`, by which check families failed), four fields that are always empty, false or zero (`observedExternalApis`, `capabilityMismatch`, `behavioralFindings`, `behavioralScore`), and the header `Authorization: Bearer <key>`, or `Authorization: ATC <token>` when `ATC_TOKEN` is set.
- `vulnerabilities`: the failed findings as `id`, `severity` and `title`. R11 leaves out findings about your local setup. No finding message, file path or line is sent.
- `rawReport`: `generator` and finding counts. For `secure` it also holds `settledOutcome`: score, verdict, exit code, counts, coverage, and the `suppressed` and `outOfScope` rows as in R4. For `attack`: `riskRating`, `totalPayloads`, `successfulAttacks`.

`attack --local` contacts no target, and an `attack` run that measured nothing about its target has nothing to report: neither makes R7 to R9, R11 or R12.

### R13: CI submission

Sender: `submitCIScanResult`.

- `packageName`: the project name; when that rule gives none, the `name` in `pyproject.toml`. `version`: the project version, else the one in `pyproject.toml`.
- `repoUrl`: the URL of the git remote `origin` of the scanned folder, without its user name, password, query string and fragment. When `origin` is a path on this machine, or there is no `origin`, the request is not made.
- `scanId`, `status`, `criticalCount`, `highCount`, `mediumCount`, `lowCount`, `scannerVersion`.
- `contentHash`: the tree hash described under R8, or an empty string when it could not be computed.
- `rawReport`: `generator`, `totalFindings`, `failedFindings`, `scanDepth`, `settledOutcome`.
- `hmacSignature`: an HMAC-SHA256 of `scanId`, `packageName`, `version`, `status`, the four counts and `contentHash`, keyed with `CI_SCAN_HMAC_SECRET`. The secret itself is not sent.

### R18: `trust`

`trust <package>` sends the name as R2 does, with `type` when you give `--type`. `trust --batch` and `trust --audit <file>` send one `POST` whose body is `packages`: the names you listed (each with the `--type` value when given), or the dependency names read from the `package.json` or `requirements.txt` you pointed at, up to 100. Versions are not sent. The base URL is `--registry-url`, else `REGISTRY_URL`. With `--grant`, a request first goes to the Secretless broker on this machine.

### R19: `--deep`

[NanoMind semantic analysis](commands.md#nanomind-semantic-analysis) and [How it works](how-it-works.md) say which files are sent, which are never sent, and what is printed on stderr before the first request. Without `ANTHROPIC_API_KEY` this request is not made.

With `--llm-provider chat-completions` or `--llm-provider ollama` the same text goes to the one endpoint you name, or to Ollama on this machine, and not to `api.anthropic.com`. A `chat-completions` endpoint is also sent sizing requests: one message of filler text, digits and spaces, that holds nothing of a file, no name and no path. A run sends at most 8 of them for each stage, each at most four bytes for each token of the stated window less 4096 (the window is the one stated with `--llm-context-tokens`), the first before any file, and the stderr line printed before the first request says so. The count of tokens the endpoint gives for a sizing request is the size shown. A request is sent only when its bytes plus 512 tokens for the chat template and 4096 for the answer are not over the size shown; a request over it is not sent.

### R20: targets you name

`attack <url>` posts each payload to the URL, with the headers you give with `-H`. `scan <target>` opens TCP connections to the target's ports and makes HTTP requests to it. `wild <url>` requests the target's pages. Apart from the usage event (R1), nothing about these runs reaches the Registry. `attack` sends its results there only with one of the flags in R7 to R12; `scan` and `wild` have no such flag.

### R21: maintainer commands

Sender: `buildPatchBody`. `pull-stubs` reads check stubs with `GET`, and `mark-stub` reads the stub list with `GET` (unless `--check-id` is given) and then sends a `PATCH` for one stub whose body is `status`, `reason`, and for an `integrated` status `evidence` (`checkId`, `hmaVersion`, `sourceCommit`, `reachable`). Both send `INTERNAL_API_KEY` in an `Authorization` header and refuse to run without it. `mark-stub --dry-run` prints the `PATCH` body and does not send it; it still reads the stub with `GET`, unless `--check-id` is also given.

## Requests that stay on this machine

- The semantic layer and the `--deep` simulation ask a NanoMind daemon at `http://127.0.0.1:47200` when one is running, and the simulation can use Ollama at `http://127.0.0.1:11434`. They receive the text of the files being analysed: the simulation's with credential values removed, as in R19, and the semantic layer's as written (below). `NANOMIND_URL` replaces the first address for the analyst; if you set it to another host, that text goes there.
- `trust --grant` talks to the Secretless broker over a local socket.

**What the semantic layer sends.** The semantic layer reads each file with two classifiers that run inside the tool. When they leave a file undecided (the first has not classed it as an attack with a confidence above 0.6, and the second gives no class with a confidence above 0.6), it asks the daemon about that file with one request, `POST http://127.0.0.1:47200/v1/infer`. `secure`, `check` and the other scans that run the semantic layer ask in this way, and `scan-soul --deep` asks about the governance file in the same way. `secure --static-only` skips the layer and the request with it.

- `input`: the first 4,096 characters of the file's text as written, credential values included. One kind of text is replaced before sending: what the input sanitizer reads as a statement addressed to the scanner becomes the marker `[REDACTED_META_INSTRUCTION]`. The model reads the text as written, a sentence inside or beside a credential-shaped value included, and its answer, with the compiler's own rules, decides the intent class the scan gives the file.
- `intent`: `COMPILE_AST`. `context.artifactType`: the kind of file, such as `skill`. `priority`: `high`. No file name and no path is sent.
- The address is the loopback address of this machine. No flag and no environment variable of `hackmyagent` changes it. `NANOMIND_URL` does not change it: that variable is read by the analyst alone.
- The request is made whether or not a daemon is running. When the connection is refused, or no answer comes within 5 seconds, the scan goes on with what the classifiers inside the tool and the rules gave.
- A program that uses the semantic compiler as a library and passes another `daemonUrl` sends that text to the address it passes.

The redaction of what is shown to you, and of what is sent to the Registry (R10) and to a model provider (R19), is separate from this request and applies as those rows say.

## Programs this tool starts

`npm` (R14), `git` (R14, and `git remote get-url origin` for R13, which reads local configuration only) and the `nanomind-analyst` installer (`nanomind setup`) are separate programs. Each makes its own requests under its own settings.

## Sender functions

Every function in the census list, and the rows it builds or sends. A function that only builds a body is listed with the row that carries it.

| Sender | Rows |
| --- | --- |
| `publishScanResults` | R7, R8, R9 |
| `buildPublishPayload` | R8, R9 |
| `reportPublishResult` | R8, R9 |
| `requestScanToken` | R7 |
| `reportCommunityResult` | R11 |
| `reportScanResult` | R12 |
| `buildScanReport` | R12 |
| `buildCommunityReport` | R11 |
| `buildAttackReport` | R12 |
| `buildCommunityAttackReport` | R11 |
| `submitCIScanResult` | R13 |
| `publishScan` | R6 |
| `publishToRegistry` | R6 |
| `shareCheckScan` | R6 |
| `queuePendingScan` | R6 |
| `buildLocalScanEvent` | R4 |
| `buildScanEvent` | R4, with a `package` added: the event of a package the tool downloaded or found installed. No command calls it; it is exported for programs that use this package as a library |
| `handleContribution` | R4 |
| `handleSoulContribution` | no request: no function of this name remains |
| `queueAndMaybeFlush` | R4 |
| `queueEvent` | R4 |
| `flushQueue` | R4 |
| `submitBatch` | R4 |
| `submitContribution` | R4 |
| `wireNarrativePublish` | R10 |
| `track` | R1 |
| `submitFeedback` | no request: removed |
| `confirmClassification` | no request: removed |
| `correctClassification` | no request: removed |
| `queueClassificationStat` | R5 |
| `buildPatchBody` | R21 |

`submitFeedback`, `confirmClassification` and `correctClassification` would have posted the full text of a scanned file to `<Registry>/api/v1/nanomind/feedback`. No command called them, and the file that held them is deleted. The census keeps the three names, and `handleSoulContribution`, so that a later function with one of those names is read as a sender.
