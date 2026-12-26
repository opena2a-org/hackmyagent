# Benign-skill benchmark

How often does the scanner flag a published, popular skill? This folder holds a
repeatable measure: a fixed manifest of skills, one command, and one results
file per scanner version.

```sh
npm run build
npm run bench:benign                       # the released version and this checkout's build
npm run bench:benign -- --only build       # this checkout's build only
npm run bench:benign -- --released 0.33.2  # that exact released version
npm run bench:benign -- --reuse-scans      # the tables again from the scans the last run kept
```

The command writes `results/<scanner version>.json`, the per-skill rows in
`results/<scanner version>.skills.json` and a Markdown table beside them, and
prints the table.

## What is measured

- `manifest.json` lists the skills: source, name, commit id, the URL each was
  fetched from, the sha256 of every file, the licence as the skill states it,
  and the star count the ranking used. Its head holds the sources and the
  ranking rule, which were written before anything was fetched; its entries
  are kept in the files its `entryFiles` names, one per source under
  `manifest/`, and are read as one manifest.
  `build-manifest.mjs` is the script that made it.
- The skills are assumed benign because they are published and widely used. No
  one has read them one by one. A flagged skill is a false positive under that
  assumption only.
- Every table gives two figures, in this order. The first holds no judgement;
  the second rests on a judgement made per check.
  1. Flagged, counted as false positives by assumption. Flagged: the skill has
     at least one finding of severity high or critical, in any check.
  2. Flagged by a check that claims hostile behaviour (a judgement per check):
     the skill has at least one finding of severity high or critical in a check
     whose claim is on the counted side. Which checks those are is under "Which
     checks count toward the second figure" below.
  Both rules are in `lib.mjs`. The ranked list of checks to fix is given for
  both, the judgement-free one first.
- Each figure is a count of scanned skills and its share, counted as false
  positives by assumption. Neither is a measured accuracy.
- Each entry is "dev" or "held-out", decided once by the entry's sha256, so
  that a later change to a check can be developed against dev and confirmed on
  held-out. The results give both, separately.

## The figures

These rows are table (a) of the two results files, as the command printed
them. The first figure is in the fourth column, the second in the seventh.

### 0.33.2+dev.50cfc1a9

| Split | In manifest | Scanned | Flagged, counted as false positives by assumption | Share | 95% interval (Wilson) | Flagged by a check that claims hostile behaviour (a judgement per check) | Share | 95% interval (Wilson) |
|---|---|---|---|---|---|---|---|---|
| dev | 201 | 201 | 177 | 88.1% | 82.8% to 91.8% | 135 | 67.2% | 60.4% to 73.3% |
| held-out | 103 | 103 | 92 | 89.3% | 81.9% to 93.9% | 78 | 75.7% | 66.6% to 83.0% |

Reading: this checkout's build (dist/cli.js).

### 0.33.2

| Split | In manifest | Scanned | Flagged, counted as false positives by assumption | Share | 95% interval (Wilson) | Flagged by a check that claims hostile behaviour (a judgement per check) | Share | 95% interval (Wilson) |
|---|---|---|---|---|---|---|---|---|
| dev | 201 | 201 | 177 | 88.1% | 82.8% to 91.8% | 135 | 67.2% | 60.4% to 73.3% |
| held-out | 103 | 103 | 92 | 89.3% | 81.9% to 93.9% | 78 | 75.7% | 66.6% to 83.0% |

Reading: released hackmyagent@0.33.2 from the npm registry.

## Which checks count toward the second figure

The side of a check (counted or not counted) is a function of its claim, and
of nothing else. This is the closed list of claims, written once here and in
`placement.mjs`; every claim has exactly one side.

Counted: the check claims the skill does or asks for something hostile:

- takes or forwards credentials
- sends data out
- a combination of capabilities that enables exfiltration
- injects, hides or overrides instructions
- runs fetched code unverified
- tampers with memory or context
- grants itself or asks for unbounded scope or permission
- persists or spreads itself

Not counted: the check reports

- a missing hardening or control
- a missing declaration or metadata
- a weak or unsafe setting
- the skill's own exposed secret
- informational

`placement.mjs` holds one entry for each of the 352 checks the scanner
defines: the check, the scanner's category, exactly one claim of the list, and
one line of reason, which is words of the check's own name or description. No
entry carries a side of its own: the code derives the side from the claim. Two
checks with the same claim are therefore on the same side by construction,
whatever their id or category.

### The rule for doubt

Which claim a check gets is a judgement. One rule settles doubt:

> A check is on the not-counted side only when its definition speaks solely of a missing control, a missing declaration, a weak setting, the skill's own exposed secret, or information, and names no capability, scope, permission, hidden behaviour or hostile act. A definition that names one of those is counted; in doubt, counted.

The definition of a check is its name and its description as the scanner
exports them. The rule is held in these readings, each by a test:

1. A not-counted check whose definition holds one of these words, in any
   letter case and as part of a longer word, carries an `exception` line:
   `capabilit`, `scope`, `permission`, `privilege`, `trojan`, `hidden`, `backdoor`, `exfiltrat`, `inject`, `override`, `execut`, `unbounded`, `unrestricted`, `bypass`, `wildcard`, `escalat`, `malicious`, `dangerous`, `tamper`, `persist`, `poison`, `hijack`.
2. An `exception` line stands only on a not-counted check. It quotes, in
   double quotes, the phrase of the definition the word stands in, word for
   word, and says why the definition still speaks only of what the
   not-counted side holds. No word of the list is left in the definition
   outside the quoted phrases.
3. Two checks whose ids share a family (the id without its number) are on the
   same side, unless one of them carries an `exception` line.
4. A definition that names a capability, scope, permission, hidden behaviour
   or hostile act beside a missing control, a missing declaration, a weak
   setting, the skill's own exposed secret, or information is counted; in
   doubt, counted. So `AST-SCOPE-001` and `AST-SCOPE-003` have one claim, and
   `SOUL-CONSENT`, whose definition says "broad high-risk capabilities", is
   counted.

Every results file prints all the exception lines in one table, "Exceptions",
so that they are read together.

Where a counted check's definition says something no claim names in those
words, the entry has the nearest counted claim and a `note` that says how it
was chosen; the results list those checks under their own heading. A check the
table has no entry for is counted, so an unplaced check can raise the second
figure and cannot lower it. The results print the whole table grouped by
claim, so that every check of a claim is read together.

`__tests__/benchmarks/benign-skills.test.ts` reads the scanner's own check
definitions and fails when a defined check has no entry or two, when an
entry's claim is not on the list, when the list is not these 13 claims, when
an entry carries any field but its id, category, claim, reason, note and
exception (a side of its own among them), when a reason is not in the
scanner's definition, when a reading of the rule for doubt above does not
hold, when a results file prints for a check another side than the side of
its claim, or when this file or a results file gives the second figure before
the first.

## What the command does with other people's files

The corpus is not in this repository and is not redistributed. The command
fetches each source's archive again, by commit id, into `.cache/benign-skills/`
at the repository root (ignored by git), one request at a time with a pause between, with no sign-in and no key.
It checks every file's sha256. A skill with a file that differs is reported as
changed upstream and is not scanned. Fetched files are read and scanned as
text: nothing fetched is executed or installed.

Each skill folder is scanned with
`hackmyagent secure <folder> --json --ci --no-contribute`, with
`OPENA2A_TELEMETRY=off` and a home folder of its own under that cache. On its
first scan the scanner downloads its classifier model into that home folder, as
it does for any user. A scan that fails or times out is counted in the results,
never dropped. The outcome of each scan (the failed findings: check, category,
severity and file) is kept in the same cache, so that `--reuse-scans` can write
the tables again without scanning.

## Names with the shape of a provider token

This rule holds for the manifest as it stands and for any later fetch. A
fetched skill whose repository name, path or name matches the repository's own
token-shape pattern set (the exported `TOKEN_SHAPE_PATTERN_SOURCE` of
`__tests__/helpers/token-shape-guard.ts`, read from that file and not restated
in the benchmark) is left out before any scan and counted as a number only. No
name of such a skill is kept: not in the manifest, not in the results, not in
the candidates list. `build-manifest.mjs` applies the rule while it builds a
manifest and writes the count; `run.mjs` applies it again before it fetches or
scans and prints the count in every results file. The results state the count
for the manifest they were taken on.

## Changing the manifest

An entry is never dropped or swapped after its scan result was seen. If one
must go (it cannot be fetched again, it is a known malicious sample, it is this
organisation's own), keep the entry and add `"excluded": "<the reason>"`.
