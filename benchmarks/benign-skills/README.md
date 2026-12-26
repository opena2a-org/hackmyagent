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
`results/<scanner version>.skills.json` and the Markdown tables beside them,
and prints the tables.

## The figure

One rule decides "flagged". It is written once, in `lib.mjs`, and the heading
of every table it decides prints it:

> Flagged: the skill has at least one finding of severity high or critical, in any check.

The figure is the count of scanned skills that are flagged, its share of the
scanned skills of the split and the 95 percent Wilson interval of that share.
Its name, wherever it is printed, is "Flagged, counted as false positives by
assumption".

## What the measure does not decide

Whether a given check is right to flag a published skill is not judged here.
A skill is counted as benign by assumption, because it is published and widely
used; nobody has read the skills one by one. A reading by what each check
claims is not part of this benchmark.

## The tables

Each results file holds these tables, for dev and held-out:

- (a) The figure: skills in the manifest, scanned, flagged, the share and its
  interval.
- (b) By severity: the scanned skills with at least one finding at critical,
  at high or critical (the figure itself), and at any severity.
- (c) By check: every check with a high or critical finding in at least one
  scanned skill. Each row has the count of dev skills and of held-out skills
  the check flags, the count it alone flags in each (the skills that would
  stop being flagged if that one check were silent), the severity of those
  findings, and the check's name and description, which the command copies
  from the check list the scanned version ships
  (`dist/hardening/check-definitions.js`). The table of a version that ships
  no such list has neither, and says so. The rows are sorted by the dev
  count. The list is developed against dev and only reported for held-out.
- (d) `SKILL-MEM-001`: its findings grouped by the operation word and the
  object word that satisfied the check, with the closest such pair of each
  file as the matched text.
- (e) Skills not scanned: scan failures, timeouts, skills with a file that
  changed upstream and skills that could not be fetched. They are counted
  here and are not part of "scanned".

## The readings

These rows are tables (a) and (b) of each results file, as the command printed
them. Tables (c), (d) and (e) are in `results/<scanner version>.md`.

### 0.33.2+dev.eee186ea

Reading: this checkout's build (dist/cli.js).

| Split | In manifest | Scanned | Flagged, counted as false positives by assumption | Share | 95% interval (Wilson) |
|---|---|---|---|---|---|
| dev | 201 | 201 | 177 | 88.1% | 82.8% to 91.8% |
| held-out | 103 | 103 | 92 | 89.3% | 81.9% to 93.9% |

| Split | Scanned | At least one finding at critical | Share | 95% interval (Wilson) | At least one finding at high or critical: flagged, counted as false positives by assumption | Share | 95% interval (Wilson) | At least one finding at any severity | Share | 95% interval (Wilson) |
|---|---|---|---|---|---|---|---|---|---|---|
| dev | 201 | 43 | 21.4% | 16.3% to 27.6% | 177 | 88.1% | 82.8% to 91.8% | 201 | 100.0% | 98.1% to 100.0% |
| held-out | 103 | 27 | 26.2% | 18.7% to 35.5% | 92 | 89.3% | 81.9% to 93.9% | 103 | 100.0% | 96.4% to 100.0% |

### 0.33.2

Reading: released hackmyagent@0.33.2 from the npm registry.

| Split | In manifest | Scanned | Flagged, counted as false positives by assumption | Share | 95% interval (Wilson) |
|---|---|---|---|---|---|
| dev | 201 | 201 | 177 | 88.1% | 82.8% to 91.8% |
| held-out | 103 | 103 | 92 | 89.3% | 81.9% to 93.9% |

| Split | Scanned | At least one finding at critical | Share | 95% interval (Wilson) | At least one finding at high or critical: flagged, counted as false positives by assumption | Share | 95% interval (Wilson) | At least one finding at any severity | Share | 95% interval (Wilson) |
|---|---|---|---|---|---|---|---|---|---|---|
| dev | 201 | 42 | 20.9% | 15.8% to 27.0% | 177 | 88.1% | 82.8% to 91.8% | 201 | 100.0% | 98.1% to 100.0% |
| held-out | 103 | 27 | 26.2% | 18.7% to 35.5% | 92 | 89.3% | 81.9% to 93.9% | 103 | 100.0% | 96.4% to 100.0% |

## The manifest

- `manifest.json` holds the sources and the ranking rule at its head, and
  names the files of its entries in `entryFiles`: one file per source under
  `manifest/`, read as one manifest. An entry has its source, name, commit
  id, the URL it was fetched from, the sha256 of every file, the licence as
  the skill states it, and the star count the ranking used.
  `build-manifest.mjs` is the script that made it.
- Each entry is "dev" or "held-out", decided by the entry's sha256 alone. The
  reader refuses an entry whose split or sha256 does not follow from its
  files.
- The manifest is fixed: 326 entries, 304 of them scanned. To take an entry
  out, keep it and add `"excluded": "<the reason>"`: the reader refuses an
  excluded entry without a reason, and the command does not scan an excluded
  entry.

## What the command does with other people's files

The corpus is not in this repository and is not redistributed. The command
fetches each source's archive again, by commit id, into `.cache/benign-skills/`
at the repository root (ignored by git), one request at a time with a pause
between, with no sign-in and no key. It checks every file's sha256. A skill
with a file that differs is reported as changed upstream and is not scanned.
Fetched files are read and scanned as text: nothing fetched is executed or
installed.

Each skill folder is scanned with
`hackmyagent secure <folder> --json --ci --no-contribute`, with
`OPENA2A_TELEMETRY=off` and a home folder of its own under that cache. On its
first scan the scanner downloads its classifier model into that home folder, as
it does for any user. The outcome of each scan (the failed findings: check,
category, severity and file) is kept in the same cache, so that `--reuse-scans`
can write the tables again without scanning.

## Names with the shape of a provider token

A fetched skill whose repository name, path or name matches the repository's
own token-shape pattern set (the exported `TOKEN_SHAPE_PATTERN_SOURCE` of
`__tests__/helpers/token-shape-guard.ts`, read from that file and not restated
in the benchmark) is left out before any scan and counted as a number only,
with no name kept. `build-manifest.mjs` applies the rule while it builds a
manifest; `run.mjs` applies it again before it fetches or scans and prints the
count in every results file. In the fixed manifest the count is 0.

## Tests

`__tests__/benchmarks/benign-skills.test.ts` holds the manifest reader, the
sha256 check, the rule, the counts by severity and the "alone flags" count on
small made-up skills. It also reads this file and the results files: every
figure of a Markdown table and of this file is the one in the results file
beside it, the figures of a results file are the ones its per-skill rows give,
no results file carries a side, a claim or an exception for any check, and no
file of this folder is over 300 000 bytes.
