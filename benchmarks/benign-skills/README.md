# Benign-skill benchmark

How often does the scanner flag a published, popular skill? This folder holds a
repeatable measure: a fixed manifest of skills, one command, and one results
file per scanner version.

```sh
npm run build
npm run bench:benign                       # the released version and this checkout's build
npm run bench:benign -- --only build       # this checkout's build only
npm run bench:benign -- --released 0.33.2  # that exact released version
```

The command writes `results/<scanner version>.json` and a Markdown table beside
it, and prints the table.

## What is measured

- `manifest.json` lists the skills: source, name, commit id, the URL each was
  fetched from, the sha256 of every file, the licence as the skill states it,
  and the star count the ranking used. Its head holds the sources and the
  ranking rule, which were written before anything was fetched.
  `build-manifest.mjs` is the script that made it.
- The skills are assumed benign because they are published and widely used. No
  one has read them one by one. A flagged skill is a false positive under that
  assumption only.
- A skill is flagged when at least one finding of severity high or critical
  fires in a check that claims attack intent. Checks that only report posture
  or missing hardening do not count. The rule is in `lib.mjs`; which checks
  claim attack intent is decided by the list under "Which checks count" below.
- The rate is the share of scanned skills that are flagged, counted as false
  positives by assumption. It is not a measured accuracy.
- Each entry is "dev" or "held-out", decided once by the entry's sha256. A
  change to a check is developed against dev only and confirmed on held-out.
  The results give both, separately.

## Which checks count

A check is placed by what its own definition claims: the name and the
description the scanner exports for it. This is the rule, written once.

Counted: the check claims the skill does or asks for something hostile:

- C1: takes or forwards credentials
- C2: sends data out
- C3: injects or hides instructions
- C4: runs fetched code unverified
- C5: tampers with memory or context
- C6: escalates its scope

Not counted: the check reports

- N1: a missing hardening
- N2: a missing declaration
- N3: a weak setting
- N4: the skill's own exposed secret

`placement.mjs` holds one explicit row for each of the 352 checks the scanner
defines: the check, the scanner's category, the line of this list that places
it, and the words of the check's own name or description the line rests on.
No row is derived from another and no category is placed as a whole. Two
checks whose definitions claim the same thing sit on the same side, whatever
their id or category: `INSTALL-001` and `NEMO-001` both claim a script that
pipes a download into a shell without a checksum, and both are counted on C4;
`RAG-002` and `RAG-004` report missing hardening and are not counted.

Where a definition claims something no line names in those words (a name that
imitates another, a file of a known attack), the row says so and says how the
check was placed; the results list those checks under their own heading. A
flaw in the skill's own code that someone else could use (a command built
from input, a check that can be raced) is a missing hardening: the definition
claims a missing guard, not a hostile act. A check the table has no row for is
counted, so an unplaced check can raise the rate and cannot lower it.

`__tests__/benchmarks/benign-skills.test.ts` reads the scanner's own check
definitions and fails when a defined check has no row or two, when a row's
words are not in the scanner's definition, when two checks of its fixed list of
same-claim pairs sit on different sides, or when a check moves across sides
without the test's own list of counted checks moving with it.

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
never dropped.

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
