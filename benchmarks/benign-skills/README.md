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
  or missing hardening do not count. The rule is in `lib.mjs`; each results
  file lists the placing of every check.
- Each check is placed in `placement.mjs`, under the category the scanner gives
  it, by what the check's own name and definition claim. A category is never
  placed whole where its checks are of both kinds: such a category is named in
  the results with the placement of each of its checks and one line of reason.
  "Credential Security" is one: a check that claims credentials are collected
  or sent on is counted, and a check that reports a secret written in the file
  is not, because the skill exposes its own secret and asks for nothing
  hostile. A check that fits neither side is counted, so it can raise the rate
  and cannot lower it.
- The rate is the share of scanned skills that are flagged, counted as false
  positives by assumption. It is not a measured accuracy.
- Each entry is "dev" or "held-out", decided once by the entry's sha256. A
  change to a check is developed against dev only and confirmed on held-out.
  The results give both, separately.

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
