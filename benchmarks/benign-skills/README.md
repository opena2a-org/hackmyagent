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
  or missing hardening do not count. The rule and the placing of each check
  are in `lib.mjs`; each results file lists the placing of every check.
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

## Changing the manifest

An entry is never dropped or swapped after its scan result was seen. If one
must go (it cannot be fetched again, it is a known malicious sample, it is this
organisation's own), keep the entry and add `"excluded": "<the reason>"`.
