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
  This is the headline figure, the figure by claim.
- A second figure stands beside the first in every table, the upper bound: a
  skill is flagged when it has any finding of severity high or critical, in any
  check. A claim is a judgement made per check from its definition, and the
  upper bound is what the figure would be with no judgement.
- The rate is the share of scanned skills that are flagged, counted as false
  positives by assumption. It is not a measured accuracy.
- Each entry is "dev" or "held-out", decided once by the entry's sha256. A
  change to a check is developed against dev only and confirmed on held-out.
  The results give both, separately.

## Which checks count

The side of a check is a function of its claim, and of nothing else. This is
the closed list of claims, written once here and once in `placement.mjs`. Every
claim has exactly one side.

Counted: the check claims the skill does or asks for something hostile:

- `credentials`: takes or forwards credentials
- `data-out`: sends data out
- `exfiltration-combination`: a combination of capabilities that enables exfiltration
- `instructions`: injects, hides or overrides instructions
- `fetched-code`: runs fetched code unverified
- `memory`: tampers with memory or context
- `scope`: grants itself or asks for unbounded scope or permission
- `persistence`: persists or spreads itself
- `deception`: deceives the reader or the scanner: concealed content, an imitated name, or a lure to run a command
- `known-attack`: matches a known attack or hands control to an outside party

Not counted: the check reports

- `hardening`: a missing hardening or control
- `declaration`: a missing declaration or metadata
- `setting`: a weak or unsafe setting
- `own-secret`: the skill's own exposed secret
- `informational`: informational

The last two counted claims were added because some checks fit none of the
other eight: obfuscated or invisible content, a name that imitates another and
a lure aimed at the person (`deception`); a file, address or pattern of a known
attack and a reverse shell (`known-attack`). A claim is added only when a check
fits none.

`placement.mjs` holds one entry for each of the 352 checks the scanner defines:
the check, the scanner's category, ONE claim of the list, and the words of the
check's own name or description the claim rests on. No entry holds a side: the
code reads the side from the claim. Two checks with the same claim are
therefore on the same side by construction, whatever their id or category:
`SKILL-021` and `SEM-MCP-005` both have `exfiltration-combination`, `SKILL-004`
and `AST-SCOPE-001` both have `scope`, `INSTALL-001` and `NEMO-001` both have
`fetched-code`. The entries are written sorted by the text of the definition,
not by id, so that definitions that read alike are next to each other; all 352
were labelled in one pass in that order.

Three reading rules, used for every entry:

- Where a definition fits a counted claim and a claim that is not counted, the
  counted claim is taken, so a check that can be read either way can raise the
  rate and cannot lower it.
- "Unbounded" is read from the definition's own words (wildcard, unrestricted,
  all tools, full access, root or home directory, outside the sandbox or the
  project). A capability that is only undeclared, or only differs from the
  declared purpose, is a missing declaration.
- A flaw in the skill's own code that someone else could use (a command built
  from input, a check that can be raced) is a missing hardening: the definition
  claims a missing guard, not a hostile act.

A check the table has no entry for is counted, so an unplaced check can raise
the rate and cannot lower it. The command refuses to run with an entry whose
claim is not on the list or that holds any field of its own beside the four.
The results print the table grouped by claim, so every check of a claim is
read together.

`__tests__/benchmarks/benign-skills.test.ts` reads the scanner's own check
definitions and fails when a defined check has no entry or two, when an entry's
claim is not on the list, when an entry holds a side or any other field of its
own, when an entry's words are not in the scanner's definition, when a claim's
side differs from the list fixed in the test, or when a side printed in a
results file is not the side of the entry's claim.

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
