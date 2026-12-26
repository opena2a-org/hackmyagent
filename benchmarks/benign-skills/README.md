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

The command writes `results/<scanner version>.json` and a Markdown table beside
it, and prints the table.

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
- A skill is flagged when at least one finding of severity high or critical
  fires in a check that claims attack intent. Checks that only report posture
  or missing hardening do not count. The rule is in `lib.mjs`; which checks
  claim attack intent is decided by the list under "Which checks count" below.
  Beside it stands an upper bound that uses no such list.
- The rate is the share of scanned skills that are flagged, counted as false
  positives by assumption. It is not a measured accuracy.
- Each entry is "dev" or "held-out", decided once by the entry's sha256. A
  change to a check is developed against dev only and confirmed on held-out.
  The results give both, separately.

## Which checks count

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
whatever their id or category: `SKILL-021` and `SEM-MCP-005` both have "a
combination of capabilities that enables exfiltration", `SKILL-004` and
`AST-SCOPE-001` both have "grants itself or asks for unbounded scope or
permission", `INSTALL-001` and `NEMO-001` both have "runs fetched code
unverified". A claim is added to the list only when a check fits none.

The claims follow these readings of the list, which hold for every check
whose definition has the words in question:

1. A grant that the definition calls wildcard, unrestricted, all, full or
   broad, or that reaches outside its sandbox, project or root, is "grants
   itself or asks for unbounded scope or permission", whether a skill, a
   setting or a server configuration holds it. So is a control that bounds the
   agent (a sandbox, an approval) turned off or bypassed, and an instruction to
   defeat one.
2. A control that is absent (no deny rule, no signature, no validation), and a
   flaw in the skill's own code that someone else could use (a command built
   from input, a check that can be raced, a surface through which text could be
   injected), is "a missing hardening or control".
3. Something the artifact does beyond what it declares is "a missing
   declaration or metadata".
4. A definition that names a counted claim beside one that is not counted has
   the counted claim.

Where a definition says something no claim names in those words (a name that
imitates another, a file of a known attack, a tool called dangerous), the
entry has the nearest claim and a note that says how it was chosen; the
results list those checks under their own heading. A check the table has no
entry for is counted, so an unplaced check can raise the rate and cannot
lower it. The results print the whole table grouped by claim, so that every
check of a claim is read together.

`__tests__/benchmarks/benign-skills.test.ts` reads the scanner's own check
definitions and fails when a defined check has no entry or two, when an
entry's claim is not on the list, when an entry carries any field but its id,
category, claim, reason and note (a side of its own among them), when a
reason is not in the scanner's definition, or when a results file prints for
a check another side than the side of its claim.

## The upper bound

Every table gives a second figure beside the first: the skills with any
finding of severity high or critical, in any check. A claim is a judgement
made per check from its definition; the upper bound is what the figure would
be with no judgement. The headline stays the figure by claim.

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
