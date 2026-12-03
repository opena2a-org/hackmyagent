# Design: split `src/cli.ts` and `src/hardening/scanner.ts` so changes written in parallel stop meeting in one file

Status: proposed (2026-12-03). This page changes no code.

This design adds, removes, weakens or re-orders no check. No file stops being scanned, no
severity changes and no finding is suppressed. Every check id, name, message and fix text stays
as it is. A step that would do any of these is not part of the split: it is a separate change,
with its own tests and its own review, and no part described below may carry one.

## The problem

Changes to this repository are written in parallel and merged one after another. A change is
reviewed against the files as they were when it was written. When a change ahead of it changes
one of those files, the later change has to be rebased, reviewed again and run through the whole
suite again (about 24 minutes for the macOS job). Some no longer apply at all.

Counted on the changes that waited to merge between 30 November and 3 December 2026: of 39
changes, 17 could not be stacked with the others for that reason. The file was `src/cli.ts` for
10 of the 17 and `src/hardening/scanner.ts` for 6. That count was taken on the waiting changes
and cannot be reproduced from the history. Everything below this line was measured in a checkout
of `main` at commit `b2d768e2` on 2026-12-03 (UTC), with the commands shown.

Two changes collide when they change the same file, whether or not they change the same lines.
The split therefore does not need to untangle logic. It needs to put code that changes
independently into separate files.

## 1. The two files today

```sh
wc -l src/cli.ts src/hardening/scanner.ts
grep -cE '^export ' src/cli.ts src/hardening/scanner.ts
grep -cE '^import ' src/cli.ts src/hardening/scanner.ts
grep -cE '^[[:space:]]*\.command\(' src/cli.ts
grep -cE '^[[:space:]]*\.(option|requiredOption|addOption)\(' src/cli.ts
grep -cE '^[[:space:]]*\.action\(' src/cli.ts
grep -cE 'await import\(' src/cli.ts; grep -cE '\brequire\(' src/cli.ts
grep -cE "this\.coverage\.run\('check" src/hardening/scanner.ts
grep -oE "checkId: '[A-Z0-9-]+'" src/hardening/scanner.ts | sort -u | wc -l
node -e 'for (const p of ["index", "hardening/index", "hardening/scanner"]) console.log(p, Object.keys(require("./dist/" + p + ".js")).length)'
```

| | `src/cli.ts` | `src/hardening/scanner.ts` |
| --- | --- | --- |
| Lines | 16,592 | 20,601 |
| `export` statements | 0 | 44 (40 names at run time, the rest are types) |
| `import` statements | 82 | 41 |
| Imported by | nothing: it is the `bin` entry and runs when loaded | `src/cli.ts`, `src/hardening/index.ts`, `src/hardening/semantic-refilter.ts`, and 144 test files |

`src/cli.ts` holds one Commander program and everything its commands print. The appendix script
`regions.js` splits it into top-level statements:

| What | Count | Lines |
| --- | --- | --- |
| Command blocks: one `program.command(...)` chain with its description, options and action | 27 | 7,414 |
| Top-level functions (report renderers, registry clients, exit and telemetry helpers) | 130 | 7,862 |
| Top-level constants | 40 | 348 |
| Imports | 82 | 262 |
| Other statements (the program's own options and help text, types, the start-up function) | 17 | 706 |

The 27 command blocks are 24 top-level commands, the `nanomind` group and its two subcommands.
A 26th top-level command, `telemetry`, is registered inside the start-up function after an
asynchronous import. Four commands are hidden from the command list (`secure-openclaw`,
`secure-nemoclaw`, `pull-stubs`, `mark-stub`). The file has 28 `.command(` registrations, 155
option declarations and 27 `.action(` handlers. Options are declared on the command that takes
them; there is no shared option table. The largest blocks are `secure` (1,945 lines),
`scan-soul` (950), `check` (581), `fix-all` (520) and `attack` (403). The largest functions are
`displayUnifiedCheck` (1,661 lines) and the two HTML report generators (769 and 736).
The file has 88 `await import(` calls and 69 `require(` calls, most of them inside functions,
where they load a module only when a command needs it.

`src/hardening/scanner.ts` holds the `HardeningScanner` class and the helpers its checks use:

| What | Count | Lines |
| --- | --- | --- |
| Check methods of the class (`checkCredentialExposure` to `checkEncodedPayloads`) | 63 | 11,011 |
| `scanInner`: the dispatch of the checks in order, then filtering, suppression accounting, scoring and the result | 1 | 1,452 |
| Other class members (file walkers, the fix-write gate, backup delegates, run state) | 99 | 2,778 |
| Top-level functions (ignore-file parsing and matching, credential and shell-command detectors, predicates) | 108 | 3,797 |
| Top-level constants (patterns, file-name lists) | 110 | 1,044 |
| Imports and other statements (types, re-exports) | 58 | 516 |

A check method is not one check id. The 63 methods emit 218 distinct literal check ids between
them. The dispatch is a literal sequence in `scanInner`: 63 calls of the form
`this.coverage.run('checkX', () => this.checkX(...))`, six of them before the block that a
`quick` scan skips, each followed by `findings.push(...)`. Findings are reported in the order
the methods run. The largest methods are `checkOpenclawSkills` (846 lines),
`checkUnicodeSteganography` (782) and `checkNemoClawPatterns` (758).

How much of each file belongs to one command or one check was estimated by name with the
appendix script `sharing.js`: a helper counts for a command or check when its name appears in
that block, directly or through other helpers. It is an estimate, because a name can match text
that is not a reference.

| | Helpers reached by one command or check | Reached by two or more | Reached only by shared code |
| --- | --- | --- | --- |
| `src/cli.ts` (25 commands) | 99 helpers, 4,745 lines | 58 helpers, 2,402 lines | 13 helpers, 100 lines |
| `src/hardening/scanner.ts` (63 check methods) | 104 helpers, 1,690 lines | 134 helpers, 2,286 lines | 47 helpers, 1,276 lines |

So about 12,200 of the 16,592 lines of `src/cli.ts` (the command blocks and the helpers one
command uses) and about 12,700 of the 20,601 lines of the scanner (the check methods and the
helpers one check uses) belong to exactly one command or check.

## 2. How often each is changed

```sh
git log --since=30.days --format=%H origin/main | wc -l
git log --since=30.days --name-only --format= origin/main | grep -v '^$' | sort | uniq -c | sort -rn | head -12
git log --since=30.days --format=%H origin/main -- src/cli.ts src/hardening/scanner.ts | wc -l
git log --since=30.days --format=%H origin/main -- __tests__ | wc -l
git log --since=30.days --format=%H origin/main -- changelog.d | wc -l
```

`main` has 87 commits in the 30 days to 2026-12-03, all of them between 21 November and
2 December. One commit in ten is 8.7 commits.

| File | Commits of 87 | Share |
| --- | --- | --- |
| `src/hardening/scanner.ts` | 22 | 25% |
| `src/cli.ts` | 19 | 22% |
| `src/hardening/check-definitions.ts` | 7 | 8% |
| `package-lock.json` | 4 | 5% |
| `package.json`, `src/soul/scanner.ts`, `src/types/credential-format.ts`, `src/semantic/structural/instruction.ts` | 3 each | 3% |

The table lists source and package files. Three test files are also at 3 commits.

Only the two files of this design are touched by more than one commit in ten, and no other file
is as hot. 39 of the 87 commits touch one or the other, and 2 touch both. The next file,
`src/hardening/check-definitions.ts`, is below the line and is discussed in section 7.

Two directories are touched far more often, and collide far less: `__tests__/` by 75 commits and
`changelog.d/` by 55. Almost every one of those commits adds files of its own there. That is the
property this design gives the two source files.

The same count over 90 days (`--since=90.days`, 575 commits) gives `src/cli.ts` 148 (26%),
`src/hardening/scanner.ts` 104 (18%) and `README.md` 40 (7%) as the third file, so the pattern
is not an effect of the last month.

## 3. Why changes meet there

`regions.js` maps every hunk of every commit to the top-level statement or class member it
lands in, in the file as that commit left it.

| `src/cli.ts`, 19 commits | Commits |
| --- | --- |
| Change a command block | 14 |
| Change an import | 9 |
| Change a top-level function | 7 |
| Change a top-level constant | 2 |
| Change exactly one command block | 12 |
| Change no command block (top-level functions only) | 5 |
| Change two or more command blocks | 2 |

| `src/hardening/scanner.ts`, 22 commits | Commits |
| --- | --- |
| Change a check method | 16 |
| Change a top-level function | 12 |
| Change a top-level constant | 11 |
| Change an import | 4 |
| Change `scanInner` | 2 |
| Change exactly one check method | 13 |
| Change no check method (a helper, a detector or the ignore-file code only) | 6 |
| Change two or more check methods | 3 |

The typical change does not add a command or a check. It changes the body of one command's
action, or of one check and the constants and helpers beside it, and often adds one import at
the top of the file. Registrations change rarely:

```sh
git log --since=90.days --format=%H -G'^[[:space:]]*\.command\(' origin/main -- src/cli.ts | wc -l
git log --since=90.days --format=%H -G'^[[:space:]]*\.(option|requiredOption|addOption)\(' origin/main -- src/cli.ts | wc -l
git log --since=90.days --format=%H -G'^(import |\} from )' origin/main -- src/cli.ts | wc -l
git log --since=90.days --format=%H -G"this\.coverage\.run\('check" origin/main -- src/hardening/scanner.ts | wc -l
```

Of the 148 commits to `src/cli.ts` in 90 days, 3 change a `.command(` line, 21 change an option
declaration and 51 change an import line. Of the 104 commits to the scanner, 1 changes a
dispatch line, and it changes an argument, not the list. New check ids arrive inside existing
methods.

Three commits as examples:

- `967e1b45`, "Add read-only `hackmyagent backups` command" (#1369). In `src/cli.ts` it widens
  one import line, adds one import, and adds a 43-line command block between `rollback` and
  `attack`. Its other eight files are new modules and tests. Any change to any command that
  waited at the same time had to be rebased on it.
- `07309667`, "Resolve scan target to on-disk spelling" (#1472). In `src/cli.ts` it adds one
  import line near line 447 and eight lines inside the action of `secure` near line 5694. The
  logic is in a new module. The two hunks are 5,000 lines apart and share a file with every
  other command.
- `41b535e7`, "A2A-002 matches only /tasks/send-style routes, not A2A v0.3.0 or v1.0 task
  submission" (#1382). In the scanner it changes 14 lines, all inside `checkA2AExposure`. In the
  same week `5abbd795` changed 8 lines inside `checkAgentIdentity` and `b66dff3b` changed 9
  lines, one import and the rest inside `checkNemoClawPatterns`. The three changes share no
  line and no check id, and each one made the other two stale.

## 4. The split

### The command line

```text
src/cli.ts                  the bin entry: the start-up integrity import (first, as today),
                            the program object, its own options and help text, one call of
                            registerCommands(program), the start-up function that parses
src/commands/index.ts       the registration list: one import and one array entry for each
                            command, in the order the command list prints them
src/commands/<command>.ts   one file for each top-level command: register(program) with the
                            description, the options and the action, and the helpers and
                            constants only that command uses
src/commands/shared/*.ts    helpers more than one command uses, grouped by what they do:
                            exit and telemetry settlement, stdout writers and colours,
                            the unified check display, benchmark report, SARIF and HTML reports
```

A new option, a changed default, a changed help text or a changed action changes only the file
of that command. A new command adds a file and one import and one array entry in
`src/commands/index.ts`. `src/cli.ts` changes only when something common to all commands
changes. The `nanomind` group and its two subcommands are one file. `telemetry` stays in the
start-up function of `src/cli.ts`, where it is registered today after an asynchronous import;
moving it would change when that import happens.

A command module never imports `src/cli.ts`. The entry file runs when it is loaded and exports
nothing, and that stays true. This is why the shared helpers move first: a command block can
move only when everything it calls is importable from somewhere else.

The state that the commands share today as module-level variables of `src/cli.ts` (the colour
table, the start times for telemetry, the queue of scans waiting to be shared) moves to one
shared module, so there is still exactly one instance of each in the process.

Every `await import(` and every `require(` inside a function moves with its line and stays
inside its function. The split makes no module load earlier or later on purpose, and section 5
pins the set of modules a start loads.

### The scanner

```text
src/hardening/scanner.ts           HardeningScanner: the run state, scan(), scanInner() with
                                   the dispatch sequence and everything after it, the file
                                   walkers and the fix-write gate, one one-line method for each
                                   check that calls its module, and a re-export of every name
                                   the file exports today
src/hardening/checks/<check>.ts    one file for each check method: the body of the method as
                                   an exported function, with the constants and helpers only
                                   that check uses
src/hardening/checks/context.ts    one interface: the members of the scanner a check body uses
                                   (the coverage ledger, the file walkers, the fix-write gate)
src/hardening/checks/shared/*.ts   top-level helpers and constants more than one check uses:
                                   credential patterns, shell-command lexing, file predicates
src/hardening/hmaignore.ts         the ignore-file parser, matchers and disclosure builder
```

A change to a check changes only the file of that check. `scanner.ts` changes when the
orchestration changes: the run state, the dispatch, filtering, suppression accounting, scoring.

Each check body moves as text. The method

```ts
private async checkA2AExposure(targetDir: string, shouldFix: boolean): Promise<SecurityFindingDraft[]> {
  // body
}
```

becomes, in `src/hardening/checks/a2a-exposure.ts`,

```ts
export async function checkA2AExposure(this: ScannerInternals, targetDir: string, shouldFix: boolean): Promise<SecurityFindingDraft[]> {
  // the same body, every line unchanged, `this.` included
}
```

and the class keeps a method of the same name that only forwards:

```ts
private checkA2AExposure(targetDir: string, shouldFix: boolean): Promise<SecurityFindingDraft[]> {
  return checkA2AExposure.call(this as unknown as ScannerInternals, targetDir, shouldFix);
}
```

The method stays on the class under its name for three reasons. The dispatch in `scanInner`
keeps its exact text, which `__tests__/hardening/coverage-honesty.test.ts` reads. The coverage
ledger keys on the method name. And 7 test files call a check method on a scanner instance
directly. The members a check uses stay `private`, so the declaration file of the class gains no
member. The price is the cast in the forwarding method, which the compiler does not check;
section 7 comes back to it.

A check module never imports `scanner.ts`, so there is no import cycle through it. The shared
top-level helpers therefore move to `checks/shared/` before the first check moves. `scanner.ts`
re-exports every name it exports today from wherever the name now lives, so none of its
importers, in `src/` or in the tests, changes an import.

Adding a check method still changes `scanner.ts`: one forwarding method and one dispatch line.
That is left as it is, on purpose. It happened in none of the 104 commits of the last 90 days,
and the dispatch sequence is the order checks run in, so a change to it should be seen by
whoever reviews the orchestration. A later part may replace the sequence with an ordered table
in `src/hardening/checks/index.ts`. That part is described last in section 6 and is the only
one that is not a move.

### How the pieces are found, and why the list is explicit

Both lists are explicit static imports: `src/commands/index.ts` for the commands, and the
forwarding methods and dispatch sequence of `scanner.ts` for the checks. Nothing is found by
reading a folder at run time. The build and the package were checked for this:

```sh
node -e 'const p = require("./package.json"); console.log(p.bin, p.files, p.scripts.build)'
find dist -type f | sed -E 's/.*\.(js\.map|d\.ts\.map|d\.ts|js|json)$/\1/' | sort | uniq -c
npm pack --dry-run --json | node -e 'let s = ""; process.stdin.on("data", (d) => (s += d)).on("end", () => console.log(JSON.parse(s)[0].files.length))'
node -e 'console.log(Object.keys(require("./dist/integrity-manifest.json").files).length)'
```

- The build is `tsc` over `src/**/*`, CommonJS, no bundler, followed by the generation of
  `dist/integrity-manifest.json`. Every source module becomes four files in `dist/` (`.js`,
  `.d.ts` and a map for each): 249 modules, 996 files, plus the manifest.
- The package is `dist`, `README.md` and `LICENSE`: 1,000 files. A new module under `src/` is
  compiled and packed without any change to `package.json`. The split touches neither `bin`,
  `files`, `exports` nor any script.
- At start, `src/startup-integrity.ts`, the first import of `src/cli.ts`, hashes every file the
  manifest lists before the rest of the program loads. With static imports, every module the
  program loads is one the compiler resolved at build time, so it is in the manifest. A list
  built by reading a directory at start would load whatever that directory holds at that
  moment, would add a directory read to every start, and would take the order of commands and
  checks from file names. The order of commands is part of the help text and the order of
  checks is part of the output, so both orders stay written down where a reviewer sees them.

An explicit list is still a file that every change adding to it touches. That is acceptable
here for three measured reasons. Additions are rare: 3 of 148 commits changed a command
registration and none added a check method. The list file holds nothing else, so a change that
does not add or remove a command never opens it. And the position of an entry is a decision
(where the command appears in the help, where the check runs), not bookkeeping, so two changes
that both add an entry should be looked at together.

What a folder scan would give, that no command or check can be forgotten, is given by a test
instead. The test reads the folders at test time, not at run time: every module directly under
`src/commands/` is imported by `src/commands/index.ts` exactly once, and every module directly
under `src/hardening/checks/` exports exactly one function that `scanner.ts` forwards to and
`scanInner` dispatches.

## 5. What must not change, and the test that proves it

The suite has 736 test files. Many already hold parts of the surface. None holds a whole
surface in a form that a move cannot slip through, so each row names the pin that is missing.
All missing pins are written, reviewed and merged before the first line moves, and no part of
the split may change one of them. A part that needs to update a pin is not a move.

| What must not change | Pinned today by | Missing, to write first |
| --- | --- | --- |
| The command line's surface: every command, option, default and help text | 37 test files pass `--help` to a command and assert phrases; `__tests__/ui/printed-flag-citations.test.ts` and `__tests__/docs/documented-command-arguments.test.ts` hold the flags and arguments the docs cite; `__tests__/cli/render-command-coverage.test.ts` holds the list of command names. No test holds a whole help text, and none uses a snapshot | P1: the full `--help` output of the program, of every command (hidden ones included) and of every subcommand, each stored as a file and compared byte for byte with the exit code, run on the build with colour off, a fixed width and an empty home directory |
| Exit codes | `__tests__/cli/exit-code-consistency.test.ts`, `json-exit-code-parity.test.ts`, `scan-json-exit-parity.test.ts`, `ci-mode-contract.test.ts` and the per-command exit tests beside them | P1 adds, for every command, the exit code and stderr of an unknown option and of a missing argument. P2 records the exit code of every run |
| The order checks run in | `__tests__/hardening/coverage-honesty.test.ts` holds that every registered check is dispatched through the ledger. Nothing holds the order | P3: a scan at each depth with the ledger's `run` observed, and the sequence of method names compared with a literal list |
| The order findings are reported in; every check id, severity, name, message and fix | `__tests__/hardening/checkid-census.test.ts`, `check-definitions-match-push-sites.test.ts`, `counted-check-emitters.test.ts` and `check-count-consistency.test.ts` hold ids, names, fixes and counts against the source; `__tests__/docs/chooser-captures.test.ts` compares 8 documented runs byte for byte; the `golden/` outputs are compared only by the release smoke run, against a corpus kept outside this repository | P2: `secure` in text and in every machine format it offers, at each scan depth, over each of the 15 directories under `test-fixtures/`, and `scan-soul`, `check` on a local path, `scan-text` and `detect` over the fixtures that suit them. Each output is stored and compared byte for byte after the normalizers the capture suite already uses for folders, durations and the version |
| The JSON output | the JSON and SARIF tests under `__tests__/cli/` assert fields | P2 stores the whole documents |
| The package's public exports | `__tests__/hardening/hmaignore-root-exports.test.ts` holds the ignore-file names of the root entry, and 6 test files import the root entry. No test holds the list of names | P4: for each of the 13 entry points in the `exports` map of `package.json`, the sorted list of exported names with the type of each (300 names today, 119 at the root), and the same for `dist/hardening/scanner.js` (40 names), stored and compared |
| What the package contains and how it starts | the tests of the integrity manifest under `__tests__/nanomind-core/` | P5: the list of the package's own modules loaded by `--version`, by `--help` and by `secure --help` (174 for `--version` today), stored and compared. During the split the list may only gain the new modules named in the part that adds them |
| Start-up time | no test, and a timing test in the suite would depend on the machine | Measured, not asserted: section 6 says how each part reports it. P5 holds the two things start-up time depends on and that are exact: the modules loaded, and the number of files the manifest lists |
| The source-reading guards keep reading the moved code | 59 test files read the text of `src/cli.ts` and 42 read the text of `src/hardening/scanner.ts` (the render gate, the check id census, the tracked file-system discipline, the regular-expression bounds among them) | P6: each of these tests is read once and sorted: a test whose subject stays in the original file is left alone; a test that holds a property of all the code reads, through one helper, the original file and the new folder beside it. While the folder is empty the text is the same as today, so no expectation changes |

P6 matters most. A guard that reads one named file would keep passing after the code it guards
had moved out of that file. Widening the guards first means a move can never take code out from
under one. Where a guard names permitted sites by file path, the entry moves with its code in
the same part, with its reason and the count of entries unchanged; a part adds no permitted
site.

Counts used in this section:

```sh
git ls-files __tests__ | grep -cE '\.test\.ts$'
grep -rlE "['\"\`/]cli\.ts['\"\`]" __tests__ --include='*.ts' | xargs grep -lE 'readFileSync|readFile\(' | wc -l
grep -rlE "hardening['\"\`, /]+scanner\.ts|['\"\`]scanner\.ts['\"\`]" __tests__ --include='*.ts' | xargs grep -lE 'readFileSync|readFile\(' | wc -l
grep -rlE "hardening/scanner(\.js)?['\"\`]" __tests__ --include='*.ts' | wc -l
grep -rlE "'--help'|\"--help\"" __tests__ --include='*.ts' | wc -l
grep -rlE 'toMatchSnapshot|toMatchInlineSnapshot|toMatchFileSnapshot' __tests__ --include='*.ts' | wc -l
```

## 6. The order of work

Every part is one change, reviewed alone. Every part leaves the suite green and the stored
outputs of P1 to P5 byte-identical. A move part contains only moved lines, the import and export
lines the move needs, and for a check the forwarding method. It renames nothing, re-orders
nothing, changes no id, no text and no condition, and tidies nothing. Something found on the way
is written down and done later, in a change of its own.

Proof that a move part changed nothing, the same for every part:

1. The suite is green, and the part changes no stored output of P1 to P5 and no expectation of
   any test. The only test edits are the path entries that P6 announced.
2. The lines are moved, not rewritten. Apart from indentation, every line the part removes from
   `src/` is a line it adds:

   ```sh
   git diff -U0 HEAD~1 -- src | grep -E '^-' | grep -vE '^--- ' | sed -E 's/^-[[:space:]]*//' | sort > removed.txt
   git diff -U0 HEAD~1 -- src | grep -E '^\+' | grep -vE '^\+\+\+ ' | sed -E 's/^\+[[:space:]]*//' | sort > added.txt
   comm -3 removed.txt added.txt
   ```

   What `comm -3` prints is everything in the part that is not a move. It is pasted into the
   description of the part, and it is short: import lines, `export` keywords, the changed
   signature line of each check, the forwarding methods.
   `git diff --color-moved=dimmed-zebra --color-moved-ws=allow-indentation-change` shows the
   same thing to the reviewer.
3. The package differs only by the new modules. `npm pack --dry-run --json` before and after:
   no file is gone, and the new files are four for each new module.
4. Start-up time is reported: the median of 15 runs of `node dist/cli.js --version` before and
   after the part, on the same machine, in the description. On the machine these measurements
   were taken on, the median today is 200 ms, against 91 ms for `node -e 0`. A part that moves
   the median by more than 5 ms stops, and the grouping of modules is reconsidered before it
   continues.

Undoing a part is `git revert` of its one commit. Parts are reverted in the reverse of the
order they merged, because a later part imports what an earlier one moved. The pins are never
reverted.

A move collides with every waiting change to the block it moves, and git does not carry a
change across a partial move of a file. So each move is announced before it is written, merges
when no change to that block is waiting if that can be arranged, and any change that still
waits on the block is made again against the new file.

Stage 0, the pins. Six parts, P1 to P6 as in section 5. Tests and stored outputs only; no file
under `src/` changes. P6 is the largest and may itself be split by guard.

Stage 1, `src/cli.ts`, the larger source of collisions (10 of the 17). 9 of its 19 commits in
30 days added or changed an import, and 14 changed a command block.

| Part | Moves | New files |
| --- | --- | --- |
| C1 | Exit and telemetry settlement, the stdout writers, the colour table, the shared state | `src/commands/shared/` (2 or 3 modules) |
| C2 | The renderers more than one command uses: the unified check display, the benchmark report, the SARIF and HTML generators, the registry helpers | `src/commands/shared/` (4 to 6 modules) |
| C3 | `secure` with the helpers only it uses. `secure` is the hottest block: 5 of the 19 commits | `src/commands/secure.ts` |
| C4 | `scan-soul` and `harden-soul` (4 and 1 of the 19) | 2 command files |
| C5 | `check` and the registry and download helpers only it uses | 1 command file |
| C6 | `fix-all`, `rollback`, `backups` | 3 command files |
| C7 | `attack`, `red-team`, `wild` | 3 command files |
| C8, C9 | The remaining 14 top-level commands and the `nanomind` group, in two parts. C9 ends with `src/commands/index.ts` | 15 command files, `src/commands/index.ts` |

After C2 a change to a shared renderer no longer touches `src/cli.ts`. After C3 a change to
`secure` touches only its file. While commands are moving, `src/cli.ts` calls the `register`
function of each moved command at the place its block had, so the order of registration, which
is the order of the command list, is the same after every part. When the last block has moved,
the calls stand next to each other in that order, and C9 replaces them with the list in
`src/commands/index.ts` and one call of `registerCommands`. P1 holds the order throughout.

Stage 2, `src/hardening/scanner.ts` (6 of the 17).

| Part | Moves | New files |
| --- | --- | --- |
| S1 | The ignore-file parser, matchers and disclosure builder. 2 of the 22 commits changed only them | `src/hardening/hmaignore.ts` |
| S2 | The top-level helpers and constants more than one check uses, in two or three parts by topic | `src/hardening/checks/shared/` |
| S3 | `context.ts`, and the first check with the helpers only it uses: `checkUnicodeSteganography`, changed by 4 of the 22 commits | `src/hardening/checks/context.ts`, 1 check file |
| S4 | The shell-command checks and their detectors (`checkShellCredentialExfil`, `checkCLICredentialPassthrough`, `checkInstallScripts`), changed by 4 of the 22 | 3 check files |
| S5 | `checkA2AExposure`, `checkNemoClawPatterns`, `checkOpenclawSkills` and the other OpenClaw checks | 8 check files |
| S6 to S10 | The remaining 51 check methods, in file order, about ten methods or 1,500 lines to a part | 51 check files |

The dispatch sequence, the forwarding methods' names, the coverage registry and the order of
everything in `scanInner` are untouched by every part of stage 2. P2 and P3 hold that.

Stage 3, optional, and not a move. The dispatch sequence of `scanInner` becomes an ordered table
in `src/hardening/checks/index.ts`, so that a new check method is added by adding a file and one
entry. This part changes the shape of the dispatch. It must keep each condition (the `quick`
block, the skip recorded for a downloaded package, the arguments that differ for some of the
checks, the place of the decode pass after every other static layer), and it makes one existing
expectation untrue: the test that reads the literal `coverage.run` constructs out of `scanInner`
would have to read the table instead. It is listed so that nobody folds it into a move. It
should be decided on its own, after stage 2, with the measured rate of new check methods in
hand; at the rate of the last 90 days it is not worth its risk.

That is about 30 parts: 6 pins, 9 for the command line, about 12 for the scanner, and P6 and S2
split further where they are too large for one sitting.

## 7. What the split costs, and what it does not solve

Costs:

- About 110 new modules: 25 command files, about 8 shared command modules, 63 check files and
  about 10 shared scanner modules. That is about 440 more files in the package (1,000 today)
  and in the manifest that every start hashes. The bytes hashed stay nearly the same, the
  number of files opened grows by about 44%. The effect on start-up is unknown until measured,
  which is why every part reports it and why the grouping (one file for each check method, or
  one for each family of checks) is open to revision if the time moves.
- About 30 reviews and at least 30 full runs of the suite, during which each move collides with the
  waiting changes to the block it moves. The split causes, for a few weeks, more of the
  collisions it is meant to end.
- The forwarding methods cast the scanner to the `ScannerInternals` interface, and the compiler
  does not check that cast. A member the interface declares with the wrong type would compile.
  The interface is written once from the class and each member's type is the class's own type,
  imported; P2 runs every check method on every fixture. The alternative, a context object the
  class builds and passes, is checked by the compiler but rewrites every `this.` in every moved
  body, so the bodies could no longer be shown to be unchanged. It can replace the cast later,
  in a change of its own.
- History is harder to read across the move. `git blame -C -C` and `git log -S` follow a moved
  line; a plain `git blame` stops at the move.
- The order in which modules load at start changes, because a command module loads its own
  imports. The set of modules loaded is pinned by P5; the order is not, and no module other
  than `src/startup-integrity.ts`, which stays first, may depend on it.
- Text that says where code lives goes stale and is corrected as the code moves: the
  contributor guide's "Adding a security check", comments that cite `src/cli.ts`, and the
  messages of the tests P6 touches.

Not solved:

- `scanInner` stays one function of 1,452 lines. Changes to filtering, to suppression
  accounting and to scoring still meet there (2 of the 22 commits).
- The large shared renderers stay single functions, `displayUnifiedCheck` with 1,661 lines among
  them. A change to one still collides with another change to the same renderer, only no longer
  with changes to every command. 5 of the 19 commits changed top-level functions only.
- A change that crosses commands or checks still touches several files. 2 of the 19 commits
  changed two or more command blocks and 3 of the 22 changed two or more check methods.
- The tables keyed by check id are outside this design: `src/hardening/check-definitions.ts`
  (7 of the 87 commits), the method registry in `src/hardening/coverage-ledger.ts`, the
  taxonomy map and `docs/SECURITY_CHECKS.md`. A change to a check that changes its name or fix
  text still edits the definitions table. If that file crosses one commit in ten, the same
  measurement and the same kind of split apply to it.
- Two changes that are each correct and wrong together. Today a shared file makes them collide
  and a person looks at both. After the split they merge without a textual signal, and only the
  suite stands between them and `main`. The decode pass, which reports a match only when an
  earlier check did not already report it for the same file, is the clearest case of one
  check's output depending on another's. The pins of section 5 stay in the suite after the
  split for this reason.
- The time a full run takes. The split removes re-runs caused by collisions; it does not make a
  run shorter.

## Appendix: the two measurement scripts

Both are run from the repository root with `node <script> <file>`, for `src/cli.ts` and for
`src/hardening/scanner.ts`. They use the TypeScript compiler the repository already depends on
and read only the working tree and the history.

`regions.js`: what kinds of statement a file holds, and which of them each commit of the last
30 days changed.

```js
const ts = require('typescript'), fs = require('fs'), cp = require('child_process');
const file = process.argv[2];
const git = (...a) => cp.execFileSync('git', a, { encoding: 'utf8', maxBuffer: 1 << 28 });
function regions(text) {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2020, true);
  const line = (p) => sf.getLineAndCharacterOfPosition(p).line + 1;
  const out = [];
  // A region runs from the line after the previous one ends, so it includes its own leading comment.
  const add = (n, kind, name) => out.push({ from: line(n.getFullStart()) + (n.getFullStart() > 0 ? 1 : 0), to: line(n.getEnd()), kind, name });
  for (const s of sf.statements) {
    const cmd = s.getText().match(/^(?:const \w+ = )?\w+\s*\.command\('([^' ]+)/);
    if (ts.isImportDeclaration(s)) add(s, 'import');
    else if (ts.isClassDeclaration(s)) {
      for (const m of s.members) {
        const n = m.name ? m.name.getText() : '';
        add(m, /^check[A-Z]/.test(n) ? 'check method' : n === 'scanInner' ? 'scanInner' : 'other class member', n);
      }
    } else if (cmd) add(s, 'command block', cmd[1]);
    else if (ts.isFunctionDeclaration(s)) add(s, 'top-level function', s.name.text);
    else if (ts.isVariableStatement(s)) add(s, 'top-level constant');
    else add(s, 'other statement');
  }
  return out;
}
const tally = (rows) => Object.entries(rows).sort((a, b) => b[1] - a[1]).map(([k, v]) => String(v).padStart(6) + '  ' + k).join('\n');

// 1. What the file holds today: regions and lines of each kind.
const now = regions(fs.readFileSync(file, 'utf8'));
const count = {}, lines = {};
for (const r of now) { count[r.kind] = (count[r.kind] || 0) + 1; lines[r.kind] = (lines[r.kind] || 0) + r.to - r.from + 1; }
console.log('regions by kind\n' + tally(count) + '\nlines by kind\n' + tally(lines));
console.log('largest regions\n' + now.filter((r) => r.name).sort((a, b) => (b.to - b.from) - (a.to - a.from)).slice(0, 8)
  .map((r) => String(r.to - r.from + 1).padStart(6) + '  ' + r.kind + ' ' + r.name).join('\n'));

// 2. Where each commit of the last 30 days changed it: every hunk is mapped to
//    the regions of the file as that commit left it.
const commits = git('log', '--since=30.days', '--format=%H', 'origin/main', '--', file).trim().split('\n');
const touched = {}, distinct = {};
for (const c of commits) {
  const reg = regions(git('show', c + ':' + file));
  const kinds = new Set(), units = new Set();
  for (const m of git('show', '-U0', '--format=', c, '--', file).matchAll(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/gm)) {
    const from = +m[1], n = m[2] === undefined ? 1 : +m[2], to = n === 0 ? from : from + n - 1;
    for (const r of reg) if (r.from <= to && r.to >= from) {
      kinds.add(r.kind);
      if (r.kind === 'command block' || r.kind === 'check method') units.add(r.name);
    }
  }
  for (const k of kinds) touched[k] = (touched[k] || 0) + 1;
  const d = units.size > 2 ? '3 or more' : String(units.size);
  distinct[d] = (distinct[d] || 0) + 1;
}
console.log(commits.length + ' commits; commits that change a region of each kind\n' + tally(touched));
console.log('commits by number of command blocks or check methods changed\n' + tally(distinct));
```

`sharing.js`: how many helpers serve one command or check, and how many serve several.

```js
const ts = require('typescript'), fs = require('fs');
const file = process.argv[2];
const sf = ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.ES2020, true);
const lines = (n) => sf.getLineAndCharacterOfPosition(n.getEnd()).line - sf.getLineAndCharacterOfPosition(n.getStart()).line + 1;
const units = [], helpers = [];
for (const s of sf.statements) {
  const cmd = s.getText().match(/^(?:const \w+ = )?(\w+)\s*\.command\('([^' ]+)/);
  if (ts.isClassDeclaration(s)) {
    for (const m of s.members) {
      if (!ts.isMethodDeclaration(m)) continue;
      const n = m.name.getText();
      if (/^check[A-Z]/.test(n)) units.push({ unit: n, text: m.getText() });
      else if (n !== 'scan' && n !== 'scanInner') helpers.push({ name: n, text: m.getText(), lines: lines(m) });
    }
  } else if (cmd) units.push({ unit: cmd[1] === 'program' ? cmd[2] : 'nanomind', text: s.getText() }); // subcommands count with their group
  else if (ts.isFunctionDeclaration(s)) helpers.push({ name: s.name.text, text: s.getText(), lines: lines(s) });
  else if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) helpers.push({ name: d.name.getText(), text: s.getText(), lines: lines(s) });
}
const word = (n) => new RegExp('(?<![A-Za-z0-9_$])' + n.replace(/\$/g, '\\$') + '(?![A-Za-z0-9_$])');
const usedBy = new Map(helpers.map((h) => [h.name, {
  units: units.filter((u) => word(h.name).test(u.text)).map((u) => u.unit),
  helpers: helpers.filter((o) => o !== h && word(h.name).test(o.text)).map((o) => o.name),
}]));
// The commands or checks that reach a helper, directly or through other helpers.
function reach(name) {
  const seen = new Set([name]), out = new Set(), todo = [name];
  while (todo.length) {
    const u = usedBy.get(todo.pop());
    for (const x of u.units) out.add(x);
    for (const h of u.helpers) if (!seen.has(h)) { seen.add(h); todo.push(h); }
  }
  return out;
}
const sum = {};
for (const h of helpers) {
  const n = reach(h.name).size, k = n === 0 ? 'reached by none (shared code only)' : n === 1 ? 'reached by one' : 'reached by two or more';
  sum[k] = sum[k] || { helpers: 0, lines: 0 };
  sum[k].helpers += 1; sum[k].lines += h.lines;
}
console.log(new Set(units.map((u) => u.unit)).size + ' commands or checks, ' + helpers.length + ' helpers');
for (const [k, v] of Object.entries(sum)) console.log(String(v.helpers).padStart(5) + ' helpers, ' + String(v.lines).padStart(5) + ' lines: ' + k);
```

Start-up time and the modules loaded were measured on the build (`npm run build`), with `HOME`
set to an empty directory:

```sh
node -e '
const { execFileSync } = require("child_process");
const median = (args) => {
  const t = [];
  for (let i = 0; i < 15; i++) { const a = process.hrtime.bigint(); execFileSync("node", args, { stdio: "ignore" }); t.push(Number(process.hrtime.bigint() - a) / 1e6); }
  return t.sort((a, b) => a - b)[7].toFixed(0);
};
console.log("--version", median(["dist/cli.js", "--version"]), "ms; secure --help", median(["dist/cli.js", "secure", "--help"]), "ms; node -e 0", median(["-e", "0"]), "ms");'
node -e '
const Module = require("module"), load = Module._load, seen = new Set();
Module._load = function (request, parent, isMain) { try { seen.add(Module._resolveFilename(request, parent, isMain)); } catch {} return load.apply(this, arguments); };
process.argv = [process.argv[0], require("path").resolve("dist/cli.js"), "--version"];
process.on("exit", () => console.error([...seen].filter((f) => f.includes("/dist/") && !f.includes("node_modules")).length, "modules of the package loaded"));
require("./dist/cli.js");'
```
