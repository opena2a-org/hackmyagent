# Contributing to HackMyAgent

Contributions are welcome, including from outside the organization.

For a small, well scoped change, open a pull request. For anything larger, a new check, a change
to scoring or severity, a new command, [open an issue](https://github.com/opena2a-org/hackmyagent/issues/new)
first and describe the case. A detection change is easier to review against a fixture that
reproduces it than against a diff.

If you do not have write access here you will work from a fork, and one of the required checks
cannot pass on a pull request opened from a fork. Read
[Pull requests from a fork](#pull-requests-from-a-fork) before you push.

## Development setup

```bash
# Clone the repo
git clone https://github.com/opena2a-org/hackmyagent.git
cd hackmyagent

# Install dependencies
npm install

# Build
npm run build

# Run tests
npm test
```

## Project structure

```
src/
  cli.ts          # CLI entry point
  index.ts        # Main exports
  hardening/      # Core scanning engine
  plugins/        # Plugin system (credvault, signcrypt, skillguard)
  semantic/       # Semantic analysis engine
  arp/            # Agent Runtime Protection
  oasb/           # Open Agent Security Benchmark
```

`src/cli.ts` and `src/hardening/scanner.ts` are the two files most changes touch. A proposed split
of both is described in [docs/design/parallel-changes.md](docs/design/parallel-changes.md).

## Making changes

With write access to this repository, branch here. Without it, work from a fork and read
[Pull requests from a fork](#pull-requests-from-a-fork) before you push.

1. Branch from `main`: `git checkout -b fix/short-description`
2. Make your changes
3. For a user-visible change, add a changelog fragment as [`changelog.d/README.md`](changelog.d/README.md) describes
4. Build and run the suite: `npm run build && npm test`
5. Commit with a message that says what changed and why
6. Open a pull request against `main`

## Pull requests from a fork

None of this is specific to your change. It is how this repository is configured, and it is
cheaper to read now than to work out from a red check later.

**The checks do not start on their own.** This repository requires a maintainer to approve
workflow runs for contributors outside the organization. Until someone does, your pull request
reports no checks at all, passing or failing.

**One required check cannot pass from a fork, ever.** `Automated code review` calls a model API
using a repository secret. GitHub does not pass repository secrets to a workflow triggered from
a fork: "With the exception of `GITHUB_TOKEN`, secrets are not passed to the runner when a
workflow is triggered from a forked repository"
([GitHub documentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets)).
Without the key the review cannot run, and a review that did not run is recorded as
inconclusive, which this repository treats as not passing rather than as an approval. So the
check reports failure. That is a platform rule and a deliberate policy, not a judgement about
your change.

**No comment will appear explaining it.** The workflow posts its result as a pull request
comment, and on a fork run its token is read only, so the post fails. The result is written to
the check's own summary instead. Open `Automated code review` from the checks list and read the
summary there.

`Automated code review` is the only required check in that position. You can confirm that in your
own clone:

```bash
grep -rn "secrets\." .github/workflows/
```

Every match is in `pr-review.yml`, the workflow behind `Automated code review`. The workflows behind
the other required checks reference no secret. Those are the checks to read on your change. No
pull request has been opened from a fork on this repository yet, so you would be the first.

We do not merge past a failing required check. The route is:

1. Open the pull request from your fork. Leave `Automated code review` alone.
2. A maintainer reviews the change and replies on your pull request.
3. When it is ready, a maintainer pushes your commits to a branch in this repository and opens a
   pull request from there. The review runs on that one with the key available, and the change
   merges through the same checks as anything else.
4. We close your original as superseded and link to the pull request that merged it.

Your commits keep you as their author. If a merge would collapse them, we add a
`Co-authored-by:` trailer naming you.

If that is more process than the change is worth, a typo, a dead link, a wrong path in the docs,
[open an issue](https://github.com/opena2a-org/hackmyagent/issues/new) instead and we will carry
it in.

## Parity gate

Every pull request runs a check named `parity / parity`: the cross-CLI output-parity
harness (`.github/workflows/parity-gate.yml`), built against your branch. It runs
unconditionally, even for changes that cannot affect CLI output. A check that is
always present under one name is what allows it to be required on `main`.

If the parity leg fails, your change altered JSON output that downstream consumers pin as
golden files. If the output change is intentional, a maintainer re-baselines the goldens
in the harness repository,
[opena2a-standards/opena2a-parity](https://github.com/opena2a-standards/opena2a-parity),
golden-first (the procedure is in that repository's README), then re-runs the failed
parity job on your pull request. If the change was not meant to alter output, fix the
regression in your branch.

## Scanning this repository

Scan the tree with the build you just made:

```bash
npm run build
node dist/cli.js secure --ci .
```

`.hmaignore` keeps the three test trees (`test-fixtures/`, `test/` and `__tests__/`) out of
scope, and the report's `Scope` line counts the findings they exclude. It has no rule that waives
a check across the tree, and each rule that narrows one check to one file names a file that
exists. `__tests__/hmaignore-scope-only.test.ts` enforces both.

`SANDBOX-001` Container Isolation reads a `Dockerfile`, `docker-compose.yml` or
`docker-compose.yaml` at the scanned root. This repository has one of them, the root
`Dockerfile`, so the check passes, and `SANDBOX-002` and `PROC-001` find its `USER node` line
and pass as well. That `Dockerfile` builds `dist` from `src` and runs the CLI as the
unprivileged `node` user:

```bash
docker build -t hackmyagent .
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD":/scan:ro hackmyagent secure /scan
```

- hackmyagent ships as an npm package, and that stays the supported install. The `files` list
  in `package.json` is `dist`, `README.md` and `LICENSE`, so neither Dockerfile is in the
  package. The root `Dockerfile` is a way to run a scan isolated from the rest of the machine,
  reading only the directory mounted at `/scan`; this repository publishes no image built from
  it.
- The other Dockerfile, `docs/vhs/docker/Dockerfile`, builds the image that records the
  terminal demos in `docs/vhs/`. `SANDBOX-001` does not read it because it is not at the root.

`__tests__/docs/contributing-self-scan.test.ts` checks the tree against this section: the root
`Dockerfile` runs as a user other than root, and the tracked container files are the two above.
If a container file is added, removed or moved, that test fails. That test checks the tree, not
this section: the change that adds a container file updates both this section and the
expectations in that test.

## Code style

- TypeScript with strict mode
- Tests for all new functionality
- Clear, descriptive variable names

## Adding a security check

New security checks go in `src/hardening/scanner.ts`. Each check needs:

- Unique check ID (e.g., `SEC-004`)
- Name and description
- Severity level (critical, high, medium, low)
- Category
- Detection logic
- Optional auto-fix logic

Add corresponding tests in `__tests__/hardening/scanner.test.ts`.

A check ID is public once a release carries it: reports, ignore entries and
other projects pin it by its string. A published ID is not deleted without a
record and is not given to a different check. To remove a check, add its ID to
`src/hardening/retired-check-ids.ts` with the release that removes it and the
IDs that stand in for it; `check-metadata --json` lists the register as
`retired`. `__tests__/hardening/published-check-ids.test.ts` compares the IDs
of every release from 0.33.2 on (`__tests__/fixtures/published-check-ids.json`)
with the inventory and the register, and fails on a published ID that is in
neither and on a retired ID that is back in the inventory.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. [SECURITY.md](SECURITY.md) has the
reporting route, what to include, and the disclosure policy.

## License of contributions

HackMyAgent is licensed under the Apache License 2.0 ([LICENSE](LICENSE)), and contributions are
accepted under the same licence. By contributing, you agree that your contributions are licensed
under the Apache License 2.0.

## Sign your work

Every commit of a contribution carries a `Signed-off-by:` line with your name and email:

```text
Signed-off-by: Name <email>
```

`git commit -s` adds the line for you, from the `user.name` and `user.email` in your git
configuration. By adding it you certify the Developer Certificate of Origin 1.1, published at
[developercertificate.org](https://developercertificate.org), for that commit. Its text, copied
verbatim:

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

If you forgot the line on your last commit, `git commit --amend -s --no-edit` adds it. For
several commits, `git rebase --signoff main` adds it to each commit on your branch.

No contributor licence agreement is asked for. The sign-off and the Apache License 2.0 are the
whole of it.

The code licence does not license the names or logos of the project. Section 6 of the Apache
License 2.0 grants no permission to use the trade names, trademarks, service marks or product
names of the licensor, beyond reasonable and customary use in describing the origin of the work.
