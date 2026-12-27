# Install

Package-manager installs, the Node.js versions the CLI needs, a build from source, the download that installing triggers and how to skip it, and how to verify a release.

## npm

```bash
npx hackmyagent secure          # run without installing
npm install -g hackmyagent      # global install
npm install --save-dev hackmyagent
```

Requires Node.js 20.19 or later on the 20 line, or 22.12 or later: the first releases that load ES modules through `require()`, which the CLI does at startup.

## Homebrew

```bash
brew install opena2a-org/tap/hackmyagent
```

## From source

[CONTRIBUTING.md](../CONTRIBUTING.md) has the development loop and what happens to a pull request opened from a fork.

```bash
git clone https://github.com/opena2a-org/hackmyagent.git
cd hackmyagent && npm install && npm run build && npm test
node dist/cli.js secure      # run the build from source
```

## Install-time download, and how to skip it

Installing this package runs the install script of `onnxruntime-node`, the dependency this tool uses for local NanoMind inference. On Linux x64 that script downloads an execution-provider package, `Microsoft.ML.OnnxRuntime.Gpu.Linux`, from nuget.org: about 236 MB at `onnxruntime-node` 1.30.0, the release a fresh install resolved on 2026-09-19. This tool does not use that provider: it requests no execution provider anywhere, so the CPU provider is the only one it runs. The check is `grep -rn "executionProviders" src/`, which prints nothing and exits 1, read on 2026-09-20.

To install without that download, set `ONNXRUNTIME_NODE_INSTALL=skip` in the environment of the install command, or run `npm config set onnxruntime-node-install skip` once so that every later install skips it. The CPU runtime this tool uses ships inside the npm package itself: at 1.27.0, `bin/napi-v6/linux/x64` carries `libonnxruntime.so.1` and `onnxruntime_binding.node`, read on 2026-09-20.

`--ignore-scripts` is safe for a CI install of this package: this tree carries exactly one non-dev dependency that declares an install script, `onnxruntime-node`. In `package-lock.json`, exactly one `"hasInstallScript": true` entry has no `"dev": true` beside it, and it is `node_modules/onnxruntime-node`, read on 2026-09-20.

## When that download fails or is left out

`package.json` declares `onnxruntime-node` in `optionalDependencies`, at exactly 1.30.0. When the install script of an optional dependency fails, npm removes that one package and finishes the install. Through 0.33.2 the package was declared in `dependencies`, so a download from nuget.org that failed on Linux x64 failed the whole install of this tool, and under `npx` npm 10 printed no line naming the cause.

What each case leaves on the machine:

- **The download is skipped**, with `ONNXRUNTIME_NODE_INSTALL=skip`, the npm setting above or `--ignore-scripts`: `onnxruntime-node` is installed with the CPU runtime it ships, and local inference runs.
- **The download fails**, or the install ran with `--omit=optional`: the install succeeds without `onnxruntime-node`. A scan from that install runs to its end and writes this line to stderr once, in every output mode:

```text
NanoMind: local model inference is off: the onnxruntime-node package is not installed. This scan runs without the neural classifier and its results can differ. To get it, install hackmyagent again with ONNXRUNTIME_NODE_INSTALL=skip set: https://github.com/opena2a-org/hackmyagent/blob/main/docs/install.md
```

When the package is on disk and its native library does not load, the same line reads `is installed but did not load`, followed by the error code Node gave.

To get the runtime, install again with the variable set, so that the install makes no request to nuget.org:

```bash
ONNXRUNTIME_NODE_INSTALL=skip npm install -g hackmyagent    # a global install
ONNXRUNTIME_NODE_INSTALL=skip npm install                   # a project that lists hackmyagent
npm ls onnxruntime-node                                     # prints onnxruntime-node@1.30.0 when it is there
```

`npx` keeps the packages of an earlier run in the `_npx` folder of the npm cache (`npm config get cache` prints the cache folder) and can run them again as they are. After a run that printed the line above, remove that folder, then run `ONNXRUNTIME_NODE_INSTALL=skip npx hackmyagent secure`.

To check on a Linux x64 machine that an install with the variable set runs local inference on the CPU runtime, from a clone of this repository:

```bash
ONNXRUNTIME_NODE_INSTALL=skip npm ci
ls node_modules/onnxruntime-node/bin/napi-v6/linux/x64    # libonnxruntime.so.1 and onnxruntime_binding.node, no providers library
npm run build
npx vitest run __tests__/nanomind-core/tme-classifier-verified-bytes.test.ts __tests__/nanomind-core/onnx-runtime-optional.test.ts
```

The first test file creates a session in the real runtime and runs a model through it. The second reads the package: the two CPU files are in it, the install script's list for Linux x64 names three provider libraries and neither of those files, and the script exits 0 and adds no file with the variable set. Read at `onnxruntime-node` 1.30.0 on 2026-12-27.

## Verifying what was installed

Every release publishes via npm Trusted Publishing with SLSA v1 provenance. No long-lived `NPM_TOKEN`. GitHub Actions exchanges its OIDC token with npm at publish time.

```bash
npm view hackmyagent dist.attestations --json
# Expects non-empty result with predicateType "https://slsa.dev/provenance/v1"
```
