---
type: fixed
breaking: true
---
#### Breaking: `secure` reads `.sh` files for hardcoded credentials

- The semantic pass of `secure` now compiles files ending in `.sh` and runs
  its credential analyzers on them. A token assigned on an `export` line of
  `deploy.sh` is reported as a hardcoded secret, with its file and line, the
  same as in `config.js`. A tree holding such a script now makes `secure`
  exit non-zero.
- Shell files are read beside the semantic pass's 200-file limit and take no
  place in it: the files that limit admits are the same files, in the same
  order, with or without shell files in the tree, and every shell file the
  walk reaches is compiled. The analyst coverage sweep of `--nanomind` keeps
  the candidates it had. The header's file count includes the shell files,
  and a tree with thousands of them takes longer to scan.
