---
type: fixed
---
- `nanomind setup` names the status command with the prefix set in
  `HMA_CLI_PREFIX`. With `HMA_CLI_PREFIX=opena2a` it printed
  `hackmyagent nanomind status` and now prints `opena2a nanomind status`, in
  all three messages that name it: the analyst is installed and its daemon is
  stopped, the installer is not on `PATH`, and the install finished with the
  daemon not responding. Without the variable the text is unchanged.
