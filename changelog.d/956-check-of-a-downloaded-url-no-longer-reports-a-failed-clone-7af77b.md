---
type: fixed
issue: 956
---
#### `check` of a URL it downloads no longer reports a failure as a failed clone or a timeout because of the URL or the file name (#956)

- When `check` downloaded a URL rather than cloning it and the run failed,
  it printed `Error: Could not clone repository from "<URL>".` and
  `Verify the URL is accessible and contains a git repository.` whenever the
  error held `128` or `not found`, and
  `Error: Fetching "<URL>" timed out. The target may be too large.` whenever
  it held `timeout` or `Timeout`. A downloaded archive that could not be
  unpacked is named in its error by the file name from the URL, so
  `check https://<host>/release-128.zip` read as a failed clone and
  `check https://<host>/timeout.zip` as a timeout. A URL with a user name or
  password is refused by the download with an error that quotes it, so `128`
  or `Timeout` in the password did the same. `check` now prints
  `Error scanning URL: <error>` for these, with the user name and password
  taken out of the URL as before, such as
  `Error scanning URL: release-128.zip: no zip end-of-central-directory record.`
- The `Could not clone repository` lines are printed only when a clone
  failed, and the `timed out` lines for a download only before its bytes
  arrived, read from the error with the URL as typed taken out. The run still
  ends unmeasured and exits 2, and `--json` is unchanged.
