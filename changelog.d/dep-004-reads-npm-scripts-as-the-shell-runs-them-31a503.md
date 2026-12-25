---
type: changed
---
#### DEP-004 reads each npm script as the shell runs it as well as the way it is written

- npm hands a script of `package.json` to a shell, and the shell removes
  quotes, expands the variables the script assigns and splits fields before
  it looks up the command. DEP-004 (Dangerous npm Scripts) now reads each
  script a second time in that form and holds it to the same patterns as the
  script as written. A script that matches only in that form is a DEP-004
  record of its own, critical, on `package.json`: its message names the
  script and prints the command as the shell runs it, and its `details`
  carry `shellReading.script`. It cites no line, so `secure` prints no
  `Verify:` line under it.
- The record for a script that matches as written is unchanged: one for the
  manifest, citing the first such script, with the message, severity and
  line it had. A manifest can therefore carry more than one DEP-004 record,
  and the score counts each.
- Under `--range` and `--staged` each of the new records is matched to the
  base by its message, so one is reported as introduced when the change adds
  the script or changes the command it runs.
- A script that takes that form only once an encoded payload in it is
  decoded is reported as `Dangerous npm Scripts (decoded payload)`, as other
  decoded commands are; its message names the payload's line and the record
  cites none.
- The second reading has a budget for one manifest: 4,194,304 characters of
  expanded script text. A manifest whose scripts expand past it fails
  DEP-004 with a record of its own, critical, on `package.json`, that says
  how many scripts were read as written only; its `details` carry the count
  as `shellReading.scriptsReadAsWrittenOnly`.
