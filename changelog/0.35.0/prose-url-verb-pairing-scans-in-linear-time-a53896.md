---
type: fixed
---
#### A prose artifact with thousands of send verbs and thousands of URLs is scanned in milliseconds

- The semantic layer of `secure` and `check` pairs a URL in a prose artifact,
  such as a `SKILL.md` or a `.clinerules` file, with a send verb of the same
  paragraph, to name the destination of a transmission. It tested every URL
  against every verb and read the text between the two each time. An artifact
  of 2,000 lines with a send verb followed, one blank line on, by 2,000 lines
  with a URL took 40 s for that step alone; the same shape with 1,000 of each
  took 5 s.
- The step now reads the paragraph breaks once and settles each URL with a
  binary search. The 2,000 and 2,000 artifact takes under 2 ms, and one of
  20,000 and 20,000 takes 9 to 25 ms on the same machine. Every verb and
  every URL of the artifact is still read.
- The URL and the verb that are paired, the line each is cited on, and the
  findings, severities, score and exit code are unchanged: on a generated set
  of 4,000 texts and on hand-written cases the step returns the same URL, verb
  and offsets as before.
