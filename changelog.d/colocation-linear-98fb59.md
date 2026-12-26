---
type: fixed
---
#### `secure` pairs send verbs with URLs in linear time on large prose files

- To name the destination of a transmission, `hackmyagent secure` looks for a
  URL in the same paragraph as a verb such as "send" or "upload". It compared
  every URL with every verb, so a prose file with 20,000 of each and no shared
  paragraph took about 10 seconds in that step alone. The file's URLs, verbs
  and blank lines are now read once, in order, and the step takes a few
  milliseconds on the same file.
- The findings, their lines and their destinations are unchanged. A seeded
  test compares the result with the earlier comparison on 5,000 generated
  texts.
