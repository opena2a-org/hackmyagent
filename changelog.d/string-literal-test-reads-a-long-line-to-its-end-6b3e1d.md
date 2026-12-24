---
type: fixed
---
- The string-literal test that NEMO-009 and LOG-002 use to tell code from
  text reads a line of any length to its end: a real `eval(…)`, indirect
  `eval`, `new Function(…)`, `JSON5.parse` or `console.log(password)` after
  more than 100,000 characters of string, comment, template literal or
  minified code on the same line is reported, and a mention inside a string
  literal there is still read as text. The walk is linear in the line and
  its step limit grows with the line. Where the scanner cannot tell code
  from text, it reports. Every NEMO-009 finding reported before on or after
  such a line is still reported: the lines after a line whose template walk
  takes more than 100,000 steps are read as code, as before.
