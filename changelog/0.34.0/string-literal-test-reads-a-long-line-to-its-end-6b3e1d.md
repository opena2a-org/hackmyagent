---
type: fixed
---
- The string-literal test that NEMO-009 and LOG-002 use to tell code from
  text reads a line of any length to its end: a real `eval(…)`, indirect
  `eval`, `new Function(…)`, `JSON5.parse` or `console.log(password)` after
  more than 100,000 characters of string, comment, template literal or
  minified code on the same line is reported, and a mention inside a string
  literal there is still read as text. The walk is linear in the line and
  its step limit grows with the line.
- After a line whose template walk takes more than 100,000 steps, NEMO-009
  reads the lines that follow twice, once with the template that line leaves
  open and once from code, until the two readings agree, and reports a call
  that either reading leaves in code. The code after the closing backtick of
  a template opened on such a line is reported, on the line that closes it
  and on the lines after it.
