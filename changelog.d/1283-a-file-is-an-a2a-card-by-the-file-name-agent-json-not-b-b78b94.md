---
type: fixed
issue: 1283
---
#### A file is an A2A card by the file name `agent.json`, not by a name that ends in it (#1283)

- `secure` gave every file whose name ends in `agent.json` the kind
  `a2a_card`, so `my-agent.json` and `data/npm-stats-hackmyagent.json` were
  listed under `Artifacts` as A2A cards. The kind is now `a2a_card` for the
  file name `agent.json`, at any depth, and a file with a longer name has the
  kind of its content. The exported `parseArtifact` and
  `classifyArtifactType` give such a file the kind of its content. The scan
  runs the A2A card's checks over such a file as before, and the checks of its
  own kind beside them; where a check of its kind gives a finding a higher
  severity, the finding is reported at that severity. The analyst sweep
  places such a file as before: in the group it reads first, and by the
  findings of the card's checks. Its findings carry the classifier's intent
  as before.
