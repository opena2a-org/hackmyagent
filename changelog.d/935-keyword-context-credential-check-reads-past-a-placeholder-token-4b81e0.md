---
type: fixed
issue: 935
---
#### The keyword-context credential check reads every token of a shape (#935)

- On agent, skill and SOUL files, the check that decides whether a structured credential key declared `null` sits beside a real credential now judges each token of a credential shape on its own, across the whole file, and the credential-harvesting finding it gates is reported for every file where any one of them is a credential.
