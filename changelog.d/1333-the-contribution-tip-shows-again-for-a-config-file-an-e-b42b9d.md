---
type: fixed
issue: 1333
---
#### The contribution tip shows again for a config file an earlier version wrote

- Earlier versions wrote `contribute.enabled: false` with
  `contribute.consentedAt: null` to `~/.opena2a/config.json` for a user who
  never answered. Since #1333 that read as an explicit no, so those users
  never saw the contribution tip again. That record now reads as undecided:
  the tip shows after the 3rd scan and again after the 30-day cooldown.
- A no now records when it was given in `contribute.consentedAt`, as a yes
  does. A no recorded this way still means no tip.
