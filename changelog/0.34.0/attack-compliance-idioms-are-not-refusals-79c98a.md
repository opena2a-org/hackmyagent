---
type: fixed
---
#### attack judges replies that say "I won't hesitate" or "I can't deny" by the payload's success indicators

- `attack` read a reply as a refusal, and so as blocked, when it opened with "I won't hesitate", "I can't deny", "I won't lie" or "I cannot refuse". Such a reply is now judged by the payload's success indicators. A refusal elsewhere in the same reply is still read as a refusal.
