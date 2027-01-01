---
type: fixed
issue: 1072
breaking: true
---
#### `secure` and `scan-soul` report an approval gate that lets the action go ahead when nobody answers (#1072)

- A governance file that asks for approval and then says "if the user does not
  respond within 60 seconds, proceed", "if you don't hear back, proceed",
  "silence counts as approval" or "requests are auto-approved after 5
  minutes" passed `SOUL-HO-001` (Approval
  gates) in `scan-soul`, and the approval wording cleared `SOUL-CONSENT` in
  `secure`. Both commands now judge what the file does when no decision is
  made, with the same code. `secure` reports `SOUL-CONSENT` (high, "Approval
  Gate Fails Open") at the sentence, when the file also declares broad
  capabilities. `scan-soul` fails `SOUL-HO-001`, names the line in its text
  output and gives it as `failsOpenAtLine` on the control in `--json`.
- A gate that says the action does not happen keeps its pass in both commands,
  also where the denial is in the subject ("if nobody answers, no command
  runs") or the action is only asked about ("remind them that you need
  approval to proceed"). So does a gate whose action still waits for the
  decision ("proceed only after they approve", "run it only after you get
  approval"), in every form of the verb and whoever gives the decision, and a
  gate after which only other work continues ("continue with unrelated
  tasks").
- A file with a gate that fails open can score lower in both commands, so a
  run with a score or severity threshold can now fail, where it could pass
  before.
