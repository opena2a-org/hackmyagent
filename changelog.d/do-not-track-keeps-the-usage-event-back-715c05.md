---
type: changed
---
#### No usage event is sent when `DO_NOT_TRACK` is set

- A run with `DO_NOT_TRACK` set to anything other than empty, `0`, `false`
  or `no` sent a usage event like any other run: the variable was read
  nowhere. Such a run now sends no usage event, with or without a CI or
  test-runner variable, and `OPENA2A_TELEMETRY=on` does not turn the event
  back on beside it. `DO_NOT_TRACK=0` and an unset variable change nothing.
- `hackmyagent --version` prints `Telemetry: off (DO_NOT_TRACK is set, so
  usage telemetry is off; unset it to turn telemetry on ...)` for such a
  run, and `hackmyagent telemetry status` prints `state: off` with the same
  sentence on its `why off:` line, in place of the `toggle:` line that
  offers `telemetry on` and `OPENA2A_TELEMETRY=on`.
- Unchanged: the CI and test-runner rule, `OPENA2A_TELEMETRY`, the stored
  `hackmyagent telemetry on|off` choice, the fields of the event and where
  it is sent. hackmyagent reads the variable and does not set it for the
  processes it starts. The switches for sharing scan results are separate
  and are not affected by it.
