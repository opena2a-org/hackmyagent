---
type: added
---
#### `NANOMIND_MODEL_DIR` names a folder that holds the classifier model

- A scan that found the NanoMind classifier model in none of its folders
  downloaded it from Hugging Face into `~/.nanomind/models`, and there was no
  way to tell it the model had been placed elsewhere, as on a machine with no
  network.
- Set `NANOMIND_MODEL_DIR` to a folder holding `tokenizer.json`,
  `nanomind-tme.onnx` and `nanomind-tme.onnx.data` and a scan loads the model
  from there, ahead of every other folder, and makes no model request. Each
  file is loaded only at its pinned size and sha256, as from every other
  folder. When the variable is empty, names no folder, or names a folder whose
  files do not match their pins, the scan downloads the model as before.
