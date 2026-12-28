# Protection bundles

`hackmyagent secure` can match the signatures of a protection bundle against the tree it scans. A protection bundle is a local file: one archive of signatures with a manifest beside it, as the [aiis-signatures](https://github.com/opena2a-standards/aiis-signatures) repository builds them. The scanner verifies the pair before it uses any signature in it, and says in its output which bundle version it used.

Without the option the scanner does what it did before the option existed: it reads no bundle, and no bundle is shipped inside the package.

## Giving the scanner a bundle

```
hackmyagent secure ./my-agent --protection-bundle ./aiis-signatures-v0.4.0-21-gfbe00f9be200.tar
```

| Name | Where |
|---|---|
| `--protection-bundle <file>` | flag of `secure` |
| `HMA_PROTECTION_BUNDLE` | environment variable; the flag wins when both are set, and an empty value is no bundle |

The path names the `.tar` file. The manifest is read from the same directory, under the same name ending `.manifest.json` in place of `.tar`. No other file is read for the bundle.

## What is verified

The checks are those the bundle page of aiis-signatures says a tool makes in its own code, at commit `fbe00f9be200b56ddf8a50fe92bb3ea89f1f855d` of that repository. All of them run before a signature is compiled, and the archive is not opened before its digest has matched. The scanner refuses:

- a bundle whose size or SHA-256 digest is not the one the manifest gives, which one changed byte anywhere in the bundle causes;
- a signature file whose size or digest is not the one the manifest lists for it, a file the manifest does not list, a listed file the bundle lacks, and a `signatureCount` that is not the number of entries;
- a `schemaVersion` the scanner does not know (it knows `0.2`), and a signature whose `schema_version` is not the manifest's;
- an id in the retired id list the scanner was built with (`AIIS-0001` to `AIIS-0032`), whether the manifest lists it or a signature file carries it. An id is never reused, so such a bundle was built before the id was retired. Neither file of a bundle holds a date, and this is the one bound on a bundle's age;
- a manifest it cannot read as written: another `manifestVersion` than `1`, an unknown key, a missing key, text after the document;
- a bundle larger than 64 MiB, a manifest larger than 4 MiB, and a file that is missing or unreadable;
- a signature whose match the scanner cannot read. A regular expression in a signature is written for the RE2 engine; the scanner rewrites it for its own engine and refuses a pattern it cannot rewrite.

The manifest is not signed. The checks show that a bundle is the one its manifest describes, not who wrote the manifest, so a bundle is as trustworthy as the way the two files reached the machine.

## When a bundle is refused

A refused bundle is refused whole: no signature from it is used. The scan runs as it does with no bundle and prints one line:

```
Protection bundle refused: <file>: <reason>. No signature from it was used, the scan ran as it does with no bundle, and the refusal does not change the exit code.
```

With `--format text` the line is on stdout, above the report. With every other format it is on stderr, and stdout holds the document. The `json` document carries the refusal as `protectionBundle` with `status` `refused`, the `reason` and `exitCodeChanged` `false`; the `sarif` document carries the same object in the run's `properties`.

The exit code of the run is the one the same scan has with no bundle. A refusal does not fail the run.

## What a bundle adds to a scan

Each signature of category `injection` is matched against the text of the files of the tree with these extensions: `.ts`, `.js`, `.mjs`, `.cjs`, `.tsx`, `.jsx`, `.py`, `.sh`, `.md`, `.mdx`, `.txt`, `.yaml`, `.yml`, `.json`, `.toml`, `.html`, `.htm`, `.xml`. The walk is the scanner's own: it does not follow a symbolic link and does not enter `node_modules`, `.git` or a hidden directory. A file larger than 10 MiB, or one that cannot be read, is not matched and is listed in `filesNotRead`.

A signature of category `exposure` describes what a host answers over HTTP. It is not matched against files, and is listed in `signaturesNotUsed`.

A match is a finding like any other, at the severity the signature states, and it counts toward the score and the exit code. It carries the signature id and the bundle version:

| Format | Where |
|---|---|
| `text` | `Check: <signature id>` and `Signature: <signature id> of protection bundle <version>` under the finding |
| `json` | `checkId`, `signatureId` and `bundleVersion` on the finding |
| `sarif` | `ruleId`, and `signatureId` and `bundleVersion` in the result's `properties` |
| `html`, `asff` | the signature id as the check id, and both in the finding's description |

The run also prints one line that names the bundle, on stdout with `--format text` and on stderr otherwise:

```
Protection bundle v0.4.0-21-gfbe00f9be200: 10 of 18 signatures matched against 1 file; 8 exposure signatures describe a host's responses and are not matched against files.
```

The `json` document carries the same facts as `protectionBundle` with `status` `used`: `version`, `schemaVersion`, `sha256`, `signatures`, `signaturesUsed`, `signaturesNotUsed`, `filesRead` and `filesNotRead`. The `sarif` document carries that object in the run's `properties`.

## What is never done

- Nothing is fetched. The scanner does not download a bundle, a manifest or a retired id list, and the code that loads a bundle opens no network connection.
- Nothing is sent because of a bundle. The option adds no request and no field to a request the tool makes; see [what leaves your machine](what-leaves-your-machine.md).
- No bundle is used that did not verify, in whole or in part.
- No file is written. The bundle and the manifest are read and left as they are.
