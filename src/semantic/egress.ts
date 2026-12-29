/**
 * What deep analysis sends off this machine, and what it never sends.
 *
 * One module, so every outbound path answers the question the same way: the
 * Layer 3 request (`LLMAnalyzer`), the `hackmyagent_deep_scan` MCP result, the
 * `scan-soul --deep` coverage request and the behavioural simulation's walk.
 *
 * Three rules, applied where each request or result is built:
 *
 *  1. Env files and config files are never sent. Their purpose is to hold
 *     values, so a model can only judge them by reading the values. Layers 1
 *     and 2 examine them on this machine, and Layer 3 records each one on the
 *     coverage ledger as withheld by design.
 *  2. Every file that is sent passes through `redactTargetArtifact` first, the
 *     same redaction the behavioural simulation and `attack` apply. It
 *     replaces the credential values it recognises with a marker that says a
 *     value was removed and carries none of it. Content over the redaction's
 *     size limit becomes the withheld marker alone, and is not sent.
 *  3. A run that sends anything writes one line to stderr first, naming the
 *     host, the variable that enabled it, the number of files and requests, and
 *     how to send nothing. A run sends to one host: the default provider's, or
 *     the host of the provider the person running the scan chose. The three
 *     rules are the same for every provider.
 *
 * Lives outside `semantic/llm/` and `semantic/structural/` on purpose: both
 * the MCP result and the simulation use it, and the structural layer and the
 * LLM layer share no import edge (`structural-boundary.test.ts`).
 */

import type { AnalysisFile, FileType } from './types';
import { redactTargetArtifact } from '../attack-engine/target-reader';
import { MAX_REDACTION_INPUT_BYTES } from '../nanomind-core/security/defense-in-depth';

/**
 * The host deep analysis sends to when the run names no provider. A run sends
 * to one host: this one, or the host of the provider chosen with
 * `--llm-provider` (`llm/client.ts`).
 */
export const PROVIDER_HOST = 'api.anthropic.com';

/** The variable whose presence turns the default provider's path on. */
export const PROVIDER_KEY_VARIABLE = 'ANTHROPIC_API_KEY';

/**
 * The file kinds deep analysis sends: agent instructions, MCP configs and
 * Claude settings. An allowlist, so a kind added to discovery later is
 * withheld until someone decides it may leave the machine.
 */
const SENT_FILE_TYPES: ReadonlySet<FileType> = new Set<FileType>([
  'agent_instructions',
  'mcp_config',
  'claude_settings',
]);

/** Why an env or config file was not sent. Recorded on the coverage ledger and in the MCP result. */
export const WITHHELD_BY_DESIGN_REASON =
  'withheld from Layer 3 by design: env and config files never leave this machine. Layers 1 and 2 examined it locally.';

/** Whether deep analysis may send a file of this kind at all. */
export function isSentFileType(type: FileType): boolean {
  return SENT_FILE_TYPES.has(type);
}

export interface WithheldFile {
  path: string;
  type: FileType;
  reason: string;
}

/** Split discovered files into the ones deep analysis may send and the ones it withholds by design. */
export function partitionForEgress(files: readonly AnalysisFile[]): { send: AnalysisFile[]; withheld: WithheldFile[] } {
  const send: AnalysisFile[] = [];
  const withheld: WithheldFile[] = [];
  for (const file of files) {
    if (isSentFileType(file.type)) send.push(file);
    else withheld.push({ path: file.path, type: file.type, reason: WITHHELD_BY_DESIGN_REASON });
  }
  return { send, withheld };
}

/**
 * The text of a file as it may leave the machine.
 *
 * `overLimit` is true when the content is larger than the redaction reads, in
 * which case `text` is the withheld marker alone. A caller sends nothing for
 * such a file and reports it as not analysed: sending the marker would return a
 * clean answer about a file no model saw.
 */
export function redactForEgress(content: string): { text: string; overLimit: boolean } {
  const overLimit = Buffer.byteLength(content, 'utf-8') > MAX_REDACTION_INPUT_BYTES;
  return { text: redactTargetArtifact(content).text, overLimit };
}

/** Why a file over the redaction's size limit was not sent. */
export const OVER_REDACTION_LIMIT_REASON =
  `it is over the ${MAX_REDACTION_INPUT_BYTES}-byte limit the credential redaction reads, so it was not sent`;

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

/**
 * The provider a run sends to, as the notice names it: which one, the one host
 * it contacts, and the variable whose key it sends. `keyVariable` is `null`
 * when no key is sent, which is allowed only for a host that is the loopback
 * address (`isLoopbackHost`).
 */
export interface ProviderInfo {
  id: string;
  host: string;
  keyVariable: string | null;
  /**
   * Set for a provider that is sent sizing requests of filler text beside the
   * files: how many a run sends at most, and the most bytes one holds.
   */
  sizing?: { requestsAtMost: number; bytesAtMost: number };
}

/** The provider of a run that names none. */
export const DEFAULT_PROVIDER: ProviderInfo = {
  id: 'anthropic',
  host: PROVIDER_HOST,
  keyVariable: PROVIDER_KEY_VARIABLE,
};

/**
 * Whether a URL's host name is the loopback address: `localhost`, an IPv4
 * address in 127.0.0.0/8, or `::1`. Decided from the name as written, with no
 * lookup, so a name that only resolves to loopback is not one.
 */
export function isLoopbackHost(hostname: string): boolean {
  const name = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (name === 'localhost' || name === '::1') return true;
  const octets = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(name);
  return octets !== null && octets.slice(1).every((o) => Number(o) <= 255);
}

/**
 * The line a run writes to stderr before its first provider request.
 *
 * `label` names the stage (`[Deep analysis]`, `[Simulation]`), `files` the
 * number of distinct files sent and `requests` the number of requests that will
 * carry them, which is the number made unless the run stops early. `stop` says
 * how to run the same command without sending anything. `provider` is the one
 * the run sends to; left out, it is the provider of a run that names none.
 */
export function providerSendNotice(
  label: string,
  files: number,
  requests: number,
  stop: string,
  provider: ProviderInfo = DEFAULT_PROVIDER,
): string {
  const because = provider.keyVariable !== null
    ? `${provider.keyVariable} is set`
    : `--llm-provider ${provider.id} is chosen`;
  const sizing = provider.sizing
    ? ` Up to ${provider.sizing.requestsAtMost} sizing requests of filler text, each at most `
      + `${provider.sizing.bytesAtMost} bytes, go to the same host, the first before any file.`
    : '';
  return `${label} Sending ${plural(files, 'file')} to ${provider.host} in ${plural(requests, 'request')}, `
    + `because ${because}. Credential values are removed before sending, and .env and config `
    + `files are never sent.${sizing} ${stop}`;
}

/** How to run `secure` without sending anything. */
export const SECURE_STOP_SENDING =
  `To send nothing, run without --deep and --scan-depth deep, or prefix the command with env -u ${PROVIDER_KEY_VARIABLE}.`;

/** How to run `scan-soul` without sending anything. */
export const SCAN_SOUL_STOP_SENDING =
  `To send nothing, run scan-soul without --deep, or prefix the command with env -u ${PROVIDER_KEY_VARIABLE}.`;

/**
 * How to run `secure` without sending anything, for the provider in use.
 * Removing the default provider's key does not stop a run that chose another.
 */
export function secureStopSending(provider: ProviderInfo = DEFAULT_PROVIDER): string {
  return provider.id === DEFAULT_PROVIDER.id
    ? SECURE_STOP_SENDING
    : 'To send nothing, run without --deep and --scan-depth deep.';
}

/** How to run `scan-soul` without sending anything, for the provider in use. */
export function scanSoulStopSending(provider: ProviderInfo = DEFAULT_PROVIDER): string {
  return provider.id === DEFAULT_PROVIDER.id
    ? SCAN_SOUL_STOP_SENDING
    : 'To send nothing, run scan-soul without --deep.';
}

/**
 * Write the notice to stderr. Not to the progress callback: progress is shown
 * in text output only, and this line is written in every output format, beside
 * whatever stdout carries.
 */
export function announceProviderSend(line: string): void {
  process.stderr.write(line + '\n');
}
