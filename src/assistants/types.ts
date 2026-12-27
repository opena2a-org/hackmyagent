/**
 * The shape of one assistant record. See `./index` for the list and for what
 * reads it.
 *
 * Dependency-free on purpose: `init-mcp` imports this at CLI startup.
 */

/** Where a recorded fact comes from: a documentation page and the date it was
 *  read, "measured with <command> at <version>", or `unverified`. */
export type AssistantSource = string;

/** A fact moved from an earlier hand-written list with no recorded source. */
export const UNVERIFIED: AssistantSource = 'unverified';

/** One MCP config file an assistant loads. */
export interface AssistantMcpConfig {
  /** Forward-slashed, relative to the project root or to the home folder. */
  path: string;
  /** The top-level key the server map is under. */
  key: string;
  format: 'json';
  source: AssistantSource;
}

/** One MCP config file under the home folder (or `%APPDATA%` when `os` is `win32`). */
export interface AssistantHomeMcpConfig extends AssistantMcpConfig {
  /** The label `detect` prints as the source of a server read from this file. */
  label: string;
  /** Set when the path exists on one operating system only. `win32` paths are
   *  relative to `%APPDATA%`. */
  os?: 'darwin' | 'linux' | 'win32';
  /** `false` when the file's other top-level keys are not servers, so a file
   *  without `key` is not read as one server map. */
  rootIsServerMap?: boolean;
}

export interface Assistant {
  /** Stable kebab-case id; also the fixture folder name. */
  id: string;
  /** The name `detect` and `init-mcp` print. */
  name: string;
  /** Matched against the process list by `detect`. */
  processPatterns: RegExp[];
  /** Project-relative files the assistant reads as instructions. */
  instructionFiles: string[];
  projectMcpConfigs: AssistantMcpConfig[];
  homeMcpConfigs: AssistantHomeMcpConfig[];
  /** Other project-relative files or folders whose presence shows the
   *  assistant is configured in the project. */
  settingsFiles: string[];
  /**
   * The order `detect` probes the instruction and settings files in, when it
   * is not instruction files first: the first one found is the file `detect`
   * names as the evidence of the install. Holds each of those files once.
   */
  detectFileOrder?: string[];
  /** The project file and key `init-mcp` writes for this assistant. */
  initMcpTarget?: AssistantMcpConfig;
  /** The source of every fact in the record that carries no source of its own. */
  source: AssistantSource;
}
