/**
 * The contribution tip for a config file an earlier version wrote.
 *
 * Earlier versions wrote `contribute: { enabled: false, consentedAt: null,
 * consentVersion: '1.0' }` for a user who never answered. That is not a no:
 * the tip shows after 3 scans and again once the 30-day cooldown has passed.
 * Only a no recorded with the time of the answer (`consentedAt` set) means no
 * tip, cooldown or not.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { tempDir } from '../../__tests__/helpers/temp-dir';
import {
  recordScanAndMaybeShowTip,
  saveContributeChoice,
  shouldPromptContribute,
  _resetBackend,
} from './opt-in';

const DAY_MS = 24 * 60 * 60 * 1000;

/** The record earlier versions wrote for a user who never answered. */
const UNANSWERED = { enabled: false, consentedAt: null, consentVersion: '1.0' };

let savedOpena2aHome: string | undefined;
let configFile: string;

beforeEach(() => {
  savedOpena2aHome = process.env.OPENA2A_HOME;
  const home = tempDir('hma-optin-legacy-');
  process.env.OPENA2A_HOME = home;
  _resetBackend();
  configFile = path.join(home, 'config.json');
});

afterEach(() => {
  if (savedOpena2aHome === undefined) {
    delete process.env.OPENA2A_HOME;
  } else {
    process.env.OPENA2A_HOME = savedOpena2aHome;
  }
  _resetBackend();
});

function writeConfig(value: unknown): void {
  fs.writeFileSync(configFile, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
}

function readConfig(): Record<string, any> {
  return JSON.parse(fs.readFileSync(configFile, 'utf-8'));
}

describe('enabled false with consentedAt null reads as undecided', () => {
  it('the tip shows on the 3rd scan, and not on the two before it', () => {
    writeConfig({ contribute: { ...UNANSWERED } });

    expect(recordScanAndMaybeShowTip()).toBeNull(); // scan 1
    expect(recordScanAndMaybeShowTip()).toBeNull(); // scan 2
    const tip = recordScanAndMaybeShowTip(); // scan 3
    expect(tip).toContain('community trust data');
    expect(tip).toContain('--contribute');

    // Showing the tip leaves the record as it was.
    expect(readConfig().contribute).toEqual(UNANSWERED);
  });

  it('the tip is held inside the 30-day cooldown and shows again once it has passed', () => {
    writeConfig({
      contribute: { ...UNANSWERED },
      telemetry: { scanCount: 7, contributePromptDismissedAt: new Date(Date.now() - 29 * DAY_MS).toISOString() },
    });
    expect(shouldPromptContribute()).toBe(false);

    writeConfig({
      contribute: { ...UNANSWERED },
      telemetry: { scanCount: 7, contributePromptDismissedAt: new Date(Date.now() - 31 * DAY_MS).toISOString() },
    });
    expect(shouldPromptContribute()).toBe(true);
    expect(recordScanAndMaybeShowTip()).toContain('community trust data');
    // That showing starts a new cooldown.
    expect(recordScanAndMaybeShowTip()).toBeNull();
  });
});

describe('an explicit recorded no means no tip', () => {
  it('a no saved through saveContributeChoice records consentedAt and shows no tip, even past the cooldown', () => {
    writeConfig({ contribute: { ...UNANSWERED }, telemetry: { scanCount: 5 } });

    saveContributeChoice(false);
    const after = readConfig();
    expect(after.contribute.enabled).toBe(false);
    expect(typeof after.contribute.consentedAt).toBe('string');
    expect(shouldPromptContribute()).toBe(false);

    // Move the dismissal the no recorded back past the cooldown.
    after.telemetry.contributePromptDismissedAt = new Date(Date.now() - 31 * DAY_MS).toISOString();
    writeConfig(after);
    expect(shouldPromptContribute()).toBe(false);
    expect(recordScanAndMaybeShowTip()).toBeNull();
  });

  it('enabled false with consentedAt set, past 3 scans and with no dismissal, shows no tip', () => {
    writeConfig({
      contribute: { enabled: false, consentedAt: '2026-01-02T03:04:05.000Z', consentVersion: '1.0' },
      telemetry: { scanCount: 5 },
    });
    expect(shouldPromptContribute()).toBe(false);
    expect(recordScanAndMaybeShowTip()).toBeNull();
  });
});
