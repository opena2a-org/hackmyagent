// Usage telemetry is off under CI and test runners unless asked for (#963).
//
// Each CI job and each spawn test sent a usage event like an interactive run.
// These cells hold the decision as a function; the spawn-level claim is in
// __tests__/harness/suite-sends-no-telemetry.test.ts.
//
// DO_NOT_TRACK is read by the same gate, ahead of the markers and of
// OPENA2A_TELEMETRY: the cells for it are at the end of each block and in a
// block of their own.
import { describe, it, expect } from 'vitest';
import {
  automationMarker,
  automationOffReason,
  automationOptOut,
  doNotTrack,
  initWithAutomationOptOut,
  telemetryExplicitlyOn,
  CI_MARKERS,
  TEST_RUNNER_MARKERS,
} from '../../src/telemetry/automation';

const DISCARD = 'http://127.0.0.1:9';

describe('automationMarker (#963)', () => {
  it('names no marker for an interactive shell', () => {
    expect(automationMarker({ PATH: '/usr/bin', HOME: '/home/u', TERM: 'xterm' })).toBeUndefined();
  });

  it.each([...CI_MARKERS, ...TEST_RUNNER_MARKERS])('names %s when it is set', (name) => {
    expect(automationMarker({ [name]: 'true' })).toBe(name);
  });

  it('reads the values CI services set, not only "true"', () => {
    expect(automationMarker({ CI: '1' })).toBe('CI');
    expect(automationMarker({ JEST_WORKER_ID: '3' })).toBe('JEST_WORKER_ID');
    expect(automationMarker({ JENKINS_URL: 'https://ci.example.test/' })).toBe('JENKINS_URL');
    expect(automationMarker({ NODE_TEST_CONTEXT: 'child-v8' })).toBe('NODE_TEST_CONTEXT');
  });

  it('does not read CI=false, CI=0 or an empty CI as CI', () => {
    expect(automationMarker({ CI: 'false' })).toBeUndefined();
    expect(automationMarker({ CI: 'FALSE' })).toBeUndefined();
    expect(automationMarker({ CI: '0' })).toBeUndefined();
    expect(automationMarker({ CI: '' })).toBeUndefined();
    expect(automationMarker({ CI: '  ' })).toBeUndefined();
  });

  it('names NODE_ENV only when it is test', () => {
    expect(automationMarker({ NODE_ENV: 'test' })).toBe('NODE_ENV');
    expect(automationMarker({ NODE_ENV: 'production' })).toBeUndefined();
    expect(automationMarker({ NODE_ENV: 'development' })).toBeUndefined();
  });
});

describe('automationOptOut (#963)', () => {
  it('keeps telemetry off under a marker when OPENA2A_TELEMETRY is unset or empty', () => {
    expect(automationOptOut({ CI: 'true' })).toBe('CI');
    expect(automationOptOut({ VITEST: 'true', OPENA2A_TELEMETRY: '' })).toBe('VITEST');
  });

  it.each(['on', 'ON', '1', 'true', 'yes', ' on '])('lets OPENA2A_TELEMETRY=%j turn it back on', (value) => {
    expect(telemetryExplicitlyOn({ OPENA2A_TELEMETRY: value })).toBe(true);
    expect(automationOptOut({ CI: 'true', OPENA2A_TELEMETRY: value })).toBeUndefined();
  });

  it('does not read an off value or an unknown value as turning it on', () => {
    for (const value of ['off', '0', 'false', 'no', 'enabled', 'maybe']) {
      expect(telemetryExplicitlyOn({ OPENA2A_TELEMETRY: value }), value).toBe(false);
      expect(automationOptOut({ GITHUB_ACTIONS: 'true', OPENA2A_TELEMETRY: value }), value).toBe('GITHUB_ACTIONS');
    }
  });

  it('changes nothing outside automation', () => {
    expect(automationOptOut({})).toBeUndefined();
    // Every object in the suite that turns telemetry on also pins the endpoint
    // to loopback (__tests__/harness/suite-sends-no-telemetry.test.ts).
    expect(automationOptOut({ OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD })).toBeUndefined();
  });
});

describe('doNotTrack', () => {
  it.each(['1', 'true', ' yes ', 'TRUE', 'on', 'y', '2'])('is true for DO_NOT_TRACK=%j', (value) => {
    expect(doNotTrack({ DO_NOT_TRACK: value })).toBe(true);
  });

  it.each(['0', 'false', 'no', '', '  ', ' 0 ', 'FALSE', 'No'])('is false for DO_NOT_TRACK=%j', (value) => {
    expect(doNotTrack({ DO_NOT_TRACK: value })).toBe(false);
  });

  it('is false when the variable is unset', () => {
    expect(doNotTrack({})).toBe(false);
    expect(doNotTrack({ PATH: '/usr/bin', CI: 'true' })).toBe(false);
  });
});

describe('automationOptOut with DO_NOT_TRACK', () => {
  it('names DO_NOT_TRACK with no marker in the environment', () => {
    expect(automationOptOut({ DO_NOT_TRACK: '1' })).toBe('DO_NOT_TRACK');
  });

  it('names DO_NOT_TRACK ahead of a marker', () => {
    expect(automationOptOut({ DO_NOT_TRACK: '1', CI: 'true' })).toBe('DO_NOT_TRACK');
    expect(automationOptOut({ DO_NOT_TRACK: 'true', NODE_ENV: 'test' })).toBe('DO_NOT_TRACK');
  });

  it.each(['on', 'ON', '1', 'true', 'yes', ' on '])('does not let OPENA2A_TELEMETRY=%j turn the event back on', (value) => {
    const noMarker = { DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: value, OPENA2A_TELEMETRY_URL: DISCARD };
    expect(telemetryExplicitlyOn(noMarker)).toBe(true);
    expect(automationOptOut(noMarker)).toBe('DO_NOT_TRACK');
    const marked = { DO_NOT_TRACK: '1', CI: 'true', OPENA2A_TELEMETRY: value, OPENA2A_TELEMETRY_URL: DISCARD };
    expect(automationOptOut(marked)).toBe('DO_NOT_TRACK');
  });

  it.each(['0', 'false', 'no', ''])('DO_NOT_TRACK=%j changes nothing', (value) => {
    expect(automationOptOut({ DO_NOT_TRACK: value })).toBeUndefined();
    expect(automationOptOut({ DO_NOT_TRACK: value, CI: 'true' })).toBe('CI');
    expect(automationOptOut({
      DO_NOT_TRACK: value, CI: 'true', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD,
    })).toBeUndefined();
  });
});

describe('automationOffReason with DO_NOT_TRACK', () => {
  const SENTENCE = 'DO_NOT_TRACK is set, so usage telemetry is off; unset it to turn telemetry on';

  it('gives DO_NOT_TRACK its own sentence, which does not offer OPENA2A_TELEMETRY=on', () => {
    expect(automationOffReason({ DO_NOT_TRACK: '1' }, true)).toBe(SENTENCE);
    expect(automationOffReason({ DO_NOT_TRACK: '1', CI: 'true' }, true)).toBe(SENTENCE);
    expect(automationOffReason({
      DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD,
    }, true)).toBe(SENTENCE);
    expect(SENTENCE).not.toContain('OPENA2A_TELEMETRY');
  });

  it('gives no reason naming DO_NOT_TRACK when the user\'s own settings already turn telemetry off', () => {
    // Unsetting the variable would not turn telemetry on, so the sentence
    // would be untrue.
    expect(automationOffReason({ DO_NOT_TRACK: '1' }, false)).toBeUndefined();
  });

  it('leaves the sentence for a marker as it was when DO_NOT_TRACK is 0', () => {
    expect(automationOffReason({ DO_NOT_TRACK: '0', CI: 'true' }, true)).toBe(
      'CI is set, and usage telemetry is off under CI and test runners unless OPENA2A_TELEMETRY=on is set for the run',
    );
    expect(automationOffReason({ DO_NOT_TRACK: '0' }, true)).toBeUndefined();
  });
});

describe('automationOffReason (#999)', () => {
  it('names the marker and the opt-in when the marker is what keeps telemetry off', () => {
    expect(automationOffReason({ CI: 'true' }, true)).toBe(
      'CI is set, and usage telemetry is off under CI and test runners unless OPENA2A_TELEMETRY=on is set for the run',
    );
    expect(automationOffReason({ NODE_ENV: 'test' }, true)).toMatch(/^NODE_ENV=test is set,/);
  });

  it('gives no reason naming the marker when the user\'s own settings already turn it off', () => {
    // A persisted `telemetry off` keeps telemetry off with or without the
    // marker, and OPENA2A_TELEMETRY=on would not turn it back on.
    expect(automationOffReason({ CI: 'true' }, false)).toBeUndefined();
  });

  it('gives none outside automation or on an explicit opt-in', () => {
    expect(automationOffReason({}, true)).toBeUndefined();
    expect(automationOffReason({ CI: 'true', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD }, true)).toBeUndefined();
  });
});

describe('initWithAutomationOptOut (#963)', () => {
  /** An `init` that records what the SDK would have read. */
  function recordingInit(env: NodeJS.ProcessEnv): { init: () => Promise<void>; seen: () => string | undefined } {
    let seen: string | undefined = 'not called';
    return {
      init: async () => { seen = env.OPENA2A_TELEMETRY; },
      seen: () => seen,
    };
  }

  it('runs init with OPENA2A_TELEMETRY=off under a marker, then removes it again', async () => {
    const env: NodeJS.ProcessEnv = { CI: 'true' };
    const r = recordingInit(env);
    await initWithAutomationOptOut(r.init, env);
    expect(r.seen()).toBe('off');
    expect('OPENA2A_TELEMETRY' in env).toBe(false);
  });

  it('puts back an empty value it replaced', async () => {
    const env: NodeJS.ProcessEnv = { VITEST: 'true', OPENA2A_TELEMETRY: '' };
    const r = recordingInit(env);
    await initWithAutomationOptOut(r.init, env);
    expect(r.seen()).toBe('off');
    expect(env.OPENA2A_TELEMETRY).toBe('');
  });

  it('restores the variable when init throws', async () => {
    const env: NodeJS.ProcessEnv = { CI: 'true' };
    await expect(initWithAutomationOptOut(async () => { throw new Error('boom'); }, env)).rejects.toThrow('boom');
    expect('OPENA2A_TELEMETRY' in env).toBe(false);
  });

  it('leaves the environment alone outside automation and on an explicit opt-in', async () => {
    const plain: NodeJS.ProcessEnv = {};
    const a = recordingInit(plain);
    await initWithAutomationOptOut(a.init, plain);
    expect(a.seen()).toBeUndefined();

    const optedIn: NodeJS.ProcessEnv = { CI: 'true', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD };
    const b = recordingInit(optedIn);
    await initWithAutomationOptOut(b.init, optedIn);
    expect(b.seen()).toBe('on');
    expect(optedIn.OPENA2A_TELEMETRY).toBe('on');
  });

  it('runs init with OPENA2A_TELEMETRY=off when DO_NOT_TRACK is set, and removes it again', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1' };
    const r = recordingInit(env);
    await initWithAutomationOptOut(r.init, env);
    expect(r.seen()).toBe('off');
    expect('OPENA2A_TELEMETRY' in env).toBe(false);
    expect(env.DO_NOT_TRACK).toBe('1');
  });

  it('runs init with OPENA2A_TELEMETRY=off when DO_NOT_TRACK is set beside OPENA2A_TELEMETRY=on, and puts `on` back', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD };
    const r = recordingInit(env);
    await initWithAutomationOptOut(r.init, env);
    expect(r.seen()).toBe('off');
    expect(env.OPENA2A_TELEMETRY).toBe('on');
    expect(env.DO_NOT_TRACK).toBe('1');
  });

  it('sets DO_NOT_TRACK in no environment: a run without it leaves without it', async () => {
    const env: NodeJS.ProcessEnv = { CI: 'true' };
    await initWithAutomationOptOut(async () => { /* nothing to record */ }, env);
    expect('DO_NOT_TRACK' in env).toBe(false);
  });
});
