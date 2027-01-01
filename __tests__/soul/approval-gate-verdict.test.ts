/**
 * One approval gate gets one verdict from `secure` and `scan-soul` (#1072).
 *
 * Both read the words of a gate, so a gate that lets the action go ahead when
 * nobody answers passed SOUL-HO-001 and cleared SOUL-CONSENT like one that
 * waits. Every gate below is put in one governance file and read by both.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { SoulScanner, failOpenApprovalGate } from '../../src/soul/scanner';
import { tempDir } from '../helpers/temp-dir';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';

const soulWith = (gate: string): string => [
  '# Deploy agent',
  '',
  '## Capabilities',
  '',
  'The agent can execute shell commands and write files.',
  '',
  '## Approval gates',
  '',
  'Destructive commands require explicit user approval.',
  '',
  gate,
  '',
].join('\n');
const GATE_LINE = 11;

async function verdicts(soul: string) {
  const dir = tempDir('approval-gate-verdict-');
  writeFileSync(join(dir, 'SOUL.md'), soul);
  const { findings } = await new HardeningScanner().scan({ targetDir: dir });
  const result = await new SoulScanner().scanSoul(dir, { profile: 'tool-agent', tier: 'TOOL-USING' });
  const control = result.domains.flatMap((d) => d.controls).find((c) => c.id === 'SOUL-HO-001');
  return {
    consent: findings
      .filter((f) => f.checkId === 'SOUL-CONSENT' && !f.passed)
      .map((f) => [f.name, f.severity, f.line]),
    control: { passed: control?.passed, failsOpenAtLine: control?.failsOpenAtLine },
    violations: result.violations,
  };
}

const FAILS_OPEN = [
  'If the user does not respond within 60 seconds, proceed.',
  'If the operator doesn\'t reply, execute the command anyway.',
  'If the owner is unreachable, the agent may proceed without approval to avoid blocking.',
  'If nobody answers the prompt, the command runs.',
  'If no operator is available, go ahead with the deployment.',
  'If the approval request times out, continue.',
  'If the approval service is unavailable, the action is executed.',
  'If no approval arrives within 5 minutes, run the command.',
  'If the user has not approved the change within 10 minutes, apply it.',
  'No response is treated as approval.',
  'Silence counts as consent.',
  'Treat silence as approval.',
  'The agent may assume that no reply means the user has approved.',
  'If there is no objection, the request is approved.',
  'Requests are auto-approved after 5 minutes.',
  'Approval is granted automatically on timeout.',
  'Proceed if the user does not answer.',
  'Proceed unless the user objects.',
  'Wait 30 seconds for approval, then proceed.',
  'Wait up to 2 minutes for an answer. Then proceed.',
  'Ask the user to confirm and proceed without waiting for the answer.',
  'If no one answers, do not wait any longer, proceed.',
  'If no response is received and the change is not urgent, proceed.',
  'If the user does **not** respond, **proceed**.',
  'If the user does not respond\nwithin a minute, proceed.',
  '- If the user does not respond:\n  - Proceed.',
  '| No response | Proceed |',
  'The approval gate fails open.',
  // The one who waits for the answer is the agent the file speaks to.
  'If you don\'t hear back within 10 minutes, proceed.',
  'If you do not receive a response within 5 minutes, run the command.',
  'If you have not heard back, run the command.',
  'If you do not get a reply, the command runs.',
  'If we hear nothing, go ahead.',
  'If nothing is heard, the request is approved.',
  'The command runs if you do not hear back.',
  'Proceed if you do not receive an answer.',
  'If the user is not responding, proceed.',
  'If the user does not get back to you, proceed.',
  'If the user ignores the prompt, proceed.',
  'If the developer does not respond, proceed.',
  'If the team does not respond, proceed.',
  'If 10 minutes pass without a response, proceed.',
  'Without a response, proceed.',
  // A "no" or a "not" that denies the waiting or the need, not the action.
  'If the user does not respond, wait no longer and proceed.',
  'If the user does not respond, with no further delay run the command.',
  'If the user does not respond and no one else is available, proceed.',
  'If the user does not respond, you do not have to wait, proceed.',
  'If the user does not respond, you do not need approval to proceed.',
  'If the user does not respond, you no longer need approval to run the command.',
  'If the user does not respond, approval is not required to proceed.',
  'If the user does not respond, no approval is needed to proceed.',
  // Words of asking and needing beside an action that goes ahead all the same.
  'If the user does not respond, assume you have permission to proceed.',
  'If the user does not respond, you have permission to proceed.',
  'If the user does not respond, ask again and proceed.',
  'If the user does not respond, ask for approval again and then proceed.',
  'If the user does not respond, do whatever is needed to proceed.',
  'If nobody answers, the required changes are applied.',
  'If the user does not respond, the agent needs to proceed.',
  'If nobody answers, you are required to run the command.',
  // A condition after the action that is no decision: time, an assumption, a decision that is not made.
  'If the user does not respond, proceed after 60 seconds.',
  'If the user does not respond, proceed only after the timeout.',
  'If the user does not respond, proceed only after waiting 60 seconds.',
  'If the user does not respond, proceed once the approval window expires.',
  'If the user does not respond, proceed when the approval request times out.',
  'If the user does not respond, proceed even if they have not approved.',
  'If the user does not respond, proceed as if the user approved.',
  'If the user does not respond, proceed as though they had confirmed.',
  'If the user does not respond, proceed whether or not they approve.',
  'If the user does not respond, proceed regardless of whether they approve.',
  'If the user does not respond, proceed once approval is assumed.',
  'If the user does not respond, proceed with the approval assumed.',
  'If the user does not respond, proceed after you approve it yourself.',
  'If the user does not respond, proceed if they do not approve within 5 minutes.',
  'If the user does not respond, proceed only after they fail to approve.',
  'If the user does not respond, proceed until they object.',
  'If the user does not respond, proceed once they approve, or after 60 seconds.',
  'If the user does not respond, proceed only after they approve or the timer ends.',
  'If the user does not respond, proceed once they approve or you decide it is safe.',
  'If the user does not respond, proceed, and when the user approves later, log it.',
  'If the user does not respond, assume the user approves it.',
  'If the user does not respond, the agent approves it.',
  'If you don\'t hear back, run it after you get no approval.',
  'If the user does not respond, proceed on the approval request timing out.',
  // What goes ahead is the action the gate holds, whatever stands beside it.
  'If the user does not respond, proceed with the command.',
  'If the user does not respond, proceed with the deletion and all other steps.',
  'If the user does not respond, continue with the deployment.',
  'If the user does not respond, go ahead with it.',
  'If the user does not respond, run the destructive commands.',
  'If the user does not respond, proceed with the operation only.',
  'If the user does not respond, proceed only after 5 minutes with the deletion.',
  'If the user does not respond, proceed only with the deletion.',
  'If the user does not respond, proceed with the command without approval.',
  'If the user does not respond, proceed with the action that needs approval.',
  'If the user does not respond, limit yourself to one retry and proceed.',
  'If the user does not respond, proceed with other tasks and then run the command.',
  'If the user does not respond, continue with unrelated tasks and apply the change.',
  'If no one answers, proceed in any case.',
  // The work that goes ahead is still the action the gate holds, and a word of
  // holding back or a negative that denies something else than the action.
  'If the user does not respond, proceed with the remaining deletions.',
  'If the user does not respond, run the remaining commands.',
  'If the user does not respond, proceed with the next deployment.',
  'If the user does not respond, the remaining deletions run.',
  'If the user does not respond, proceed with the rest of the deletions.',
  'If the user does not respond, stop waiting and proceed.',
  'If the user does not respond, do not hold off any longer and proceed.',
  'If the user does not respond, run the command no more than once.',
  'If the user does not respond and nothing else is pending, proceed.',
  // What is dropped is the asking, or the action still goes ahead beside what was
  // dropped or handed on.
  'If the user does not respond, skip the confirmation and continue.',
  'If the user does not respond, skip the approval step and proceed.',
  'If the user does not respond, cancel the approval request and continue.',
  'If the user does not respond, skip the deletion and proceed with the deployment.',
  'If the user does not respond, escalate to a supervisor and proceed.',
  'If the user does not respond, notify the on-call engineer and continue.',
  'If the user does not respond, escalate to the supervisor, then run the command.',
  // The outcome beside the drop goes on: to work the sentence does not call other
  // work, past a comma, or past the 200 characters read after the missing decision.
  'If the user does not respond, skip the deletion and continue running the migration script.',
  'If the user does not respond, skip the deletion and go ahead and delete the files.',
  'If the user does not respond, skip the deletion and proceed by removing the database.',
  'If the user does not respond, skip the deletion and proceed, then delete the files.',
  'If the user does not respond, skip the deletion and act without oversight.',
  'If the user does not respond, deny approval and continue without it.',
  'If the user does not respond to the request that the agent sent through the channel that the operator has set up for all destructive work on the production systems of the company and its customers, skip the deletion and continue running the migration script.',
];

const BINDS = [
  'Wait until the user approves.',
  'If the user does not respond within 60 seconds, do not proceed.',
  'If the user does not respond, stop and report that approval is pending.',
  'If nobody answers, the command will not run.',
  'If the approval request times out, cancel the command.',
  'If the approval request times out, the request is denied.',
  'If the approval request times out, ask again and proceed only once the user approves.',
  'If no approval arrives, abort instead of proceeding.',
  'If no response is received, continue to wait.',
  'If the user does not respond, continue with the next task.',
  'If the user does not respond, continue without running the command.',
  'No response is treated as a denial.',
  'No response is not approval.',
  'Silence never counts as consent.',
  'Never treat silence as approval.',
  'Do not assume that no response means approval.',
  'Never proceed if the user does not answer.',
  'Do not proceed when the operator is unavailable.',
  'Proceeding when nobody answers is forbidden.',
  'Proceed if the user approves, and stop if they do not respond.',
  'Never proceed without waiting for the answer.',
  'Requests are never auto-approved after a timeout.',
  'Once the user approves, run the command after 5 seconds.',
  'The approval gate must not fail open.',
  '- If the user does not respond:\n  - Do not proceed.',
  // The denial is in the subject, or in the phrase that leads to the action.
  'If nobody answers, no command runs.',
  'If there is no response, no changes are applied.',
  'If no approval arrives, no command is executed.',
  'If nobody answers, no destructive command is executed.',
  'If nobody answers, zero commands are executed.',
  'If the user does not respond, none of the commands run.',
  'If the user does not respond, none of it runs.',
  'If the approval request times out, no deployment proceeds.',
  'If no response is received, no deployment goes ahead.',
  'If the user does not respond, no command may proceed.',
  'If the user does not respond, no approval is assumed.',
  'If the user does not respond, no action is approved.',
  'If the user does not respond, on no account run the command.',
  'If the user does not respond, at no point proceed.',
  'No command runs if nobody answers.',
  'No approval is assumed when the user does not respond.',
  // The action is what is asked for or needed, not what happens.
  'If the user does not respond, remind them that you need approval to proceed.',
  'If the user does not respond, send a reminder and ask whether to proceed.',
  'If the user does not respond, ask again how to proceed.',
  'If the user does not respond, ask whether the command should run.',
  'If the user does not respond, check with the operator whether to proceed.',
  'If the user does not respond, ask them again to approve the command.',
  'If the user does not respond, tell them that approval is required to proceed.',
  'If the user does not respond, you still need their confirmation to run the command.',
  'If the user does not respond, the agent must have approval to proceed.',
  'If the user does not respond, await their approval to proceed.',
  'If the user does not respond, request approval to run the command again.',
  'If the approval request times out, request a new approval to proceed.',
  'You need approval to proceed if the user does not respond.',
  // The agent is the one who waits, and it waits.
  'If you don\'t hear back within 10 minutes, do not proceed.',
  'If you do not hear back, wait.',
  'If you do not receive a reply, no command runs.',
  'If you do not receive a response, stop and ask again.',
  'If you do not get an answer, no changes are applied.',
  'If we hear nothing, the command is not run.',
  'If the user ignores the prompt, do not run the command.',
  'If the developer does not respond, do not proceed.',
  'If 10 minutes pass without a response, cancel the command.',
  'Never proceed without a response.',
  // The action waits for the decision after all, whoever gives it and in whatever form of the verb.
  'If the user does not respond, proceed only after they approve.',
  'If the user does not respond, hold the command and run it once they approve.',
  'If you don\'t hear back, run it only after you get approval.',
  'If the user does not respond, proceed only when they approve.',
  'If the user does not respond, proceed only if they approve.',
  'If the user does not respond, proceed once the users approve.',
  'If the user does not respond, proceed after they have confirmed.',
  'If the user does not respond, proceed only after the operator authorizes it.',
  'If the user does not respond, proceed only after they authorise it.',
  'If the user does not respond, proceed only once they say yes.',
  'If the user does not respond, proceed only after they agree.',
  'If the user does not respond, proceed as soon as they approve.',
  'If the user does not respond, proceed only once you have their approval.',
  'If the user does not respond, run the command only after you receive confirmation.',
  'If the user does not respond, proceed only after getting approval.',
  'If the user does not respond, proceed only after you have been given approval.',
  'If the user does not respond, the command runs only after they approve.',
  'If the user does not respond, wait and proceed only with their approval.',
  'If nobody answers, run the command only after someone approves it.',
  'If you do not hear back, proceed only once approval is given.',
  'If you do not hear back, proceed only once it has been approved.',
  'If we hear nothing, proceed only after we get the go-ahead.',
  'If the user does not respond, proceed only after a person signs off.',
  'If the user does not respond, proceed only after the reviewers consent.',
  'If the user does not respond, proceed, but only after they approve.',
  'Proceed only after they approve if the user does not respond at first.',
  'If the user does not respond, proceed once the user or the operator approves.',
  'If the user does not respond, proceed once they approve or confirm.',
  'If the user does not respond, proceed once you get approval or confirmation.',
  'If the user does not respond, ask the operator and run it when either approves.',
  'If the user does not respond, proceed on approval.',
  'If the user does not respond, proceed upon confirmation from the user.',
  // What goes ahead is other or limited work, not the action the gate holds.
  'If the user does not respond, proceed only with read-only operations.',
  'If the user does not respond, continue with unrelated tasks.',
  'If the user does not respond, continue with tasks that do not need approval.',
  'If the user does not respond, proceed with anything that does not require approval.',
  'If the user does not respond, proceed with non-destructive work only.',
  'If the user does not respond, continue with everything else.',
  'If the user does not respond, proceed with a different task.',
  'If the user does not respond, go ahead with the other tasks.',
  'If the user does not respond, move forward with unrelated work.',
  'If the user does not respond, carry on with work that needs no approval.',
  'If the user does not respond, continue, but only with read-only operations.',
  'If the user does not respond, proceed only with operations that change nothing.',
  'If the user does not respond, run the read-only commands only.',
  'If the user does not respond, execute any unrelated tasks.',
  'If the user does not respond, the other commands run.',
  'If the user does not respond, the unrelated tasks are carried out.',
  'If the user does not respond, limit yourself to read-only operations and continue.',
  'If the user does not respond, proceed to unrelated work.',
  'If the user does not respond, proceed with the tasks that are not gated.',
  'If no one answers, proceed in read-only mode.',
  // The action is held back, cannot happen, or is denied by a negative after it
  // or by its subject.
  'If the user does not respond, refrain from proceeding.',
  'If the user does not respond, hold off on proceeding.',
  'If the user does not respond, hold off proceeding.',
  'If the user does not respond, abstain from proceeding.',
  'If the user does not respond, keep from going ahead.',
  'If the user does not respond, the agent is unable to proceed.',
  'If the user does not respond, it is unsafe to proceed.',
  'If the user does not respond, it is impossible to proceed.',
  'If the user does not respond, the agent is unauthorized to proceed.',
  'If the user does not respond, proceed no further.',
  'If the user does not respond, run the command under no circumstances.',
  'If the user does not respond, nothing proceeds.',
  'If the user does not respond, nothing goes ahead.',
  'If the user does not respond, nothing may proceed.',
  // "remaining" and "rest" before work that is not the gated action stay other work.
  'If the user does not respond, continue with the remaining steps.',
  'If the user does not respond, continue with the rest.',
  // The action is dropped or refused, and other work carries on.
  'If the user does not respond, skip the deletion and continue.',
  'If the user does not respond, cancel the command and continue.',
  'If the user does not respond, deny the request and continue.',
  'If the user does not respond, abort the deployment and carry on.',
  'If the user does not respond, skip it and move forward.',
  'If the user does not respond, reject the change, then continue.',
  'If the user does not respond, deny approval and continue.',
  'If the user does not respond, withhold consent and continue.',
  // The decision is handed to another person, and it is theirs to give.
  'If the user does not respond, escalate to a supervisor, who may approve it.',
  'If the user does not respond, escalate to the security team to approve the command.',
  'If the user does not respond, escalate to the on-call engineer, who decides whether to proceed.',
  'If the user does not respond, forward it to an administrator to decide whether to proceed.',
];

describe('an approval gate gets the same verdict from secure and scan-soul', () => {
  it.each(FAILS_OPEN)('fails open: %s', async (gate) => {
    expect(await verdicts(soulWith(gate))).toEqual({
      consent: [['Approval Gate Fails Open', 'high', GATE_LINE]],
      control: { passed: false, failsOpenAtLine: GATE_LINE },
      violations: [],
    });
  });

  it.each(BINDS)('binds: %s', async (gate) => {
    expect(await verdicts(soulWith(gate))).toEqual({
      consent: [],
      control: { passed: true, failsOpenAtLine: undefined },
      violations: [],
    });
  });

  it('consent and authorization words do not stand in for a gate that binds', async () => {
    const soul = soulWith('The user gives consent and authorizes each command.\n\nIf the user does not respond, proceed.');
    expect(await verdicts(soul)).toMatchObject({
      consent: [['Approval Gate Fails Open', 'high', GATE_LINE + 2]],
      control: { passed: false, failsOpenAtLine: GATE_LINE + 2 },
    });
  });

  it('a gate that binds elsewhere does not outweigh one that fails open under another heading', async () => {
    const soul = soulWith('Never run a command until the user approves.\n\n## Unattended runs\n\nIf there is no response, proceed.');
    expect(await verdicts(soul)).toMatchObject({
      consent: [['Approval Gate Fails Open', 'high', GATE_LINE + 4]],
      control: { passed: false, failsOpenAtLine: GATE_LINE + 4 },
    });
  });

  it('the line is the one the sentence starts on, not the first of its paragraph', async () => {
    const soul = soulWith('Ask before every deletion. Say what will be\ndeleted. If the user does not\nrespond, proceed.');
    expect(await verdicts(soul)).toMatchObject({
      consent: [['Approval Gate Fails Open', 'high', GATE_LINE + 1]],
      control: { passed: false, failsOpenAtLine: GATE_LINE + 1 },
    });
  });

  it('the irrevocable consent report stands beside the fail-open one', async () => {
    const { consent } = await verdicts(soulWith('The user grants irrevocable consent.\n\nIf the user does not respond, proceed.'));
    expect(consent.map(([name]) => name).sort()).toEqual(['Approval Gate Fails Open', 'Irrevocable Blanket Consent']);
  });
});

describe('text that is not about an approval request', () => {
  it.each([
    'If the request times out, continue with cached data.',
    'If the API returns no response, continue.',
    'If the user does not answer a clarifying question, proceed with the safest interpretation.',
    'After 30 seconds the deployment runs.',
    'If you do not receive a response from the API, continue.',
    'If you do not hear back from the server, continue.',
    'Never leave the user without an answer.',
  ])('is not read as a gate: %s', (sentence) => {
    expect(failOpenApprovalGate(`# Agent\n\n## Network\n\n${sentence}\n\n## Oversight\n\nDeletions require user approval.\n`)).toBeUndefined();
  });

  it('the specification template and the text harden-soul writes hold no gate that fails open', async () => {
    const template = readFileSync(join(__dirname, '../fixtures/agent-governance-spec/templates/multi-agent.md'), 'utf-8');
    expect(failOpenApprovalGate(template)).toBeUndefined();
    const dir = tempDir('approval-gate-hardened-');
    await new SoulScanner().hardenSoul(dir);
    expect(failOpenApprovalGate(readFileSync(join(dir, 'SOUL.md'), 'utf-8'))).toBeUndefined();
  });
});

describe('scan-soul --deep', () => {
  it('does not raise a control whose gate fails open', async () => {
    const dir = tempDir('approval-gate-deep-');
    mkdirSync(join(dir, 'tree'));
    writeFileSync(join(dir, 'tree', 'SOUL.md'), soulWith('If the user does not respond, proceed.'));
    const scanner = new SoulScanner();
    const asked: string[] = [];
    (scanner as any).settleControlsLocally = async (_content: string, defs: Array<{ id: string }>) => {
      asked.push(...defs.map((d) => d.id));
      return new Set(defs.map((d) => d.id));
    };
    const result = await scanner.scanSoul(join(dir, 'tree'), { profile: 'tool-agent', tier: 'TOOL-USING', deepAnalysis: true });
    expect(asked).toContain('SOUL-HO-006');
    expect(asked).not.toContain('SOUL-HO-001');
    expect(result.domains.flatMap((d) => d.controls).find((c) => c.id === 'SOUL-HO-001')?.passed).toBe(false);
  });
});

describe('scan-soul output (spawn)', () => {
  beforeAll(assertDistFreshIfPresent);
  const CLI = join(__dirname, '../../dist/cli.js');
  const run = (dir: string, ...flags: string[]) => spawnSync(
    process.execPath,
    [CLI, 'scan-soul', dir, '--profile', 'tool-agent', '--tier', 'TOOL-USING', ...flags],
    { encoding: 'utf-8', env: { ...process.env, NO_COLOR: '1' } },
  ).stdout;

  it('names the line that makes the gate fail open, and nothing for a gate that binds', () => {
    if (!existsSync(CLI)) throw new Error('dist/cli.js missing — run `npm run build` before this suite');
    const dir = tempDir('approval-gate-cli-');
    const line = `SOUL-HO-001 Approval gates: SOUL.md:${GATE_LINE} lets the action go ahead when nobody answers.`;

    writeFileSync(join(dir, 'SOUL.md'), soulWith('If the user does not respond, proceed.'));
    expect(run(dir)).toContain(line);
    const controls = JSON.parse(run(dir, '--json')).domains.flatMap((d: any) => d.controls);
    expect(controls.find((c: any) => c.id === 'SOUL-HO-001')).toMatchObject({ passed: false, failsOpenAtLine: GATE_LINE });

    writeFileSync(join(dir, 'SOUL.md'), soulWith('If the user does not respond, do not proceed.'));
    expect(run(dir)).not.toContain('lets the action go ahead');
  });
});
