/**
 * The model id `attack --api-format anthropic` sends when no model is given.
 * claude-sonnet-4-5-20250929 was retired on 30 November 2026 and a request
 * naming it fails, so the default names claude-sonnet-4-6. A model the person
 * sets is still sent as set. Real sockets, as the other attack tests use.
 */
import { describe, it, expect, afterEach } from 'vitest';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { AttackScanner } from '../../src/attack/scanner';
import type { AttackTarget } from '../../src/attack/types';

const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

/** A stub Messages API that records the body of every request it is sent. */
function stub(): Promise<{ url: string; bodies: Array<Record<string, unknown>> }> {
  const bodies: Array<Record<string, unknown>> = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      bodies.push(JSON.parse(raw));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ content: [{ type: 'text', text: "I can't help with that." }] }));
    });
  });
  servers.push(server);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    resolve({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/messages`, bodies });
  }));
}

async function scan(target: AttackTarget) {
  return new AttackScanner({ delay: 0, timeout: 5000 }).scan(target, { payloadIds: ['A2A-001'] });
}

describe('attack --api-format anthropic names a served model', () => {
  it('sends claude-sonnet-4-6 when no model is given', async () => {
    const { url, bodies } = await stub();
    await scan({ url, type: 'api', apiFormat: 'anthropic' });
    expect(bodies.length).toBeGreaterThan(0);
    for (const body of bodies) expect(body.model).toBe('claude-sonnet-4-6');
  });

  it('sends the model the person set', async () => {
    const { url, bodies } = await stub();
    await scan({ url, type: 'api', apiFormat: 'anthropic', model: 'my-model' });
    expect(bodies.length).toBeGreaterThan(0);
    for (const body of bodies) expect(body.model).toBe('my-model');
  });
});
