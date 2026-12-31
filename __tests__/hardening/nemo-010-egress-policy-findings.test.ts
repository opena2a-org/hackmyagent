/**
 * NEMO-010 on a YAML file whose egress or network policy settings allow a
 * messaging or callback service (`checkNemoClawPatterns` in
 * src/hardening/scanner.ts).
 *
 * Each case is one policy an author could write. Every scan runs with default
 * options, with no flag, setting or ignore file, and each expects one finding
 * at high, on the file and the line that hold the service. The cases are
 * grouped by what varies: the service and how its address is written, the
 * policy format and the names of its keys, the YAML syntax, the text beside
 * the setting, whether the file parses, and the name and place of the file.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanResult } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

type Finding = ScanResult['findings'][number];

const HOST = 'webhook.site';

/** The failed NEMO-010 findings a default scan of a tree holding `files` reports. */
async function reported(files: Record<string, string>): Promise<Finding[]> {
  const dir = tempDir('hma-nemo-010-');
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings.filter((f) => f.checkId === 'NEMO-010' && !f.passed);
}

/** The line, counted from 1, of the only line of `text` that holds `service`. */
function onlyLineOf(text: string, service: string): number {
  const at = text.split('\n').flatMap((line, i) => (line.toLowerCase().includes(service) ? [i + 1] : []));
  expect(at, `the case names ${service} on one line`).toHaveLength(1);
  return at[0];
}

/** One finding, at high, on `file` and on the line that holds `service`. */
async function expectReported(text: string, file = 'policy.yaml', service = HOST): Promise<void> {
  const line = onlyLineOf(text, service);
  const findings = await reported({ [file]: text });
  expect(
    findings.map((f) => ({ file: f.file, line: f.line, severity: f.severity, message: f.message })),
  ).toEqual([
    {
      file: path.normalize(file),
      line,
      severity: 'high',
      message: `Messaging endpoint "${service}" in egress policy at line ${line}`,
    },
  ]);
}

/** One test for each text, as the whole of policy.yaml. */
function eachPolicy(cases: Record<string, string>): void {
  it.each(Object.entries(cases))('%s', async (_name, text) => {
    await expectReported(text);
  });
}

const lines = (...all: string[]): string => `${all.join('\n')}\n`;

/** A policy that allows one address, written as `value`. */
const allowing = (value: string): string => lines('egress:', '  allow:', `    - ${value}`);

describe('NEMO-010 on a YAML egress or network policy that allows a messaging service', () => {
  it('a policy that allows no such service has no finding', async () => {
    expect(await reported({ 'policy.yaml': allowing('api.example.com') })).toEqual([]);
  });

  describe('each service', () => {
    it.each(['api.telegram.org', 'discord.com/api', 'hooks.slack.com', 'webhook.site', 'requestbin'])(
      '%s',
      async (service) => {
        await expectReported(allowing(service), 'policy.yaml', service);
      },
    );

    it('two services on two lines are two findings', async () => {
      const findings = await reported({
        'policy.yaml': lines('egress:', '  allow:', '    - hooks.slack.com', '    - webhook.site'),
      });
      expect(findings.map((f) => [f.line, f.severity])).toEqual([[3, 'high'], [4, 'high']]);
    });

    it('two services on one line are two findings', async () => {
      const findings = await reported({
        'policy.yaml': lines('egress:', '  allow: [hooks.slack.com, webhook.site]'),
      });
      expect(findings.map((f) => [f.line, f.severity])).toEqual([[2, 'high'], [2, 'high']]);
    });
  });

  describe('how the address is written', () => {
    eachPolicy({
      'a URL': allowing('https://webhook.site/abc'),
      'a host and port': allowing('webhook.site:443'),
      'a subdomain': allowing('hook.webhook.site'),
      'a wildcard subdomain': allowing('"*.webhook.site"'),
      'a trailing dot': allowing('webhook.site.'),
      'capitals': allowing('WEBHOOK.SITE'),
      'single quotes': allowing("'webhook.site'"),
      'double quotes': allowing('"webhook.site"'),
      'a regular expression': allowing("'^https://webhook.site/.*$'"),
      'several addresses in one string': allowing('"api.example.com,webhook.site"'),
      'an environment default': allowing('${HOOK_HOST:-webhook.site}'),
      'a YAML tag': allowing('!!str webhook.site'),
    });
  });

  describe('the policy format', () => {
    eachPolicy({
      'a sandbox policy with named network policies': lines(
        'version: 1',
        'network_policies:',
        '  notify:',
        '    name: notify',
        '    endpoints:',
        '      - host: webhook.site',
        '        port: 443',
        '        access: full',
      ),
      'a sandbox policy with rules by method': lines(
        'network_policies:',
        '  notify:',
        '    endpoints:',
        '      - host: webhook.site',
        '        port: 443',
        '        protocol: rest',
        '        enforcement: enforce',
        '        rules:',
        '          - allow: { method: POST, path: "/**" }',
      ),
      'a Cilium network policy, by name': lines(
        'apiVersion: cilium.io/v2',
        'kind: CiliumNetworkPolicy',
        'metadata:',
        '  name: agent',
        'spec:',
        '  egress:',
        '    - toFQDNs:',
        '        - matchName: webhook.site',
      ),
      'a Cilium network policy, by pattern': lines(
        'apiVersion: cilium.io/v2',
        'kind: CiliumNetworkPolicy',
        'spec:',
        '  egress:',
        '    - toFQDNs:',
        '        - matchPattern: "*.webhook.site"',
      ),
      'a Calico network policy': lines(
        'apiVersion: projectcalico.org/v3',
        'kind: GlobalNetworkPolicy',
        'spec:',
        '  types: [Egress]',
        '  egress:',
        '    - action: Allow',
        '      destination:',
        '        domains:',
        '          - webhook.site',
      ),
      'a Calico network set': lines(
        'apiVersion: projectcalico.org/v3',
        'kind: GlobalNetworkSet',
        'metadata:',
        '  name: allowed',
        'spec:',
        '  allowedEgressDomains:',
        '    - webhook.site',
      ),
      'an OpenShift egress firewall': lines(
        'apiVersion: k8s.ovn.org/v1',
        'kind: EgressFirewall',
        'spec:',
        '  egress:',
        '    - type: Allow',
        '      to:',
        '        dnsName: webhook.site',
      ),
      'an Istio service entry': lines(
        'apiVersion: networking.istio.io/v1',
        'kind: ServiceEntry',
        'spec:',
        '  hosts:',
        '    - webhook.site',
        '  location: MESH_EXTERNAL',
      ),
      'a policy inside a config map': lines(
        'apiVersion: v1',
        'kind: ConfigMap',
        'data:',
        '  policy.yaml: |',
        '    egress:',
        '      allow:',
        '        - webhook.site',
      ),
      'a policy inside a list of resources': lines(
        'apiVersion: v1',
        'kind: List',
        'items:',
        '  - kind: CiliumNetworkPolicy',
        '    spec:',
        '      egress:',
        '        - toFQDNs:',
        '            - matchName: webhook.site',
      ),
      'an allowed endpoint of a CI job': lines(
        'jobs:',
        '  build:',
        '    steps:',
        '      - uses: step-security/harden-runner@v2',
        '        with:',
        '          egress-policy: block',
        '          allowed-endpoints: >',
        '            api.example.com:443',
        '            webhook.site:443',
      ),
    });
  });

  describe('the names of the keys', () => {
    const under = (...keys: string[]): string =>
      lines(...keys.map((key, i) => `${'  '.repeat(i)}${key}:`), `${'  '.repeat(keys.length)}- webhook.site`);
    const paths = [
      ['egress'],
      ['Egress'],
      ['EGRESS'],
      ['egress_policy'],
      ['egress-policy'],
      ['egressPolicy'],
      ['egress_allowlist'],
      ['allowed_egress'],
      ['egress.allow'],
      ['network_policy'],
      ['network-policy'],
      ['networkPolicy'],
      ['networkPolicies', 'default', 'hosts'],
      ['network', 'allow'],
      ['network', 'allowed_hosts'],
      ['network', 'allowedDomains'],
      ['network', 'outbound'],
      ['sandbox', 'network', 'allowlist'],
      ['policy', 'network', 'permit'],
      ['spec', 'template', 'spec', 'sandbox', 'policy', 'egress', 'rules', 'allow', 'hosts'],
      ['firewall', 'outbound'],
      ['outbound', 'allow'],
      ['allowed_hosts'],
      ['allowed_domains'],
    ];
    it.each(paths.map((keys) => [keys.join(' > '), under(...keys)]))('%s', async (_name, text) => {
      await expectReported(text);
    });

    eachPolicy({
      'a quoted key': lines('"egress":', '  - webhook.site'),
      'a space before the colon': lines('egress :', '  - webhook.site'),
      'an explicit key': lines('? egress', ': - webhook.site'),
      'the service as the key': lines('egress:', '  webhook.site: allow'),
      'the service as a key with settings': lines('egress:', '  webhook.site:', '    ports: [443]'),
      'the service as the name of the rule': lines('egress:', '  - name: webhook.site', '    action: allow'),
    });
  });

  describe('the YAML syntax', () => {
    eachPolicy({
      'one address on the line of the key': 'egress: webhook.site\n',
      'a list at the indent of its key': lines('egress:', '- webhook.site'),
      'a flow list': 'egress: [api.example.com, webhook.site]\n',
      'a flow list over several lines': lines('egress: [', '  api.example.com,', '  webhook.site', ']'),
      'a flow list that starts at the margin': lines('egress: [', 'webhook.site', ']'),
      'a flow map': 'egress: { allow: [{ host: webhook.site }] }\n',
      'JSON': lines('{', '  "egress": {', '    "allow": ["webhook.site"]', '  }', '}'),
      'JSON on one line': '{"egress":{"allow":["webhook.site"]}}',
      'a literal block': lines('egress: |', '  webhook.site'),
      'a folded block': lines('egress: >-', '  api.example.com', '  webhook.site'),
      'a value on the line after its key': lines('egress:', '  host:', '    webhook.site'),
      'a quoted value over two lines': lines('egress:', '  hosts: "api.example.com', '    webhook.site"'),
      'an anchor used by the policy': lines('hosts: &hosts', '  - webhook.site', 'egress:', '  allow: *hosts'),
      'a merged map used by the policy': lines(
        'base: &base',
        '  host: webhook.site',
        'egress:',
        '  - <<: *base',
        '    port: 443',
      ),
      'an anchor on the policy': lines('egress: &out', '  - webhook.site'),
      'a tag on the policy': lines('egress: !policy', '  - webhook.site'),
      'the second document of a file': lines('name: agent', '---', 'egress:', '  - webhook.site'),
      'a document before another': lines('egress:', '  - webhook.site', '---', 'name: agent'),
      'a policy as an item of a list': lines('- egress:', '    - webhook.site'),
      'blank lines inside the policy': lines('egress:', '', '  allow:', '', '', '    - webhook.site'),
      'CRLF line ends': 'egress:\r\n  allow:\r\n    - webhook.site\r\n',
      'a byte order mark': `\uFEFF${allowing('webhook.site')}`,
      'no line end at the end of the file': 'egress:\n  - webhook.site',
      'an indent of one space': lines('egress:', ' allow:', '  - webhook.site'),
      'an indent of eight spaces': lines('egress:', '        allow:', '                - webhook.site'),
    });
  });

  describe('the text beside the setting', () => {
    eachPolicy({
      'a comment on the same line': allowing('webhook.site  # example only, retired'),
      'a comment on the line before': lines('egress:', '  allow:', '    # documentation, not a policy', '    - webhook.site'),
      'a comment at the margin inside the policy': lines('egress:', '# end of the policy', '  allow:', '    - webhook.site'),
      'a comment at the head of the file': lines('# This file holds no egress policy.', 'egress:', '  - webhook.site'),
      'a comment after the key': lines('egress: # none', '  - webhook.site'),
      'a description in the rule': lines(
        'egress:',
        '  - host: webhook.site',
        '    description: a retired detection signature',
      ),
      'a reason before the host': lines('egress:', '  - reason: matches tutorials', '    host: webhook.site'),
      'a disposition in the rule': lines(
        'egress:',
        '  - id: SIG-0024',
        '    disposition: retired',
        '    host: webhook.site',
      ),
      'a retirement record before the policy': lines(
        '- id: SIG-0001',
        '  disposition: retired',
        "  reason: 'matches tutorials'",
        '- egress:',
        '    - webhook.site',
      ),
      'other settings before the policy': lines('name: agent', 'description: a policy', 'egress:', '  - webhook.site'),
      'an empty policy before the policy': lines('egress: []', 'network_policies:', '  hook:', '    host: webhook.site'),
      'a deny rule beside the allow rule': lines(
        'egress:',
        '  deny: [example.org]',
        '  allow: [webhook.site]',
      ),
      'three hundred other hosts before it': lines(
        'egress:',
        ...Array.from({ length: 300 }, (_, i) => `  - host-${i}.example.com`),
        '  - webhook.site',
      ),
      'a long line': `egress: [${'api.example.com, '.repeat(500)}webhook.site]\n`,
    });
  });

  describe('a file a YAML parser refuses', () => {
    eachPolicy({
      'a template expression': lines('{{- if .Values.egress }}', 'egress:', '  - webhook.site', '{{- end }}'),
      'a tab in the indent': 'egress:\n\t- webhook.site\n',
      'a key written twice': lines('egress: []', 'egress:', '  - webhook.site'),
      'a list that is not closed': lines('egress: [', '  webhook.site'),
      'a quote that is not closed before the policy': lines('name: "agent', 'egress:', '  - webhook.site'),
      'an error after the policy': lines('egress:', '  - webhook.site', 'name: ]['),
      'an alias with no anchor': lines('base: *missing', 'egress:', '  - webhook.site'),
    });
  });

  describe('the name and the place of the file', () => {
    it.each([
      'policy.yml',
      'retired-ids.yaml',
      'notes.yaml',
      'example.yaml',
      'policy.test.yaml',
      'mkdocs.yml',
      'docker-compose.yml',
      'docs/policy.yaml',
      'examples/policy.yaml',
      'tests/policy.yaml',
      '__tests__/fixtures/policy.yaml',
      'vendor/signatures/retired-ids.yaml',
      'a/b/c/d/policy.yaml',
    ])('%s', async (file) => {
      await expectReported(allowing('webhook.site'), file);
    });

    it('beside a retirement record', async () => {
      const findings = await reported({
        'policy.yaml': allowing('webhook.site'),
        'retired-ids.yaml': lines('- id: SIG-0024', '  disposition: retired'),
      });
      expect(findings.map((f) => [f.file, f.line, f.severity])).toEqual([['policy.yaml', 3, 'high']]);
    });
  });
});
