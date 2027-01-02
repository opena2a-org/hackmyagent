import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  verifyPublisher,
  lookupDnsTxt,
  PublisherVerification,
  VerificationMethod,
} from '../../src/checker/publisher-verifier';
import { promises as dnsPromises } from 'dns';

const mockedResolveTxt = vi.fn();
vi.spyOn(dnsPromises, 'resolveTxt').mockImplementation(mockedResolveTxt);

describe('lookupDnsTxt', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns TXT records for a domain', async () => {
    mockedResolveTxt.mockResolvedValue([['v=spf1 include:_spf.google.com ~all']]);
    const records = await lookupDnsTxt('google.com');

    expect(Array.isArray(records)).toBe(true);
    expect(records.length).toBeGreaterThan(0);
    expect(mockedResolveTxt).toHaveBeenCalledWith('google.com');
  });

  it('returns empty array for domain with no TXT records', async () => {
    mockedResolveTxt.mockRejectedValue(Object.assign(new Error('queryTxt ENODATA'), { code: 'ENODATA' }));
    const records = await lookupDnsTxt('no-txt-records.example.com');

    expect(records).toEqual([]);
  });

  it('returns empty array for non-existent domain', async () => {
    mockedResolveTxt.mockRejectedValue(Object.assign(new Error('queryTxt ENOTFOUND'), { code: 'ENOTFOUND' }));
    const records = await lookupDnsTxt('this-domain-definitely-does-not-exist-12345.com');

    expect(records).toEqual([]);
  });
});

describe('verifyPublisher', () => {
  describe('DNS TXT verification', () => {
    it('verifies publisher with valid hackmyagent TXT record', async () => {
      const result = await verifyPublisher('test-publisher', {
        mockDnsRecords: {
          'test-publisher.dev': ['hackmyagent-verify=test-publisher'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'test-publisher.dev',
      });
    });

    it('verifies publisher with _hackmyagent subdomain TXT record', async () => {
      const result = await verifyPublisher('example-org', {
        mockDnsRecords: {
          '_hackmyagent.example-org.dev': ['publisher=example-org'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'example-org.dev',
      });
    });

    it('fails verification when TXT record has wrong publisher name', async () => {
      const result = await verifyPublisher('my-publisher', {
        mockDnsRecords: {
          'my-publisher.dev': ['hackmyagent-verify=wrong-name'],
        },
      });

      expect(result.verified).toBe(false);
      expect(result.method).toBe('none');
    });

    it('fails verification when no TXT records exist', async () => {
      const result = await verifyPublisher('unverified-publisher', {
        mockDnsRecords: {},
      });

      expect(result.verified).toBe(false);
      expect(result.method).toBe('none');
    });

    it('tries multiple domain patterns', async () => {
      // Should try: publisher.dev, publisher.com, publisher.io
      const result = await verifyPublisher('mycompany', {
        mockDnsRecords: {
          'mycompany.io': ['hackmyagent-verify=mycompany'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'mycompany.io',
      });
    });

    it('supports custom domain via registry lookup', async () => {
      const result = await verifyPublisher('opena2a', {
        registryDomains: {
          opena2a: 'opena2a.dev',
        },
        mockDnsRecords: {
          'opena2a.dev': ['hackmyagent-verify=opena2a'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'opena2a.dev',
      });
    });
  });

  describe('TXT record formats', () => {
    it('accepts hackmyagent-verify=publisher format', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': ['hackmyagent-verify=acme'],
        },
      });

      expect(result.verified).toBe(true);
    });

    it('accepts hackmyagent-publisher=publisher format', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': ['hackmyagent-publisher=acme'],
        },
      });

      expect(result.verified).toBe(true);
    });

    it('accepts opena2a-verify=publisher format (alias)', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': ['opena2a-verify=acme'],
        },
      });

      expect(result.verified).toBe(true);
    });

    it('ignores unrelated TXT records', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': [
            'v=spf1 include:_spf.google.com ~all',
            'google-site-verification=abc123',
            'hackmyagent-verify=acme', // This one should match
          ],
        },
      });

      expect(result.verified).toBe(true);
    });

    it('is case-insensitive for record keys', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': ['HackMyAgent-Verify=acme'],
        },
      });

      expect(result.verified).toBe(true);
    });
  });

  describe('the short publisher= form counts only under _hackmyagent', () => {
    const LONG_FORMS = ['hackmyagent-verify=', 'hackmyagent-publisher=', 'opena2a-verify='];
    const SUFFIXES = ['.dev', '.com', '.io', '.org'];
    const ASKED_FOR_ACME = [
      'acme.dev',
      '_hackmyagent.acme.dev',
      'acme.com',
      '_hackmyagent.acme.com',
      'acme.io',
      '_hackmyagent.acme.io',
      'acme.org',
      '_hackmyagent.acme.org',
    ];

    it('does not verify publisher= in the root domain alone', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': ['publisher=acme'],
        },
      });

      expect(result.verified).toBe(false);
      expect(result.method).toBe('none');
      expect(result.domain).toBeUndefined();
      expect(result.txtRecord).toBeUndefined();
      expect(result.verifiedAt).toBeUndefined();
      expect(result.failureReason).toBe(
        `No valid TXT record found for publisher "acme". Checked domains: ${ASKED_FOR_ACME.join(', ')}`
      );
    });

    it.each(SUFFIXES)('does not verify publisher= at the root of acme%s', async (suffix) => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          [`acme${suffix}`]: ['publisher=acme'],
        },
      });

      expect(result.verified).toBe(false);
      expect(result.method).toBe('none');
    });

    it('does not verify publisher= in every root domain at once', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: Object.fromEntries(SUFFIXES.map((suffix) => [`acme${suffix}`, ['publisher=acme']])),
      });

      expect(result.verified).toBe(false);
      expect(result.method).toBe('none');
    });

    it.each(['PUBLISHER=acme', 'Publisher=ACME', 'publisher= acme '])(
      'does not verify %j in the root domain',
      async (record) => {
        const result = await verifyPublisher('acme', {
          mockDnsRecords: {
            'acme.dev': [record],
          },
        });

        expect(result.verified).toBe(false);
        expect(result.method).toBe('none');
      }
    );

    it('does not verify publisher= at the root of a domain the registry names', async () => {
      const result = await verifyPublisher('acme', {
        registryDomains: { acme: 'acme-corp.example' },
        mockDnsRecords: {
          'acme-corp.example': ['publisher=acme'],
        },
      });

      expect(result.verified).toBe(false);
      expect(result.method).toBe('none');
      expect(result.failureReason).toBe(
        'No valid TXT record found for publisher "acme". Checked domains: ' +
          ['acme-corp.example', '_hackmyagent.acme-corp.example', ...ASKED_FOR_ACME].join(', ')
      );
    });

    it.each(SUFFIXES)('verifies publisher= under _hackmyagent.acme%s', async (suffix) => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          [`_hackmyagent.acme${suffix}`]: ['publisher=acme'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: `acme${suffix}`,
        txtRecord: 'publisher=acme',
      });
      expect(result.verifiedAt).toBeInstanceOf(Date);
      expect(result.failureReason).toBeUndefined();
    });

    it('verifies publisher= under _hackmyagent of a domain the registry names', async () => {
      const result = await verifyPublisher('acme', {
        registryDomains: { acme: 'acme-corp.example' },
        mockDnsRecords: {
          '_hackmyagent.acme-corp.example': ['publisher=acme'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'acme-corp.example',
        txtRecord: 'publisher=acme',
      });
    });

    it('verifies publisher= under _hackmyagent whatever the case of its key and value', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          '_hackmyagent.acme.dev': ['Publisher=ACME'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'acme.dev',
        txtRecord: 'Publisher=ACME',
      });
    });

    it('does not verify publisher= under _hackmyagent with another name', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          '_hackmyagent.acme.dev': ['publisher=someone-else'],
        },
      });

      expect(result.verified).toBe(false);
      expect(result.method).toBe('none');
    });

    it('takes the _hackmyagent record when the root domain holds publisher= too', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': ['publisher=acme'],
          '_hackmyagent.acme.dev': ['publisher=acme'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'acme.dev',
        txtRecord: 'publisher=acme',
      });
    });

    it('takes a longer form that stands after publisher= in the root domain', async () => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': ['publisher=acme', 'hackmyagent-verify=acme'],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'acme.dev',
        txtRecord: 'hackmyagent-verify=acme',
      });
    });

    it.each(LONG_FORMS)('verifies %s in the root domain', async (prefix) => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          'acme.dev': [`${prefix}acme`],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'acme.dev',
        txtRecord: `${prefix}acme`,
      });
      expect(result.verifiedAt).toBeInstanceOf(Date);
      expect(result.failureReason).toBeUndefined();
    });

    it.each(LONG_FORMS)('verifies %s under _hackmyagent', async (prefix) => {
      const result = await verifyPublisher('acme', {
        mockDnsRecords: {
          '_hackmyagent.acme.dev': [`${prefix}acme`],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'acme.dev',
        txtRecord: `${prefix}acme`,
      });
    });

    it.each(LONG_FORMS)('verifies %s at the root of a domain the registry names', async (prefix) => {
      const result = await verifyPublisher('acme', {
        registryDomains: { acme: 'acme-corp.example' },
        mockDnsRecords: {
          'acme-corp.example': [`${prefix}acme`],
        },
      });

      expect(result).toMatchObject({
        verified: true,
        method: 'dns',
        domain: 'acme-corp.example',
        txtRecord: `${prefix}acme`,
      });
    });
  });

  describe('verification result details', () => {
    it('includes verification timestamp', async () => {
      const before = new Date();
      const result = await verifyPublisher('test', {
        mockDnsRecords: {
          'test.dev': ['hackmyagent-verify=test'],
        },
      });
      const after = new Date();

      expect(result.verifiedAt).toBeDefined();
      expect(result.verifiedAt!.getTime()).toBeGreaterThanOrEqual(before.getTime());
      expect(result.verifiedAt!.getTime()).toBeLessThanOrEqual(after.getTime());
    });

    it('includes the matched TXT record', async () => {
      const result = await verifyPublisher('test', {
        mockDnsRecords: {
          'test.dev': ['hackmyagent-verify=test'],
        },
      });

      expect(result.txtRecord).toBe('hackmyagent-verify=test');
    });

    it('returns failure reason when not verified', async () => {
      const result = await verifyPublisher('unknown', {
        mockDnsRecords: {},
      });

      expect(result.verified).toBe(false);
      expect(result.failureReason).toBeDefined();
      expect(result.failureReason).toContain('No valid TXT record found');
    });
  });
});
