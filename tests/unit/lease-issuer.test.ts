import { describe, it, expect } from 'vitest';
import * as jose from 'jose';
import { issueLease, leaseExpiry } from '../../src/modules/leases/lease-issuer';

const license = {
  id: 'lic_1',
  edition: 'ENTERPRISE' as const,
  customer: { code: 'CUST-1' },
  product: { code: 'qbus-platform' },
  entitlements: [
    { feature: 'fleet', enabled: true },
    { feature: 'billing', enabled: false },
  ],
  limits: [
    { name: 'max_users', value: 50 },
    { name: 'max_tenants', value: 3 },
  ],
};

describe('leaseExpiry', () => {
  it('is 24h after `now` truncated to whole seconds', () => {
    const now = new Date('2026-06-01T10:00:00.999Z');
    expect(leaseExpiry(now).toISOString()).toBe('2026-06-02T10:00:00.000Z');
  });
});

describe('issueLease', () => {
  it('signs the lease claims in order and returns the response timestamps', async () => {
    const now = new Date('2026-06-01T10:00:00.500Z');
    const issued = await issueLease(license, {
      leaseId: 'les_abc',
      installationId: 'inst-1',
      thumbprint: 'sha256:deadbeef',
      sequence: 7,
      now,
    });

    expect(Object.keys(issued)).toEqual(['lease', 'leaseExpiresAt', 'nextRefreshAt']);
    expect(issued.leaseExpiresAt).toBe('2026-06-02T10:00:00.000Z');
    expect(issued.nextRefreshAt).toBe('2026-06-01T10:30:00.500Z');

    const payload = jose.decodeJwt(issued.lease);
    expect(Object.keys(payload)).toEqual([
      'iss', 'aud', 'sub', 'jti', 'customerId', 'productCode', 'edition', 'installationId',
      'installationKeyThumbprint', 'entitlements', 'limits', 'sequence', 'iat', 'exp',
    ]);
    expect(payload).toEqual({
      iss: 'https://licentia.example',
      aud: 'qbus-server',
      sub: 'lic_1',
      jti: 'les_abc',
      customerId: 'CUST-1',
      productCode: 'qbus-platform',
      edition: 'ENTERPRISE',
      installationId: 'inst-1',
      installationKeyThumbprint: 'sha256:deadbeef',
      entitlements: { fleet: true, billing: false },
      limits: { max_users: 50, max_tenants: 3 },
      sequence: 7,
      iat: 1780308000,
      exp: 1780308000 + 24 * 60 * 60,
    });
    expect(jose.decodeProtectedHeader(issued.lease)).toEqual({ alg: 'EdDSA' });
  });

  // Pins current behaviour: assignment drops a `__proto__` name, Object.fromEntries would keep it.
  it('keeps prototype-named features as own claims except __proto__', async () => {
    const issued = await issueLease(
      {
        ...license,
        entitlements: [
          { feature: '__proto__', enabled: true },
          { feature: 'constructor', enabled: true },
          { feature: 'toString', enabled: false },
        ],
        limits: [
          { name: '__proto__', value: 1 },
          { name: 'constructor', value: 2 },
          { name: 'toString', value: 3 },
        ],
      },
      { leaseId: 'les_p', installationId: 'inst-3', thumbprint: 'sha256:01', sequence: 0, now: new Date() },
    );
    const payload = jose.decodeJwt(issued.lease);
    const entitlements = payload.entitlements as Record<string, unknown>;
    const limits = payload.limits as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(entitlements, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(limits, '__proto__')).toBe(false);
    expect(Object.keys(entitlements)).toEqual(['constructor', 'toString']);
    expect(Object.keys(limits)).toEqual(['constructor', 'toString']);
    expect([entitlements.constructor, entitlements.toString]).toEqual([true, false]);
    expect([limits.constructor, limits.toString]).toEqual([2, 3]);
  });

  it('emits empty maps when the license has no entitlements or limits', async () => {
    const issued = await issueLease(
      { ...license, entitlements: [], limits: [] },
      { leaseId: 'les_x', installationId: 'inst-2', thumbprint: 'sha256:00', sequence: 0, now: new Date() },
    );
    const payload = jose.decodeJwt(issued.lease);
    expect(payload.entitlements).toEqual({});
    expect(payload.limits).toEqual({});
  });
});
