import { describe, it, expect } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as jose from 'jose';
import { issueLease, leaseExpiry } from '../../src/modules/leases/lease-issuer';

const license = {
  id: 'lic_1',
  edition: 'ENTERPRISE' as const,
  validUntil: new Date('2027-01-01T00:00:00.000Z'),
  offlineGraceHours: 72,
  enforcementLevel: 'report' as const,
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
  it('is LICENSE_LEASE_HOURS (24 in tests) after `now` truncated to whole seconds', () => {
    const now = new Date('2026-06-01T10:00:00.999Z');
    expect(leaseExpiry(now, license.validUntil).toISOString()).toBe('2026-06-02T10:00:00.000Z');
  });

  it('is capped at validUntil, truncated to whole seconds', () => {
    const now = new Date('2026-06-01T10:00:00.999Z');
    expect(leaseExpiry(now, new Date('2026-06-01T12:00:00.750Z')).toISOString()).toBe('2026-06-01T12:00:00.000Z');
    // A cap exactly at the lifetime and one just past it
    expect(leaseExpiry(now, new Date('2026-06-02T10:00:00.000Z')).toISOString()).toBe('2026-06-02T10:00:00.000Z');
    expect(leaseExpiry(now, new Date('2026-06-02T10:00:01.000Z')).toISOString()).toBe('2026-06-02T10:00:00.000Z');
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
    // The same whole-second clock as iat: the 0.5 s is dropped
    expect(issued.nextRefreshAt).toBe('2026-06-01T10:30:00.000Z');

    const payload = jose.decodeJwt(issued.lease);
    expect(Object.keys(payload)).toEqual([
      'iss', 'aud', 'sub', 'jti', 'customerId', 'productCode', 'edition', 'installationId',
      'installationKeyThumbprint', 'entitlements', 'limits', 'offlineGraceHours', 'enforcementLevel', 'sequence',
      'iat', 'nbf', 'exp',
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
      offlineGraceHours: 72,
      enforcementLevel: 'report',
      sequence: 7,
      iat: 1780308000,
      nbf: 1780308000,
      exp: 1780308000 + 24 * 60 * 60,
    });
    const publicKeyPem = fs.readFileSync(process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH!, 'utf8');
    const spki = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
    expect(jose.decodeProtectedHeader(issued.lease)).toEqual({
      alg: 'EdDSA',
      kid: crypto.createHash('sha256').update(spki).digest('hex').slice(0, 16),
    });
  });

  it('signs enforcementLevel as a top-level claim, sibling to offlineGraceHours, never inside entitlements', async () => {
    const now = new Date('2026-06-01T10:00:00.500Z');
    const issued = await issueLease(
      { ...license, enforcementLevel: 'readonly' },
      { leaseId: 'les_enf', installationId: 'inst-1', thumbprint: 'sha256:00', sequence: 0, now },
    );

    const payload = jose.decodeJwt(issued.lease);
    expect(payload.enforcementLevel).toBe('readonly');
    expect(payload.entitlements).toEqual({ fleet: true, billing: false });
  });

  it('caps exp (and leaseExpiresAt) at the license validUntil, leaving no grace past it', async () => {
    const now = new Date('2026-06-01T10:00:00.500Z');
    const issued = await issueLease(
      { ...license, validUntil: new Date('2026-06-01T12:00:00.000Z'), offlineGraceHours: 5 },
      { leaseId: 'les_cap', installationId: 'inst-1', thumbprint: 'sha256:00', sequence: 1, now },
    );

    const payload = jose.decodeJwt(issued.lease);
    expect(payload).toMatchObject({ iat: 1780308000, nbf: 1780308000, exp: 1780308000 + 2 * 60 * 60, offlineGraceHours: 0 });
    expect(issued.leaseExpiresAt).toBe('2026-06-01T12:00:00.000Z');
    expect(issued.nextRefreshAt).toBe('2026-06-01T10:30:00.000Z');
  });

  // exp + offlineGraceHours never reaches past validUntil; the lease here expires 2026-06-02T10:00:00Z
  it.each([
    ['far away: the license grace', '2027-01-01T00:00:00.000Z', 72, 72],
    ['far away, from a row above the 720 h maximum: 720', '2099-01-01T00:00:00.000Z', 8760, 720],
    ['far away, at the 720 h maximum: 720', '2099-01-01T00:00:00.000Z', 720, 720],
    ['far away, with a small grace: that grace', '2099-01-01T00:00:00.000Z', 5, 5],
    ['30.5 h after exp: whole hours left', '2026-06-03T16:30:00.000Z', 72, 30],
    ['30.5 h after exp, with a smaller license grace', '2026-06-03T16:30:00.000Z', 5, 5],
    ['59 min after exp: none', '2026-06-02T10:59:00.000Z', 72, 0],
    ['at exp: none', '2026-06-02T10:00:00.000Z', 72, 0],
  ])('should sign offlineGraceHours clamped to validUntil when it is %s', async (_label, validUntil, rowGrace, claim) => {
    const issued = await issueLease(
      { ...license, validUntil: new Date(validUntil), offlineGraceHours: rowGrace },
      { leaseId: 'les_g', installationId: 'inst-1', thumbprint: 'sha256:00', sequence: 1, now: new Date('2026-06-01T10:00:00.250Z') },
    );

    const payload = jose.decodeJwt(issued.lease);
    expect(payload.offlineGraceHours).toBe(claim);
    expect(payload.exp! + claim * 3600).toBeLessThanOrEqual(Date.parse(validUntil) / 1000);
  });

  // nextRefreshAt = min(now + 30 min, exp - 10% of the lease), never before now, in whole seconds
  it.each([
    ['a full lease: the interval', '2027-01-01T00:00:00.000Z', '2026-06-01T10:30:00.000Z'],
    ['a 20 min lease: 10% before exp', '2026-06-01T10:20:00.000Z', '2026-06-01T10:18:00.000Z'],
    ['a 33 min 20 s lease: exactly the interval', '2026-06-01T10:33:20.000Z', '2026-06-01T10:30:00.000Z'],
    ['a 61 s lease: 7 s (ceil of 6.1) before exp', '2026-06-01T10:01:01.000Z', '2026-06-01T10:00:54.000Z'],
    ['an already ended license: now', '2026-06-01T09:00:00.000Z', '2026-06-01T10:00:00.000Z'],
  ])('should set nextRefreshAt for %s', async (_label, validUntil, nextRefreshAt) => {
    const issued = await issueLease(
      { ...license, validUntil: new Date(validUntil) },
      { leaseId: 'les_r', installationId: 'inst-1', thumbprint: 'sha256:00', sequence: 1, now: new Date('2026-06-01T10:00:00.999Z') },
    );

    expect(issued.nextRefreshAt).toBe(nextRefreshAt);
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
