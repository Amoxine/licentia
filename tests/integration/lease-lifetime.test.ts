import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import * as crypto from 'crypto';
import * as jose from 'jose';
import { stubHydra, unstubHydra } from '../support/hydra-stub';
import { activationPayload, renewalPayload } from '../../src/shared/signing-payloads';

// beforeAll imports and boots the whole app: slow on a loaded machine.
vi.setConfig({ hookTimeout: 60_000, testTimeout: 60_000 });

type App = typeof import('../../src/app').app;
type Prisma = typeof import('../../src/shared/infrastructure/database/prisma').prisma;
type IssueLease = typeof import('../../src/modules/leases/lease-issuer').issueLease;

// src/config/env.ts reads the environment when first imported, and this file has its own module registry: these are
// set before the app is imported.
describe('Lease lifetime, renewal interval and default grace from the environment', () => {
  let app: App;
  let prisma: Prisma;
  let issueLease: IssueLease;

  beforeAll(async () => {
    process.env.LICENSE_LEASE_HOURS = '6';
    process.env.LICENSE_RENEWAL_INTERVAL_MINUTES = '45';
    process.env.LICENSE_DEFAULT_GRACE_HOURS = '48';
    ({ app } = await import('../../src/app'));
    ({ prisma } = await import('../../src/shared/infrastructure/database/prisma'));
    ({ issueLease } = await import('../../src/modules/leases/lease-issuer'));
    stubHydra();
    await app.ready();
  });

  afterAll(async () => {
    unstubHydra();
    await prisma.$disconnect();
    await app.close();
  });

  it('should issue LICENSE_LEASE_HOURS leases with nextRefreshAt LICENSE_RENEWAL_INTERVAL_MINUTES ahead', async () => {
    const now = new Date('2026-06-01T10:00:00.500Z');
    const issued = await issueLease(
      {
        id: 'lic_1', edition: 'ENTERPRISE', validUntil: new Date('2027-01-01T00:00:00Z'), offlineGraceHours: 48,
        customer: { code: 'C' }, product: { code: 'P' }, entitlements: [], limits: [],
      },
      { leaseId: 'les_1', installationId: 'inst-1', thumbprint: 'sha256:00', sequence: 0, now },
    );

    const { iat, nbf, exp } = jose.decodeJwt(issued.lease);
    expect([iat, nbf, exp]).toEqual([1780308000, 1780308000, 1780308000 + 21600]);
    expect(issued.leaseExpiresAt).toBe('2026-06-01T16:00:00.000Z');
    expect(issued.nextRefreshAt).toBe('2026-06-01T10:45:00.000Z');
  });

  // The license ends in 20 min, before the 45 min interval: renew with a tenth of the lease left (2 min before exp)
  it('should bring nextRefreshAt before exp when the license ends sooner than the interval', async () => {
    const issued = await issueLease(
      {
        id: 'lic_1', edition: 'ENTERPRISE', validUntil: new Date('2026-06-01T10:20:00Z'), offlineGraceHours: 48,
        customer: { code: 'C' }, product: { code: 'P' }, entitlements: [], limits: [],
      },
      { leaseId: 'les_1', installationId: 'inst-1', thumbprint: 'sha256:00', sequence: 0, now: new Date('2026-06-01T10:00:00.500Z') },
    );

    expect(issued.leaseExpiresAt).toBe('2026-06-01T10:20:00.000Z');
    expect(issued.nextRefreshAt).toBe('2026-06-01T10:18:00.000Z');
    expect(jose.decodeJwt(issued.lease).offlineGraceHours).toBe(0);
  });

  it('should apply them to activations, renewals and licenses created without offlineGraceHours', async () => {
    await prisma.licenseEvent.deleteMany({});
    await prisma.licenseLease.deleteMany({});
    await prisma.installation.deleteMany({});
    await prisma.licenseEntitlement.deleteMany({});
    await prisma.licenseLimit.deleteMany({});
    await prisma.license.deleteMany({});
    await prisma.customer.deleteMany({});
    await prisma.product.deleteMany({});
    const customer = await prisma.customer.create({ data: { code: 'cust_lifetime', name: 'Lifetime' } });
    const product = await prisma.product.create({ data: { code: 'qbus-platform', name: 'QBUS' } });

    const created = await app.inject({
      method: 'POST',
      url: '/v1/admin/licenses',
      headers: { authorization: 'Bearer test-admin' },
      payload: {
        customerId: customer.id,
        productId: product.id,
        validUntil: new Date(Date.now() + 365 * 864e5).toISOString(),
        edition: 'ENTERPRISE',
        activationLimit: 1,
      },
    });
    expect(created.statusCode).toBe(200);
    const { licenseKey, offlineGraceHours } = JSON.parse(created.body);
    expect(offlineGraceHours).toBe(48);

    const keys = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const der = crypto.createPublicKey(keys.publicKey).export({ type: 'spki', format: 'der' });
    const publicKeyThumbprint = `sha256:${crypto.createHash('sha256').update(der).digest('hex')}`;
    const sign = (data: string) => crypto.sign(null, Buffer.from(data, 'utf8'), keys.privateKey).toString('base64url');
    const installationId = 'inst_lifetime';
    const clientVersion = '1.0.0';

    // The signed lease, the response and the stored lease row agree on a 6 h lifetime and the 45 min interval
    const expectLease = async (response: { statusCode: number; body: string }) => {
      expect(response.statusCode).toBe(200);
      const body = JSON.parse(response.body);
      const claims = jose.decodeJwt(body.lease);
      expect(claims.exp! - claims.iat!).toBe(21600);
      expect(claims.nbf).toBe(claims.iat);
      expect(claims.offlineGraceHours).toBe(48);
      expect(Date.parse(body.leaseExpiresAt)).toBe(claims.exp! * 1000);
      expect(Date.parse(body.nextRefreshAt)).toBe((claims.iat! + 45 * 60) * 1000);
      const row = await prisma.licenseLease.findUniqueOrThrow({ where: { leaseId: claims.jti! } });
      expect(row.expiresAt.getTime()).toBe(claims.exp! * 1000);
      return claims;
    };

    const activationChallenge = JSON.parse((await app.inject({
      method: 'POST', url: '/v1/activations/challenges', payload: { installationId, productCode: product.code },
    })).body);
    const activated = await expectLease(await app.inject({
      method: 'POST',
      url: '/v1/activations',
      payload: {
        licenseKey, installationId, publicKey: keys.publicKey, publicKeyThumbprint, clientVersion,
        challengeId: activationChallenge.challengeId,
        signature: sign(activationPayload({
          challengeId: activationChallenge.challengeId, nonce: activationChallenge.nonce, installationId,
          productCode: product.code, publicKeyThumbprint, clientVersion,
        })),
      },
    }));

    const renewalChallenge = JSON.parse((await app.inject({
      method: 'POST', url: '/v1/leases/renewal-challenges', payload: { installationId, leaseId: activated.jti },
    })).body);
    await expectLease(await app.inject({
      method: 'POST',
      url: '/v1/leases/renew',
      payload: {
        installationId, currentLeaseId: activated.jti, currentLeaseSequence: 0, clientVersion,
        challengeId: renewalChallenge.challengeId,
        signature: sign(renewalPayload({
          challengeId: renewalChallenge.challengeId, nonce: renewalChallenge.nonce, installationId,
          currentLeaseId: activated.jti!, currentLeaseSequence: 0, clientVersion,
        })),
      },
    }));
  });
});
