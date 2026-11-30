import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { app } from '../../src/app';
import { prisma } from '../../src/shared/infrastructure/database/prisma';
import { generateLicenseKey, hashLicenseKey, extractKeyPrefix } from '../../src/shared/infrastructure/crypto/ed25519.service';
import { activationPayload, canonicalUsage, heartbeatPayload, renewalPayload } from '../../src/shared/signing-payloads';

// The strings an installation signs (ARCHITECTURE.md §11, §13, §27), written out for fixed inputs. A change here is a
// breaking change for every client: the doc quotes the same strings and is checked below.
//
// The installation key is RFC 8032's test vector 1, so its thumbprint is fixed too.
const installationKey = crypto.createPrivateKey({
  key: Buffer.from('302e020100300506032b657004220420' + '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'),
  format: 'der',
  type: 'pkcs8',
});
const publicKey = '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n';
const publicKeyThumbprint = 'sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9';

const installationId = 'inst_01K1ABCDXYZ';
const productCode = 'qbus-platform';
const clientVersion = '2.8.0';
const activation = {
  challengeId: 'chl_5f0c9a3e7b2d4c6a8e1f3b5d7a9c0e2f_1784196300000',
  nonce: 'yJ2b1Zx0Qe7vT4kS9mW3pL8rN6uA5cH1dF0gE2iK7oM',
};
const renewal = {
  challengeId: 'chl_8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a',
  nonce: 'Rk3pX8vQ2mL7nT5wY1zA9cE4gH6jU0sD3fB8kM2nQ5r',
};
const leaseId = 'les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b';
const leaseSequence = 42;
const usage = { tenants: 3, users: 219, vehicles: 84, drivers: 90, students: 6230, mobileDevices: 410 };
const timestamp = '2026-07-16T10:30:00Z';

const ACTIVATION = `licentia.v1.activate
chl_5f0c9a3e7b2d4c6a8e1f3b5d7a9c0e2f_1784196300000
yJ2b1Zx0Qe7vT4kS9mW3pL8rN6uA5cH1dF0gE2iK7oM
inst_01K1ABCDXYZ
qbus-platform
sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9
2.8.0`;

const RENEWAL = `licentia.v1.renew
chl_8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a
Rk3pX8vQ2mL7nT5wY1zA9cE4gH6jU0sD3fB8kM2nQ5r
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
tenants:3,users:219,vehicles:84,drivers:90,students:6230,mobileDevices:410`;

// No usage: the last field is empty, so the string ends with the newline before it
const RENEWAL_NO_USAGE = `licentia.v1.renew
chl_8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a
Rk3pX8vQ2mL7nT5wY1zA9cE4gH6jU0sD3fB8kM2nQ5r
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
`;

const RENEWAL_PARTIAL_USAGE = `licentia.v1.renew
chl_8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a
Rk3pX8vQ2mL7nT5wY1zA9cE4gH6jU0sD3fB8kM2nQ5r
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
tenants:3,users:219`;

const HEARTBEAT = `licentia.v1.heartbeat
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
2026-07-16T10:30:00Z
tenants:3,users:219,vehicles:84,drivers:90,students:6230,mobileDevices:410`;

const HEARTBEAT_NO_USAGE = `licentia.v1.heartbeat
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
2026-07-16T10:30:00Z
`;

const sign = (data: string) => crypto.sign(null, Buffer.from(data, 'utf8'), installationKey).toString('base64url');
const code = (r: { statusCode: number; body: string }) => (r.statusCode === 200 ? 200 : JSON.parse(r.body).code);

describe('Signed-payload contract', () => {
  describe('builders', () => {
    it('should build the activation payload', () => {
      expect(activationPayload({ ...activation, installationId, productCode, publicKeyThumbprint, clientVersion })).toBe(ACTIVATION);
    });

    it.each([
      ['all usage counts', usage, RENEWAL],
      ['no usage', undefined, RENEWAL_NO_USAGE],
      ['partial usage, given out of order', { users: 219, tenants: 3 }, RENEWAL_PARTIAL_USAGE],
    ])('should build the renewal payload with %s', (_label, reported, expected) => {
      expect(renewalPayload({
        ...renewal, installationId, currentLeaseId: leaseId, currentLeaseSequence: leaseSequence, clientVersion, usage: reported,
      })).toBe(expected);
    });

    it.each([
      ['usage', usage, HEARTBEAT],
      ['no usage', undefined, HEARTBEAT_NO_USAGE],
    ])('should build the heartbeat payload with %s', (_label, reported, expected) => {
      expect(heartbeatPayload({ installationId, leaseId, leaseSequence, clientVersion, timestamp, usage: reported })).toBe(expected);
    });

    // Pure: no validation (the request schemas do that), and a reported 0 is not the same as nothing reported
    it('should encode usage canonically', () => {
      expect(canonicalUsage(undefined)).toBe('');
      expect(canonicalUsage({})).toBe('');
      expect(canonicalUsage({ mobileDevices: 0 })).toBe('mobileDevices:0');
      expect(canonicalUsage({ mobileDevices: 1, tenants: 2, drivers: 0 })).toBe('tenants:2,drivers:0,mobileDevices:1');
      expect(activationPayload({ ...activation, installationId: 'a\nb', productCode, publicKeyThumbprint, clientVersion }))
        .toBe(ACTIVATION.replace('inst_01K1ABCDXYZ', 'a\nb'));
    });
  });

  describe('ARCHITECTURE.md', () => {
    const doc = fs.readFileSync(path.resolve(__dirname, '../../ARCHITECTURE.md'), 'utf8');

    it.each([
      ['activation', ACTIVATION],
      ['renewal', RENEWAL],
      ['renewal without usage', RENEWAL_NO_USAGE],
      ['renewal with partial usage', RENEWAL_PARTIAL_USAGE],
      ['heartbeat', HEARTBEAT],
      ['heartbeat without usage', HEARTBEAT_NO_USAGE],
    ])('should quote the %s payload as a code block', (_label, expected) => {
      expect(doc).toContain('```text\n' + expected + '\n```');
    });
  });

  describe('routes', () => {
    let licenseKey: string;
    let licenseId: string;

    beforeAll(async () => {
      await app.ready();
    });

    afterAll(async () => {
      await prisma.$disconnect();
      await app.close();
    });

    beforeEach(async () => {
      await prisma.licenseEvent.deleteMany({});
      await prisma.licenseLease.deleteMany({});
      await prisma.installation.deleteMany({});
      await prisma.licenseEntitlement.deleteMany({});
      await prisma.licenseLimit.deleteMany({});
      await prisma.license.deleteMany({});
      await prisma.customer.deleteMany({});
      await prisma.product.deleteMany({});

      const customer = await prisma.customer.create({ data: { code: 'cust_contract', name: 'Contract' } });
      const product = await prisma.product.create({ data: { code: productCode, name: 'QBUS' } });
      licenseKey = generateLicenseKey();
      // Valid around the heartbeat's fixed timestamp and today
      const license = await prisma.license.create({
        data: {
          customerId: customer.id, productId: product.id, keyPrefix: extractKeyPrefix(licenseKey), keyHash: hashLicenseKey(licenseKey),
          status: 'ACTIVE', edition: 'ENTERPRISE', validFrom: new Date('2020-01-01T00:00:00Z'), validUntil: new Date('2099-01-01T00:00:00Z'),
          activationLimit: 2,
        },
      });
      licenseId = license.id;
    });

    // Stores a challenge with the fixed id and nonce, as the challenge endpoints would
    const storeChallenge = (challenge: { challengeId: string; nonce: string }, purpose: 'activate' | 'renew', extra: object = {}) =>
      app.redis.set(`challenge:${challenge.challengeId}`, JSON.stringify({ purpose, installationId, productCode, nonce: challenge.nonce, ...extra }), 300);

    const seedInstallation = async () => {
      const installation = await prisma.installation.create({
        data: { installationCode: installationId, licenseId, publicKey, publicKeyThumbprint, status: 'ACTIVE', lastLeaseSequence: leaseSequence },
      });
      await prisma.licenseLease.create({
        data: {
          leaseId, licenseId, installationId: installation.id, sequence: leaseSequence,
          issuedAt: new Date(), expiresAt: new Date('2099-01-01T00:00:00Z'),
        },
      });
    };

    const activate = async (signed: string) => {
      await storeChallenge(activation, 'activate');
      return app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: { licenseKey, installationId, publicKey, publicKeyThumbprint, challengeId: activation.challengeId, signature: sign(signed), clientVersion },
      });
    };

    const renew = async (signed: string, reported?: object) => {
      await storeChallenge(renewal, 'renew', { leaseId });
      return app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: {
          installationId, currentLeaseId: leaseId, currentLeaseSequence: leaseSequence, challengeId: renewal.challengeId,
          signature: sign(signed), clientVersion, usage: reported,
        },
      });
    };

    // At the heartbeat's own timestamp, so the skew check passes
    const heartbeat = async (signed: string, reported?: object) => {
      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        vi.setSystemTime(new Date(timestamp));
        return await app.inject({
          method: 'POST',
          url: '/v1/heartbeats',
          payload: { installationId, leaseId, leaseSequence, clientVersion, timestamp, usage: reported, signature: sign(signed) },
        });
      } finally {
        vi.useRealTimers();
      }
    };

    it('should activate with a signature over exactly the activation string', async () => {
      expect(code(await activate(ACTIVATION))).toBe(200);
    });

    it.each([
      ['the old dot-joined format', `${activation.challengeId}.${activation.nonce}.${installationId}.${productCode}`],
      ['another domain tag', ACTIVATION.replace('licentia.v1.activate', 'licentia.v1.renew')],
      ['no domain tag', ACTIVATION.replace('licentia.v1.activate\n', '')],
      ['a trailing newline', `${ACTIVATION}\n`],
      ['another client version', ACTIVATION.replace('\n2.8.0', '\n2.8.1')],
    ])('should refuse an activation signed over %s', async (_label, signed) => {
      expect(code(await activate(signed))).toBe('LICENSE_ACTIVATION_SIGNATURE_INVALID');
      expect(await prisma.installation.count()).toBe(0);
    });

    it.each([
      ['all usage counts', RENEWAL, usage],
      ['no usage', RENEWAL_NO_USAGE, undefined],
      ['an empty usage object', RENEWAL_NO_USAGE, {}],
      ['partial usage', RENEWAL_PARTIAL_USAGE, { users: 219, tenants: 3 }],
    ])('should renew with a signature over exactly the renewal string, with %s', async (_label, signed, reported) => {
      await seedInstallation();
      expect(code(await renew(signed, reported))).toBe(200);
    });

    it.each([
      ['the old dot-joined format', `${renewal.challengeId}.${renewal.nonce}.${installationId}.${leaseId}.${leaseSequence}.${clientVersion}`, usage],
      ['another domain tag', RENEWAL.replace('licentia.v1.renew', 'licentia.v1.heartbeat'), usage],
      // The usage reported is the usage signed: a captured renewal cannot carry edited counts (security finding MEDIUM-2)
      ['other usage counts', RENEWAL, { ...usage, users: 220 }],
      ['no usage, while reporting some', RENEWAL_NO_USAGE, usage],
      ['usage, while reporting none', RENEWAL, undefined],
      ['a reported 0 for an absent count', RENEWAL_PARTIAL_USAGE, { users: 219, tenants: 3, drivers: 0 }],
    ])('should refuse a renewal signed over %s', async (_label, signed, reported) => {
      await seedInstallation();
      expect(code(await renew(signed, reported))).toBe('INVALID_INSTALLATION_SIGNATURE');
      expect((await prisma.licenseLease.findMany()).map((l) => l.sequence)).toEqual([leaseSequence]);
    });

    it.each([
      ['usage', HEARTBEAT, usage],
      ['no usage', HEARTBEAT_NO_USAGE, undefined],
    ])('should accept a heartbeat signed over exactly the heartbeat string, with %s', async (_label, signed, reported) => {
      await seedInstallation();
      expect(code(await heartbeat(signed, reported))).toBe(200);
      expect((await prisma.installation.findFirstOrThrow()).lastUsage).toEqual(reported ?? null);
    });

    it.each([
      ['the old dot-joined format', `${installationId}.${leaseId}.${leaseSequence}.${clientVersion}.${timestamp}`, usage],
      ['another domain tag', HEARTBEAT.replace('licentia.v1.heartbeat', 'licentia.v1.renew'), usage],
      ['other usage counts', HEARTBEAT, { ...usage, vehicles: 85 }],
      ['no usage, while reporting some', HEARTBEAT_NO_USAGE, usage],
    ])('should refuse a heartbeat signed over %s', async (_label, signed, reported) => {
      await seedInstallation();
      expect(code(await heartbeat(signed, reported))).toBe('INVALID_INSTALLATION_SIGNATURE');
      expect((await prisma.installation.findFirstOrThrow()).lastSeenAt).toBeNull();
    });

    describe('challenge purpose', () => {
      it('should refuse a renewal challenge at /v1/activations, and consume it', async () => {
        await seedInstallation(); // the same key re-activating would otherwise succeed
        const { challengeId, nonce } = JSON.parse((await app.inject({
          method: 'POST', url: '/v1/leases/renewal-challenges', payload: { installationId, leaseId },
        })).body);

        const response = await app.inject({
          method: 'POST',
          url: '/v1/activations',
          payload: {
            licenseKey, installationId, publicKey, publicKeyThumbprint, challengeId, clientVersion,
            signature: sign(activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion })),
          },
        });

        expect(JSON.parse(response.body)).toEqual({
          code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
          message: 'Challenge is invalid or already consumed.',
        });
        expect(await app.redis.get(`challenge:${challengeId}`)).toBeNull();
        expect((await prisma.licenseLease.findMany()).map((l) => l.leaseId)).toEqual([leaseId]);
      });

      it('should refuse an activation challenge at /v1/leases/renew, and consume it', async () => {
        await seedInstallation();
        const { challengeId, nonce } = JSON.parse((await app.inject({
          method: 'POST', url: '/v1/activations/challenges', payload: { installationId, productCode },
        })).body);

        const response = await app.inject({
          method: 'POST',
          url: '/v1/leases/renew',
          payload: {
            installationId, currentLeaseId: leaseId, currentLeaseSequence: leaseSequence, challengeId, clientVersion,
            signature: sign(renewalPayload({
              challengeId, nonce, installationId, currentLeaseId: leaseId, currentLeaseSequence: leaseSequence, clientVersion,
            })),
          },
        });

        expect(code(response)).toBe('LICENSE_ACTIVATION_CHALLENGE_INVALID');
        expect(await app.redis.get(`challenge:${challengeId}`)).toBeNull();
        expect((await prisma.licenseLease.findMany()).map((l) => l.sequence)).toEqual([leaseSequence]);
      });

      // Even one that names the lease: only the purpose tells it apart from a renewal challenge
      it('should refuse an activation-purpose challenge naming the lease at /v1/leases/renew', async () => {
        await seedInstallation();
        await storeChallenge(renewal, 'activate', { leaseId });

        const response = await app.inject({
          method: 'POST',
          url: '/v1/leases/renew',
          payload: {
            installationId, currentLeaseId: leaseId, currentLeaseSequence: leaseSequence, challengeId: renewal.challengeId,
            signature: sign(RENEWAL_NO_USAGE), clientVersion,
          },
        });

        expect(code(response)).toBe('LICENSE_ACTIVATION_CHALLENGE_INVALID');
        expect(await app.redis.get(`challenge:${renewal.challengeId}`)).toBeNull();
      });
    });
  });
});
