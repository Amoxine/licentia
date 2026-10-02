import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import * as crypto from 'crypto';
import { stubHydra, unstubHydra } from '../support/hydra-stub';
import { app } from '../../src/app';
import { prisma } from '../../src/shared/infrastructure/database/prisma';
import {
  generateLicenseKey,
  hashLicenseKey,
  extractKeyPrefix
} from '../../src/shared/infrastructure/crypto/ed25519.service';

describe('Activations Integration Tests', () => {
  let customerId: string;
  let productId: string;
  const productCode = 'qbus-platform-test';
  
  // Client/Installation keys
  let clientPublicKeyPem: string;
  let clientPrivateKeyPem: string;
  const installationId = 'inst_test_12345';
  let publicKeyThumbprint: string;
  const clientVersion = '1.0.0';

  beforeAll(async () => {
    // Generate installation keys
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    clientPublicKeyPem = publicKey;
    clientPrivateKeyPem = privateKey;

    const pubKeyObj = crypto.createPublicKey(publicKey);
    const pubKeyDer = pubKeyObj.export({ format: 'der', type: 'spki' });
    const hash = crypto.createHash('sha256').update(pubKeyDer).digest('hex');
    publicKeyThumbprint = `sha256:${hash}`;

    // Some races below go through the admin API
    stubHydra();
    await app.ready();
  });

  afterAll(async () => {
    unstubHydra();
    await prisma.$disconnect();
    await app.close();
  });

  beforeEach(async () => {
    // Clean database tables in dependency order
    await prisma.licenseEvent.deleteMany({});
    await prisma.licenseLease.deleteMany({});
    await prisma.installation.deleteMany({});
    await prisma.licenseEntitlement.deleteMany({});
    await prisma.licenseLimit.deleteMany({});
    await prisma.license.deleteMany({});
    await prisma.customer.deleteMany({});
    await prisma.product.deleteMany({});

    // Seed test customer
    const customer = await prisma.customer.create({
      data: {
        code: 'cust_test',
        name: 'Integration Test Customer',
      }
    });
    customerId = customer.id;

    // Seed test product
    const product = await prisma.product.create({
      data: {
        code: productCode,
        name: 'Integration Test Product',
      }
    });
    productId = product.id;
  });

  const createTestLicense = async (status: 'ACTIVE' | 'SUSPENDED' | 'REVOKED' | 'EXPIRED', limit = 5, dates?: { from: Date; until: Date }) => {
    const key = generateLicenseKey();
    const hash = hashLicenseKey(key);
    const prefix = extractKeyPrefix(key);

    const from = dates?.from || new Date(Date.now() - 3600 * 1000); // 1 hour ago
    const until = dates?.until || new Date(Date.now() + 3600 * 24 * 365 * 1000); // 1 year from now

    const license = await prisma.license.create({
      data: {
        customerId,
        productId,
        keyPrefix: prefix,
        keyHash: hash,
        status,
        edition: 'PROFESSIONAL',
        validFrom: from,
        validUntil: until,
        activationLimit: limit,
        offlineGraceHours: 72,
        entitlements: {
          create: [
            { feature: 'feature.one', enabled: true },
            { feature: 'feature.two', enabled: false }
          ]
        },
        limits: {
          create: [
            { name: 'max_users', value: 100 }
          ]
        }
      },
      include: {
        entitlements: true,
        limits: true
      }
    });

    return { key, hash, license };
  };

  describe('POST /v1/activations/challenges', () => {
    it('should generate an activation challenge successfully', async () => {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: {
          installationId,
          productCode,
        }
      });

      expect(response.statusCode).toBe(200);
      
      const body = JSON.parse(response.body);
      expect(body.challengeId).toBeDefined();
      expect(body.challengeId.startsWith('chl_')).toBe(true);
      expect(body.nonce).toBeDefined();
      expect(body.expiresAt).toBeDefined();

      // Check stored details in Redis/memory
      const cached = await app.redis.get(`challenge:${body.challengeId}`);
      expect(cached).toBeDefined();
      const parsedCached = JSON.parse(cached!);
      expect(parsedCached.installationId).toBe(installationId);
      expect(parsedCached.productCode).toBe(productCode);
      expect(parsedCached.nonce).toBe(body.nonce);
    });

    it('should fail if required parameters are missing', async () => {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: {
          installationId,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('BAD_REQUEST');
    });
  });

  describe('POST /v1/activations', () => {
    it('should activate a valid license successfully', async () => {
      const { key: licenseKey, license } = await createTestLicense('ACTIVE');

      // 1. Get challenge
      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      // 2. Sign challenge
      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      // 3. Request activation
      const activateResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(activateResponse.statusCode).toBe(200);
      const body = JSON.parse(activateResponse.body);
      expect(body.installationId).toBe(installationId);
      expect(body.lease).toBeDefined();
      expect(body.leaseExpiresAt).toBeDefined();
      expect(body.nextRefreshAt).toBeDefined();

      // Check database state
      const dbInstallation = await prisma.installation.findUnique({
        where: { installationCode: installationId }
      });
      expect(dbInstallation).toBeDefined();
      expect(dbInstallation!.status).toBe('ACTIVE');
      expect(dbInstallation!.licenseId).toBe(license.id);

      const dbLease = await prisma.licenseLease.findUnique({
        where: { installationId_sequence: { installationId: dbInstallation!.id, sequence: 0 } }
      });
      expect(dbLease).toBeDefined();

      const dbEvent = await prisma.licenseEvent.findFirst({
        where: { licenseId: license.id }
      });
      expect(dbEvent).toBeDefined();
      expect(dbEvent!.type).toBe('LICENSE_ACTIVATED');
      expect(dbEvent!.severity).toBe('INFO');

      // Check challenge is consumed/deleted
      const cached = await app.redis.get(`challenge:${challengeId}`);
      expect(cached).toBeNull();
    });

    it('should reject with LICENSE_ACTIVATION_CHALLENGE_INVALID if challenge does not exist', async () => {
      const { key: licenseKey } = await createTestLicense('ACTIVE');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId: 'chl_nonexistent_12345',
          signature: 'sig',
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_ACTIVATION_CHALLENGE_INVALID');
    });

    it('should reject with LICENSE_ACTIVATION_CHALLENGE_EXPIRED if challenge is expired', async () => {
      const { key: licenseKey } = await createTestLicense('ACTIVE');

      // Construct challengeId with expired timestamp
      const expiredTime = Date.now() - 1000;
      const expiredChallengeId = `chl_expired_${expiredTime}`;

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId: expiredChallengeId,
          signature: 'sig',
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_ACTIVATION_CHALLENGE_EXPIRED');
    });

    it('should reject with LICENSE_ACTIVATION_SIGNATURE_INVALID if signature is invalid', async () => {
      const { key: licenseKey } = await createTestLicense('ACTIVE');

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId } = JSON.parse(challengeResponse.body);

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature: 'invalid-signature-data',
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_ACTIVATION_SIGNATURE_INVALID');
    });

    it('should reject with LICENSE_KEY_INVALID if license key does not exist', async () => {
      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey: 'LICN-NONEXISTENT-KEY',
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_KEY_INVALID');
    });

    it('should reject with LICENSE_SUSPENDED if license is suspended', async () => {
      const { key: licenseKey } = await createTestLicense('SUSPENDED');

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_SUSPENDED');
    });

    it('should reject with LICENSE_REVOKED if license is revoked', async () => {
      const { key: licenseKey } = await createTestLicense('REVOKED');

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_REVOKED');
    });

    it('should reject with LICENSE_EXPIRED if license is expired by date', async () => {
      const pastFrom = new Date(Date.now() - 3600 * 24 * 10 * 1000); // 10 days ago
      const pastUntil = new Date(Date.now() - 3600 * 24 * 5 * 1000); // 5 days ago
      const { key: licenseKey } = await createTestLicense('ACTIVE', 5, { from: pastFrom, until: pastUntil });

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_EXPIRED');
    });

    it('should reject with LICENSE_ACTIVATION_LIMIT_REACHED if activation limit is exceeded', async () => {
      // Create license with limit of 1
      const { key: licenseKey, license } = await createTestLicense('ACTIVE', 1);

      // Create an existing active installation for this license
      await prisma.installation.create({
        data: {
          installationCode: 'existing_active_inst',
          licenseId: license.id,
          publicKey: 'some-key',
          publicKeyThumbprint: 'some-thumbprint',
          status: 'ACTIVE',
        }
      });

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_ACTIVATION_LIMIT_REACHED');
    });

    it('should reject with LICENSE_KEY_INVALID if product code does not match', async () => {
      const { key: licenseKey } = await createTestLicense('ACTIVE');

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode: 'some-other-product' }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.some-other-product`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_KEY_INVALID');
      expect(body.message).toContain('product code mismatch');
    });

    it('should reject with LICENSE_ACTIVATION_CHALLENGE_INVALID if installation ID does not match challenge', async () => {
      const { key: licenseKey } = await createTestLicense('ACTIVE');

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId: 'different_inst', productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.different_inst.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId, // mismatch
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_ACTIVATION_CHALLENGE_INVALID');
    });

    it('should reject with LICENSE_INSTALLATION_MISMATCH if installation is associated with a different license', async () => {
      const { key: licenseKey1, license: license1 } = await createTestLicense('ACTIVE');
      const { key: licenseKey2 } = await createTestLicense('ACTIVE');

      // Associate installationId with license1
      await prisma.installation.create({
        data: {
          installationCode: installationId,
          licenseId: license1.id,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          status: 'ACTIVE',
        }
      });

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      // Attempt to activate licenseKey2 with the same installationId
      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey: licenseKey2,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_INSTALLATION_MISMATCH');
    });

    it('should bypass activation limit checks on self-reactivation', async () => {
      // Limit is 1
      const { key: licenseKey, license } = await createTestLicense('ACTIVE', 1);

      // Installation already exists and is active for this license
      await prisma.installation.create({
        data: {
          installationCode: installationId,
          licenseId: license.id,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          status: 'ACTIVE',
        }
      });

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = `${challengeId}.${nonce}.${installationId}.${productCode}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/activations',
        payload: {
          licenseKey,
          installationId,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(200);
      const body = JSON.parse(response.body);
      expect(body.installationId).toBe(installationId);
      expect(body.lease).toBeDefined();
    });

    describe('existing installations, key hygiene and races', () => {
      const thumbprintOf = (publicKeyPem: string) => {
        const der = crypto.createPublicKey(publicKeyPem).export({ format: 'der', type: 'spki' });
        return `sha256:${crypto.createHash('sha256').update(der).digest('hex')}`;
      };

      const newKeys = () => {
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
          publicKeyEncoding: { type: 'spki', format: 'pem' },
          privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });
        return { publicKey, privateKey, thumbprint: thumbprintOf(publicKey) };
      };

      // Resolves once some statement in this database is queued behind a row/index lock
      const waitForLockWait = async () => {
        for (let i = 0; i < 100; i++) {
          const [{ waiting }] = await prisma.$queryRaw<{ waiting: bigint }[]>`
            SELECT count(*) AS waiting FROM pg_stat_activity
            WHERE datname = current_database() AND wait_event_type = 'Lock'`;
          if (Number(waiting) > 0) return;
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        throw new Error('activation never queued behind the held lock');
      };

      // Fetches and signs a challenge; the returned function sends the activation itself.
      const prepareActivation = async (
        licenseKey: string,
        id = installationId,
        keys = { publicKey: clientPublicKeyPem, privateKey: clientPrivateKeyPem, thumbprint: publicKeyThumbprint }
      ) => {
        const challengeResponse = await app.inject({
          method: 'POST',
          url: '/v1/activations/challenges',
          payload: { installationId: id, productCode }
        });
        const { challengeId, nonce } = JSON.parse(challengeResponse.body);

        const verificationData = `${challengeId}.${nonce}.${id}.${productCode}`;
        const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), keys.privateKey).toString('base64url');

        return () => app.inject({
          method: 'POST',
          url: '/v1/activations',
          payload: {
            licenseKey,
            installationId: id,
            publicKey: keys.publicKey,
            publicKeyThumbprint: keys.thumbprint,
            challengeId,
            signature,
            clientVersion,
          }
        });
      };

      const activate = async (...args: Parameters<typeof prepareActivation>) => (await prepareActivation(...args))();

      const seedInstallation = async (licenseId: string, status: 'ACTIVE' | 'DEACTIVATED' | 'SUSPICIOUS' | 'BLOCKED') => {
        const installation = await prisma.installation.create({
          data: {
            installationCode: installationId,
            licenseId,
            publicKey: clientPublicKeyPem,
            publicKeyThumbprint,
            status,
            lastSeenAt: new Date(Date.now() - 3600 * 1000),
            deactivatedAt: status === 'ACTIVE' ? null : new Date(Date.now() - 1800 * 1000),
          }
        });
        await prisma.licenseLease.create({
          data: {
            leaseId: 'les_seeded',
            licenseId,
            installationId: installation.id,
            sequence: 7,
            issuedAt: new Date(Date.now() - 3600 * 1000),
            expiresAt: new Date(Date.now() + 3600 * 1000),
          }
        });
        return installation;
      };

      it.each(['BLOCKED', 'DEACTIVATED', 'SUSPICIOUS'] as const)(
        'should reject re-activation of a %s installation even with a free slot',
        async (status) => {
          // Limit is 2 and no other installation exists, so a slot is free
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          const seeded = await seedInstallation(license.id, status);

          const response = await activate(licenseKey);

          expect(response.statusCode).toBe(400);
          const body = JSON.parse(response.body);
          expect(body.code).toBe('DEACTIVATED_INSTALLATION_USAGE');

          // Installation record is untouched
          const after = await prisma.installation.findUnique({ where: { installationCode: installationId } });
          expect(after!.status).toBe(status);
          expect(after!.publicKey).toBe(clientPublicKeyPem);
          expect(after!.publicKeyThumbprint).toBe(publicKeyThumbprint);
          expect(after!.deactivatedAt).toEqual(seeded.deactivatedAt);
          expect(after!.lastSeenAt).toEqual(seeded.lastSeenAt);

          // Lease rows are untouched
          const leases = await prisma.licenseLease.findMany({ where: { installationId: seeded.id } });
          expect(leases.map(l => [l.leaseId, l.sequence])).toEqual([['les_seeded', 7]]);

          const event = await prisma.licenseEvent.findFirst({
            where: { installationId: seeded.id, type: 'DEACTIVATED_INSTALLATION_USAGE' }
          });
          expect(event).not.toBeNull();
          expect(event!.severity).toBe('CRITICAL');
          expect(event!.licenseId).toBe(license.id);
          expect(event!.metadata).toMatchObject({ installationCode: installationId, status, via: 'activation' });

          expect(await prisma.licenseEvent.count({ where: { type: 'LICENSE_ACTIVATED' } })).toBe(0);
        }
      );

      it('should reject re-activation of an ACTIVE installation presenting a different key', async () => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
        const seeded = await seedInstallation(license.id, 'ACTIVE');

        const otherKeys = newKeys();
        const response = await activate(licenseKey, installationId, otherKeys);

        expect(response.statusCode).toBe(400);
        const body = JSON.parse(response.body);
        expect(body.code).toBe('LICENSE_INSTALLATION_KEY_MISMATCH');

        const after = await prisma.installation.findUnique({ where: { installationCode: installationId } });
        expect(after!.status).toBe('ACTIVE');
        expect(after!.publicKey).toBe(clientPublicKeyPem);
        expect(after!.publicKeyThumbprint).toBe(publicKeyThumbprint);
        expect(after!.lastSeenAt).toEqual(seeded.lastSeenAt);

        const leases = await prisma.licenseLease.findMany({ where: { installationId: seeded.id } });
        expect(leases.map(l => [l.leaseId, l.sequence])).toEqual([['les_seeded', 7]]);

        const event = await prisma.licenseEvent.findFirst({
          where: { installationId: seeded.id, type: 'INSTALLATION_KEY_MISMATCH' }
        });
        expect(event).not.toBeNull();
        expect(event!.severity).toBe('CRITICAL');
        expect(event!.licenseId).toBe(license.id);
        expect(event!.metadata).toMatchObject({ installationCode: installationId, via: 'activation' });
      });

      it('should keep identity and status of an ACTIVE installation on same-key re-activation', async () => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
        const seeded = await seedInstallation(license.id, 'ACTIVE');

        const response = await activate(licenseKey);

        expect(response.statusCode).toBe(200);

        const after = await prisma.installation.findUnique({ where: { installationCode: installationId } });
        expect(after!.id).toBe(seeded.id);
        expect(after!.status).toBe('ACTIVE');
        expect(after!.licenseId).toBe(license.id);
        expect(after!.publicKey).toBe(clientPublicKeyPem);
        expect(after!.publicKeyThumbprint).toBe(publicKeyThumbprint);
        expect(after!.lastSeenAt!.getTime()).toBeGreaterThan(seeded.lastSeenAt!.getTime());
        expect(after!.lastVersion).toBe(clientVersion);

        // Old lease is replaced by a fresh sequence 0 lease
        const leases = await prisma.licenseLease.findMany({ where: { installationId: seeded.id } });
        expect(leases).toHaveLength(1);
        expect(leases[0].sequence).toBe(0);
        expect(leases[0].leaseId).not.toBe('les_seeded');
      });

      it('should still activate a never-seen installationId with a free slot', async () => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
        await seedInstallation(license.id, 'BLOCKED');

        const response = await activate(licenseKey, 'inst_test_brand_new');

        expect(response.statusCode).toBe(200);
        const body = JSON.parse(response.body);
        expect(body.installationId).toBe('inst_test_brand_new');

        const created = await prisma.installation.findUnique({ where: { installationCode: 'inst_test_brand_new' } });
        expect(created!.status).toBe('ACTIVE');
        expect(created!.publicKeyThumbprint).toBe(publicKeyThumbprint);
      });

      it.each(['BLOCKED', 'DEACTIVATED', 'SUSPICIOUS'] as const)(
        'should report a key mismatch, not deactivated usage, for a %s installation when the key differs',
        async (status) => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          const seeded = await seedInstallation(license.id, status);

          const response = await activate(licenseKey, installationId, newKeys());

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body).code).toBe('LICENSE_INSTALLATION_KEY_MISMATCH');

          const after = await prisma.installation.findUnique({ where: { installationCode: installationId } });
          expect(after!.status).toBe(status);
          expect(await prisma.licenseEvent.count({ where: { installationId: seeded.id, type: 'INSTALLATION_KEY_MISMATCH' } })).toBe(1);
          expect(await prisma.licenseEvent.count({ where: { type: 'DEACTIVATED_INSTALLATION_USAGE' } })).toBe(0);
        }
      );

      it.each(['BLOCKED', 'SUSPICIOUS'] as const)(
        'should not free the slot of a %s installation for a new installationId',
        async (status) => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 1);
          await seedInstallation(license.id, status);

          const response = await activate(licenseKey, 'inst_test_second');

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body).code).toBe('LICENSE_ACTIVATION_LIMIT_REACHED');
          expect(await prisma.installation.count({ where: { installationCode: 'inst_test_second' } })).toBe(0);
        }
      );

      it('should free the slot of a DEACTIVATED installation for a new installationId', async () => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 1);
        await seedInstallation(license.id, 'DEACTIVATED');

        const response = await activate(licenseKey, 'inst_test_second');

        expect(response.statusCode).toBe(200);
        const created = await prisma.installation.findUnique({ where: { installationCode: 'inst_test_second' } });
        expect(created!.status).toBe('ACTIVE');
      });

      it('should not issue a lease when the installation is blocked between the read and the upsert', async () => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
        const seeded = await seedInstallation(license.id, 'ACTIVE');

        // The uncommitted block holds the row, so the activation reads ACTIVE and its upsert queues behind the block
        const { pending } = await prisma.$transaction(async (tx) => {
          await tx.installation.update({ where: { id: seeded.id }, data: { status: 'BLOCKED' } });
          const pending = activate(licenseKey);
          await waitForLockWait();
          return { pending };
        });
        const response = await pending;

        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('DEACTIVATED_INSTALLATION_USAGE');

        const after = await prisma.installation.findUnique({ where: { installationCode: installationId } });
        expect(after!.status).toBe('BLOCKED');
        expect(after!.lastSeenAt).toEqual(seeded.lastSeenAt);
        const leases = await prisma.licenseLease.findMany({ where: { installationId: seeded.id } });
        expect(leases.map(l => [l.leaseId, l.sequence])).toEqual([['les_seeded', 7]]);
        expect(await prisma.licenseEvent.count({ where: { installationId: seeded.id, type: 'DEACTIVATED_INSTALLATION_USAGE' } })).toBe(1);
      });

      it('should reject a first activation that loses the installationId to another license mid-flight', async () => {
        const { license: licenseA } = await createTestLicense('ACTIVE', 2);
        const { key: keyB } = await createTestLicense('ACTIVE', 2);

        // License A's row for the installationId is inserted but uncommitted, so B reads "no row" and its upsert queues
        const { pending } = await prisma.$transaction(async (tx) => {
          const winner = await tx.installation.create({
            data: {
              installationCode: installationId,
              licenseId: licenseA.id,
              publicKey: clientPublicKeyPem,
              publicKeyThumbprint,
              status: 'ACTIVE',
            }
          });
          await tx.licenseLease.create({
            data: {
              leaseId: 'les_winner',
              licenseId: licenseA.id,
              installationId: winner.id,
              sequence: 0,
              issuedAt: new Date(),
              expiresAt: new Date(Date.now() + 3600 * 1000),
            }
          });
          const pending = activate(keyB);
          await waitForLockWait();
          return { pending };
        });
        const response = await pending;

        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('LICENSE_INSTALLATION_MISMATCH');

        const after = await prisma.installation.findUnique({ where: { installationCode: installationId } });
        expect(after!.licenseId).toBe(licenseA.id);
        const leases = await prisma.licenseLease.findMany({ where: { installationId: after!.id } });
        expect(leases.map(l => [l.leaseId, l.licenseId])).toEqual([['les_winner', licenseA.id]]);
      });

      it('should let exactly one of two concurrent first activations of the same installationId win', async () => {
        for (let i = 0; i < 5; i++) {
          const id = `inst_race_${i}`;
          const a = await createTestLicense('ACTIVE', 2);
          const b = await createTestLicense('ACTIVE', 2);

          const responses = await Promise.all([activate(a.key, id), activate(b.key, id)]);

          const statuses = responses.map(r => r.statusCode).sort();
          expect(statuses).toEqual([200, 400]);
          const loserIndex = responses.findIndex(r => r.statusCode === 400);
          expect(JSON.parse(responses[loserIndex].body).code).toBe('LICENSE_INSTALLATION_MISMATCH');

          const winnerLicenseId = [a, b][1 - loserIndex].license.id;
          const installation = await prisma.installation.findUnique({ where: { installationCode: id } });
          expect(installation!.licenseId).toBe(winnerLicenseId);
          const leases = await prisma.licenseLease.findMany({ where: { installationId: installation!.id } });
          expect(leases).toHaveLength(1);
          expect(leases.every(l => l.licenseId === winnerLicenseId)).toBe(true);
        }
      });

      // An admin change committed while the activation waits for the license lock must beat the activation's
      // earlier, unlocked read of the license.
      it.each([
        ['revoked', { status: 'REVOKED' }, 'LICENSE_REVOKED'],
        ['suspended', { status: 'SUSPENDED' }, 'LICENSE_SUSPENDED'],
        ['expired by date', { validUntil: new Date(Date.now() - 60 * 1000) }, 'LICENSE_EXPIRED'],
        ['lowered to its installation count', { activationLimit: 1 }, 'LICENSE_ACTIVATION_LIMIT_REACHED'],
      ] as const)('should reject an activation whose license is %s while it waits for the lock', async (_label, change, code) => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
        await seedInstallation(license.id, 'ACTIVE'); // holds 1 of the 2 slots

        const { pending } = await prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
          const pending = activate(licenseKey, 'inst_test_queued');
          await waitForLockWait();
          await tx.license.update({ where: { id: license.id }, data: change });
          return { pending };
        });
        const response = await pending;

        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe(code);
        expect(await prisma.installation.count({ where: { installationCode: 'inst_test_queued' } })).toBe(0);
        expect(await prisma.licenseLease.count({ where: { leaseId: { not: 'les_seeded' } } })).toBe(0);
        expect(await prisma.licenseEvent.count({ where: { type: 'LICENSE_ACTIVATED' } })).toBe(0);
      });

      it('should never hold more installations than a limit lowered concurrently by an admin', async () => {
        for (let i = 0; i < 10; i++) {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 3);
          for (const n of [1, 2]) {
            await prisma.installation.create({
              data: { installationCode: `inst_held_${i}_${n}`, licenseId: license.id, publicKey: 'pk', publicKeyThumbprint: 'tp' },
            });
          }
          const sendActivation = await prepareActivation(licenseKey, `inst_race_limit_${i}`);
          const lowerLimit = () => app.inject({
            method: 'PATCH',
            url: `/v1/admin/licenses/${license.id}`,
            headers: { authorization: 'Bearer test-admin' },
            payload: { activationLimit: 2 },
          });

          const responses = await Promise.all([lowerLimit(), sendActivation(), lowerLimit()]);

          expect(responses.every((r) => r.statusCode < 500)).toBe(true);
          const { activationLimit } = await prisma.license.findUniqueOrThrow({ where: { id: license.id } });
          const held = await prisma.installation.count({ where: { licenseId: license.id, status: { not: 'DEACTIVATED' } } });
          expect(held).toBeLessThanOrEqual(activationLimit);
        }
      });

      it('should reject a private key sent as the publicKey and store nothing', async () => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);

        const response = await activate(licenseKey, installationId, {
          publicKey: clientPrivateKeyPem,
          privateKey: clientPrivateKeyPem,
          thumbprint: publicKeyThumbprint,
        });

        expect(response.statusCode).toBe(400);
        const body = JSON.parse(response.body);
        expect(body.code).toBe('BAD_REQUEST');
        expect(body.message).toBe('Invalid public key format.');
        expect(await prisma.installation.count()).toBe(0);
        expect(await prisma.licenseLease.count()).toBe(0);
      });

      it('should reject a non-Ed25519 public key', async () => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);
        const rsa = crypto.generateKeyPairSync('rsa', {
          modulusLength: 2048,
          publicKeyEncoding: { type: 'spki', format: 'pem' },
          privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });

        const response = await activate(licenseKey, installationId, {
          publicKey: rsa.publicKey,
          privateKey: rsa.privateKey,
          thumbprint: thumbprintOf(rsa.publicKey),
        });

        expect(response.statusCode).toBe(400);
        const body = JSON.parse(response.body);
        expect(body.code).toBe('BAD_REQUEST');
        expect(body.message).toBe('Invalid public key format.');
        expect(await prisma.installation.count()).toBe(0);
      });

      it('should activate with a CRLF / padded PEM and store the canonical PEM', async () => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);
        const messyPem = `\r\n${clientPublicKeyPem.trimEnd().replace(/\n/g, '\r\n')}\r\n\r\n\r\n`;

        const response = await activate(licenseKey, installationId, {
          publicKey: messyPem,
          privateKey: clientPrivateKeyPem,
          thumbprint: publicKeyThumbprint,
        });

        expect(response.statusCode).toBe(200);
        const stored = await prisma.installation.findUnique({ where: { installationCode: installationId } });
        expect(stored!.publicKey).toBe(clientPublicKeyPem);
        expect(stored!.publicKeyThumbprint).toBe(publicKeyThumbprint);
      });
    });

    describe('input bounds', () => {
      const validBody = () => ({
        licenseKey: 'LICN-SOME-KEY',
        installationId,
        publicKey: clientPublicKeyPem,
        publicKeyThumbprint,
        challengeId: 'chl_some_challenge',
        signature: 'sig',
        clientVersion,
      });

      it.each([
        ['licenseKey', 256],
        ['installationId', 128],
        ['publicKey', 2048],
        ['publicKeyThumbprint', 128],
        ['challengeId', 256],
        ['signature', 1024],
        ['clientVersion', 64],
      ])('should reject an activation with a %s longer than %i characters', async (field, max) => {
        const response = await app.inject({
          method: 'POST',
          url: '/v1/activations',
          payload: { ...validBody(), [field]: 'x'.repeat(max + 1) }
        });

        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      });

      it('should reject an oversized installationId on both endpoints', async () => {
        const oversized = 'x'.repeat(10 * 1024);

        const challenge = await app.inject({
          method: 'POST',
          url: '/v1/activations/challenges',
          payload: { installationId: oversized, productCode }
        });
        expect(challenge.statusCode).toBe(400);
        expect(JSON.parse(challenge.body).code).toBe('BAD_REQUEST');

        const activation = await app.inject({
          method: 'POST',
          url: '/v1/activations',
          payload: { ...validBody(), installationId: oversized }
        });
        expect(activation.statusCode).toBe(400);
        expect(JSON.parse(activation.body).code).toBe('BAD_REQUEST');
      });

      it('should reject an oversized productCode on the challenge endpoint', async () => {
        const response = await app.inject({
          method: 'POST',
          url: '/v1/activations/challenges',
          payload: { installationId, productCode: 'x'.repeat(129) }
        });

        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      });
    });
  });
});
