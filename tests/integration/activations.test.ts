import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import * as crypto from 'crypto';
import * as jose from 'jose';
import { stubHydra, unstubHydra } from '../support/hydra-stub';
import { activationPayload } from '../../src/shared/signing-payloads';
import { RSA_PRIVATE_KEY, RSA_PUBLIC_KEY } from '../support/rsa-fixture';
import { waitForLockWait } from '../support/lock-wait';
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
    await prisma.authorityState.deleteMany({});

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
      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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
      // A new installation starts the lease sequence at 0, on the row and in the lease
      expect(dbInstallation!.lastLeaseSequence).toBe(0);
      expect(jose.decodeJwt(body.lease).sequence).toBe(0);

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

      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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

      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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
      const { key: licenseKey, license } = await createTestLicense('REVOKED');

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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
      const events = await prisma.licenseEvent.findMany();
      expect(events.map((e) => [e.type, e.severity, e.licenseId])).toEqual([['REVOKED_LICENSE_USAGE', 'CRITICAL', license.id]]);
      expect(events[0].metadata).toEqual({ installationCode: installationId, via: 'activation' });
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

      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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

      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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
      const events = await prisma.licenseEvent.findMany({ where: { type: 'LICENSE_ACTIVATION_LIMIT_REACHED' } });
      expect(events.map((e) => [e.severity, e.licenseId])).toEqual([['CRITICAL', license.id]]);
      expect(events[0].metadata).toEqual({ installationCode: installationId, via: 'activation' });
    });

    it('should reject with LICENSE_KEY_INVALID if product code does not match', async () => {
      const { key: licenseKey } = await createTestLicense('ACTIVE');

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/activations/challenges',
        payload: { installationId, productCode: 'some-other-product' }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const verificationData = activationPayload({
        challengeId, nonce, installationId, productCode: 'some-other-product', publicKeyThumbprint, clientVersion,
      });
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

      const verificationData = activationPayload({
        challengeId, nonce, installationId: 'different_inst', productCode, publicKeyThumbprint, clientVersion,
      });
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
      const { license: license1 } = await createTestLicense('ACTIVE');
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

      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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

      const verificationData = activationPayload({ challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion });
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

        const verificationData = activationPayload({
          challengeId, nonce, installationId: id, productCode, publicKeyThumbprint: keys.thumbprint, clientVersion,
        });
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

      // For race and lock-wait tests: generous, so a loaded machine cannot time them out mid-request
      const RACE_TIMEOUT = 60_000;

      const seedInstallation = async (
        licenseId: string,
        status: 'ACTIVE' | 'DEACTIVATED' | 'SUSPICIOUS' | 'BLOCKED',
        { lastLeaseSequence = 7, leaseExpiresAt = new Date(Date.now() + 3600 * 1000) } = {},
      ) => {
        const installation = await prisma.installation.create({
          data: {
            installationCode: installationId,
            licenseId,
            publicKey: clientPublicKeyPem,
            publicKeyThumbprint,
            status,
            lastSeenAt: new Date(Date.now() - 3600 * 1000),
            lastLeaseSequence,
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
            expiresAt: leaseExpiresAt,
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

        // Old lease is replaced by a fresh lease continuing the sequence (D17)
        const leases = await prisma.licenseLease.findMany({ where: { installationId: seeded.id } });
        expect(leases).toHaveLength(1);
        expect(leases[0].sequence).toBe(8);
        expect(leases[0].leaseId).not.toBe('les_seeded');
        expect(after!.lastLeaseSequence).toBe(8);
        expect(jose.decodeJwt(JSON.parse(response.body).lease).sequence).toBe(8);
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
        // Both signal types §28 requires: recorded here too (read under the lock), not only on the fast path
        const signalType = code === 'LICENSE_REVOKED' ? 'REVOKED_LICENSE_USAGE'
          : code === 'LICENSE_ACTIVATION_LIMIT_REACHED' ? 'LICENSE_ACTIVATION_LIMIT_REACHED' : undefined;
        if (signalType) {
          expect(await prisma.licenseEvent.count({ where: { type: signalType, severity: 'CRITICAL', licenseId: license.id } })).toBe(1);
        }
      });

      // The signed lease, the response and the stored lease row agree on exp
      const expectLeaseExpiry = async (response: { statusCode: number; body: string }, exp: number) => {
        expect(response.statusCode).toBe(200);
        const body = JSON.parse(response.body);
        const claims = jose.decodeJwt(body.lease);
        expect(claims.exp).toBe(exp);
        expect(claims.nbf).toBe(claims.iat);
        expect(body.leaseExpiresAt).toBe(new Date(exp * 1000).toISOString());
        expect((await prisma.licenseLease.findUniqueOrThrow({ where: { leaseId: claims.jti! } })).expiresAt.getTime()).toBe(exp * 1000);
        return claims;
      };

      it('should sign a full-lifetime lease with nbf, offlineGraceHours and the key id', async () => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);

        const response = await activate(licenseKey);

        const iat = jose.decodeJwt(JSON.parse(response.body).lease).iat!;
        const claims = await expectLeaseExpiry(response, iat + 24 * 3600);
        expect(claims.offlineGraceHours).toBe(72);
        expect(claims.enforcementLevel).toBe('report'); // default
        expect(jose.decodeProtectedHeader(JSON.parse(response.body).lease)).toEqual({ alg: 'EdDSA', kid: expect.stringMatching(/^[0-9a-f]{16}$/) });
      });

      it('should not let a lease outlive its license: exp is capped at validUntil', async () => {
        const validUntil = new Date(Date.now() + 2 * 3600 * 1000 + 750);
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2, { from: new Date(Date.now() - 3600 * 1000), until: validUntil });

        await expectLeaseExpiry(await activate(licenseKey), Math.floor(validUntil.getTime() / 1000));
      });

      // An admin shortening the license (or changing its grace) while the activation waits for the lock: the lease
      // carries the committed terms, not the ones read before the lock
      // Cut to 2 h, the license caps exp (and leaves no grace); cut grace shows in the claim (the license outlasts it)
      it.each([
        ['validUntil', () => ({ validUntil: new Date(Date.now() + 2 * 3600 * 1000) }), 0],
        ['offlineGraceHours', () => ({ offlineGraceHours: 5 }), 5],
      ] as const)('should sign %s as read under the license lock', async (_label, change, grace) => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
        const data = change();

        const { pending } = await prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
          const pending = activate(licenseKey);
          await waitForLockWait();
          await tx.license.update({ where: { id: license.id }, data });
          return { pending };
        });
        const response = await pending;

        const iat = jose.decodeJwt(JSON.parse(response.body).lease).iat!;
        const exp = 'validUntil' in data ? Math.floor(data.validUntil.getTime() / 1000) : iat + 24 * 3600;
        const claims = await expectLeaseExpiry(response, exp);
        expect(claims.offlineGraceHours).toBe(grace);
      }, RACE_TIMEOUT);

      // enforcementLevel is a sticky vendor claim, not an expiry/grace term, but it is read under the same lock:
      // an admin flip mid-activation must land in the issued lease, not the pre-lock value.
      it('should sign enforcementLevel as read under the license lock', async () => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);

        const { pending } = await prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
          const pending = activate(licenseKey);
          await waitForLockWait();
          await tx.license.update({ where: { id: license.id }, data: { enforcementLevel: 'full' } });
          return { pending };
        });
        const response = await pending;

        expect(response.statusCode).toBe(200);
        const claims = jose.decodeJwt(JSON.parse(response.body).lease);
        expect(claims.enforcementLevel).toBe('full');
      }, RACE_TIMEOUT);

      // A license with less than a minute left is refused as expired, before any slot, installation or lease is written.
      // Server time is frozen at a whole second, so the time left is exact.
      describe('a license about to end', () => {
        const atFrozenTime = async <T>(run: (frozen: number) => Promise<T>) => {
          vi.useFakeTimers({ toFake: ['Date'] });
          try {
            const frozen = Math.floor(Date.now() / 1000) * 1000;
            vi.setSystemTime(frozen);
            return await run(frozen);
          } finally {
            vi.useRealTimers();
          }
        };

        it.each([0, 999, 59_000, 59_999])('should refuse a first activation with %i ms left and write nothing', async (left) => {
          await atFrozenTime(async (frozen) => {
            const { key: licenseKey } = await createTestLicense('ACTIVE', 2, { from: new Date(frozen - 3600_000), until: new Date(frozen + left) });

            const response = await activate(licenseKey);

            expect(JSON.parse(response.body).code).toBe('LICENSE_EXPIRED');
          });
          expect(await prisma.installation.count()).toBe(0);
          expect(await prisma.licenseLease.count()).toBe(0);
          expect(await prisma.licenseEvent.count()).toBe(0);
        });

        it('should activate with exactly a minute left, for a one-minute lease', async () => {
          await atFrozenTime(async (frozen) => {
            const { key: licenseKey } = await createTestLicense('ACTIVE', 2, { from: new Date(frozen - 3600_000), until: new Date(frozen + 60_000) });

            const response = await activate(licenseKey);

            expect(response.statusCode).toBe(200);
            const claims = jose.decodeJwt(JSON.parse(response.body).lease);
            expect([claims.iat, claims.exp, claims.offlineGraceHours]).toEqual([frozen / 1000, frozen / 1000 + 60, 0]);
          });
        });

        it('should refuse a re-activation with 30 s left and leave the installation as it was', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2, {
            from: new Date(Date.now() - 3600_000), until: new Date(Date.now() + 30_000),
          });
          const seeded = await seedInstallation(license.id, 'ACTIVE');

          const response = await activate(licenseKey);

          expect(JSON.parse(response.body).code).toBe('LICENSE_EXPIRED');
          const after = await prisma.installation.findUniqueOrThrow({ where: { id: seeded.id } });
          expect([after.lastSeenAt, after.lastLeaseSequence]).toEqual([seeded.lastSeenAt, seeded.lastLeaseSequence]);
          expect((await prisma.licenseLease.findMany()).map((l) => l.leaseId)).toEqual(['les_seeded']);
        });

        // Shortened by an admin while the activation waits for the license lock: the re-check under the lock refuses it
        it('should refuse an activation whose license is cut to 30 s while it waits for the lock', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);

          const { pending } = await prisma.$transaction(async (tx) => {
            await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
            const pending = activate(licenseKey);
            await waitForLockWait();
            await tx.license.update({ where: { id: license.id }, data: { validUntil: new Date(Date.now() + 30_000) } });
            return { pending };
          });

          expect(JSON.parse((await pending).body).code).toBe('LICENSE_EXPIRED');
          expect(await prisma.installation.count()).toBe(0);
          expect(await prisma.licenseLease.count()).toBe(0);
        }, RACE_TIMEOUT);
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

      it('should let exactly one of 20 concurrent submissions of one challenge proceed', async () => {
        const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
        const send = await prepareActivation(licenseKey);

        const responses = await Promise.all(Array.from({ length: 20 }, () => send()));

        const outcomes = responses.map((r) => (r.statusCode === 200 ? 200 : JSON.parse(r.body).code));
        expect(outcomes.filter((o) => o === 200)).toHaveLength(1);
        expect(outcomes.filter((o) => o === 'LICENSE_ACTIVATION_CHALLENGE_INVALID')).toHaveLength(19);

        const installations = await prisma.installation.findMany({ where: { licenseId: license.id } });
        expect(installations.map((i) => [i.installationCode, i.lastLeaseSequence])).toEqual([[installationId, 0]]);
        const leases = await prisma.licenseLease.findMany();
        expect(leases.map((l) => l.sequence)).toEqual([0]);
        expect(await prisma.licenseEvent.count({ where: { type: 'LICENSE_ACTIVATED' } })).toBe(1);
      }, RACE_TIMEOUT);

      describe('re-activation of an existing installation (D20)', () => {
        const activatedEvent = () => prisma.licenseEvent.findFirstOrThrow({ where: { type: 'LICENSE_ACTIVATED' } });
        const duplicateEvents = () => prisma.licenseEvent.findMany({ where: { type: 'DUPLICATE_CONCURRENT_INSTALLATION' } });

        it('should record a first activation as such, with no duplicate warning', async () => {
          const { key: licenseKey } = await createTestLicense('ACTIVE', 2);

          expect((await activate(licenseKey)).statusCode).toBe(200);

          expect((await activatedEvent()).metadata).toMatchObject({ reactivation: false, previousSequence: null });
          expect(await duplicateEvents()).toEqual([]);
        });

        it('should warn when the replaced lease has not expired: another machine may be using the installationId', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          const seeded = await seedInstallation(license.id, 'ACTIVE');
          const replaced = await prisma.licenseLease.findUniqueOrThrow({ where: { leaseId: 'les_seeded' } });

          expect((await activate(licenseKey)).statusCode).toBe(200);

          expect((await activatedEvent()).metadata).toMatchObject({ reactivation: true, previousSequence: 7 });
          const warnings = await duplicateEvents();
          expect(warnings.map((e) => [e.severity, e.licenseId, e.installationId])).toEqual([['WARNING', license.id, seeded.id]]);
          expect(warnings[0].metadata).toEqual({
            installationCode: installationId,
            previousSequence: 7,
            replacedLeaseExpiresAt: replaced.expiresAt.toISOString(),
          });
        });

        it('should not warn when the replaced lease has expired', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          await seedInstallation(license.id, 'ACTIVE', { leaseExpiresAt: new Date(Date.now() - 1000) });

          expect((await activate(licenseKey)).statusCode).toBe(200);

          expect((await activatedEvent()).metadata).toMatchObject({ reactivation: true, previousSequence: 7 });
          expect(await duplicateEvents()).toEqual([]);
        });

        // The seeded lease is at 7: the issued sequence is past both it and the row's counter
        it.each([
          ['behind the lease', 2, 8],
          ['equal to the lease', 7, 8],
          ['ahead of the lease', 9, 10],
        ])('should issue max(lastLeaseSequence, lease sequence) + 1 when the row is %s', async (_label, lastLeaseSequence, expected) => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          const seeded = await seedInstallation(license.id, 'ACTIVE', { lastLeaseSequence });

          const response = await activate(licenseKey);

          expect(jose.decodeJwt(JSON.parse(response.body).lease).sequence).toBe(expected);
          expect((await prisma.installation.findUniqueOrThrow({ where: { id: seeded.id } })).lastLeaseSequence).toBe(expected);
          expect((await prisma.licenseLease.findMany()).map((l) => l.sequence)).toEqual([expected]);
        });

        it('should refuse the activation that trips the repeated-signal backstop, flag the installation SUSPICIOUS, and keep it that way', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          const seeded = await seedInstallation(license.id, 'ACTIVE');

          // Each re-activation of a still-live lease records one DUPLICATE_CONCURRENT_INSTALLATION signal;
          // 14 succeed as ordinary reactivations, and the 15th hits the threshold.
          const responses: number[] = [];
          for (let i = 0; i < 15; i += 1) {
            responses.push((await activate(licenseKey)).statusCode);
          }

          expect(responses.slice(0, 14)).toEqual(Array(14).fill(200));
          expect(responses[14]).toBe(400);

          const installation = await prisma.installation.findUniqueOrThrow({ where: { id: seeded.id } });
          expect(installation.status).toBe('SUSPICIOUS');

          expect(await duplicateEvents()).toHaveLength(15);
          expect(await prisma.licenseEvent.count({ where: { type: 'INSTALLATION_FLAGGED_SUSPICIOUS' } })).toBe(1);

          // No lease was issued for the refused activation: only the 14 successful ones left one behind.
          expect(await prisma.licenseLease.count({ where: { installationId: seeded.id } })).toBe(1);
          expect((await prisma.licenseLease.findFirstOrThrow({ where: { installationId: seeded.id } })).sequence)
            .toBe(7 + 14);
        }, RACE_TIMEOUT);

        it('should give 10 concurrent re-activations distinct, increasing sequences', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          const seeded = await seedInstallation(license.id, 'ACTIVE');
          const senders = await Promise.all(Array.from({ length: 10 }, () => prepareActivation(licenseKey)));

          const responses = await Promise.all(senders.map((send) => send()));

          expect(responses.map((r) => r.statusCode)).toEqual(Array(10).fill(200));
          const sequences = responses.map((r) => jose.decodeJwt(JSON.parse(r.body).lease).sequence as number);
          expect([...sequences].sort((a, b) => a - b)).toEqual([8, 9, 10, 11, 12, 13, 14, 15, 16, 17]);
          expect((await prisma.installation.findUniqueOrThrow({ where: { id: seeded.id } })).lastLeaseSequence).toBe(17);
          expect((await prisma.licenseLease.findMany()).map((l) => l.sequence)).toEqual([17]);
          // Each replaced a lease issued moments before
          expect(await prisma.licenseEvent.count({ where: { type: 'DUPLICATE_CONCURRENT_INSTALLATION' } })).toBe(10);
        }, RACE_TIMEOUT);
      });

      // Signed fields are printable ASCII (the signed payload joins them with newlines), even when correctly signed
      it('should reject a non-ASCII clientVersion (emoji) and store nothing', async () => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);
        const challengeResponse = await app.inject({
          method: 'POST',
          url: '/v1/activations/challenges',
          payload: { installationId, productCode }
        });
        const { challengeId, nonce } = JSON.parse(challengeResponse.body);
        const version = '1.0.0-\u{1F600}';
        const signature = crypto.sign(null, Buffer.from(activationPayload({
          challengeId, nonce, installationId, productCode, publicKeyThumbprint, clientVersion: version,
        }), 'utf8'), clientPrivateKeyPem).toString('base64url');

        const response = await app.inject({
          method: 'POST',
          url: '/v1/activations',
          payload: { licenseKey, installationId, publicKey: clientPublicKeyPem, publicKeyThumbprint, challengeId, signature, clientVersion: version }
        });

        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
        expect(await prisma.installation.count()).toBe(0);
      });

      describe('customer status', () => {
        const nothingWritten = async () => {
          expect(await prisma.installation.count({ where: { installationCode: 'inst_test_queued' } })).toBe(0);
          expect(await prisma.licenseLease.count({ where: { leaseId: { not: 'les_seeded' } } })).toBe(0);
          expect(await prisma.licenseEvent.count()).toBe(0);
        };

        it('should reject an activation for a SUSPENDED customer with LICENSE_SUSPENDED', async () => {
          const { key: licenseKey } = await createTestLicense('ACTIVE', 2);
          await prisma.customer.update({ where: { id: customerId }, data: { status: 'SUSPENDED' } });

          const response = await activate(licenseKey, 'inst_test_queued');

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body)).toEqual({ code: 'LICENSE_SUSPENDED', message: 'License has been suspended.' });
          await nothingWritten();
        });

        it('should report a revoked license of a suspended customer as revoked', async () => {
          const { key: licenseKey } = await createTestLicense('REVOKED', 2);
          await prisma.customer.update({ where: { id: customerId }, data: { status: 'SUSPENDED' } });

          const response = await activate(licenseKey, 'inst_test_queued');

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body).code).toBe('LICENSE_REVOKED');
        });

        // The suspension commits while the activation waits for the license lock: the re-check under it must see it
        it('should reject an activation whose customer is suspended while it waits for the license lock', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          await seedInstallation(license.id, 'ACTIVE');

          const { pending } = await prisma.$transaction(async (tx) => {
            await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
            const pending = activate(licenseKey, 'inst_test_queued');
            await waitForLockWait();
            await tx.customer.update({ where: { id: customerId }, data: { status: 'SUSPENDED' } });
            return { pending };
          });
          const response = await pending;

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body).code).toBe('LICENSE_SUSPENDED');
          await nothingWritten();
        }, RACE_TIMEOUT);

        // The suspension is still uncommitted when the activation reads the customer: without the customer row lock it
        // would read the old ACTIVE status and go ahead
        it('should make an activation wait for an in-flight customer suspension', async () => {
          const { key: licenseKey, license } = await createTestLicense('ACTIVE', 2);
          await seedInstallation(license.id, 'ACTIVE');

          const { pending } = await prisma.$transaction(async (tx) => {
            await tx.$queryRaw`SELECT id FROM "customers" WHERE id = ${customerId} FOR UPDATE`;
            await tx.customer.update({ where: { id: customerId }, data: { status: 'SUSPENDED' } });
            const pending = activate(licenseKey, 'inst_test_queued');
            await waitForLockWait();
            return { pending };
          });
          const response = await pending;

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body).code).toBe('LICENSE_SUSPENDED');
          await nothingWritten();
        }, RACE_TIMEOUT);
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

      // Small-order points (any encoding, either x sign bit, y >= p): a signature can verify without a private key
      const smallOrderKeys = [
        '00'.repeat(32), `01${'00'.repeat(31)}`, `ec${'ff'.repeat(30)}7f`, `ed${'ff'.repeat(30)}7f`, `ee${'ff'.repeat(30)}7f`,
        '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
        'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
      ].flatMap((y) => [0, 0x80].map((sign) => {
        const raw = Buffer.from(y, 'hex');
        raw[31] |= sign;
        return raw.toString('hex');
      }));

      it.each(smallOrderKeys)('should reject the small-order public key %s and store nothing', async (raw) => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);
        const publicKey = crypto.createPublicKey({
          key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(raw, 'hex')]), format: 'der', type: 'spki',
        }).export({ type: 'spki', format: 'pem' }) as string;

        const response = await activate(licenseKey, installationId, { publicKey, privateKey: clientPrivateKeyPem, thumbprint: thumbprintOf(publicKey) });

        expect(JSON.parse(response.body)).toEqual({ code: 'BAD_REQUEST', message: 'Invalid public key format.' });
        expect(await prisma.installation.count()).toBe(0);
      });

      // The thumbprint is "sha256:" + lowercase hex of SHA-256(SPKI DER), compared as an exact string
      it.each([
        ['another key', () => thumbprintOf(newKeys().publicKey)],
        ['upper-case hex', () => `sha256:${publicKeyThumbprint.slice('sha256:'.length).toUpperCase()}`],
        ['no sha256: prefix', () => publicKeyThumbprint.slice('sha256:'.length)],
      ])('should reject a signed activation whose publicKeyThumbprint is of %s', async (_label, thumbprint) => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);

        const response = await activate(licenseKey, installationId, {
          publicKey: clientPublicKeyPem, privateKey: clientPrivateKeyPem, thumbprint: thumbprint(),
        });

        expect(JSON.parse(response.body)).toEqual({ code: 'BAD_REQUEST', message: 'Public key thumbprint mismatch.' });
        expect(await prisma.installation.count()).toBe(0);
      });

      it('should reject a non-Ed25519 public key', async () => {
        const { key: licenseKey } = await createTestLicense('ACTIVE', 2);
        const response = await activate(licenseKey, installationId, {
          publicKey: RSA_PUBLIC_KEY,
          privateKey: RSA_PRIVATE_KEY,
          thumbprint: thumbprintOf(RSA_PUBLIC_KEY),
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

      // Lone surrogates: not valid Unicode, so Prisma rejects them (as a 500 echoing the query) if they get that far
      const unstorable = ['a\u0000b', '\ud800', 'a\udc00b'];

      it.each(['licenseKey', 'installationId', 'publicKey', 'publicKeyThumbprint', 'challengeId', 'signature', 'clientVersion'])(
        'should reject an activation with a NUL character or a lone surrogate in %s and write nothing',
        async (field) => {
          for (const value of unstorable) {
            const response = await app.inject({
              method: 'POST',
              url: '/v1/activations',
              payload: { ...validBody(), [field]: value }
            });

            expect(response.statusCode).toBe(400);
            expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
          }
          expect(await prisma.installation.count()).toBe(0);
          expect(await prisma.licenseEvent.count()).toBe(0);
        }
      );

      it.each(['installationId', 'productCode'])('should reject a challenge with a NUL character or a lone surrogate in %s', async (field) => {
        for (const value of unstorable) {
          const response = await app.inject({
            method: 'POST',
            url: '/v1/activations/challenges',
            payload: { installationId, productCode, [field]: value }
          });

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
        }
      });

      // Signed fields are joined with '\n' into the signed payload, so they must be printable ASCII
      const notPrintableAscii = ['a\nb', 'a\rb', 'a\tb', 'a\u007fb', 'café', '\u{1F600}'];

      it.each([
        ['/v1/activations', 'installationId'],
        ['/v1/activations', 'publicKeyThumbprint'],
        ['/v1/activations', 'challengeId'],
        ['/v1/activations', 'clientVersion'],
        ['/v1/activations/challenges', 'installationId'],
        ['/v1/activations/challenges', 'productCode'],
      ])('%s should reject a newline, control or non-ASCII character in %s', async (url, field) => {
        const body = url === '/v1/activations' ? validBody() : { installationId, productCode };
        for (const value of notPrintableAscii) {
          const response = await app.inject({ method: 'POST', url, payload: { ...body, [field]: value } });

          expect(response.statusCode).toBe(400);
          expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
        }
        expect(await prisma.installation.count()).toBe(0);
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
