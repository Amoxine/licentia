import '../unit/setup-env';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import * as crypto from 'crypto';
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

    await app.ready();
  });

  afterAll(async () => {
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
  });
});
