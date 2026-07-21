import '../unit/setup-env';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import * as crypto from 'crypto';
import { app } from '../../src/app';
import { prisma } from '../../src/shared/infrastructure/database/prisma';
import { generateLicenseKey, hashLicenseKey, extractKeyPrefix } from '../../src/shared/infrastructure/crypto/ed25519.service';

describe('Lease Renewal & Heartbeat Integration Tests', () => {
  let customerId: string;
  let productId: string;
  const productCode = 'qbus-platform-test';

  // Client keys
  let clientPublicKeyPem: string;
  let clientPrivateKeyPem: string;
  const installationId = 'inst_renew_12345';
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
            { name: 'max_users', value: 100 },
            { name: 'max_vehicles', value: 10 }
          ]
        }
      },
      include: {
        entitlements: true,
        limits: true
      }
    });

    return { key, license };
  };

  const setupInstallationAndLease = async (licenseId: string, status: 'ACTIVE' | 'DEACTIVATED' = 'ACTIVE', sequence = 0) => {
    const installation = await prisma.installation.create({
      data: {
        installationCode: installationId,
        licenseId,
        publicKey: clientPublicKeyPem,
        publicKeyThumbprint,
        status,
      }
    });

    const leaseId = `les_${crypto.randomBytes(16).toString('hex')}`;
    const lease = await prisma.licenseLease.create({
      data: {
        leaseId,
        licenseId,
        installationId: installation.id,
        sequence,
        issuedAt: new Date(),
        expiresAt: new Date(Date.now() + 24 * 3600 * 1000),
      }
    });

    return { installation, lease };
  };

  describe('POST /v1/leases/renewal-challenges', () => {
    it('should generate a renewal challenge successfully', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id);

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId,
          leaseId: lease.leaseId,
        }
      });

      expect(response.statusCode).toBe(200);
      const body = JSON.parse(response.body);
      expect(body.challengeId).toBeDefined();
      expect(body.nonce).toBeDefined();
      expect(body.expiresAt).toBeDefined();
    });

    it('should reject with UNKNOWN_INSTALLATION if installation does not exist', async () => {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId: 'nonexistent_inst',
          leaseId: 'some_lease_id',
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('UNKNOWN_INSTALLATION');
    });

    it('should reject with LICENSE_LEASE_INVALID if lease does not exist', async () => {
      const { license } = await createTestLicense('ACTIVE');
      await prisma.installation.create({
        data: {
          installationCode: installationId,
          licenseId: license.id,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
        }
      });

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId,
          leaseId: 'nonexistent_lease_id',
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_LEASE_INVALID');
    });

    it('should reject with LEASE_INSTALLATION_MISMATCH if lease belongs to another installation', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id);

      // Create another installation
      const otherInst = await prisma.installation.create({
        data: {
          installationCode: 'other_inst_code',
          licenseId: license.id,
          publicKey: clientPublicKeyPem,
          publicKeyThumbprint,
        }
      });

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId: 'other_inst_code',
          leaseId: lease.leaseId, // mismatches installation
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LEASE_INSTALLATION_MISMATCH');
    });

    it('should reject with DEACTIVATED_INSTALLATION_USAGE if installation is deactivated', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'DEACTIVATED');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId,
          leaseId: lease.leaseId,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('DEACTIVATED_INSTALLATION_USAGE');
    });
  });

  describe('POST /v1/leases/renew', () => {
    it('should renew lease successfully and increment sequence', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId,
          leaseId: lease.leaseId,
        }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      // Sign: challengeId + "." + nonce + "." + installationId + "." + currentLeaseId + "." + currentLeaseSequence + "." + clientVersion
      const currentLeaseSequence = 5;
      const verificationData = `${challengeId}.${nonce}.${installationId}.${lease.leaseId}.${currentLeaseSequence}.${clientVersion}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: {
          installationId,
          currentLeaseId: lease.leaseId,
          currentLeaseSequence,
          challengeId,
          signature,
          clientVersion,
          usage: {
            users: 50,
            vehicles: 5
          }
        }
      });

      expect(response.statusCode).toBe(200);
      const body = JSON.parse(response.body);
      expect(body.installationId).toBe(installationId);
      expect(body.lease).toBeDefined();
      expect(body.leaseExpiresAt).toBeDefined();

      // Check DB lease sequence increment
      const nextLease = await prisma.licenseLease.findFirst({
        where: { installationId: lease.installationId }
      });
      expect(nextLease).toBeDefined();
      expect(nextLease?.sequence).toBe(6);
    });

    it('should reject with LICENSE_LIMIT_EXCEEDED if usage exceeds defined limits', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId,
          leaseId: lease.leaseId,
        }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const currentLeaseSequence = 5;
      const verificationData = `${challengeId}.${nonce}.${installationId}.${lease.leaseId}.${currentLeaseSequence}.${clientVersion}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: {
          installationId,
          currentLeaseId: lease.leaseId,
          currentLeaseSequence,
          challengeId,
          signature,
          clientVersion,
          usage: {
            users: 150, // exceeds max_users of 100
          }
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LICENSE_LIMIT_EXCEEDED');
    });

    it('should reject with LEASE_SEQUENCE_ROLLBACK if sequence mismatch occurs', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId,
          leaseId: lease.leaseId,
        }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const currentLeaseSequence = 4; // rollback attempt
      const verificationData = `${challengeId}.${nonce}.${installationId}.${lease.leaseId}.${currentLeaseSequence}.${clientVersion}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: {
          installationId,
          currentLeaseId: lease.leaseId,
          currentLeaseSequence,
          challengeId,
          signature,
          clientVersion,
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('LEASE_SEQUENCE_ROLLBACK');
    });

    it('should reject with LICENSE_ACTIVATION_CHALLENGE_INVALID when challenge is consumed/replayed', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);

      const challengeResponse = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: {
          installationId,
          leaseId: lease.leaseId,
        }
      });
      const { challengeId, nonce } = JSON.parse(challengeResponse.body);

      const currentLeaseSequence = 5;
      const verificationData = `${challengeId}.${nonce}.${installationId}.${lease.leaseId}.${currentLeaseSequence}.${clientVersion}`;
      const signature = crypto.sign(null, Buffer.from(verificationData, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const reqPayload = {
        installationId,
        currentLeaseId: lease.leaseId,
        currentLeaseSequence,
        challengeId,
        signature,
        clientVersion,
      };

      // First call succeeds (or at least consumes challenge)
      const res1 = await app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: reqPayload
      });
      expect(res1.statusCode).toBe(200);

      // Second call fails because challenge is consumed
      const res2 = await app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: reqPayload
      });
      expect(res2.statusCode).toBe(400);
      const body2 = JSON.parse(res2.body);
      expect(body2.code).toBe('LICENSE_ACTIVATION_CHALLENGE_INVALID');
    });
  });

  describe('POST /v1/heartbeats', () => {
    it('should process heartbeat successfully', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);

      const timestamp = new Date().toISOString();
      const heartbeatPayload = `${installationId}.${lease.leaseId}.10.${clientVersion}.${timestamp}`;
      const signature = crypto.sign(null, Buffer.from(heartbeatPayload, 'utf8'), clientPrivateKeyPem).toString('base64url');

      const response = await app.inject({
        method: 'POST',
        url: '/v1/heartbeats',
        payload: {
          installationId,
          leaseId: lease.leaseId,
          leaseSequence: 10,
          clientVersion,
          timestamp,
          signature,
          usage: {
            users: 42,
          }
        }
      });

      expect(response.statusCode).toBe(200);
      const body = JSON.parse(response.body);
      expect(body.status).toBe('ok');
    });

    it('should reject heartbeat with INVALID_INSTALLATION_SIGNATURE if signature does not match', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);

      const timestamp = new Date().toISOString();
      const response = await app.inject({
        method: 'POST',
        url: '/v1/heartbeats',
        payload: {
          installationId,
          leaseId: lease.leaseId,
          leaseSequence: 10,
          clientVersion,
          timestamp,
          signature: 'invalid_sig',
        }
      });

      expect(response.statusCode).toBe(400);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('INVALID_INSTALLATION_SIGNATURE');
    });
  });
});
