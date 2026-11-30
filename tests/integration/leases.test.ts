import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import * as crypto from 'crypto';
import * as jose from 'jose';
import { Prisma } from '@prisma/client';
import { stubHydra, unstubHydra } from '../support/hydra-stub';
import { activationPayload, heartbeatPayload, renewalPayload } from '../../src/shared/signing-payloads';
import { waitForLockWait } from '../support/lock-wait';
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

    // The customer-lock race goes through the admin API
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

  const setupInstallationAndLease = async (
    licenseId: string,
    status: 'ACTIVE' | 'DEACTIVATED' | 'BLOCKED' | 'SUSPICIOUS' = 'ACTIVE',
    sequence = 0,
  ) => {
    const installation = await prisma.installation.create({
      data: {
        installationCode: installationId,
        licenseId,
        publicKey: clientPublicKeyPem,
        publicKeyThumbprint,
        status,
        lastLeaseSequence: sequence,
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

  // For race, loop and lock-wait tests: generous, so a loaded machine cannot time them out mid-loop (a timed-out
  // body keeps running into the next test); loops also stop on the test's abort signal.
  const RACE_TIMEOUT = 60_000;

  const sign = (data: string) => crypto.sign(null, Buffer.from(data, 'utf8'), clientPrivateKeyPem).toString('base64url');
  const outcome = (r: { statusCode: number; body: string }) => (r.statusCode === 200 ? 200 : JSON.parse(r.body).code);
  type LeaseRef = { leaseId: string; sequence: number };
  type Usage = Parameters<typeof renewalPayload>[0]['usage'];

  // Fetches and signs a renewal challenge for `lease`; the returned function sends the renewal itself.
  const prepareRenewal = async (lease: LeaseRef, usage?: Usage) => {
    const challengeResponse = await app.inject({
      method: 'POST',
      url: '/v1/leases/renewal-challenges',
      payload: { installationId, leaseId: lease.leaseId },
    });
    expect(challengeResponse.statusCode).toBe(200);
    const { challengeId, nonce } = JSON.parse(challengeResponse.body);
    const signature = sign(renewalPayload({
      challengeId, nonce, installationId, currentLeaseId: lease.leaseId, currentLeaseSequence: lease.sequence, clientVersion, usage,
    }));

    return () => app.inject({
      method: 'POST',
      url: '/v1/leases/renew',
      payload: {
        installationId,
        currentLeaseId: lease.leaseId,
        currentLeaseSequence: lease.sequence,
        challengeId,
        signature,
        clientVersion,
        usage,
      },
    });
  };

  const renew = async (lease: LeaseRef) => (await prepareRenewal(lease))();

  // Same for an activation of `id` with the test installation's key pair.
  const prepareActivation = async (licenseKey: string, id = installationId) => {
    const challengeResponse = await app.inject({
      method: 'POST',
      url: '/v1/activations/challenges',
      payload: { installationId: id, productCode },
    });
    const { challengeId, nonce } = JSON.parse(challengeResponse.body);
    const signature = sign(activationPayload({ challengeId, nonce, installationId: id, productCode, publicKeyThumbprint, clientVersion }));

    return () => app.inject({
      method: 'POST',
      url: '/v1/activations',
      payload: { licenseKey, installationId: id, publicKey: clientPublicKeyPem, publicKeyThumbprint, challengeId, signature, clientVersion },
    });
  };

  // A heartbeat for `lease`, signed over its timestamp (now by default).
  const heartbeatBody = (lease: LeaseRef, { timestamp = new Date().toISOString(), usage }: { timestamp?: string; usage?: Usage } = {}) => ({
    installationId,
    leaseId: lease.leaseId,
    leaseSequence: lease.sequence,
    clientVersion,
    timestamp,
    usage,
    signature: sign(heartbeatPayload({ installationId, leaseId: lease.leaseId, leaseSequence: lease.sequence, clientVersion, timestamp, usage })),
  });

  const sendHeartbeat = (payload: object) => app.inject({ method: 'POST', url: '/v1/heartbeats', payload });

  const installationRow = () => prisma.installation.findUniqueOrThrow({ where: { installationCode: installationId } });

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
      await prisma.installation.create({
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
      // Unsigned request: counted, never recorded as an event (D16)
      expect(await prisma.licenseEvent.count()).toBe(0);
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
      expect(await prisma.licenseEvent.count()).toBe(0);
    });

    // The request is unsigned: it may say that the installation is inactive, not which status it has
    it.each(['DEACTIVATED', 'BLOCKED', 'SUSPICIOUS'] as const)('should not reveal the %s status', async (status) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, status);

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: { installationId, leaseId: lease.leaseId },
      });

      expect(JSON.parse(response.body)).toEqual({ code: 'DEACTIVATED_INSTALLATION_USAGE', message: 'Installation is not active.' });
    });

    it.each([
      ['a REVOKED license', 'REVOKED', 'ACTIVE', 'LICENSE_REVOKED'],
      ['a SUSPENDED license', 'SUSPENDED', 'ACTIVE', 'LICENSE_SUSPENDED'],
      ['a SUSPENDED customer', 'ACTIVE', 'SUSPENDED', 'LICENSE_SUSPENDED'],
      ['a revoked license of a SUSPENDED customer', 'REVOKED', 'SUSPENDED', 'LICENSE_REVOKED'],
    ] as const)('should reject %s without recording an event', async (_label, licenseStatus, customerStatus, code) => {
      const { license } = await createTestLicense(licenseStatus);
      const { lease } = await setupInstallationAndLease(license.id);
      await prisma.customer.update({ where: { id: customerId }, data: { status: customerStatus } });

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: { installationId, leaseId: lease.leaseId },
      });

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe(code);
      expect(await prisma.licenseEvent.count()).toBe(0);
    });

    it('should record no event for a flood of unsigned requests naming another installation\'s lease', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id);
      await prisma.installation.create({
        data: { installationCode: 'victim_inst', licenseId: license.id, publicKey: clientPublicKeyPem, publicKeyThumbprint },
      });

      const responses = await Promise.all(Array.from({ length: 20 }, () => app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: { installationId: 'victim_inst', leaseId: lease.leaseId },
      })));

      expect(responses.map(outcome)).toEqual(Array(20).fill('LEASE_INSTALLATION_MISMATCH'));
      expect(await prisma.licenseEvent.count()).toBe(0);
    }, RACE_TIMEOUT);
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

      // Signs the renewal payload, usage included (src/shared/signing-payloads.ts)
      const currentLeaseSequence = 5;
      const usage = { users: 50, vehicles: 5 };
      const verificationData = renewalPayload({
        challengeId, nonce, installationId, currentLeaseId: lease.leaseId, currentLeaseSequence, clientVersion, usage,
      });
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
          usage,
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
      const usage = { users: 150 }; // exceeds max_users of 100
      const verificationData = renewalPayload({
        challengeId, nonce, installationId, currentLeaseId: lease.leaseId, currentLeaseSequence, clientVersion, usage,
      });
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
          usage,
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
      const verificationData = renewalPayload({
        challengeId, nonce, installationId, currentLeaseId: lease.leaseId, currentLeaseSequence, clientVersion,
      });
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
      const verificationData = renewalPayload({
        challengeId, nonce, installationId, currentLeaseId: lease.leaseId, currentLeaseSequence, clientVersion,
      });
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

    // Anyone with the installationId and current leaseId can obtain challenges: junk signatures must not reach the event log
    it('should record no event for a flood of renewals with junk signatures', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const challenges = await Promise.all(Array.from({ length: 20 }, async () => JSON.parse((await app.inject({
        method: 'POST',
        url: '/v1/leases/renewal-challenges',
        payload: { installationId, leaseId: lease.leaseId },
      })).body).challengeId as string));

      const responses = await Promise.all(challenges.map((challengeId) => app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: {
          installationId,
          currentLeaseId: lease.leaseId,
          currentLeaseSequence: 5,
          challengeId,
          signature: crypto.randomBytes(64).toString('base64url'),
          clientVersion,
        },
      })));

      expect(responses.map((r) => JSON.parse(r.body))).toEqual(Array(20).fill({
        code: 'INVALID_INSTALLATION_SIGNATURE',
        message: 'Challenge signature verification failed.',
      }));
      expect(await prisma.licenseEvent.count()).toBe(0);
      expect((await prisma.licenseLease.findMany()).map((l) => [l.leaseId, l.sequence])).toEqual([[lease.leaseId, 5]]);
    }, RACE_TIMEOUT);

    // A rollback is the stronger signal: it is reported even when the usage also exceeds a limit
    it('should report a lease sequence refusal before LICENSE_LIMIT_EXCEEDED', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);

      const response = await (await prepareRenewal({ leaseId: lease.leaseId, sequence: 4 }, { users: 150 }))();

      expect(JSON.parse(response.body).code).toBe('LEASE_SEQUENCE_ROLLBACK');
      expect((await prisma.licenseEvent.findMany()).map((e) => e.type)).toEqual(['LEASE_SEQUENCE_ROLLBACK']);
    });

    it('should let exactly one of 20 concurrent submissions of one challenge proceed', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { installation, lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);

      const responses = await Promise.all(Array.from({ length: 20 }, () => send()));

      const outcomes = responses.map(outcome);
      expect(outcomes.filter((o) => o === 200)).toHaveLength(1);
      expect(outcomes.filter((o) => o === 'LICENSE_ACTIVATION_CHALLENGE_INVALID')).toHaveLength(19);
      const leases = await prisma.licenseLease.findMany({ where: { installationId: installation.id } });
      expect(leases.map((l) => l.sequence)).toEqual([6]);
      expect(await prisma.licenseEvent.count({ where: { type: 'LICENSE_RENEWED' } })).toBe(1);
    }, RACE_TIMEOUT);

    it('should let exactly one of two concurrent renewals of the same lease win', async ({ signal }) => {
      const { license } = await createTestLicense('ACTIVE');
      const { installation } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);

      for (let n = 5; n < 15; n++) {
        signal.throwIfAborted();
        const lease = await prisma.licenseLease.findFirstOrThrow({ where: { installationId: installation.id } });
        expect(lease.sequence).toBe(n);
        // Two distinct, valid challenges for the same current lease
        const [sendA, sendB] = await Promise.all([prepareRenewal(lease), prepareRenewal(lease)]);

        const responses = await Promise.all([sendA(), sendB()]);

        expect(responses.map(outcome).sort()).toEqual([200, 'LEASE_SEQUENCE_ROLLBACK']);
        const leases = await prisma.licenseLease.findMany({ where: { installationId: installation.id } });
        expect(leases.map((l) => l.sequence)).toEqual([n + 1]);
        const winner = responses.find((r) => r.statusCode === 200)!;
        expect(jose.decodeJwt(JSON.parse(winner.body).lease)).toMatchObject({ jti: leases[0].leaseId, sequence: n + 1 });
        expect((await installationRow()).lastLeaseSequence).toBe(n + 1);
      }
      expect(await prisma.licenseEvent.count({ where: { type: 'LICENSE_RENEWED' } })).toBe(10);
      expect(await prisma.licenseEvent.count({ where: { type: 'LEASE_SEQUENCE_ROLLBACK' } })).toBe(10);
    }, RACE_TIMEOUT);

    type Ids = { licenseId: string; installationId: string };
    const leaseRow = (ids: Ids, leaseId: string, sequence: number) => ({
      leaseId,
      licenseId: ids.licenseId,
      installationId: ids.installationId,
      sequence,
      issuedAt: new Date(),
      expiresAt: new Date(Date.now() + 24 * 3600 * 1000),
    });

    // A change committed while the renewal waits for the license lock must beat the renewal's earlier, unlocked reads,
    // and be answered like the same change made before the renewal started.
    it.each<[string, (tx: Prisma.TransactionClient, ids: Ids) => Promise<unknown>, string, string | null]>([
      ['its license is revoked', (tx, ids) => tx.license.update({ where: { id: ids.licenseId }, data: { status: 'REVOKED' } }),
        'LICENSE_REVOKED', 'REVOKED_LICENSE_USAGE'],
      ['its license is suspended', (tx, ids) => tx.license.update({ where: { id: ids.licenseId }, data: { status: 'SUSPENDED' } }),
        'LICENSE_SUSPENDED', null],
      ['its license expires', (tx, ids) => tx.license.update({ where: { id: ids.licenseId }, data: { validUntil: new Date(Date.now() - 60 * 1000) } }),
        'LICENSE_EXPIRED', null],
      ['its customer is suspended', (tx) => tx.customer.update({ where: { id: customerId }, data: { status: 'SUSPENDED' } }),
        'LICENSE_SUSPENDED', null],
      ['its installation is blocked', (tx, ids) => tx.installation.update({ where: { id: ids.installationId }, data: { status: 'BLOCKED' } }),
        'DEACTIVATED_INSTALLATION_USAGE', 'DEACTIVATED_INSTALLATION_USAGE'],
      ['its installation is deactivated', (tx, ids) => tx.installation.update({
        where: { id: ids.installationId }, data: { status: 'DEACTIVATED', deactivatedAt: new Date() },
      }), 'DEACTIVATED_INSTALLATION_USAGE', 'DEACTIVATED_INSTALLATION_USAGE'],
      ['a concurrent renewal advances the sequence', async (tx, ids) => {
        await tx.licenseLease.deleteMany({ where: { installationId: ids.installationId } });
        await tx.licenseLease.create({ data: leaseRow(ids, 'les_concurrent', 6) });
        await tx.installation.update({ where: { id: ids.installationId }, data: { lastLeaseSequence: 6 } });
      }, 'LEASE_SEQUENCE_ROLLBACK', 'LEASE_SEQUENCE_ROLLBACK'],
    ])('should reject a renewal when %s while it waits for the lock', async (_label, change, code, eventType) => {
      const { license } = await createTestLicense('ACTIVE');
      const { installation, lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const ids = { licenseId: license.id, installationId: installation.id };
      const send = await prepareRenewal(lease);

      const { pending, leasesAfterChange } = await prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
        const pending = send();
        await waitForLockWait();
        await change(tx, ids);
        const leasesAfterChange = await tx.licenseLease.findMany({ where: { installationId: installation.id } });
        return { pending, leasesAfterChange };
      });
      const response = await pending;

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe(code);
      // Nothing issued: the leases are what the change left, and only the refusal's own signal was recorded
      expect(await prisma.licenseLease.findMany({ where: { installationId: installation.id } })).toEqual(leasesAfterChange);
      expect((await installationRow()).lastSeenAt).toBeNull();
      const events = await prisma.licenseEvent.findMany();
      expect(events.map((e) => [e.type, e.severity, e.licenseId, e.installationId])).toEqual(
        eventType ? [[eventType, 'CRITICAL', license.id, installation.id]] : []);
    }, RACE_TIMEOUT);

    // An admin shortening the license (or cutting its grace) while the renewal waits for the lock: the lease carries the
    // committed terms, not the ones read before the lock. Cut to 2 h, the license caps exp (leaving no grace); a cut
    // grace shows in the claim. The response and the stored row agree with the claim.
    it.each([
      ['validUntil', () => ({ validUntil: new Date(Date.now() + 2 * 3600 * 1000 + 750) }), 0],
      ['offlineGraceHours', () => ({ offlineGraceHours: 5 }), 5],
    ] as const)('should sign %s as read under the license lock', async (_label, change, grace) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);
      const data = change();

      const { pending } = await prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
        const pending = send();
        await waitForLockWait();
        await tx.license.update({ where: { id: license.id }, data });
        return { pending };
      });
      const response = await pending;

      expect(response.statusCode).toBe(200);
      const body = JSON.parse(response.body);
      const claims = jose.decodeJwt(body.lease);
      const exp = 'validUntil' in data ? Math.floor(data.validUntil.getTime() / 1000) : claims.iat! + 24 * 3600;
      expect(claims).toMatchObject({ exp, nbf: claims.iat, offlineGraceHours: grace, sequence: 6 });
      expect(body.leaseExpiresAt).toBe(new Date(exp * 1000).toISOString());
      expect((await prisma.licenseLease.findUniqueOrThrow({ where: { leaseId: claims.jti! } })).expiresAt.getTime()).toBe(exp * 1000);
    }, RACE_TIMEOUT);

    // enforcementLevel is a sticky vendor claim, not an expiry/grace term, but it is read under the same lock: an
    // admin flip mid-renewal must land in the issued lease, not the pre-lock value.
    it('should sign enforcementLevel as read under the license lock', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);

      const { pending } = await prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
        const pending = send();
        await waitForLockWait();
        await tx.license.update({ where: { id: license.id }, data: { enforcementLevel: 'full' } });
        return { pending };
      });
      const response = await pending;

      expect(response.statusCode).toBe(200);
      expect(jose.decodeJwt(JSON.parse(response.body).lease).enforcementLevel).toBe('full');
    }, RACE_TIMEOUT);

    // Less than a minute left: refused as expired, the current lease stays. Prepared first (the challenge endpoint
    // refuses such a license too); server time frozen at a whole second so the time left is exact.
    it.each([
      [0, 'LICENSE_EXPIRED'],
      [999, 'LICENSE_EXPIRED'],
      [59_000, 'LICENSE_EXPIRED'],
      [59_999, 'LICENSE_EXPIRED'],
      [60_000, 200],
    ] as const)('should answer a renewal with %i ms of license left with %s', async (left, expected) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);

      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        const frozen = Math.floor(Date.now() / 1000) * 1000;
        vi.setSystemTime(frozen);
        await prisma.license.update({ where: { id: license.id }, data: { validUntil: new Date(frozen + left) } });

        expect(outcome(await send())).toBe(expected);
      } finally {
        vi.useRealTimers();
      }
      const leases = await prisma.licenseLease.findMany();
      expect(leases.map((l) => l.sequence)).toEqual(expected === 200 ? [6] : [5]);
    });

    it('should refuse a renewal whose license is cut to 30 s while it waits for the lock', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);

      const { pending } = await prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
        const pending = send();
        await waitForLockWait();
        await tx.license.update({ where: { id: license.id }, data: { validUntil: new Date(Date.now() + 30_000) } });
        return { pending };
      });

      expect(outcome(await pending)).toBe('LICENSE_EXPIRED');
      expect((await prisma.licenseLease.findMany()).map((l) => [l.leaseId, l.sequence])).toEqual([[lease.leaseId, 5]]);
      expect((await installationRow()).lastSeenAt).toBeNull();
    }, RACE_TIMEOUT);

    it('should renew for the full lease lifetime when the license outlasts it', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);

      const response = await renew(lease);

      expect(response.statusCode).toBe(200);
      const claims = jose.decodeJwt(JSON.parse(response.body).lease);
      expect(claims.exp! - claims.iat!).toBe(24 * 3600);
      expect(claims).toMatchObject({ nbf: claims.iat, offlineGraceHours: 72, enforcementLevel: 'report' });
    });

    it('should report the status read under the lock in a DEACTIVATED_INSTALLATION_USAGE refusal', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { installation, lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);

      const { pending } = await prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${license.id} FOR UPDATE`;
        const pending = send();
        await waitForLockWait();
        await tx.installation.update({ where: { id: installation.id }, data: { status: 'SUSPICIOUS' } });
        return { pending };
      });
      const response = await pending;

      expect(JSON.parse(response.body)).toEqual({
        code: 'DEACTIVATED_INSTALLATION_USAGE',
        message: 'Installation is not active. Status: SUSPICIOUS',
      });
      const event = await prisma.licenseEvent.findFirstOrThrow();
      expect(event.metadata).toEqual({ installationCode: installationId, status: 'SUSPICIOUS' });
    }, RACE_TIMEOUT);

    // The same changes made between the challenge and the renewal are refused before the lock. The renewal is signed,
    // so this is where the signals the unsigned challenge request no longer records are written.
    it.each<[string, (ids: Ids) => Promise<unknown>, string, string | null]>([
      ['the license is revoked', () => prisma.license.updateMany({ data: { status: 'REVOKED' } }), 'LICENSE_REVOKED', 'REVOKED_LICENSE_USAGE'],
      ['the installation is blocked', () => prisma.installation.updateMany({ data: { status: 'BLOCKED' } }),
        'DEACTIVATED_INSTALLATION_USAGE', 'DEACTIVATED_INSTALLATION_USAGE'],
      ['the customer is suspended', () => prisma.customer.updateMany({ data: { status: 'SUSPENDED' } }), 'LICENSE_SUSPENDED', null],
      // What the loser of a renewal race sees when the winner commits before it reads the lease
      ['another renewal replaced the lease', (ids) => prisma.$transaction([
        prisma.licenseLease.deleteMany({ where: { installationId: ids.installationId } }),
        prisma.licenseLease.create({ data: leaseRow(ids, 'les_concurrent', 6) }),
      ]), 'LEASE_SEQUENCE_ROLLBACK', 'LEASE_SEQUENCE_ROLLBACK'],
    ])('should refuse a signed renewal when, after the challenge, %s', async (_label, change, code, eventType) => {
      const { license } = await createTestLicense('ACTIVE');
      const { installation, lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);
      await change({ licenseId: license.id, installationId: installation.id });
      const leasesAfterChange = await prisma.licenseLease.findMany();

      const response = await send();

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe(code);
      expect(await prisma.licenseLease.findMany()).toEqual(leasesAfterChange);
      const events = await prisma.licenseEvent.findMany();
      expect(events.map((e) => [e.type, e.installationId])).toEqual(eventType ? [[eventType, installation.id]] : []);
    });

    // The suspension is still uncommitted when the renewal reads the customer: without the customer row lock it would
    // read the old ACTIVE status and go ahead
    it('should make a renewal wait for an in-flight customer suspension', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 5);
      const send = await prepareRenewal(lease);

      const { pending } = await prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM "customers" WHERE id = ${customerId} FOR UPDATE`;
        await tx.customer.update({ where: { id: customerId }, data: { status: 'SUSPENDED' } });
        const pending = send();
        await waitForLockWait();
        return { pending };
      });
      const response = await pending;

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe('LICENSE_SUSPENDED');
      expect((await prisma.licenseLease.findMany()).map((l) => [l.leaseId, l.sequence])).toEqual([[lease.leaseId, 5]]);
      expect(await prisma.licenseEvent.count()).toBe(0);
    }, RACE_TIMEOUT);

    // Lock order is license → customer for activations and renewals; the admin customer update takes the customer lock only
    it('should neither deadlock nor fail when admin customer updates race activations and renewals', async ({ signal }) => {
      const { key: licenseKey, license } = await createTestLicense('ACTIVE', 100);
      const { installation } = await setupInstallationAndLease(license.id, 'ACTIVE', 0);
      const patchCustomer = (status: 'ACTIVE' | 'SUSPENDED') => app.inject({
        method: 'PATCH',
        url: `/v1/admin/customers/${customerId}`,
        headers: { authorization: 'Bearer test-admin' },
        payload: { status },
      });

      for (let i = 0; i < 12; i++) {
        signal.throwIfAborted();
        const lease = await prisma.licenseLease.findFirstOrThrow({ where: { installationId: installation.id } });
        const [sendRenewal, sendActivation] = await Promise.all([
          prepareRenewal(lease),
          prepareActivation(licenseKey, `inst_race_customer_${i}`),
        ]);

        const responses = await Promise.all([sendActivation(), patchCustomer('SUSPENDED'), sendRenewal(), patchCustomer('ACTIVE')]);

        for (const o of responses.map(outcome)) expect([200, 'LICENSE_SUSPENDED']).toContain(o);
        await prisma.customer.update({ where: { id: customerId }, data: { status: 'ACTIVE' } });
      }
    }, RACE_TIMEOUT);
  });

  describe('lease sequence across re-activation (D17)', () => {
    it('should continue the sequence when an installation re-activates, and keep renewing from there', async () => {
      const { key: licenseKey } = await createTestLicense('ACTIVE');
      const sequenceOf = (response: { body: string }) => jose.decodeJwt(JSON.parse(response.body).lease).sequence;
      const stored = async () => {
        const row = await prisma.installation.findUniqueOrThrow({ where: { installationCode: installationId }, include: { leases: true } });
        return { last: row.lastLeaseSequence, leases: row.leases.map((l) => l.sequence), lease: row.leases[0] };
      };

      const first = await (await prepareActivation(licenseKey))();
      expect(first.statusCode).toBe(200);
      expect(sequenceOf(first)).toBe(0);
      expect(await stored()).toMatchObject({ last: 0, leases: [0] });

      for (const expected of [1, 2]) {
        const renewed = await renew((await stored()).lease);
        expect(renewed.statusCode).toBe(200);
        expect(sequenceOf(renewed)).toBe(expected);
      }

      const again = await (await prepareActivation(licenseKey))();
      expect(again.statusCode).toBe(200);
      expect(sequenceOf(again)).toBe(3);
      const afterReactivation = await stored();
      expect(afterReactivation).toMatchObject({ last: 3, leases: [3] });
      expect(afterReactivation.lease.leaseId).toBe(jose.decodeJwt(JSON.parse(again.body).lease).jti);

      const renewed = await renew(afterReactivation.lease);
      expect(renewed.statusCode).toBe(200);
      expect(sequenceOf(renewed)).toBe(4);
      expect(await stored()).toMatchObject({ last: 4, leases: [4] });
    }, RACE_TIMEOUT);
  });

  describe('POST /v1/heartbeats', () => {
    it('should process heartbeat successfully', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);

      const timestamp = new Date().toISOString();
      const signedPayload = heartbeatPayload({ installationId, leaseId: lease.leaseId, leaseSequence: 10, clientVersion, timestamp, usage: { users: 42 } });
      const signature = crypto.sign(null, Buffer.from(signedPayload, 'utf8'), clientPrivateKeyPem).toString('base64url');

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

      // Activity and usage are kept on the installation; no event row per heartbeat (D3)
      const after = await installationRow();
      expect(after.lastSeenAt).not.toBeNull();
      expect(after.lastVersion).toBe(clientVersion);
      expect(after.lastUsage).toEqual({ users: 42 });
      expect(await prisma.licenseEvent.count()).toBe(0);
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
      // Unauthenticated: counted only
      expect(await prisma.licenseEvent.count()).toBe(0);
      expect((await installationRow()).lastSeenAt).toBeNull();
    });

    it('should clear lastUsage when a heartbeat reports no usage', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);

      expect((await sendHeartbeat(heartbeatBody(lease, { usage: { users: 3, vehicles: 2 } }))).statusCode).toBe(200);
      expect((await installationRow()).lastUsage).toEqual({ users: 3, vehicles: 2 });

      expect((await sendHeartbeat(heartbeatBody(lease))).statusCode).toBe(200);
      expect((await installationRow()).lastUsage).toBeNull();
      expect(await prisma.licenseEvent.count()).toBe(0);
    });

    it('should reject a heartbeat from an unknown installation', async () => {
      const response = await sendHeartbeat({ ...heartbeatBody({ leaseId: 'les_x', sequence: 0 }), installationId: 'nonexistent_inst' });

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe('UNKNOWN_INSTALLATION');
    });

    it.each(['DEACTIVATED', 'BLOCKED', 'SUSPICIOUS'] as const)(
      'should reject a signed heartbeat from a %s installation and record it',
      async (status) => {
        const { license } = await createTestLicense('ACTIVE');
        const { installation, lease } = await setupInstallationAndLease(license.id, status, 10);

        const response = await sendHeartbeat(heartbeatBody(lease));

        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body)).toEqual({
          code: 'DEACTIVATED_INSTALLATION_USAGE',
          message: `Installation is not active. Status: ${status}`,
        });
        const events = await prisma.licenseEvent.findMany();
        expect(events.map((e) => [e.type, e.severity, e.licenseId, e.installationId])).toEqual(
          [['DEACTIVATED_INSTALLATION_USAGE', 'CRITICAL', license.id, installation.id]]);
        expect(events[0].metadata).toEqual({ installationCode: installationId, status, via: 'heartbeat' });
        expect((await installationRow()).lastSeenAt).toBeNull();
      }
    );

    it.each([
      ['a SUSPENDED license', 'SUSPENDED', 'ACTIVE', undefined, 'LICENSE_SUSPENDED'],
      ['an EXPIRED license', 'EXPIRED', 'ACTIVE', undefined, 'LICENSE_EXPIRED'],
      ['a license past validUntil', 'ACTIVE', 'ACTIVE', { from: new Date(Date.now() - 864e5 * 10), until: new Date(Date.now() - 864e5) }, 'LICENSE_EXPIRED'],
      ['a SUSPENDED customer', 'ACTIVE', 'SUSPENDED', undefined, 'LICENSE_SUSPENDED'],
    ] as const)('should reject a heartbeat for %s without recording an event', async (_label, licenseStatus, customerStatus, dates, code) => {
      const { license } = await createTestLicense(licenseStatus, 5, dates);
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);
      await prisma.customer.update({ where: { id: customerId }, data: { status: customerStatus } });

      const response = await sendHeartbeat(heartbeatBody(lease));

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe(code);
      expect(await prisma.licenseEvent.count()).toBe(0);
      expect((await installationRow()).lastSeenAt).toBeNull();
    });

    // Unlike the other unusable reasons above: REVOKED is the one §28 lists as a signal, recorded the
    // same way activation and renewal already do.
    it('should reject a heartbeat for a REVOKED license and record REVOKED_LICENSE_USAGE', async () => {
      const { license } = await createTestLicense('REVOKED');
      const { installation, lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);

      const response = await sendHeartbeat(heartbeatBody(lease));

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe('LICENSE_REVOKED');
      const events = await prisma.licenseEvent.findMany();
      expect(events.map((e) => [e.type, e.severity, e.licenseId, e.installationId])).toEqual(
        [['REVOKED_LICENSE_USAGE', 'CRITICAL', license.id, installation.id]]);
      expect(events[0].metadata).toEqual({ installationCode: installationId, via: 'heartbeat' });
      expect((await installationRow()).lastSeenAt).toBeNull();
    });

    // Server time is frozen, so the skew is exact: 300 s is the last accepted value
    it.each([
      [-300_000, 200],
      [300_000, 200],
      [-300_001, 400],
      [300_001, 400],
      [-301_000, 400],
      [301_000, 400],
    ])('should answer a timestamp %ims off server time with %i', async (skewMs, status) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);

      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        const frozen = Date.now();
        vi.setSystemTime(frozen);
        const response = await sendHeartbeat(heartbeatBody(lease, { timestamp: new Date(frozen + skewMs).toISOString() }));

        expect(response.statusCode).toBe(status);
        if (status === 400) {
          expect(JSON.parse(response.body).code).toBe('HEARTBEAT_TIMESTAMP_INVALID');
          expect((await installationRow()).lastSeenAt).toBeNull();
        }
        expect(await prisma.licenseEvent.count()).toBe(0);
      } finally {
        vi.useRealTimers();
      }
    });

    // The skew check comes before any status check: a stale replay says nothing about the status and records nothing
    it.each([
      ['a BLOCKED installation', 'ACTIVE', 'BLOCKED'],
      ['a DEACTIVATED installation', 'ACTIVE', 'DEACTIVATED'],
      ['a REVOKED license', 'REVOKED', 'ACTIVE'],
    ] as const)('should refuse a stale heartbeat from %s as a timestamp problem, without an event', async (_label, licenseStatus, status) => {
      const { license } = await createTestLicense(licenseStatus);
      const { lease } = await setupInstallationAndLease(license.id, status, 10);

      const response = await sendHeartbeat(heartbeatBody(lease, { timestamp: new Date(Date.now() - 301_000).toISOString() }));

      expect(JSON.parse(response.body)).toEqual({
        code: 'HEARTBEAT_TIMESTAMP_INVALID',
        message: 'Heartbeat timestamp is outside the allowed clock skew.',
      });
      expect(await prisma.licenseEvent.count()).toBe(0);
    });

    it('should record a heartbeat captured before a block once when replayed in the window, and not after it', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { installation, lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);
      const captured = heartbeatBody(lease);
      await prisma.installation.update({ where: { id: installation.id }, data: { status: 'BLOCKED' } });

      expect(outcome(await sendHeartbeat(captured))).toBe('DEACTIVATED_INSTALLATION_USAGE');
      expect(await prisma.licenseEvent.count({ where: { type: 'DEACTIVATED_INSTALLATION_USAGE' } })).toBe(1);

      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        vi.setSystemTime(Date.now() + 301 * 1000);
        for (let i = 0; i < 3; i++) expect(outcome(await sendHeartbeat(captured))).toBe('HEARTBEAT_TIMESTAMP_INVALID');
      } finally {
        vi.useRealTimers();
      }
      expect(await prisma.licenseEvent.count()).toBe(1);
    });

    it('should accept a replay inside the skew window and refuse it once the window has passed', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);
      const captured = heartbeatBody(lease, { usage: { users: 7 } });

      expect((await sendHeartbeat(captured)).statusCode).toBe(200);
      // Inside the window a replay is accepted (documented trade-off: it refreshes lastSeenAt and rewrites lastUsage)
      expect((await sendHeartbeat(captured)).statusCode).toBe(200);
      const seenBeforeWindow = (await installationRow()).lastSeenAt;

      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        vi.setSystemTime(Date.now() + 301 * 1000);
        const replay = await sendHeartbeat(captured);
        expect(replay.statusCode).toBe(400);
        expect(JSON.parse(replay.body).code).toBe('HEARTBEAT_TIMESTAMP_INVALID');
      } finally {
        vi.useRealTimers();
      }
      expect((await installationRow()).lastSeenAt).toEqual(seenBeforeWindow);
      expect(await prisma.licenseEvent.count()).toBe(0);
    });

    it.each<[string, (lease: LeaseRef) => LeaseRef]>([
      ['an unknown leaseId', (lease) => ({ ...lease, leaseId: 'les_unknown' })],
      ['an older sequence', (lease) => ({ ...lease, sequence: lease.sequence - 1 })],
      ['a newer sequence', (lease) => ({ ...lease, sequence: lease.sequence + 1 })],
    ])('should reject a heartbeat naming %s', async (_label, tamper) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);

      const response = await sendHeartbeat(heartbeatBody(tamper(lease)));

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe('LICENSE_LEASE_INVALID');
      expect((await installationRow()).lastSeenAt).toBeNull();
      expect(await prisma.licenseEvent.count()).toBe(0);
    });

    it('should reject a heartbeat from a lease replaced by a renewal, and accept the new one', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { installation, lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 10);
      expect((await renew(lease)).statusCode).toBe(200);
      const current = await prisma.licenseLease.findFirstOrThrow({ where: { installationId: installation.id } });

      const stale = await sendHeartbeat(heartbeatBody(lease));
      expect(stale.statusCode).toBe(400);
      expect(JSON.parse(stale.body).code).toBe('LICENSE_LEASE_INVALID');

      expect((await sendHeartbeat(heartbeatBody(current))).statusCode).toBe(200);
    });
  });

  describe('input bounds on the public lease endpoints', () => {
    // Valid bodies for each endpoint; one field at a time is replaced
    const bodies = (lease: LeaseRef) => ({
      '/v1/leases/renewal-challenges': { installationId, leaseId: lease.leaseId },
      '/v1/leases/renew': {
        installationId,
        currentLeaseId: lease.leaseId,
        currentLeaseSequence: lease.sequence,
        challengeId: 'chl_some_challenge',
        signature: 'sig',
        clientVersion,
      },
      '/v1/heartbeats': heartbeatBody(lease),
    });

    const expectNothingWritten = async (lease: LeaseRef) => {
      expect(await prisma.licenseEvent.count()).toBe(0);
      expect((await installationRow()).lastSeenAt).toBeNull();
      expect((await prisma.licenseLease.findMany()).map((l) => [l.leaseId, l.sequence])).toEqual([[lease.leaseId, lease.sequence]]);
    };

    it.each([
      ['/v1/leases/renewal-challenges', 'installationId', 128],
      ['/v1/leases/renewal-challenges', 'leaseId', 128],
      ['/v1/leases/renew', 'installationId', 128],
      ['/v1/leases/renew', 'currentLeaseId', 128],
      ['/v1/leases/renew', 'challengeId', 256],
      ['/v1/leases/renew', 'signature', 1024],
      ['/v1/leases/renew', 'clientVersion', 64],
      ['/v1/heartbeats', 'installationId', 128],
      ['/v1/heartbeats', 'leaseId', 128],
      ['/v1/heartbeats', 'clientVersion', 64],
      ['/v1/heartbeats', 'signature', 1024],
    ] as const)('%s should answer 400 to a NUL, a lone surrogate in %s and to more than %i characters', async (url, field, max) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);

      for (const value of ['a\u0000b', '\u0000', '\ud800', 'a\udc00b', 'x'.repeat(max + 1)]) {
        const response = await app.inject({ method: 'POST', url, payload: { ...bodies(lease)[url], [field]: value } });
        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      }
      await expectNothingWritten(lease);
    });

    it.each([
      ['/v1/leases/renew', 'currentLeaseSequence'],
      ['/v1/heartbeats', 'leaseSequence'],
    ] as const)('%s should answer 400 to a %s or a usage count above INT4', async (url, field) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);

      for (const over of [{ [field]: 2_147_483_648 }, { usage: { users: 2_147_483_648 } }, { usage: { users: -1 } }]) {
        const response = await app.inject({ method: 'POST', url, payload: { ...bodies(lease)[url], ...over } });
        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      }
      await expectNothingWritten(lease);
    });

    // Signed fields are joined with '\n' into the signed payload, so they must be printable ASCII
    it.each([
      ['/v1/leases/renewal-challenges', 'installationId'],
      ['/v1/leases/renewal-challenges', 'leaseId'],
      ['/v1/leases/renew', 'installationId'],
      ['/v1/leases/renew', 'currentLeaseId'],
      ['/v1/leases/renew', 'challengeId'],
      ['/v1/leases/renew', 'clientVersion'],
      ['/v1/heartbeats', 'installationId'],
      ['/v1/heartbeats', 'leaseId'],
      ['/v1/heartbeats', 'clientVersion'],
    ] as const)('%s should answer 400 to a newline, control or non-ASCII character in %s', async (url, field) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);

      for (const value of ['a\nb', 'a\rb', 'a\tb', 'a\u007fb', 'café', '\u{1F600}']) {
        const response = await app.inject({ method: 'POST', url, payload: { ...bodies(lease)[url], [field]: value } });
        expect(response.statusCode).toBe(400);
        expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      }
      await expectNothingWritten(lease);
    });

    it('should refuse a correctly signed heartbeat with a non-ASCII (emoji) clientVersion', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);
      const timestamp = new Date().toISOString();
      const version = '1.0.0-\u{1F600}';

      const heartbeat = await sendHeartbeat({
        ...heartbeatBody(lease),
        clientVersion: version,
        timestamp,
        signature: sign(heartbeatPayload({ installationId, leaseId: lease.leaseId, leaseSequence: lease.sequence, clientVersion: version, timestamp })),
      });

      expect(heartbeat.statusCode).toBe(400);
      expect(JSON.parse(heartbeat.body).code).toBe('BAD_REQUEST');
      await expectNothingWritten(lease);
    });

    // UTC with a Z suffix only; each is signed correctly, so the format alone is refused
    it.each([
      ['a +00:00 offset', (iso: string) => iso.replace('Z', '+00:00')],
      ['no zone', (iso: string) => iso.replace('Z', '')],
      ['a date only', (iso: string) => iso.slice(0, 10)],
      ['an RFC 7231 date', (iso: string) => new Date(iso).toUTCString()],
      ['a non-ASCII character', (iso: string) => iso.replace('T', '\u00a0')],
    ])('/v1/heartbeats should answer 400 to a timestamp with %s', async (_label, format) => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);

      const response = await sendHeartbeat(heartbeatBody(lease, { timestamp: format(new Date().toISOString()) }));

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      await expectNothingWritten(lease);
    });

    // Usage is signed canonically over six known keys: an unknown key is refused, not dropped. Signed over the known
    // counts, so a lenient schema (dropping the unknown key) would let these through.
    it('/v1/heartbeats should answer 400 to an unknown usage key', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);

      const response = await sendHeartbeat({ ...heartbeatBody(lease, { usage: { users: 1 } }), usage: { users: 1, seats: 2 } });

      expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      await expectNothingWritten(lease);
      expect((await installationRow()).lastUsage).toBeNull();
    });

    it('/v1/leases/renew should answer 400 to an unknown usage key', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);
      const { challengeId, nonce } = JSON.parse((await app.inject({
        method: 'POST', url: '/v1/leases/renewal-challenges', payload: { installationId, leaseId: lease.leaseId },
      })).body);

      const response = await app.inject({
        method: 'POST',
        url: '/v1/leases/renew',
        payload: {
          installationId, currentLeaseId: lease.leaseId, currentLeaseSequence: lease.sequence, challengeId, clientVersion,
          usage: { users: 1, seats: 2 },
          signature: sign(renewalPayload({
            challengeId, nonce, installationId, currentLeaseId: lease.leaseId, currentLeaseSequence: lease.sequence, clientVersion,
            usage: { users: 1 },
          })),
        },
      });

      expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      await expectNothingWritten(lease);
    });

    it('/v1/heartbeats should answer 400 to a timestamp longer than 35 characters', async () => {
      const { license } = await createTestLicense('ACTIVE');
      const { lease } = await setupInstallationAndLease(license.id, 'ACTIVE', 3);
      const timestamp = `${new Date().toISOString().slice(0, 19)}.${'0'.repeat(20)}Z`; // valid ISO, 41 characters

      const response = await sendHeartbeat(heartbeatBody(lease, { timestamp }));

      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
      await expectNothingWritten(lease);
    });
  });
});
