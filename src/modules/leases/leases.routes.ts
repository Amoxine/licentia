import { FastifyInstance } from 'fastify';
import { CustomerStatus, EnforcementLevel, Installation, License, LicenseLease, Prisma } from '@prisma/client';
import { z } from 'zod';
import * as crypto from 'crypto';
import { env } from '../../config/env';
import { prisma } from '../../shared/infrastructure/database/prisma';
import { verifyInstallationSignature } from '../../shared/infrastructure/crypto/ed25519.service';
import { licenseUnusableReason } from '../licenses/license-guard';
import { currentLeaseOf, issueLease, leaseExpiry } from './lease-issuer';
import { recordSignal } from '../../shared/signals';
import { BACKSTOP_SIGNAL_TYPES, flagRepeatedSignals } from '../../shared/fraud-backstop';
import { recoveryAwareReply } from '../../shared/authority-state';
import { heartbeatPayload, renewalPayload } from '../../shared/signing-payloads';
import { asciiText, int, text } from '../../shared/validation';

const int4 = int(0, 2_147_483_647);

const renewalChallengeSchema = z.object({
  installationId: asciiText(128),
  leaseId: asciiText(128),
});

// Strict: usage is signed in its canonical form, which only has these keys; an unknown key is a client bug, not
// something to drop silently (the client signed it, the server would not).
const usageSchema = z.object({
  tenants: int4.optional(),
  users: int4.optional(),
  vehicles: int4.optional(),
  drivers: int4.optional(),
  students: int4.optional(),
  mobileDevices: int4.optional(),
}).strict().optional();

const renewSchema = z.object({
  installationId: asciiText(128),
  currentLeaseId: asciiText(128),
  currentLeaseSequence: int4,
  challengeId: asciiText(256),
  signature: text(1024),
  clientVersion: asciiText(64),
  usage: usageSchema,
});

const heartbeatSchema = z.object({
  installationId: asciiText(128),
  leaseId: asciiText(128),
  leaseSequence: int4,
  clientVersion: asciiText(64),
  usage: usageSchema,
  timestamp: z.string().max(35).datetime(),
  signature: text(1024),
});

// A refused renewal: the 400 body, and the signal (CRITICAL event + fraud counter) recorded for it, if any.
type Refusal = { body: { code: string; message: string }; signal?: { type: string; metadata: Prisma.InputJsonObject } };

// Thrown inside the renewal transaction to roll it back; answered after the rollback.
class Refused extends Error {
  constructor(readonly refusal: Refusal) {
    super(refusal.body.code);
  }
}

// What a renewal must pass on these rows; null when it may proceed. Checked on rows read before the license lock
// (fast fail), then again on rows re-read under it: a revoke, suspend, block or concurrent renewal can commit while
// the renewal waits for the lock, and the committed change wins, answered as if it had come first.
function renewalRefusal(
  request: { installationCode: string; currentLeaseId: string; currentLeaseSequence: number; now: Date },
  installation: Pick<Installation, 'status'>,
  license: Pick<License, 'status' | 'validFrom' | 'validUntil'>,
  customerStatus: CustomerStatus,
  currentLease: Pick<LicenseLease, 'leaseId' | 'sequence'> | null,
): Refusal | null {
  const { installationCode, currentLeaseId, currentLeaseSequence, now } = request;
  if (installation.status !== 'ACTIVE') {
    return {
      body: { code: 'DEACTIVATED_INSTALLATION_USAGE', message: `Installation is not active. Status: ${installation.status}` },
      signal: { type: 'DEACTIVATED_INSTALLATION_USAGE', metadata: { installationCode, status: installation.status } },
    };
  }

  const unusable = licenseUnusableReason(license, now, customerStatus);
  if (unusable) {
    return {
      body: unusable,
      signal: unusable.code === 'LICENSE_REVOKED' ? { type: 'REVOKED_LICENSE_USAGE', metadata: { installationCode } } : undefined,
    };
  }

  if (!currentLease) {
    return { body: { code: 'LICENSE_LEASE_INVALID', message: 'Current lease not found.' } };
  }

  // Only the current lease renews: a wrong sequence, or a lease another renewal replaced after this one's challenge
  // was issued, is a rollback. (The challenge already tied currentLeaseId to this installation.)
  if (currentLease.leaseId !== currentLeaseId || currentLease.sequence !== currentLeaseSequence) {
    return {
      body: { code: 'LEASE_SEQUENCE_ROLLBACK', message: 'Lease sequence mismatch or rollback detected.' },
      signal: { type: 'LEASE_SEQUENCE_ROLLBACK', metadata: { currentLeaseSequence, dbSequence: currentLease.sequence } },
    };
  }

  return null;
}

export async function leasesRoutes(fastify: FastifyInstance) {
  // POST /v1/leases/renewal-challenges
  fastify.post('/v1/leases/renewal-challenges', {
    config: {
      rateLimit: {
        max: 10,
        timeWindow: '1 minute'
      }
    }
  }, async (request, reply) => {
    const parseResult = renewalChallengeSchema.safeParse(request.body);
    if (!parseResult.success) {
      fastify.metrics.renewalFailure('BAD_REQUEST');
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Invalid request payload.',
        errors: parseResult.error.errors,
      });
    }

    const { installationId, leaseId } = parseResult.data;

    // Check if installation exists
    const installation = await prisma.installation.findUnique({
      where: { installationCode: installationId },
      include: {
        license: {
          include: {
            customer: true,
            product: true,
          }
        }
      }
    });

    if (!installation) {
      fastify.metrics.renewalFailure('UNKNOWN_INSTALLATION');
      const refusal = await recoveryAwareReply(prisma, { code: 'UNKNOWN_INSTALLATION', message: 'Installation not found.' });
      return reply.status(refusal.status).send(refusal.body);
    }

    // Check if lease exists
    const lease = await prisma.licenseLease.findUnique({
      where: { leaseId },
    });

    if (!lease) {
      fastify.metrics.renewalFailure('LICENSE_LEASE_INVALID');
      const refusal = await recoveryAwareReply(prisma, { code: 'LICENSE_LEASE_INVALID', message: 'Lease not found.' });
      return reply.status(refusal.status).send(refusal.body);
    }

    // This request carries no signature, so its refusals are only counted: an event here would let anyone who knows
    // an installationId flood CRITICAL events attributed to it (decision D16). /v1/leases/renew records them once the
    // installation's signature has verified.

    // Verify lease belongs to installation
    if (lease.installationId !== installation.id) {
      fastify.metrics.renewalFailure('LEASE_INSTALLATION_MISMATCH');
      fastify.metrics.recordFraud('LEASE_INSTALLATION_MISMATCH', 'CRITICAL');
      const refusal = await recoveryAwareReply(prisma, {
        code: 'LEASE_INSTALLATION_MISMATCH', message: 'Lease does not belong to the requested installation.',
      });
      return reply.status(refusal.status).send(refusal.body);
    }

    // Check if installation is active (without saying which status: the caller is not authenticated)
    if (installation.status !== 'ACTIVE') {
      fastify.metrics.renewalFailure('DEACTIVATED_INSTALLATION_USAGE');
      fastify.metrics.recordFraud('DEACTIVATED_INSTALLATION_USAGE', 'CRITICAL');
      return reply.status(400).send({
        code: 'DEACTIVATED_INSTALLATION_USAGE',
        message: 'Installation is not active.',
      });
    }

    // Check if license is active
    const license = installation.license;
    const now = new Date();
    const unusable = licenseUnusableReason(license, now, license.customer.status);
    if (unusable) {
      fastify.metrics.renewalFailure(unusable.code);
      if (unusable.code === 'LICENSE_REVOKED') fastify.metrics.recordFraud('REVOKED_LICENSE_USAGE', 'CRITICAL');
      return reply.status(400).send(unusable);
    }

    // Generate random 32-byte nonce (base64url)
    const nonce = crypto.randomBytes(32).toString('base64url');
    const challengeId = `chl_${crypto.randomBytes(16).toString('hex')}`;
    const expiresAt = new Date(Date.now() + env.LICENSE_CHALLENGE_TTL_SECONDS * 1000);

    // Store in Redis
    await fastify.redis.set(
      `challenge:${challengeId}`,
      JSON.stringify({
        purpose: 'renew',
        installationId,
        leaseId,
        nonce,
        productCode: license.product.code,
        expiresAtMs: expiresAt.getTime(),
      }),
      env.LICENSE_CHALLENGE_TTL_SECONDS
    );

    return {
      challengeId,
      nonce,
      expiresAt: expiresAt.toISOString(),
    };
  });

  // POST /v1/leases/renew
  fastify.post('/v1/leases/renew', {
    config: {
      rateLimit: {
        max: 5,
        timeWindow: '1 minute'
      }
    }
  }, async (request, reply) => {
    const parseResult = renewSchema.safeParse(request.body);
    if (!parseResult.success) {
      fastify.metrics.renewalFailure('BAD_REQUEST');
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Invalid request payload.',
        errors: parseResult.error.errors,
      });
    }

    const {
      installationId,
      currentLeaseId,
      currentLeaseSequence,
      challengeId,
      signature,
      clientVersion,
      usage,
    } = parseResult.data;

    // Retrieve and consume the challenge in one step: of concurrent requests carrying it, only one gets it
    const challengeDataStr = await fastify.redis.getdel(`challenge:${challengeId}`);
    if (!challengeDataStr) {
      fastify.metrics.renewalFailure('LICENSE_ACTIVATION_CHALLENGE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
        message: 'Renewal challenge is invalid or has expired.',
      });
    }

    const challenge = JSON.parse(challengeDataStr);

    // Verify challenge matches the requested parameters (an activation challenge is consumed but never renews)
    if (challenge.purpose !== 'renew' || challenge.installationId !== installationId || challenge.leaseId !== currentLeaseId) {
      fastify.metrics.renewalFailure('LICENSE_ACTIVATION_CHALLENGE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
        message: 'Renewal challenge mismatch.',
      });
    }

    // Lookup installation
    const installation = await prisma.installation.findUnique({
      where: { installationCode: installationId },
      include: {
        license: {
          include: {
            customer: true,
            product: true,
            entitlements: true,
            limits: true,
          }
        }
      }
    });

    if (!installation) {
      fastify.metrics.renewalFailure('UNKNOWN_INSTALLATION');
      const refusal = await recoveryAwareReply(prisma, { code: 'UNKNOWN_INSTALLATION', message: 'Installation not found.' });
      return reply.status(refusal.status).send(refusal.body);
    }

    // Verify signature. Anyone can obtain an unsigned challenge, so until the signature verifies the caller is anonymous:
    // a failure is counted, never recorded as an event (decision D19, as for heartbeats).
    const signedPayload = renewalPayload({
      challengeId,
      nonce: challenge.nonce,
      installationId,
      currentLeaseId,
      currentLeaseSequence,
      clientVersion,
      usage,
    });
    const isValidSignature = verifyInstallationSignature(signedPayload, signature, installation.publicKey);
    if (!isValidSignature) {
      fastify.metrics.renewalFailure('INVALID_INSTALLATION_SIGNATURE');
      fastify.metrics.recordFraud('INVALID_INSTALLATION_SIGNATURE', 'CRITICAL');
      return reply.status(400).send({
        code: 'INVALID_INSTALLATION_SIGNATURE',
        message: 'Challenge signature verification failed.',
      });
    }

    const license = installation.license;
    const now = new Date();
    const checked = { installationCode: installationId, currentLeaseId, currentLeaseSequence, now };

    const refuse = async ({ body, signal }: Refusal) => {
      if (signal) {
        await recordSignal(prisma, fastify.metrics, {
          licenseId: license.id,
          installationId: installation.id,
          type: signal.type,
          severity: 'CRITICAL',
          metadata: signal.metadata,
        }, { renewalFailure: body.code, fraud: signal.type });
        if ((BACKSTOP_SIGNAL_TYPES as readonly string[]).includes(signal.type)) {
          await flagRepeatedSignals(prisma, fastify.metrics, license.id, installation.id);
        }
      } else {
        fastify.metrics.renewalFailure(body.code);
      }
      const refusal = await recoveryAwareReply(prisma, body);
      return reply.status(refusal.status).send(refusal.body);
    };

    // Installation status, license status and validity, customer status, current lease and sequence
    const refusal = renewalRefusal(checked, installation, license, license.customer.status, await currentLeaseOf(prisma, installation.id));
    if (refusal) return refuse(refusal);

    // Check usage limits if usage is passed and we enforce limits
    if (usage) {
      for (const lim of license.limits) {
        let usageVal = 0;
        if (lim.name === 'max_tenants') usageVal = usage.tenants || 0;
        else if (lim.name === 'max_users') usageVal = usage.users || 0;
        else if (lim.name === 'max_vehicles') usageVal = usage.vehicles || 0;
        else if (lim.name === 'max_drivers') usageVal = usage.drivers || 0;
        else if (lim.name === 'max_students') usageVal = usage.students || 0;
        else if (lim.name === 'max_mobile_devices') usageVal = usage.mobileDevices || 0;

        if (usageVal > lim.value) {
          await recordSignal(prisma, fastify.metrics, {
            licenseId: license.id,
            installationId: installation.id,
            type: 'LICENSE_LIMIT_EXCEEDED',
            severity: 'WARNING',
            metadata: { limitName: lim.name, limitValue: lim.value, usageValue: usageVal },
          }, { renewalFailure: 'LICENSE_LIMIT_EXCEEDED' });
          return reply.status(400).send({
            code: 'LICENSE_LIMIT_EXCEEDED',
            message: `Resource limit exceeded: ${lim.name} has limit of ${lim.value} but usage is ${usageVal}.`,
          });
        }
      }
    }

    const nextSequence = currentLeaseSequence + 1;
    const newLeaseId = `les_${crypto.randomBytes(16).toString('hex')}`;

    // DB updates in transaction with row locking
    let lockedTerms: { validUntil: Date; offlineGraceHours: number; enforcementLevel: EnforcementLevel };
    try {
      lockedTerms = await prisma.$transaction(async (tx) => {
        await tx.$queryRawUnsafe(`SELECT id FROM "licenses" WHERE id = $1 FOR UPDATE`, license.id);
        // Then the customer row, as in activation (order: license → customer → installation)
        const [customer] = await tx.$queryRaw<{ status: CustomerStatus }[]>`
          SELECT status FROM "customers" WHERE id = ${license.customerId} FOR SHARE`;

        // What is checked here (license status and validity, installation status, lease rows) is written only under the
        // license lock, so it stays as read until commit. Heartbeats update the installation row without the lock, but
        // only its activity columns (lastSeenAt, lastIpHash, lastVersion, lastUsage), which nothing here reads.
        const lockedLicense = await tx.license.findUniqueOrThrow({
          where: { id: license.id },
          select: { status: true, validFrom: true, validUntil: true, offlineGraceHours: true, enforcementLevel: true },
        });
        const lockedInstallation = await tx.installation.findUniqueOrThrow({
          where: { id: installation.id },
          select: { status: true },
        });
        const refusalNow = renewalRefusal(
          checked, lockedInstallation, lockedLicense, customer.status, await currentLeaseOf(tx, installation.id));
        if (refusalNow) throw new Refused(refusalNow);

        const ipHash = crypto.createHash('sha256').update(request.ip || '127.0.0.1').digest('hex');
        await tx.installation.update({
          where: { id: installation.id },
          data: {
            lastSeenAt: now,
            lastIpHash: ipHash,
            lastVersion: clientVersion,
            lastLeaseSequence: nextSequence,
          },
        });

        // Delete old leases for this installation to prevent unique constraint conflicts
        await tx.licenseLease.deleteMany({
          where: { installationId: installation.id },
        });

        // Create next lease
        await tx.licenseLease.create({
          data: {
            leaseId: newLeaseId,
            licenseId: license.id,
            installationId: installation.id,
            sequence: nextSequence,
            issuedAt: now,
            expiresAt: leaseExpiry(now, lockedLicense.validUntil),
          },
        });

        // Log event
        await tx.licenseEvent.create({
          data: {
            licenseId: license.id,
            installationId: installation.id,
            type: 'LICENSE_RENEWED',
            severity: 'INFO',
            metadata: {
              clientVersion,
              oldLeaseId: currentLeaseId,
              newLeaseId,
              sequence: nextSequence,
              usage,
            },
          },
        });

        return lockedLicense;
      });
    } catch (err) {
      // Rolled back: the refusal's event is written outside the transaction
      if (err instanceof Refused) return refuse(err.refusal);
      throw err;
    }

    // The lease terms an admin can change (validUntil, offlineGraceHours) as read under the lock
    const issued = await issueLease({ ...license, ...lockedTerms }, {
      leaseId: newLeaseId,
      installationId,
      thumbprint: installation.publicKeyThumbprint,
      sequence: nextSequence,
      now,
    });

    fastify.metrics.renewalSuccess(license.product.code, license.edition);

    return { installationId, ...issued };
  });

  // POST /v1/heartbeats
  fastify.post('/v1/heartbeats', {
    config: {
      rateLimit: {
        max: 30,
        timeWindow: '1 minute'
      }
    }
  }, async (request, reply) => {
    const parseResult = heartbeatSchema.safeParse(request.body);
    if (!parseResult.success) {
      fastify.metrics.heartbeatFailure('BAD_REQUEST');
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Invalid request payload.',
        errors: parseResult.error.errors,
      });
    }

    const {
      installationId,
      leaseId,
      leaseSequence,
      clientVersion,
      usage,
      timestamp,
      signature,
    } = parseResult.data;

    // Lookup installation
    const installation = await prisma.installation.findUnique({
      where: { installationCode: installationId },
      include: { license: { include: { customer: true } } },
    });

    if (!installation) {
      fastify.metrics.heartbeatFailure('UNKNOWN_INSTALLATION');
      const refusal = await recoveryAwareReply(prisma, { code: 'UNKNOWN_INSTALLATION', message: 'Installation not found.' });
      return reply.status(refusal.status).send(refusal.body);
    }

    // Verify signature. Until it verifies the caller is anonymous, so a failure is counted, never recorded as an event.
    const signedPayload = heartbeatPayload({ installationId, leaseId, leaseSequence, clientVersion, timestamp, usage });
    const isValidSignature = verifyInstallationSignature(signedPayload, signature, installation.publicKey);
    if (!isValidSignature) {
      fastify.metrics.heartbeatFailure('INVALID_INSTALLATION_SIGNATURE');
      fastify.metrics.recordFraud('INVALID_HEARTBEAT_SIGNATURE', 'CRITICAL');
      return reply.status(400).send({
        code: 'INVALID_INSTALLATION_SIGNATURE',
        message: 'Heartbeat signature verification failed.',
      });
    }

    // Right after the signature, before any status check: a captured heartbeat replayed later is refused without an
    // event and without revealing the installation's or license's status.
    // ponytail: inside the window a replay is accepted. The signature covers usage, so a replay can only rewrite
    // lastUsage with the same values (and lastIpHash with the replayer's address). Add a SET NX dedupe on the signature
    // if replays inside the window matter.
    const now = new Date();
    if (Math.abs(now.getTime() - Date.parse(timestamp)) > env.HEARTBEAT_MAX_SKEW_SECONDS * 1000) {
      fastify.metrics.heartbeatFailure('HEARTBEAT_TIMESTAMP_INVALID');
      return reply.status(400).send({
        code: 'HEARTBEAT_TIMESTAMP_INVALID',
        message: 'Heartbeat timestamp is outside the allowed clock skew.',
      });
    }

    if (installation.status !== 'ACTIVE') {
      await recordSignal(prisma, fastify.metrics, {
        licenseId: installation.licenseId,
        installationId: installation.id,
        type: 'DEACTIVATED_INSTALLATION_USAGE',
        severity: 'CRITICAL',
        metadata: { installationCode: installationId, status: installation.status, via: 'heartbeat' },
      }, { heartbeatFailure: 'DEACTIVATED_INSTALLATION_USAGE', fraud: 'DEACTIVATED_INSTALLATION_USAGE' });
      return reply.status(400).send({
        code: 'DEACTIVATED_INSTALLATION_USAGE',
        message: `Installation is not active. Status: ${installation.status}`,
      });
    }

    const unusable = licenseUnusableReason(installation.license, now, installation.license.customer.status);
    if (unusable) {
      if (unusable.code === 'LICENSE_REVOKED') {
        await recordSignal(prisma, fastify.metrics, {
          licenseId: installation.licenseId,
          installationId: installation.id,
          type: 'REVOKED_LICENSE_USAGE',
          severity: 'CRITICAL',
          metadata: { installationCode: installationId, via: 'heartbeat' },
        }, { heartbeatFailure: unusable.code, fraud: 'REVOKED_LICENSE_USAGE' });
      } else {
        fastify.metrics.heartbeatFailure(unusable.code);
      }
      return reply.status(400).send(unusable);
    }

    // Only the installation's current lease may report
    const currentLease = await currentLeaseOf(prisma, installation.id);
    if (currentLease?.leaseId !== leaseId || currentLease.sequence !== leaseSequence) {
      fastify.metrics.heartbeatFailure('LICENSE_LEASE_INVALID');
      const refusal = await recoveryAwareReply(prisma, {
        code: 'LICENSE_LEASE_INVALID', message: 'Lease is not the current lease of this installation.',
      });
      return reply.status(refusal.status).send(refusal.body);
    }

    // Update installation activity details. Usage is kept on the row, not as one event per heartbeat (decision D3).
    const ipHash = crypto.createHash('sha256').update(request.ip || '127.0.0.1').digest('hex');
    await prisma.installation.update({
      where: { id: installation.id },
      data: {
        lastSeenAt: now,
        lastIpHash: ipHash,
        lastVersion: clientVersion,
        lastUsage: usage ?? Prisma.DbNull,
      },
    });

    return { status: 'ok' };
  });
}
