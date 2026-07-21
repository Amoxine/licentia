import { FastifyInstance } from 'fastify';
import { z } from 'zod';
import * as crypto from 'crypto';
import { env } from '../../config/env';
import { prisma } from '../../shared/infrastructure/database/prisma';
import {
  verifyInstallationSignature,
  signLease
} from '../../shared/infrastructure/crypto/ed25519.service';

const renewalChallengeSchema = z.object({
  installationId: z.string().min(1),
  leaseId: z.string().min(1),
});

const usageSchema = z.object({
  tenants: z.number().int().nonnegative().optional(),
  users: z.number().int().nonnegative().optional(),
  vehicles: z.number().int().nonnegative().optional(),
  drivers: z.number().int().nonnegative().optional(),
  students: z.number().int().nonnegative().optional(),
  mobileDevices: z.number().int().nonnegative().optional(),
}).optional();

const renewSchema = z.object({
  installationId: z.string().min(1),
  currentLeaseId: z.string().min(1),
  currentLeaseSequence: z.number().int().nonnegative(),
  challengeId: z.string().min(1),
  signature: z.string().min(1),
  clientVersion: z.string().min(1),
  usage: usageSchema,
});

const heartbeatSchema = z.object({
  installationId: z.string().min(1),
  leaseId: z.string().min(1),
  leaseSequence: z.number().int().nonnegative(),
  clientVersion: z.string().min(1),
  usage: usageSchema,
  timestamp: z.string().datetime(),
  signature: z.string().min(1),
});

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
      return reply.status(400).send({
        code: 'UNKNOWN_INSTALLATION',
        message: 'Installation not found.',
      });
    }

    // Check if lease exists
    const lease = await prisma.licenseLease.findUnique({
      where: { leaseId },
    });

    if (!lease) {
      fastify.metrics.renewalFailure('LICENSE_LEASE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_LEASE_INVALID',
        message: 'Lease not found.',
      });
    }

    // Verify lease belongs to installation
    if (lease.installationId !== installation.id) {
      // Log event
      await prisma.licenseEvent.create({
        data: {
          licenseId: installation.licenseId,
          installationId: installation.id,
          type: 'LEASE_INSTALLATION_MISMATCH',
          severity: 'CRITICAL',
          metadata: {
            installationCode: installationId,
            requestLeaseId: leaseId,
          },
        },
      });

      fastify.metrics.renewalFailure('LEASE_INSTALLATION_MISMATCH');
      fastify.metrics.recordFraud('LEASE_INSTALLATION_MISMATCH', 'CRITICAL');

      return reply.status(400).send({
        code: 'LEASE_INSTALLATION_MISMATCH',
        message: 'Lease does not belong to the requested installation.',
      });
    }

    // Check if installation is active
    if (installation.status !== 'ACTIVE') {
      // Log event
      await prisma.licenseEvent.create({
        data: {
          licenseId: installation.licenseId,
          installationId: installation.id,
          type: 'DEACTIVATED_INSTALLATION_USAGE',
          severity: 'CRITICAL',
          metadata: {
            installationCode: installationId,
            status: installation.status,
          },
        },
      });

      fastify.metrics.renewalFailure('DEACTIVATED_INSTALLATION_USAGE');
      fastify.metrics.recordFraud('DEACTIVATED_INSTALLATION_USAGE', 'CRITICAL');

      return reply.status(400).send({
        code: 'DEACTIVATED_INSTALLATION_USAGE',
        message: `Installation is not active. Status: ${installation.status}`,
      });
    }

    // Check if license is active
    const license = installation.license;
    if (license.status === 'SUSPENDED') {
      fastify.metrics.renewalFailure('LICENSE_SUSPENDED');
      return reply.status(400).send({
        code: 'LICENSE_SUSPENDED',
        message: 'License has been suspended.',
      });
    }

    if (license.status === 'REVOKED') {
      // Log event
      await prisma.licenseEvent.create({
        data: {
          licenseId: license.id,
          installationId: installation.id,
          type: 'REVOKED_LICENSE_USAGE',
          severity: 'CRITICAL',
          metadata: {
            installationCode: installationId,
          },
        },
      });

      fastify.metrics.renewalFailure('LICENSE_REVOKED');
      fastify.metrics.recordFraud('REVOKED_LICENSE_USAGE', 'CRITICAL');

      return reply.status(400).send({
        code: 'LICENSE_REVOKED',
        message: 'License has been revoked.',
      });
    }

    const now = new Date();
    if (now < license.validFrom || now > license.validUntil || license.status === 'EXPIRED') {
      fastify.metrics.renewalFailure('LICENSE_EXPIRED');
      return reply.status(400).send({
        code: 'LICENSE_EXPIRED',
        message: 'License has expired or is not yet valid.',
      });
    }

    // Generate random 32-byte nonce (base64url)
    const nonce = crypto.randomBytes(32).toString('base64url');
    const challengeId = `chl_${crypto.randomBytes(16).toString('hex')}`;
    const expiresAt = new Date(Date.now() + env.LICENSE_CHALLENGE_TTL_SECONDS * 1000);

    // Store in Redis
    await fastify.redis.set(
      `challenge:${challengeId}`,
      JSON.stringify({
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

    // Retrieve challenge details
    const challengeDataStr = await fastify.redis.get(`challenge:${challengeId}`);
    if (!challengeDataStr) {
      fastify.metrics.renewalFailure('LICENSE_ACTIVATION_CHALLENGE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
        message: 'Renewal challenge is invalid or has expired.',
      });
    }

    const challenge = JSON.parse(challengeDataStr);

    // Consume challenge immediately to prevent replay attempts
    await fastify.redis.del(`challenge:${challengeId}`);

    // Verify challenge matches the requested parameters
    if (challenge.installationId !== installationId || challenge.leaseId !== currentLeaseId) {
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
      return reply.status(400).send({
        code: 'UNKNOWN_INSTALLATION',
        message: 'Installation not found.',
      });
    }

    // Verify signature
    const challengePayload = `${challengeId}.${challenge.nonce}.${installationId}.${currentLeaseId}.${currentLeaseSequence}.${clientVersion}`;
    const isValidSignature = verifyInstallationSignature(challengePayload, signature, installation.publicKey);
    if (!isValidSignature) {
      // Log event
      await prisma.licenseEvent.create({
        data: {
          licenseId: installation.licenseId,
          installationId: installation.id,
          type: 'INVALID_INSTALLATION_SIGNATURE',
          severity: 'CRITICAL',
          metadata: {
            installationCode: installationId,
            challengeId,
          },
        },
      });

      fastify.metrics.renewalFailure('INVALID_INSTALLATION_SIGNATURE');
      fastify.metrics.recordFraud('INVALID_INSTALLATION_SIGNATURE', 'CRITICAL');

      return reply.status(400).send({
        code: 'INVALID_INSTALLATION_SIGNATURE',
        message: 'Challenge signature verification failed.',
      });
    }

    // Verify installation status
    if (installation.status !== 'ACTIVE') {
      await prisma.licenseEvent.create({
        data: {
          licenseId: installation.licenseId,
          installationId: installation.id,
          type: 'DEACTIVATED_INSTALLATION_USAGE',
          severity: 'CRITICAL',
          metadata: {
            installationCode: installationId,
            status: installation.status,
          },
        },
      });

      fastify.metrics.renewalFailure('DEACTIVATED_INSTALLATION_USAGE');
      fastify.metrics.recordFraud('DEACTIVATED_INSTALLATION_USAGE', 'CRITICAL');

      return reply.status(400).send({
        code: 'DEACTIVATED_INSTALLATION_USAGE',
        message: `Installation is not active. Status: ${installation.status}`,
      });
    }

    const license = installation.license;

    // Verify license status
    if (license.status === 'SUSPENDED') {
      fastify.metrics.renewalFailure('LICENSE_SUSPENDED');
      return reply.status(400).send({
        code: 'LICENSE_SUSPENDED',
        message: 'License has been suspended.',
      });
    }

    if (license.status === 'REVOKED') {
      await prisma.licenseEvent.create({
        data: {
          licenseId: license.id,
          installationId: installation.id,
          type: 'REVOKED_LICENSE_USAGE',
          severity: 'CRITICAL',
          metadata: {
            installationCode: installationId,
          },
        },
      });

      fastify.metrics.renewalFailure('LICENSE_REVOKED');
      fastify.metrics.recordFraud('REVOKED_LICENSE_USAGE', 'CRITICAL');

      return reply.status(400).send({
        code: 'LICENSE_REVOKED',
        message: 'License has been revoked.',
      });
    }

    const now = new Date();
    if (now < license.validFrom || now > license.validUntil || license.status === 'EXPIRED') {
      fastify.metrics.renewalFailure('LICENSE_EXPIRED');
      return reply.status(400).send({
        code: 'LICENSE_EXPIRED',
        message: 'License has expired or is not yet valid.',
      });
    }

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
          // Log warning/event
          await prisma.licenseEvent.create({
            data: {
              licenseId: license.id,
              installationId: installation.id,
              type: 'LICENSE_LIMIT_EXCEEDED',
              severity: 'WARNING',
              metadata: {
                limitName: lim.name,
                limitValue: lim.value,
                usageValue: usageVal,
              },
            },
          });

          fastify.metrics.renewalFailure('LICENSE_LIMIT_EXCEEDED');

          return reply.status(400).send({
            code: 'LICENSE_LIMIT_EXCEEDED',
            message: `Resource limit exceeded: ${lim.name} has limit of ${lim.value} but usage is ${usageVal}.`,
          });
        }
      }
    }

    // Check current lease
    const dbLease = await prisma.licenseLease.findUnique({
      where: { leaseId: currentLeaseId },
    });

    if (!dbLease) {
      fastify.metrics.renewalFailure('LICENSE_LEASE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_LEASE_INVALID',
        message: 'Current lease not found.',
      });
    }

    if (dbLease.installationId !== installation.id) {
      await prisma.licenseEvent.create({
        data: {
          licenseId: license.id,
          installationId: installation.id,
          type: 'LEASE_INSTALLATION_MISMATCH',
          severity: 'CRITICAL',
          metadata: {
            currentLeaseId,
            installationCode: installationId,
          },
        },
      });

      fastify.metrics.renewalFailure('LEASE_INSTALLATION_MISMATCH');
      fastify.metrics.recordFraud('LEASE_INSTALLATION_MISMATCH', 'CRITICAL');

      return reply.status(400).send({
        code: 'LEASE_INSTALLATION_MISMATCH',
        message: 'Lease installation mismatch.',
      });
    }

    // Sequence checks: prevent rollbacks
    if (currentLeaseSequence < dbLease.sequence || currentLeaseSequence !== dbLease.sequence) {
      await prisma.licenseEvent.create({
        data: {
          licenseId: license.id,
          installationId: installation.id,
          type: 'LEASE_SEQUENCE_ROLLBACK',
          severity: 'CRITICAL',
          metadata: {
            currentLeaseSequence,
            dbSequence: dbLease.sequence,
          },
        },
      });

      fastify.metrics.renewalFailure('LEASE_SEQUENCE_ROLLBACK');
      fastify.metrics.recordFraud('LEASE_SEQUENCE_ROLLBACK', 'CRITICAL');

      return reply.status(400).send({
        code: 'LEASE_SEQUENCE_ROLLBACK',
        message: 'Lease sequence mismatch or rollback detected.',
      });
    }

    const nextSequence = currentLeaseSequence + 1;
    const newLeaseId = `les_${crypto.randomBytes(16).toString('hex')}`;
    const iat = Math.floor(now.getTime() / 1000);
    const exp = iat + 24 * 60 * 60; // 24 hours

    // DB updates in transaction with row locking
    await prisma.$transaction(async (tx) => {
      await tx.$queryRawUnsafe(`SELECT id FROM "licenses" WHERE id = $1 FOR UPDATE`, license.id);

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
          expiresAt: new Date(exp * 1000),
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
    });

    const entitlements: Record<string, boolean> = {};
    for (const ent of license.entitlements) {
      entitlements[ent.feature] = ent.enabled;
    }

    const limits: Record<string, number> = {};
    for (const lim of license.limits) {
      limits[lim.name] = lim.value;
    }

    const leasePayload = {
      iss: env.LICENSE_ISSUER,
      aud: env.LICENSE_AUDIENCE,
      sub: license.id,
      jti: newLeaseId,
      customerId: license.customer.code,
      productCode: license.product.code,
      edition: license.edition,
      installationId,
      installationKeyThumbprint: installation.publicKeyThumbprint,
      entitlements,
      limits,
      sequence: nextSequence,
      iat,
      exp,
    };

    const nextLeaseToken = await signLease(leasePayload);

    fastify.metrics.renewalSuccess(license.product.code, license.edition);

    return {
      installationId,
      lease: nextLeaseToken,
      leaseExpiresAt: new Date(exp * 1000).toISOString(),
      nextRefreshAt: new Date(now.getTime() + 30 * 60 * 1000).toISOString(),
    };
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
    });

    if (!installation) {
      return reply.status(400).send({
        code: 'UNKNOWN_INSTALLATION',
        message: 'Installation not found.',
      });
    }

    // Verify signature
    const heartbeatPayload = `${installationId}.${leaseId}.${leaseSequence}.${clientVersion}.${timestamp}`;
    const isValidSignature = verifyInstallationSignature(heartbeatPayload, signature, installation.publicKey);
    if (!isValidSignature) {
      fastify.metrics.recordFraud('INVALID_HEARTBEAT_SIGNATURE', 'CRITICAL');
      return reply.status(400).send({
        code: 'INVALID_INSTALLATION_SIGNATURE',
        message: 'Heartbeat signature verification failed.',
      });
    }

    // Update installation status/activity details
    const now = new Date();
    const ipHash = crypto.createHash('sha256').update(request.ip || '127.0.0.1').digest('hex');

    await prisma.installation.update({
      where: { id: installation.id },
      data: {
        lastSeenAt: now,
        lastIpHash: ipHash,
        lastVersion: clientVersion,
      },
    });

    // Log event
    await prisma.licenseEvent.create({
      data: {
        licenseId: installation.licenseId,
        installationId: installation.id,
        type: 'LICENSE_HEARTBEAT',
        severity: 'INFO',
        metadata: {
          leaseId,
          leaseSequence,
          clientVersion,
          usage,
        },
      },
    });

    return { status: 'ok' };
  });
}
