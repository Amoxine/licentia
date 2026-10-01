import { FastifyInstance } from 'fastify';
import { Installation } from '@prisma/client';
import { z } from 'zod';
import * as crypto from 'crypto';
import { env } from '../../config/env';
import { prisma } from '../../shared/infrastructure/database/prisma';
import {
  hashLicenseKey,
  verifyInstallationSignature,
  signLease
} from '../../shared/infrastructure/crypto/ed25519.service';

const challengeSchema = z.object({
  installationId: z.string().min(1).max(128),
  productCode: z.string().min(1).max(128),
});

const activateSchema = z.object({
  licenseKey: z.string().min(1).max(256),
  installationId: z.string().min(1).max(128),
  publicKey: z.string().min(1).max(2048),
  publicKeyThumbprint: z.string().min(1).max(128),
  challengeId: z.string().min(1).max(256),
  signature: z.string().min(1).max(1024),
  clientVersion: z.string().min(1).max(64),
});

export async function activationsRoutes(fastify: FastifyInstance) {
  // POST /v1/activations/challenges
  fastify.post('/v1/activations/challenges', {
    config: {
      rateLimit: {
        max: 10,
        timeWindow: '1 minute'
      }
    }
  }, async (request, reply) => {
    const parseResult = challengeSchema.safeParse(request.body);
    if (!parseResult.success) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Invalid request body.',
        errors: parseResult.error.format(),
      });
    }

    const { installationId, productCode } = parseResult.data;
    
    const expiresAtMs = Date.now() + env.LICENSE_CHALLENGE_TTL_SECONDS * 1000;
    const challengeId = `chl_${crypto.randomBytes(16).toString('hex')}_${expiresAtMs}`;
    const nonce = crypto.randomBytes(32).toString('base64url');

    const challengePayload = { installationId, productCode, nonce };
    await fastify.redis.set(
      `challenge:${challengeId}`,
      JSON.stringify(challengePayload),
      env.LICENSE_CHALLENGE_TTL_SECONDS
    );

    return {
      challengeId,
      nonce,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  });

  // POST /v1/activations
  fastify.post('/v1/activations', {
    config: {
      rateLimit: {
        max: 5,
        timeWindow: '1 minute'
      }
    }
  }, async (request, reply) => {
    const parseResult = activateSchema.safeParse(request.body);
    if (!parseResult.success) {
      fastify.metrics.activationFailure('BAD_REQUEST');
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Invalid request body.',
        errors: parseResult.error.format(),
      });
    }

    const {
      licenseKey,
      installationId,
      publicKey,
      publicKeyThumbprint,
      challengeId,
      signature,
      clientVersion,
    } = parseResult.data;

    // Parse challenge ID format and extract expiration
    if (!challengeId.startsWith('chl_')) {
      fastify.metrics.activationFailure('LICENSE_ACTIVATION_CHALLENGE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
        message: 'Challenge ID is invalid.',
      });
    }

    const parts = challengeId.split('_');
    const expiresAtMs = parts.length >= 3 ? parseInt(parts[2], 10) : NaN;

    // Retrieve challenge details
    const challengeDataStr = await fastify.redis.get(`challenge:${challengeId}`);
    if (!challengeDataStr) {
      const isTimestampValid = !isNaN(expiresAtMs) && expiresAtMs > 1e12;
      if (isTimestampValid && Date.now() > expiresAtMs) {
        fastify.metrics.activationFailure('LICENSE_ACTIVATION_CHALLENGE_EXPIRED');
        return reply.status(400).send({
          code: 'LICENSE_ACTIVATION_CHALLENGE_EXPIRED',
          message: 'Challenge has expired.',
        });
      } else {
        fastify.metrics.activationFailure('LICENSE_ACTIVATION_CHALLENGE_INVALID');
        return reply.status(400).send({
          code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
          message: 'Challenge is invalid or already consumed.',
        });
      }
    }

    const challenge = JSON.parse(challengeDataStr);

    // Consume challenge immediately to prevent replay attacks on subsequent validation failures
    await fastify.redis.del(`challenge:${challengeId}`);

    // Verify challenge matches the requested parameters
    if (challenge.installationId !== installationId) {
      fastify.metrics.activationFailure('LICENSE_ACTIVATION_CHALLENGE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
        message: 'Challenge installation ID mismatch.',
      });
    }

    // Only an Ed25519 SPKI public key is accepted (never a private key PEM); the canonical re-export is what gets stored
    let canonicalPublicKey: string;
    let calculatedThumbprint: string;
    try {
      const pubKeyObj = crypto.createPublicKey(publicKey);
      if (!publicKey.trim().startsWith('-----BEGIN PUBLIC KEY-----') || pubKeyObj.asymmetricKeyType !== 'ed25519') {
        throw new Error('Not an Ed25519 SPKI public key');
      }
      canonicalPublicKey = pubKeyObj.export({ type: 'spki', format: 'pem' }) as string;
      const pubKeyDer = pubKeyObj.export({ format: 'der', type: 'spki' });
      const hash = crypto.createHash('sha256').update(pubKeyDer).digest('hex');
      calculatedThumbprint = `sha256:${hash}`;
    } catch (err) {
      fastify.metrics.activationFailure('BAD_REQUEST');
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Invalid public key format.',
      });
    }

    if (publicKeyThumbprint !== calculatedThumbprint) {
      fastify.metrics.activationFailure('BAD_REQUEST');
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Public key thumbprint mismatch.',
      });
    }

    // Verify signature
    const challengePayload = `${challengeId}.${challenge.nonce}.${installationId}.${challenge.productCode}`;
    const isValidSignature = verifyInstallationSignature(challengePayload, signature, canonicalPublicKey);
    if (!isValidSignature) {
      fastify.metrics.activationFailure('LICENSE_ACTIVATION_SIGNATURE_INVALID');
      fastify.metrics.recordFraud('LICENSE_ACTIVATION_SIGNATURE_INVALID', 'CRITICAL');
      return reply.status(400).send({
        code: 'LICENSE_ACTIVATION_SIGNATURE_INVALID',
        message: 'Challenge signature verification failed.',
      });
    }

    // Look up License by hashed licenseKey
    const keyHash = hashLicenseKey(licenseKey);
    const license = await prisma.license.findUnique({
      where: { keyHash },
      include: {
        customer: true,
        product: true,
        entitlements: true,
        limits: true,
      },
    });

    if (!license) {
      fastify.metrics.activationFailure('LICENSE_KEY_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_KEY_INVALID',
        message: 'License key not found.',
      });
    }

    // Verify that the product code matches
    if (license.product.code !== challenge.productCode) {
      fastify.metrics.activationFailure('LICENSE_KEY_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_KEY_INVALID',
        message: 'License product code mismatch.',
      });
    }

    // Verify status
    if (license.status === 'SUSPENDED') {
      fastify.metrics.activationFailure('LICENSE_SUSPENDED');
      return reply.status(400).send({
        code: 'LICENSE_SUSPENDED',
        message: 'License has been suspended.',
      });
    }

    if (license.status === 'REVOKED') {
      fastify.metrics.activationFailure('LICENSE_REVOKED');
      return reply.status(400).send({
        code: 'LICENSE_REVOKED',
        message: 'License has been revoked.',
      });
    }

    const now = new Date();
    if (now < license.validFrom || now > license.validUntil || license.status === 'EXPIRED') {
      fastify.metrics.activationFailure('LICENSE_EXPIRED');
      return reply.status(400).send({
        code: 'LICENSE_EXPIRED',
        message: 'License has expired or is not yet valid.',
      });
    }

    // Setup signed lease metadata
    const leaseId = `les_${crypto.randomBytes(16).toString('hex')}`;
    const iat = Math.floor(now.getTime() / 1000);
    const exp = iat + 24 * 60 * 60; // 24 hours

    try {
      await prisma.$transaction(async (tx) => {
        // Lock the license row to prevent race conditions on parallel activations
        await tx.$queryRawUnsafe(`SELECT id FROM "licenses" WHERE id = $1 FOR UPDATE`, license.id);

        // Re-read/retrieve installation details inside transaction
        const existingInstallation = await tx.installation.findUnique({
          where: { installationCode: installationId },
        });

        // A block/deactivation must not be undoable by the customer, and a registered key is immutable. The key is
        // checked first so a caller without it cannot trigger "blocked installation in use" events. Runs on the row
        // read above and again on the row the upsert returns: an admin block or a concurrent first activation under
        // another license can land in between. The error carries the row so the event is written after the rollback.
        const assertSameActiveInstallation = (row: Installation) => {
          if (row.licenseId !== license.id) {
            throw new Error('LICENSE_INSTALLATION_MISMATCH');
          }
          if (row.publicKeyThumbprint !== publicKeyThumbprint) {
            throw Object.assign(new Error('LICENSE_INSTALLATION_KEY_MISMATCH'), { installation: row });
          }
          if (row.status !== 'ACTIVE') {
            throw Object.assign(new Error('DEACTIVATED_INSTALLATION_USAGE'), { installation: row });
          }
        };

        if (existingInstallation) {
          assertSameActiveInstallation(existingInstallation);
        } else {
          // Only DEACTIVATED frees a slot: blocking an installation must not let its machine re-activate under a new id
          const occupiedSlotsCount = await tx.installation.count({
            where: {
              licenseId: license.id,
              status: { not: 'DEACTIVATED' },
            },
          });

          if (occupiedSlotsCount >= license.activationLimit) {
            throw new Error('LICENSE_ACTIVATION_LIMIT_REACHED');
          }
        }

        const ipHash = crypto.createHash('sha256').update(request.ip || '127.0.0.1').digest('hex');
        const inst = await tx.installation.upsert({
          where: { installationCode: installationId },
          update: {
            lastSeenAt: now,
            lastIpHash: ipHash,
            lastVersion: clientVersion,
          },
          create: {
            installationCode: installationId,
            licenseId: license.id,
            publicKey: canonicalPublicKey,
            publicKeyThumbprint,
            status: 'ACTIVE',
            activatedAt: now,
            lastSeenAt: now,
            lastIpHash: ipHash,
            lastVersion: clientVersion,
          },
        });

        assertSameActiveInstallation(inst);

        // Clean up older leases for this installation to prevent unique constraint conflicts on reactivation
        await tx.licenseLease.deleteMany({
          where: { installationId: inst.id },
        });

        // Create lease record
        await tx.licenseLease.create({
          data: {
            leaseId,
            licenseId: license.id,
            installationId: inst.id,
            sequence: 0,
            issuedAt: now,
            expiresAt: new Date(exp * 1000),
          },
        });

        // Log license event
        await tx.licenseEvent.create({
          data: {
            licenseId: license.id,
            installationId: inst.id,
            type: 'LICENSE_ACTIVATED',
            severity: 'INFO',
            metadata: {
              installationCode: installationId,
              clientVersion,
              leaseId,
            },
          },
        });

        return inst;
      });
    } catch (err: any) {
      if (err.message === 'LICENSE_INSTALLATION_MISMATCH') {
        fastify.metrics.activationFailure('LICENSE_INSTALLATION_MISMATCH');
        return reply.status(400).send({
          code: 'LICENSE_INSTALLATION_MISMATCH',
          message: 'Installation is associated with a different license.',
        });
      }
      if (err.message === 'DEACTIVATED_INSTALLATION_USAGE') {
        await prisma.licenseEvent.create({
          data: {
            licenseId: license.id,
            installationId: err.installation.id,
            type: 'DEACTIVATED_INSTALLATION_USAGE',
            severity: 'CRITICAL',
            metadata: {
              installationCode: installationId,
              status: err.installation.status,
              via: 'activation',
            },
          },
        });
        fastify.metrics.activationFailure('DEACTIVATED_INSTALLATION_USAGE');
        fastify.metrics.recordFraud('DEACTIVATED_INSTALLATION_USAGE', 'CRITICAL');
        return reply.status(400).send({
          code: 'DEACTIVATED_INSTALLATION_USAGE',
          message: 'Installation is not active. Contact the vendor.',
        });
      }
      if (err.message === 'LICENSE_INSTALLATION_KEY_MISMATCH') {
        await prisma.licenseEvent.create({
          data: {
            licenseId: license.id,
            installationId: err.installation.id,
            type: 'INSTALLATION_KEY_MISMATCH',
            severity: 'CRITICAL',
            metadata: {
              installationCode: installationId,
              presentedKeyThumbprint: publicKeyThumbprint,
              via: 'activation',
            },
          },
        });
        fastify.metrics.activationFailure('LICENSE_INSTALLATION_KEY_MISMATCH');
        fastify.metrics.recordFraud('LICENSE_INSTALLATION_KEY_MISMATCH', 'CRITICAL');
        return reply.status(400).send({
          code: 'LICENSE_INSTALLATION_KEY_MISMATCH',
          message: 'Installation key does not match the registered key.',
        });
      }
      if (err.message === 'LICENSE_ACTIVATION_LIMIT_REACHED') {
        fastify.metrics.activationFailure('LICENSE_ACTIVATION_LIMIT_REACHED');
        return reply.status(400).send({
          code: 'LICENSE_ACTIVATION_LIMIT_REACHED',
          message: 'License activation limit has been reached.',
        });
      }
      throw err;
    }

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
      jti: leaseId,
      customerId: license.customer.code,
      productCode: license.product.code,
      edition: license.edition,
      installationId,
      installationKeyThumbprint: publicKeyThumbprint,
      entitlements,
      limits,
      sequence: 0,
      iat,
      exp,
    };

    const lease = await signLease(leasePayload);

    const leaseExpiresAt = new Date(exp * 1000).toISOString();
    const nextRefreshAt = new Date(now.getTime() + 30 * 60 * 1000).toISOString(); // 30 minutes

    // Record activation success metric!
    fastify.metrics.activationSuccess(license.product.code, license.edition);

    return {
      installationId,
      lease,
      leaseExpiresAt,
      nextRefreshAt,
    };
  });
}
