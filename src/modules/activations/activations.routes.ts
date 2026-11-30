import { FastifyInstance } from 'fastify';
import { CustomerStatus, EnforcementLevel, Installation } from '@prisma/client';
import { z } from 'zod';
import * as crypto from 'crypto';
import { env } from '../../config/env';
import { prisma } from '../../shared/infrastructure/database/prisma';
import { hashLicenseKey, isSmallOrderEd25519, verifyInstallationSignature } from '../../shared/infrastructure/crypto/ed25519.service';
import { licenseUnusableReason } from '../licenses/license-guard';
import { currentLeaseOf, issueLease, leaseExpiry } from '../leases/lease-issuer';
import { recordSignal } from '../../shared/signals';
import { flagRepeatedSignals } from '../../shared/fraud-backstop';
import { recoveryAwareReply } from '../../shared/authority-state';
import { activationPayload } from '../../shared/signing-payloads';
import { asciiText, text } from '../../shared/validation';

const challengeSchema = z.object({
  installationId: asciiText(128),
  productCode: asciiText(128),
});

const activateSchema = z.object({
  licenseKey: text(256),
  installationId: asciiText(128),
  publicKey: text(2048),
  publicKeyThumbprint: asciiText(128),
  challengeId: asciiText(256),
  signature: text(1024),
  clientVersion: asciiText(64),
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

    const challengePayload = { purpose: 'activate', installationId, productCode, nonce };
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

    // Retrieve and consume the challenge in one step: of concurrent requests carrying it, only one gets it, and it is
    // gone even if a later check fails (no retries against the same challenge).
    const challengeDataStr = await fastify.redis.getdel(`challenge:${challengeId}`);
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

    // A renewal challenge is consumed above but never activates
    if (challenge.purpose !== 'activate') {
      fastify.metrics.activationFailure('LICENSE_ACTIVATION_CHALLENGE_INVALID');
      return reply.status(400).send({
        code: 'LICENSE_ACTIVATION_CHALLENGE_INVALID',
        message: 'Challenge is invalid or already consumed.',
      });
    }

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
      if (
        !publicKey.trim().startsWith('-----BEGIN PUBLIC KEY-----') ||
        pubKeyObj.asymmetricKeyType !== 'ed25519' ||
        isSmallOrderEd25519(pubKeyObj)
      ) {
        throw new Error('Not a usable Ed25519 SPKI public key');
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
    const signedPayload = activationPayload({
      challengeId,
      nonce: challenge.nonce,
      installationId,
      productCode: challenge.productCode,
      publicKeyThumbprint,
      clientVersion,
    });
    const isValidSignature = verifyInstallationSignature(signedPayload, signature, canonicalPublicKey);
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
      const refusal = await recoveryAwareReply(prisma, { code: 'LICENSE_KEY_INVALID', message: 'License key not found.' });
      return reply.status(refusal.status).send(refusal.body);
    }

    // Verify that the product code matches
    if (license.product.code !== challenge.productCode) {
      fastify.metrics.activationFailure('LICENSE_KEY_INVALID');
      const refusal = await recoveryAwareReply(prisma, { code: 'LICENSE_KEY_INVALID', message: 'License product code mismatch.' });
      return reply.status(refusal.status).send(refusal.body);
    }

    // Verify status
    const now = new Date();
    const unusable = licenseUnusableReason(license, now, license.customer.status);
    if (unusable) {
      if (unusable.code === 'LICENSE_REVOKED') {
        await recordSignal(prisma, fastify.metrics, {
          licenseId: license.id,
          type: 'REVOKED_LICENSE_USAGE',
          severity: 'CRITICAL',
          metadata: { installationCode: installationId, via: 'activation' },
        }, { activationFailure: unusable.code, fraud: 'REVOKED_LICENSE_USAGE' });
      } else {
        fastify.metrics.activationFailure(unusable.code);
      }
      return reply.status(400).send(unusable);
    }

    // Setup signed lease metadata
    const leaseId = `les_${crypto.randomBytes(16).toString('hex')}`;
    let issuedUnderLock: {
      sequence: number;
      locked: { validUntil: Date; offlineGraceHours: number; enforcementLevel: EnforcementLevel };
    };

    try {
      issuedUnderLock = await prisma.$transaction(async (tx) => {
        // Lock the license row to prevent race conditions on parallel activations
        await tx.$queryRawUnsafe(`SELECT id FROM "licenses" WHERE id = $1 FOR UPDATE`, license.id);
        // Then the customer row (order: license → customer → installation). FOR SHARE: activations and renewals
        // of the customer's licenses do not block each other, only the admin customer update does.
        const [customer] = await tx.$queryRaw<{ status: CustomerStatus }[]>`
          SELECT status FROM "customers" WHERE id = ${license.customerId} FOR SHARE`;

        // The checks above read the license and customer before the locks: an admin suspend/revoke/limit change can
        // commit while this waits for them. Re-check on the locked rows so the committed change wins.
        const locked = await tx.license.findUniqueOrThrow({
          where: { id: license.id },
          select: {
            status: true, validFrom: true, validUntil: true, activationLimit: true, offlineGraceHours: true,
            enforcementLevel: true,
          },
        });
        const unusableNow = licenseUnusableReason(locked, now, customer.status);
        if (unusableNow) {
          throw Object.assign(new Error('LICENSE_UNUSABLE'), { unusable: unusableNow });
        }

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

          if (occupiedSlotsCount >= locked.activationLimit) {
            throw new Error('LICENSE_ACTIVATION_LIMIT_REACHED');
          }
        }

        // The lease a re-activation replaces (deleted below)
        const replaced = existingInstallation && await currentLeaseOf(tx, existingInstallation.id);

        // A re-activation continues the lease sequence (decision D17), so a client never sees it go backwards. It is
        // past both the row's and the lease's sequence, so a hand-edited row cannot make one repeat; the license lock
        // serialises every writer of either. A new installation starts at 0.
        const sequence = existingInstallation
          ? Math.max(existingInstallation.lastLeaseSequence, replaced?.sequence ?? -1) + 1
          : 0;

        const ipHash = crypto.createHash('sha256').update(request.ip || '127.0.0.1').digest('hex');
        const inst = await tx.installation.upsert({
          where: { installationCode: installationId },
          update: {
            lastSeenAt: now,
            lastIpHash: ipHash,
            lastVersion: clientVersion,
            lastLeaseSequence: sequence,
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
            lastLeaseSequence: sequence,
          },
        });

        assertSameActiveInstallation(inst);

        // Replacing a lease that has not expired yet: another machine may still be running with this installationId
        if (replaced && replaced.expiresAt > now) {
          const duplicateSignal = {
            licenseId: license.id,
            installationId: inst.id,
            type: 'DUPLICATE_CONCURRENT_INSTALLATION' as const,
            severity: 'WARNING' as const,
            metadata: {
              installationCode: installationId,
              previousSequence: replaced.sequence,
              replacedLeaseExpiresAt: replaced.expiresAt.toISOString(),
            },
          };
          await recordSignal(tx, fastify.metrics, duplicateSignal, {});
          const justFlagged = await flagRepeatedSignals(tx, fastify.metrics, license.id, inst.id);
          if (justFlagged) {
            // Abort before any lease is issued. This rolls back the signal/flag writes above along with
            // everything else in this transaction, so the catch block below redoes them for real, outside
            // it, once it has rolled back — the backstop's own writes must survive even though this
            // activation does not.
            throw Object.assign(new Error('INSTALLATION_FLAGGED_SUSPICIOUS'), { duplicateSignal });
          }
        }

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
            sequence,
            issuedAt: now,
            expiresAt: leaseExpiry(now, locked.validUntil),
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
              reactivation: existingInstallation !== null,
              previousSequence: replaced?.sequence ?? null,
            },
          },
        });

        return { sequence, locked };
      });
    } catch (err: any) {
      if (err.message === 'LICENSE_UNUSABLE') {
        if (err.unusable.code === 'LICENSE_REVOKED') {
          await recordSignal(prisma, fastify.metrics, {
            licenseId: license.id,
            type: 'REVOKED_LICENSE_USAGE',
            severity: 'CRITICAL',
            metadata: { installationCode: installationId, via: 'activation' },
          }, { activationFailure: err.unusable.code, fraud: 'REVOKED_LICENSE_USAGE' });
        } else {
          fastify.metrics.activationFailure(err.unusable.code);
        }
        return reply.status(400).send(err.unusable);
      }
      if (err.message === 'LICENSE_INSTALLATION_MISMATCH') {
        fastify.metrics.activationFailure('LICENSE_INSTALLATION_MISMATCH');
        return reply.status(400).send({
          code: 'LICENSE_INSTALLATION_MISMATCH',
          message: 'Installation is associated with a different license.',
        });
      }
      if (err.message === 'DEACTIVATED_INSTALLATION_USAGE') {
        await recordSignal(prisma, fastify.metrics, {
          licenseId: license.id,
          installationId: err.installation.id,
          type: 'DEACTIVATED_INSTALLATION_USAGE',
          severity: 'CRITICAL',
          metadata: { installationCode: installationId, status: err.installation.status, via: 'activation' },
        }, { activationFailure: 'DEACTIVATED_INSTALLATION_USAGE', fraud: 'DEACTIVATED_INSTALLATION_USAGE' });
        return reply.status(400).send({
          code: 'DEACTIVATED_INSTALLATION_USAGE',
          message: 'Installation is not active. Contact the vendor.',
        });
      }
      if (err.message === 'LICENSE_INSTALLATION_KEY_MISMATCH') {
        await recordSignal(prisma, fastify.metrics, {
          licenseId: license.id,
          installationId: err.installation.id,
          type: 'INSTALLATION_KEY_MISMATCH',
          severity: 'CRITICAL',
          metadata: { installationCode: installationId, presentedKeyThumbprint: publicKeyThumbprint, via: 'activation' },
        }, { activationFailure: 'LICENSE_INSTALLATION_KEY_MISMATCH', fraud: 'LICENSE_INSTALLATION_KEY_MISMATCH' });
        return reply.status(400).send({
          code: 'LICENSE_INSTALLATION_KEY_MISMATCH',
          message: 'Installation key does not match the registered key.',
        });
      }
      if (err.message === 'INSTALLATION_FLAGGED_SUSPICIOUS') {
        await recordSignal(prisma, fastify.metrics, err.duplicateSignal, {});
        await flagRepeatedSignals(prisma, fastify.metrics, license.id, err.duplicateSignal.installationId);
        await recordSignal(prisma, fastify.metrics, {
          licenseId: license.id,
          installationId: err.duplicateSignal.installationId,
          type: 'DEACTIVATED_INSTALLATION_USAGE',
          severity: 'CRITICAL',
          metadata: { installationCode: installationId, status: 'SUSPICIOUS', via: 'activation' },
        }, { activationFailure: 'DEACTIVATED_INSTALLATION_USAGE', fraud: 'DEACTIVATED_INSTALLATION_USAGE' });
        return reply.status(400).send({
          code: 'DEACTIVATED_INSTALLATION_USAGE',
          message: 'Installation is not active. Contact the vendor.',
        });
      }
      if (err.message === 'LICENSE_ACTIVATION_LIMIT_REACHED') {
        await recordSignal(prisma, fastify.metrics, {
          licenseId: license.id,
          type: 'LICENSE_ACTIVATION_LIMIT_REACHED',
          severity: 'CRITICAL',
          metadata: { installationCode: installationId, via: 'activation' },
        }, { activationFailure: 'LICENSE_ACTIVATION_LIMIT_REACHED', fraud: 'LICENSE_ACTIVATION_LIMIT_REACHED' });
        return reply.status(400).send({
          code: 'LICENSE_ACTIVATION_LIMIT_REACHED',
          message: 'License activation limit has been reached.',
        });
      }
      throw err;
    }

    // The lease terms an admin can change (validUntil, offlineGraceHours) as read under the lock
    const { sequence, locked } = issuedUnderLock;
    const issued = await issueLease({ ...license, ...locked }, { leaseId, installationId, thumbprint: publicKeyThumbprint, sequence, now });

    // Record activation success metric!
    fastify.metrics.activationSuccess(license.product.code, license.edition);

    return { installationId, ...issued };
  });
}
