import { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { EventSeverity, InstallationStatus, LicenseStatus, Prisma } from '@prisma/client';
import { z } from 'zod';
import { prisma } from '../../shared/infrastructure/database/prisma';
import { env } from '../../config/env';
import { recordSignal } from '../../shared/signals';
import { asciiText, int, text } from '../../shared/validation';
import { Permission, permissionsFor } from './permissions';
import {
  generateLicenseKey,
  hashLicenseKey,
  extractKeyPrefix
} from '../../shared/infrastructure/crypto/ed25519.service';

// Admin authentication and authorization. Runs onRequest, so a rejected caller's body is never parsed.
async function authenticateAdmin(request: FastifyRequest, reply: FastifyReply) {
  // Fail closed: without an identity provider no token is ever accepted.
  if (!env.HYDRA_ADMIN_URL) {
    return reply.status(503).send({
      code: 'ADMIN_AUTH_NOT_CONFIGURED',
      message: 'Admin authentication is not configured.',
    });
  }

  const authHeader = request.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return reply.status(401).send({
      code: 'UNAUTHORIZED',
      message: 'Authorization header is missing or invalid.',
    });
  }

  const token = authHeader.substring(7);

  try {
    // HYDRA_ADMIN_URL is the admin API root. Hydra 2.x serves introspection under /admin and answers the legacy
    // /oauth2/introspect with a 307, which `redirect: 'error'` below would turn into a failure.
    const response = await fetch(`${env.HYDRA_ADMIN_URL}/admin/oauth2/introspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ token }),
      signal: AbortSignal.timeout(3000),
      // Never re-POST the bearer token to a redirect target.
      redirect: 'error',
    });

    if (!response.ok) {
      throw new Error('Hydra introspection request failed.');
    }

    const raw: unknown = await response.json();
    // A null or non-object body has no `active: true`, so it ends up as an inactive token below.
    const body = (typeof raw === 'object' && raw !== null ? raw : {}) as {
      active?: unknown; token_use?: unknown; scope?: unknown; aud?: unknown;
      sub?: unknown; client_id?: unknown; ext?: { role?: unknown } | null;
    };
    // Hydra also introspects refresh tokens as active:true, so token_use must be checked.
    if (body.active !== true || body.token_use !== 'access_token') {
      return reply.status(401).send({
        code: 'UNAUTHORIZED',
        message: 'Token is inactive, expired or not an access token.',
      });
    }

    if (env.HYDRA_AUDIENCE && !([] as unknown[]).concat(body.aud ?? []).includes(env.HYDRA_AUDIENCE)) {
      return reply.status(401).send({
        code: 'UNAUTHORIZED',
        message: 'Token audience mismatch.',
      });
    }

    // ext.role (set by the login/consent app) is the role source whenever it is present, even if empty.
    // Without it, scopes count only on client_credentials tokens, where Hydra sets sub = client_id: such a
    // client can only be granted the scopes it is registered for, so whoever registers clients decides who
    // holds which LICENSE_* role. A user token's scopes are what its client asked for and the user consented
    // to; they say nothing about the user's role, so they grant nothing.
    const clientId = typeof body.client_id === 'string' && body.client_id !== '' ? body.client_id : undefined;
    const role = body.ext?.role;
    const roles = role !== undefined && role !== null ? [role]
      : clientId !== undefined && body.sub === clientId && typeof body.scope === 'string' ? body.scope.split(' ') : [];
    const permissions = permissionsFor(roles);

    // Every admin mutation is audited with this actor, so a token without an identity cannot act.
    const actor = typeof body.sub === 'string' && body.sub !== '' ? body.sub : clientId;

    const required = request.routeOptions.config.permission;
    if (!required || !permissions.has(required)) {
      const denied = forbidden(request, required, actor);
      return reply.status(denied.status).send(denied.body);
    }

    if (!actor) {
      return reply.status(403).send({
        code: 'FORBIDDEN',
        message: 'Token has no subject.',
      });
    }

    request.admin = { actor, clientId, permissions };
  } catch (err) {
    // Never log the error itself: its message can echo HYDRA_ADMIN_URL, including embedded credentials.
    const cause = err instanceof Error ? (err.cause as { code?: unknown } | undefined) : undefined;
    request.log.warn(
      { errName: err instanceof Error ? err.name : typeof err, errCode: cause?.code },
      'Hydra introspection failed',
    );
    return reply.status(500).send({
      code: 'INTERNAL_SERVER_ERROR',
      message: 'Failed to introspect token against identity provider.',
    });
  }
}

// Thrown by a handler to answer with this status and body; inside a transaction it also rolls it back.
class Reject extends Error {
  constructor(readonly status: number, readonly body: { code: string; message?: string; errors?: unknown }) {
    super(body.code);
  }
}

// 403 for a caller lacking `permission`. Logged with the route pattern, never the token or the raw URL.
function forbidden(request: FastifyRequest, permission: Permission | undefined, actor = request.admin?.actor) {
  request.log.warn(
    { actor, permission, method: request.method, route: request.routeOptions.url },
    'admin permission denied',
  );
  return new Reject(403, { code: 'FORBIDDEN', message: 'Insufficient permissions.' });
}

const badRequest = (message: string) => new Reject(400, { code: 'BAD_REQUEST', message });
const notFound = (what: string) => new Reject(404, { code: 'NOT_FOUND', message: `${what} not found.` });

function parse<S extends z.ZodTypeAny>(schema: S, value: unknown): z.infer<S> {
  const result = schema.safeParse(value);
  if (!result.success) throw new Reject(400, { code: 'BAD_REQUEST', errors: result.error.errors });
  return result.data;
}

// A bounded ISO-8601 UTC timestamp, normalised (e.g. extra fractional digits dropped) so events store exactly what is used.
const isoDateTime = z.string().max(35).datetime().transform((s) => new Date(s).toISOString());

const idParam = z.object({ id: text(64) });

const pageQuery = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(100),
  cursor: text(64).optional(),
});

// D9: bodies stay arrays, newest first (id breaks createdAt ties). One extra row tells whether another page
// exists; if it does, the last returned id goes out as X-Next-Cursor.
// The cursor must be a row of this same list: Prisma pages from the cursor's position and `skip: 1` drops the first
// row on the assumption that it is the cursor, so a cursor the filter excludes would silently drop a valid row.
async function paginate<W extends object, T extends { id: string }>(
  reply: FastifyReply,
  { limit, cursor }: z.infer<typeof pageQuery>,
  where: W,
  find: (args: {
    where: W & { id?: string };
    take: number;
    skip?: number;
    cursor?: { id: string };
    orderBy: ({ createdAt: 'desc' } | { id: 'desc' })[];
  }) => Promise<T[]>,
): Promise<T[]> {
  const orderBy: ({ createdAt: 'desc' } | { id: 'desc' })[] = [{ createdAt: 'desc' }, { id: 'desc' }];
  if (cursor && (await find({ where: { ...where, id: cursor }, take: 1, orderBy })).length === 0) {
    throw badRequest('Invalid cursor.');
  }
  const rows = await find({
    where,
    take: limit + 1,
    skip: cursor ? 1 : 0,
    cursor: cursor ? { id: cursor } : undefined,
    orderBy,
  });
  if (rows.length > limit) {
    rows.length = limit;
    reply.header('X-Next-Cursor', rows[limit - 1].id);
  }
  return rows;
}

// Locks the license row until the transaction ends, then reads it. Every admin change to a license or one of its
// installations, every activation and every lease renewal takes this lock first, so for one license they run one at a
// time. What each reads AFTER taking the lock (this row, slot counts) reflects all earlier ones; reads made before
// taking it (e.g. activation's pre-lock license lookup) can be stale and must be repeated under the lock.
async function lockLicense(tx: Prisma.TransactionClient, id: string) {
  await tx.$queryRaw`SELECT id FROM "licenses" WHERE id = ${id} FOR UPDATE`;
  const license = await tx.license.findUnique({ where: { id } });
  if (!license) throw notFound('License');
  return license;
}

// Only DEACTIVATED frees a slot (same rule as activations).
const occupiedSlots = (tx: Prisma.TransactionClient, licenseId: string) =>
  tx.installation.count({ where: { licenseId, status: { not: 'DEACTIVATED' } } });

const invalidTransition = (what: string, status: string, from: string[]) =>
  new Reject(409, {
    code: 'INVALID_STATE_TRANSITION',
    message: `${what} is ${status}; this action requires ${from.join(' or ')}.`,
  });

type AdminEvent = {
  type: string;
  severity: EventSeverity;
  licenseId?: string;
  installationId?: string;
  metadata?: Prisma.InputJsonObject;
};

const activationLimit = int(1, 100_000);
const offlineGraceHours = int(0, 720); // 30 days

const createCustomerSchema = z.object({
  code: text(64),
  name: text(200),
});

const updateCustomerSchema = z.object({
  name: text(200).optional(),
  status: z.enum(['ACTIVE', 'SUSPENDED']).optional(),
});

const createProductSchema = z.object({
  code: asciiText(64), // signed by installations as productCode, so printable ASCII like on the activation API
  name: text(200),
});

const createLicenseSchema = z.object({
  customerId: text(64),
  productId: text(64),
  validFrom: isoDateTime.optional(),
  validUntil: isoDateTime,
  edition: z.enum(['STARTER', 'PROFESSIONAL', 'ENTERPRISE']),
  activationLimit,
  offlineGraceHours: offlineGraceHours.default(env.LICENSE_DEFAULT_GRACE_HOURS),
  // Duplicates would otherwise hit the @@unique([licenseId, feature|name]) constraints.
  entitlements: z.array(z.object({
    feature: text(128),
    enabled: z.boolean(),
  })).max(200).refine((es) => new Set(es.map((e) => e.feature)).size === es.length, 'Duplicate feature.').optional(),
  limits: z.array(z.object({
    name: text(128),
    value: int(0, 2_147_483_647), // INT4
  })).max(50).refine((ls) => new Set(ls.map((l) => l.name)).size === ls.length, 'Duplicate limit name.').optional(),
});

const updateLicenseSchema = z.object({
  validFrom: isoDateTime.optional(),
  validUntil: isoDateTime.optional(),
  activationLimit: activationLimit.optional(),
  offlineGraceHours: offlineGraceHours.optional(),
});

const extendLicenseSchema = z.object({
  validUntil: isoDateTime,
});

const revokeLicenseSchema = z.object({
  reason: text(500, 0).optional(),
});

const enforcementLevelSchema = z.object({
  enforcementLevel: z.enum(['report', 'readonly', 'full']),
});

const eventsQuery = pageQuery.extend({
  licenseId: text(64).optional(),
  installationId: text(64).optional(),
  severity: z.enum(['INFO', 'WARNING', 'CRITICAL']).optional(),
  type: text(128).optional(),
});

export async function adminRoutes(fastify: FastifyInstance) {
  fastify.decorateRequest('admin', undefined);
  fastify.addHook('onRequest', authenticateAdmin);
  fastify.setErrorHandler((err, request, reply) => {
    if (err instanceof Reject) return reply.status(err.status).send(err.body);
    // A unique-key race (two creates with the same code) is a conflict, not a crash.
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') {
      request.log.info({ prismaCode: err.code }, 'admin unique-key conflict answered 409');
      return reply.status(409).send({ code: 'CONFLICT', message: 'Resource already exists.' });
    }
    // Fastify's own client errors (malformed JSON, unsupported content type, ...) keep its default 4xx reply.
    if (err instanceof Error && 'statusCode' in err && typeof err.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 500) {
      throw err;
    }
    // Never echo the message: Prisma errors carry query details and source paths.
    request.log.error({ err }, 'admin request failed');
    return reply.status(500).send({ code: 'INTERNAL_SERVER_ERROR', message: 'Internal server error.' });
  });

  // The audit event joins the mutation's transaction: if it cannot be written, the mutation rolls back.
  // Attributed to the token's actor, plus its client_id when it has one.
  const audit = (tx: Prisma.TransactionClient, request: FastifyRequest, { metadata, ...event }: AdminEvent) => {
    if (!request.admin) throw new Error('Admin mutation without an authenticated admin.');
    const { actor, clientId } = request.admin;
    return recordSignal(tx, fastify.metrics, { ...event, actor, metadata: { ...metadata, ...(clientId ? { clientId } : {}) } });
  };

  // A license status change: under the row lock, require one of `from`, write `data`, audit it.
  const transitionLicense = (request: FastifyRequest, from: LicenseStatus[], data: Prisma.LicenseUpdateInput, event: AdminEvent) => {
    const { id } = parse(idParam, request.params);
    return prisma.$transaction(async (tx) => {
      const license = await lockLicense(tx, id);
      if (!from.includes(license.status)) throw invalidTransition('License', license.status, from);
      const updated = await tx.license.update({ where: { id }, data });
      await audit(tx, request, { licenseId: id, ...event, metadata: { previousStatus: license.status, ...event.metadata } });
      return updated;
    });
  };

  // Same for an installation, under its license's lock. Leaving DEACTIVATED takes a slot back, so it must fit.
  // Leaving a status listed in `unblock` also needs license.installation.unblock (decision D13).
  const transitionInstallation = (
    request: FastifyRequest,
    { from, unblock = [] }: { from: InstallationStatus[]; unblock?: InstallationStatus[] },
    data: Prisma.InstallationUpdateInput,
    event: AdminEvent,
  ) => {
    const { id } = parse(idParam, request.params);
    return prisma.$transaction(async (tx) => {
      const found = await tx.installation.findUnique({ where: { id }, select: { licenseId: true } });
      if (!found) throw notFound('Installation');
      const license = await lockLicense(tx, found.licenseId);
      const installation = await tx.installation.findUniqueOrThrow({ where: { id } });
      if (!from.includes(installation.status)) throw invalidTransition('Installation', installation.status, from);
      if (unblock.includes(installation.status) && !request.admin?.permissions.has('license.installation.unblock')) {
        throw forbidden(request, 'license.installation.unblock');
      }
      if (installation.status === 'DEACTIVATED' && await occupiedSlots(tx, license.id) >= license.activationLimit) {
        throw new Reject(409, { code: 'LICENSE_ACTIVATION_LIMIT_REACHED', message: 'License activation limit has been reached.' });
      }
      const updated = await tx.installation.update({ where: { id }, data });
      await audit(tx, request, {
        licenseId: license.id,
        installationId: id,
        ...event,
        metadata: { previousStatus: installation.status, ...event.metadata },
      });
      return updated;
    });
  };

  fastify.post('/v1/admin/customers', { config: { permission: 'license.customer.manage' } }, async (request) => {
    const { code, name } = parse(createCustomerSchema, request.body);

    const existing = await prisma.customer.findUnique({ where: { code } });
    if (existing) {
      throw new Reject(409, { code: 'CONFLICT', message: 'Customer code already exists.' });
    }

    return prisma.$transaction(async (tx) => {
      const customer = await tx.customer.create({ data: { code, name } });
      await audit(tx, request, { type: 'CUSTOMER_CREATED', severity: 'INFO', metadata: { customerId: customer.id, code, name } });
      return customer;
    });
  });

  fastify.get('/v1/admin/customers', { config: { permission: 'license.customer.read' } }, async (request, reply) => {
    return paginate(reply, parse(pageQuery, request.query), {}, (args) => prisma.customer.findMany(args));
  });

  fastify.get('/v1/admin/customers/:id', { config: { permission: 'license.customer.read' } }, async (request) => {
    const { id } = parse(idParam, request.params);
    const customer = await prisma.customer.findUnique({
      where: { id },
      include: { licenses: true }
    });
    if (!customer) throw notFound('Customer');
    return customer;
  });

  fastify.patch('/v1/admin/customers/:id', { config: { permission: 'license.customer.manage' } }, async (request) => {
    const { id } = parse(idParam, request.params);
    const updates = parse(updateCustomerSchema, request.body);

    return prisma.$transaction(async (tx) => {
      // Activations and renewals hold this row FOR SHARE while they check the status, so a suspension waits for
      // them and they see it once it commits. Only this lock is taken here (order elsewhere: license → customer).
      await tx.$queryRaw`SELECT id FROM "customers" WHERE id = ${id} FOR UPDATE`;
      const customer = await tx.customer.findUnique({ where: { id } });
      if (!customer) throw notFound('Customer');
      const updated = await tx.customer.update({ where: { id }, data: updates });
      await audit(tx, request, {
        type: 'CUSTOMER_UPDATED',
        severity: 'INFO',
        metadata: { customerId: id, updates, previous: { name: customer.name, status: customer.status } },
      });
      return updated;
    });
  });

  fastify.post('/v1/admin/products', { config: { permission: 'license.product.manage' } }, async (request) => {
    const { code, name } = parse(createProductSchema, request.body);

    const existing = await prisma.product.findUnique({ where: { code } });
    if (existing) {
      throw new Reject(409, { code: 'CONFLICT', message: 'Product code already exists.' });
    }

    return prisma.$transaction(async (tx) => {
      const product = await tx.product.create({ data: { code, name } });
      await audit(tx, request, { type: 'PRODUCT_CREATED', severity: 'INFO', metadata: { productId: product.id, code, name } });
      return product;
    });
  });

  fastify.get('/v1/admin/products', { config: { permission: 'license.product.read' } }, async (request, reply) => {
    return paginate(reply, parse(pageQuery, request.query), {}, (args) => prisma.product.findMany(args));
  });

  fastify.post('/v1/admin/licenses', { config: { permission: 'license.license.create' } }, async (request) => {
    const {
      customerId,
      productId,
      validFrom: validFromIso,
      validUntil: validUntilIso,
      edition,
      activationLimit,
      offlineGraceHours,
      entitlements,
      limits,
    } = parse(createLicenseSchema, request.body);

    const now = new Date();
    const validFrom = validFromIso ? new Date(validFromIso) : now;
    const validUntil = new Date(validUntilIso);
    if (validUntil <= now) throw badRequest('validUntil must be in the future.');
    if (validUntil <= validFrom) throw badRequest('validUntil must be after validFrom.');

    const customer = await prisma.customer.findUnique({ where: { id: customerId } });
    if (!customer) throw badRequest('Customer not found.');

    const product = await prisma.product.findUnique({ where: { id: productId } });
    if (!product) throw badRequest('Product not found.');

    const licenseKey = generateLicenseKey();
    const keyHash = hashLicenseKey(licenseKey);
    const keyPrefix = extractKeyPrefix(licenseKey);

    const license = await prisma.$transaction(async (tx) => {
      const created = await tx.license.create({
        data: {
          customerId,
          productId,
          keyPrefix,
          keyHash,
          edition,
          validFrom,
          validUntil,
          activationLimit,
          offlineGraceHours,
          status: 'ACTIVE',
          entitlements: entitlements ? {
            create: entitlements.map(e => ({
              feature: e.feature,
              enabled: e.enabled,
            }))
          } : undefined,
          limits: limits ? {
            create: limits.map(l => ({
              name: l.name,
              value: l.value,
            }))
          } : undefined,
        },
        include: {
          entitlements: true,
          limits: true,
        }
      });
      await audit(tx, request, {
        licenseId: created.id,
        type: 'LICENSE_CREATED',
        severity: 'INFO',
        // The full commercial terms, so the event alone records what was sold
        metadata: {
          licenseId: created.id,
          customerId,
          productId,
          keyPrefix,
          edition,
          validFrom: validFrom.toISOString(),
          validUntil: validUntil.toISOString(),
          activationLimit,
          offlineGraceHours,
          entitlements: entitlements ?? [],
          limits: limits ?? [],
        },
      });
      return created;
    });

    // The clear-text licenseKey is returned here only
    return {
      ...license,
      licenseKey,
    };
  });

  fastify.get('/v1/admin/licenses', { config: { permission: 'license.license.read' } }, async (request, reply) => {
    return paginate(reply, parse(pageQuery, request.query), {}, (args) =>
      prisma.license.findMany({ ...args, include: { customer: true, product: true } }));
  });

  fastify.get('/v1/admin/licenses/:id', { config: { permission: 'license.license.read' } }, async (request) => {
    const { id } = parse(idParam, request.params);
    const license = await prisma.license.findUnique({
      where: { id },
      include: {
        customer: true,
        product: true,
        entitlements: true,
        limits: true,
        installations: true,
      }
    });
    if (!license) throw notFound('License');
    return license;
  });

  fastify.patch('/v1/admin/licenses/:id', { config: { permission: 'license.license.update' } }, async (request) => {
    const { id } = parse(idParam, request.params);
    const updates = parse(updateLicenseSchema, request.body);

    return prisma.$transaction(async (tx) => {
      const license = await lockLicense(tx, id);
      if (license.status === 'REVOKED') {
        throw invalidTransition('License', license.status, ['ACTIVE', 'SUSPENDED', 'EXPIRED']);
      }

      // Checked on the merged row, so patching one bound cannot cross the stored other one.
      const validFrom = updates.validFrom ? new Date(updates.validFrom) : license.validFrom;
      const validUntil = updates.validUntil ? new Date(updates.validUntil) : license.validUntil;
      if (validUntil <= validFrom) throw badRequest('validUntil must be after validFrom.');

      if (updates.activationLimit !== undefined) {
        const occupied = await occupiedSlots(tx, id);
        if (updates.activationLimit < occupied) {
          throw new Reject(409, {
            code: 'ACTIVATION_LIMIT_BELOW_ACTIVE',
            message: `activationLimit cannot be lower than the ${occupied} installations holding a slot.`,
          });
        }
      }

      const updated = await tx.license.update({
        where: { id },
        data: {
          validFrom,
          validUntil,
          activationLimit: updates.activationLimit,
          offlineGraceHours: updates.offlineGraceHours,
        },
      });
      await audit(tx, request, {
        licenseId: id,
        type: 'LICENSE_UPDATED',
        severity: 'INFO',
        metadata: {
          updates,
          previous: {
            validFrom: license.validFrom.toISOString(),
            validUntil: license.validUntil.toISOString(),
            activationLimit: license.activationLimit,
            offlineGraceHours: license.offlineGraceHours,
          },
        },
      });
      return updated;
    });
  });

  fastify.post('/v1/admin/licenses/:id/suspend', { config: { permission: 'license.license.suspend' } }, async (request) => {
    return transitionLicense(request, ['ACTIVE'], { status: 'SUSPENDED', suspendedAt: new Date() },
      { type: 'LICENSE_SUSPENDED', severity: 'WARNING' });
  });

  fastify.post('/v1/admin/licenses/:id/resume', { config: { permission: 'license.license.suspend' } }, async (request) => {
    return transitionLicense(request, ['SUSPENDED'], { status: 'ACTIVE', suspendedAt: null },
      { type: 'LICENSE_RESUMED', severity: 'INFO' });
  });

  // REVOKED is terminal: nothing transitions out of it.
  fastify.post('/v1/admin/licenses/:id/revoke', { config: { permission: 'license.license.revoke' } }, async (request) => {
    const { reason } = parse(revokeLicenseSchema, request.body ?? {});
    return transitionLicense(request, ['ACTIVE', 'SUSPENDED'],
      { status: 'REVOKED', revokedAt: new Date(), revocationReason: reason ?? null },
      { type: 'LICENSE_REVOKED', severity: 'CRITICAL', metadata: { reason: reason ?? null } });
  });

  fastify.post('/v1/admin/licenses/:id/extend', { config: { permission: 'license.license.update' } }, async (request) => {
    const { id } = parse(idParam, request.params);
    const { validUntil } = parse(extendLicenseSchema, request.body);
    const newValidUntil = new Date(validUntil);
    if (newValidUntil <= new Date()) throw badRequest('validUntil must be in the future.');

    return prisma.$transaction(async (tx) => {
      const license = await lockLicense(tx, id);
      if (license.status === 'REVOKED') {
        throw invalidTransition('License', license.status, ['ACTIVE', 'SUSPENDED', 'EXPIRED']);
      }
      if (newValidUntil <= license.validFrom) throw badRequest('validUntil must be after validFrom.');

      const updated = await tx.license.update({
        where: { id },
        data: {
          validUntil: newValidUntil,
          status: license.status === 'EXPIRED' ? 'ACTIVE' : license.status // reactivate if it was expired
        }
      });
      await audit(tx, request, {
        licenseId: id,
        type: 'LICENSE_EXTENDED',
        severity: 'INFO',
        metadata: {
          previousStatus: license.status,
          previousValidUntil: license.validUntil.toISOString(),
          newValidUntil: validUntil,
        },
      });
      return updated;
    });
  });

  // The sticky enforcementLevel lease claim (plan Option set 2C): license.license.enforce, never the general
  // license.license.update, so an ordinary LICENSE_ADMIN cannot quietly raise a customer's enforcement.
  fastify.patch('/v1/admin/licenses/:id/enforcement-level', { config: { permission: 'license.license.enforce' } }, async (request) => {
    const { id } = parse(idParam, request.params);
    const { enforcementLevel } = parse(enforcementLevelSchema, request.body);

    return prisma.$transaction(async (tx) => {
      const license = await lockLicense(tx, id);
      const updated = await tx.license.update({ where: { id }, data: { enforcementLevel } });
      await audit(tx, request, {
        licenseId: id,
        type: 'LICENSE_ENFORCEMENT_LEVEL_CHANGED',
        severity: 'WARNING',
        metadata: { previous: license.enforcementLevel, enforcementLevel },
      });
      return updated;
    });
  });

  fastify.get('/v1/admin/licenses/:id/installations', { config: { permission: 'license.installation.read' } }, async (request, reply) => {
    const { id } = parse(idParam, request.params);
    const page = parse(pageQuery, request.query);
    const license = await prisma.license.findUnique({ where: { id } });
    if (!license) throw notFound('License');

    return paginate(reply, page, { licenseId: id }, (args) => prisma.installation.findMany(args));
  });

  fastify.post('/v1/admin/installations/:id/deactivate', { config: { permission: 'license.installation.manage' } }, async (request) => {
    // Deactivating a BLOCKED or SUSPICIOUS installation frees its slot, so it counts as unblocking it.
    return transitionInstallation(request, { from: ['ACTIVE', 'SUSPICIOUS', 'BLOCKED'], unblock: ['BLOCKED', 'SUSPICIOUS'] },
      { status: 'DEACTIVATED', deactivatedAt: new Date() },
      { type: 'INSTALLATION_DEACTIVATED', severity: 'WARNING' });
  });

  fastify.post('/v1/admin/installations/:id/reactivate', { config: { permission: 'license.installation.manage' } }, async (request) => {
    return transitionInstallation(request, { from: ['DEACTIVATED', 'BLOCKED', 'SUSPICIOUS'], unblock: ['BLOCKED', 'SUSPICIOUS'] },
      { status: 'ACTIVE', deactivatedAt: null },
      { type: 'INSTALLATION_REACTIVATED', severity: 'INFO' });
  });

  fastify.post('/v1/admin/installations/:id/block', { config: { permission: 'license.installation.manage' } }, async (request) => {
    return transitionInstallation(request, { from: ['ACTIVE', 'SUSPICIOUS'] }, { status: 'BLOCKED' },
      { type: 'INSTALLATION_BLOCKED', severity: 'CRITICAL' });
  });

  fastify.get('/v1/admin/events', { config: { permission: 'license.event.read' } }, async (request, reply) => {
    const { licenseId, installationId, severity, type, ...page } = parse(eventsQuery, request.query);
    const where: Prisma.LicenseEventWhereInput = { licenseId, installationId, severity, type };
    return paginate(reply, page, where, (args) => prisma.licenseEvent.findMany(args));
  });

  // CRITICAL events plus the anti-fraud signal types
  fastify.get('/v1/admin/fraud/signals', { config: { permission: 'license.event.read' } }, async (request, reply) => {
    const where: Prisma.LicenseEventWhereInput = {
      OR: [
        { severity: 'CRITICAL' },
        {
          type: {
            in: [
              'LEASE_SEQUENCE_ROLLBACK',
              'LEASE_INSTALLATION_MISMATCH',
              'DEACTIVATED_INSTALLATION_USAGE',
              'REVOKED_LICENSE_USAGE',
              'INVALID_INSTALLATION_SIGNATURE',
              'LICENSE_LIMIT_EXCEEDED'
            ]
          }
        }
      ]
    };
    return paginate(reply, parse(pageQuery, request.query), where, (args) => prisma.licenseEvent.findMany(args));
  });

  // Post-restore recovery mode (plan pre-mortem 4): restore.sh sets this right after every restore.
  fastify.get('/v1/admin/authority/recovery-mode', { config: { permission: 'license.authority.manage' } }, async () => {
    const state = await prisma.authorityState.findUnique({ where: { id: 1 } });
    return { recoveryMode: state?.recoveryMode ?? false, recoveryModeSetAt: state?.recoveryModeSetAt ?? null };
  });

  // Manual-only: intended once any post-backup admin action (revoke, suspend, enforcementLevel change)
  // has been re-applied from an off-box audit-log copy, never automatically.
  fastify.post('/v1/admin/authority/recovery-mode/clear', { config: { permission: 'license.authority.manage' } }, async (request) => {
    return prisma.$transaction(async (tx) => {
      const updated = await tx.authorityState.upsert({
        where: { id: 1 },
        create: { id: 1, recoveryMode: false },
        update: { recoveryMode: false },
      });
      await audit(tx, request, { type: 'AUTHORITY_RECOVERY_MODE_CLEARED', severity: 'WARNING' });
      return updated;
    });
  });
}
