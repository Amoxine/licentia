import { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { z } from 'zod';
import { prisma } from '../../shared/infrastructure/database/prisma';
import { env } from '../../config/env';
import {
  generateLicenseKey,
  hashLicenseKey,
  extractKeyPrefix
} from '../../shared/infrastructure/crypto/ed25519.service';

// Admin authentication hook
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
    const response = await fetch(`${env.HYDRA_ADMIN_URL}/oauth2/introspect`, {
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

    const body = await response.json() as { active?: unknown; token_use?: string; scope?: string; aud?: string | string[]; ext?: { role?: string } };
    // Hydra also introspects refresh tokens as active:true, so token_use must be checked.
    if (body.active !== true || body.token_use !== 'access_token') {
      return reply.status(401).send({
        code: 'UNAUTHORIZED',
        message: 'Token is inactive, expired or not an access token.',
      });
    }

    if (env.HYDRA_AUDIENCE && !([] as string[]).concat(body.aud ?? []).includes(env.HYDRA_AUDIENCE)) {
      return reply.status(401).send({
        code: 'UNAUTHORIZED',
        message: 'Token audience mismatch.',
      });
    }

    const roles = body.ext?.role ? [body.ext.role] : (body.scope || '').split(' ');
    const allowedRoles = ['LICENSE_SUPER_ADMIN', 'LICENSE_ADMIN', 'LICENSE_SUPPORT', 'LICENSE_AUDITOR'];
    const hasRole = roles.some(role => allowedRoles.includes(role));
    if (!hasRole) {
      return reply.status(403).send({
        code: 'FORBIDDEN',
        message: 'Insufficient permissions.',
      });
    }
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

const createCustomerSchema = z.object({
  code: z.string().min(1),
  name: z.string().min(1),
});

const updateCustomerSchema = z.object({
  name: z.string().min(1).optional(),
  status: z.enum(['ACTIVE', 'SUSPENDED']).optional(),
});

const createProductSchema = z.object({
  code: z.string().min(1),
  name: z.string().min(1),
});

const createLicenseSchema = z.object({
  customerId: z.string().min(1),
  productId: z.string().min(1),
  validFrom: z.string().datetime().optional(),
  validUntil: z.string().datetime(),
  edition: z.enum(['STARTER', 'PROFESSIONAL', 'ENTERPRISE']),
  activationLimit: z.number().int().positive(),
  offlineGraceHours: z.number().int().nonnegative().default(72),
  entitlements: z.array(z.object({
    feature: z.string().min(1),
    enabled: z.boolean(),
  })).optional(),
  limits: z.array(z.object({
    name: z.string().min(1),
    value: z.number().int().nonnegative(),
  })).optional(),
});

const updateLicenseSchema = z.object({
  validFrom: z.string().datetime().optional(),
  validUntil: z.string().datetime().optional(),
  activationLimit: z.number().int().positive().optional(),
  offlineGraceHours: z.number().int().nonnegative().optional(),
});

const extendLicenseSchema = z.object({
  validUntil: z.string().datetime(),
});

export async function adminRoutes(fastify: FastifyInstance) {
  // Apply authentication hook to all admin routes registered in this plugin
  fastify.addHook('preHandler', authenticateAdmin);

  // POST /v1/admin/customers
  fastify.post('/v1/admin/customers', async (request, reply) => {
    const parseResult = createCustomerSchema.safeParse(request.body);
    if (!parseResult.success) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        errors: parseResult.error.errors,
      });
    }

    const { code, name } = parseResult.data;

    // Check if code is unique
    const existing = await prisma.customer.findUnique({ where: { code } });
    if (existing) {
      return reply.status(409).send({
        code: 'CONFLICT',
        message: 'Customer code already exists.',
      });
    }

    const customer = await prisma.customer.create({
      data: { code, name }
    });

    // Log admin event
    await prisma.licenseEvent.create({
      data: {
        type: 'CUSTOMER_CREATED',
        severity: 'INFO',
        metadata: { customerId: customer.id, code, name }
      }
    });

    return customer;
  });

  // GET /v1/admin/customers
  fastify.get('/v1/admin/customers', async () => {
    return prisma.customer.findMany({
      orderBy: { createdAt: 'desc' }
    });
  });

  // GET /v1/admin/customers/:id
  fastify.get('/v1/admin/customers/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const customer = await prisma.customer.findUnique({
      where: { id },
      include: { licenses: true }
    });

    if (!customer) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'Customer not found.',
      });
    }

    return customer;
  });

  // PATCH /v1/admin/customers/:id
  fastify.patch('/v1/admin/customers/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const parseResult = updateCustomerSchema.safeParse(request.body);
    if (!parseResult.success) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        errors: parseResult.error.errors,
      });
    }

    const customer = await prisma.customer.findUnique({ where: { id } });
    if (!customer) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'Customer not found.',
      });
    }

    const updated = await prisma.customer.update({
      where: { id },
      data: parseResult.data,
    });

    await prisma.licenseEvent.create({
      data: {
        type: 'CUSTOMER_UPDATED',
        severity: 'INFO',
        metadata: { customerId: id, updates: parseResult.data }
      }
    });

    return updated;
  });

  // POST /v1/admin/products
  fastify.post('/v1/admin/products', async (request, reply) => {
    const parseResult = createProductSchema.safeParse(request.body);
    if (!parseResult.success) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        errors: parseResult.error.errors,
      });
    }

    const { code, name } = parseResult.data;

    const existing = await prisma.product.findUnique({ where: { code } });
    if (existing) {
      return reply.status(409).send({
        code: 'CONFLICT',
        message: 'Product code already exists.',
      });
    }

    const product = await prisma.product.create({
      data: { code, name }
    });

    await prisma.licenseEvent.create({
      data: {
        type: 'PRODUCT_CREATED',
        severity: 'INFO',
        metadata: { productId: product.id, code, name }
      }
    });

    return product;
  });

  // GET /v1/admin/products
  fastify.get('/v1/admin/products', async () => {
    return prisma.product.findMany({
      orderBy: { createdAt: 'desc' }
    });
  });

  // POST /v1/admin/licenses
  fastify.post('/v1/admin/licenses', async (request, reply) => {
    const parseResult = createLicenseSchema.safeParse(request.body);
    if (!parseResult.success) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        errors: parseResult.error.errors,
      });
    }

    const {
      customerId,
      productId,
      validFrom,
      validUntil,
      edition,
      activationLimit,
      offlineGraceHours,
      entitlements,
      limits,
    } = parseResult.data;

    // Check customer and product existence
    const customer = await prisma.customer.findUnique({ where: { id: customerId } });
    if (!customer) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Customer not found.',
      });
    }

    const product = await prisma.product.findUnique({ where: { id: productId } });
    if (!product) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        message: 'Product not found.',
      });
    }

    // Generate keys
    const licenseKey = generateLicenseKey();
    const keyHash = hashLicenseKey(licenseKey);
    const keyPrefix = extractKeyPrefix(licenseKey);

    const license = await prisma.license.create({
      data: {
        customerId,
        productId,
        keyPrefix,
        keyHash,
        edition,
        validFrom: validFrom ? new Date(validFrom) : new Date(),
        validUntil: new Date(validUntil),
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

    await prisma.licenseEvent.create({
      data: {
        licenseId: license.id,
        type: 'LICENSE_CREATED',
        severity: 'INFO',
        metadata: { licenseId: license.id, customerId, productId, keyPrefix }
      }
    });

    // Return the response containing the clear text licenseKey (only visible here)
    return {
      ...license,
      licenseKey,
    };
  });

  // GET /v1/admin/licenses
  fastify.get('/v1/admin/licenses', async () => {
    return prisma.license.findMany({
      include: {
        customer: true,
        product: true,
      },
      orderBy: { createdAt: 'desc' }
    });
  });

  // GET /v1/admin/licenses/:id
  fastify.get('/v1/admin/licenses/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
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

    if (!license) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'License not found.',
      });
    }

    return license;
  });

  // PATCH /v1/admin/licenses/:id
  fastify.patch('/v1/admin/licenses/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const parseResult = updateLicenseSchema.safeParse(request.body);
    if (!parseResult.success) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        errors: parseResult.error.errors,
      });
    }

    const license = await prisma.license.findUnique({ where: { id } });
    if (!license) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'License not found.',
      });
    }

    const data: any = {};
    if (parseResult.data.validFrom) data.validFrom = new Date(parseResult.data.validFrom);
    if (parseResult.data.validUntil) data.validUntil = new Date(parseResult.data.validUntil);
    if (parseResult.data.activationLimit !== undefined) data.activationLimit = parseResult.data.activationLimit;
    if (parseResult.data.offlineGraceHours !== undefined) data.offlineGraceHours = parseResult.data.offlineGraceHours;

    const updated = await prisma.license.update({
      where: { id },
      data,
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: id,
        type: 'LICENSE_UPDATED',
        severity: 'INFO',
        metadata: { updates: parseResult.data }
      }
    });

    return updated;
  });

  // POST /v1/admin/licenses/:id/suspend
  fastify.post('/v1/admin/licenses/:id/suspend', async (request, reply) => {
    const { id } = request.params as { id: string };
    const license = await prisma.license.findUnique({ where: { id } });
    if (!license) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'License not found.',
      });
    }

    const updated = await prisma.license.update({
      where: { id },
      data: { status: 'SUSPENDED' }
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: id,
        type: 'LICENSE_SUSPENDED',
        severity: 'WARNING',
        metadata: { previousStatus: license.status }
      }
    });

    return updated;
  });

  // POST /v1/admin/licenses/:id/resume
  fastify.post('/v1/admin/licenses/:id/resume', async (request, reply) => {
    const { id } = request.params as { id: string };
    const license = await prisma.license.findUnique({ where: { id } });
    if (!license) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'License not found.',
      });
    }

    const updated = await prisma.license.update({
      where: { id },
      data: { status: 'ACTIVE' }
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: id,
        type: 'LICENSE_RESUMED',
        severity: 'INFO',
        metadata: { previousStatus: license.status }
      }
    });

    return updated;
  });

  // POST /v1/admin/licenses/:id/revoke
  fastify.post('/v1/admin/licenses/:id/revoke', async (request, reply) => {
    const { id } = request.params as { id: string };
    const license = await prisma.license.findUnique({ where: { id } });
    if (!license) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'License not found.',
      });
    }

    const updated = await prisma.license.update({
      where: { id },
      data: { status: 'REVOKED' }
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: id,
        type: 'LICENSE_REVOKED',
        severity: 'CRITICAL',
        metadata: { previousStatus: license.status }
      }
    });

    return updated;
  });

  // POST /v1/admin/licenses/:id/extend
  fastify.post('/v1/admin/licenses/:id/extend', async (request, reply) => {
    const { id } = request.params as { id: string };
    const parseResult = extendLicenseSchema.safeParse(request.body);
    if (!parseResult.success) {
      return reply.status(400).send({
        code: 'BAD_REQUEST',
        errors: parseResult.error.errors,
      });
    }

    const { validUntil } = parseResult.data;

    const license = await prisma.license.findUnique({ where: { id } });
    if (!license) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'License not found.',
      });
    }

    const updated = await prisma.license.update({
      where: { id },
      data: {
        validUntil: new Date(validUntil),
        status: license.status === 'EXPIRED' ? 'ACTIVE' : license.status // reactivate if it was expired
      }
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: id,
        type: 'LICENSE_EXTENDED',
        severity: 'INFO',
        metadata: { previousValidUntil: license.validUntil.toISOString(), newValidUntil: validUntil }
      }
    });

    return updated;
  });

  // GET /v1/admin/licenses/:id/installations
  fastify.get('/v1/admin/licenses/:id/installations', async (request, reply) => {
    const { id } = request.params as { id: string };
    const license = await prisma.license.findUnique({ where: { id } });
    if (!license) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'License not found.',
      });
    }

    return prisma.installation.findMany({
      where: { licenseId: id },
      orderBy: { createdAt: 'desc' }
    });
  });

  // POST /v1/admin/installations/:id/deactivate
  fastify.post('/v1/admin/installations/:id/deactivate', async (request, reply) => {
    const { id } = request.params as { id: string };
    const installation = await prisma.installation.findUnique({ where: { id } });
    if (!installation) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'Installation not found.',
      });
    }

    const updated = await prisma.installation.update({
      where: { id },
      data: { status: 'DEACTIVATED' }
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: installation.licenseId,
        installationId: id,
        type: 'INSTALLATION_DEACTIVATED',
        severity: 'WARNING',
        metadata: { previousStatus: installation.status }
      }
    });

    return updated;
  });

  // POST /v1/admin/installations/:id/reactivate
  fastify.post('/v1/admin/installations/:id/reactivate', async (request, reply) => {
    const { id } = request.params as { id: string };
    const installation = await prisma.installation.findUnique({ where: { id } });
    if (!installation) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'Installation not found.',
      });
    }

    const updated = await prisma.installation.update({
      where: { id },
      data: { status: 'ACTIVE' }
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: installation.licenseId,
        installationId: id,
        type: 'INSTALLATION_REACTIVATED',
        severity: 'INFO',
        metadata: { previousStatus: installation.status }
      }
    });

    return updated;
  });

  // POST /v1/admin/installations/:id/block
  fastify.post('/v1/admin/installations/:id/block', async (request, reply) => {
    const { id } = request.params as { id: string };
    const installation = await prisma.installation.findUnique({ where: { id } });
    if (!installation) {
      return reply.status(404).send({
        code: 'NOT_FOUND',
        message: 'Installation not found.',
      });
    }

    const updated = await prisma.installation.update({
      where: { id },
      data: { status: 'BLOCKED' }
    });

    await prisma.licenseEvent.create({
      data: {
        licenseId: installation.licenseId,
        installationId: id,
        type: 'INSTALLATION_BLOCKED',
        severity: 'CRITICAL',
        metadata: { previousStatus: installation.status }
      }
    });

    return updated;
  });

  // GET /v1/admin/events
  fastify.get('/v1/admin/events', async (request) => {
    const query = request.query as {
      licenseId?: string;
      installationId?: string;
      severity?: 'INFO' | 'WARNING' | 'CRITICAL';
      type?: string;
    };

    const where: any = {};
    if (query.licenseId) where.licenseId = query.licenseId;
    if (query.installationId) where.installationId = query.installationId;
    if (query.severity) where.severity = query.severity;
    if (query.type) where.type = query.type;

    return prisma.licenseEvent.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      take: 100, // safety cap
    });
  });

  // GET /v1/admin/fraud/signals
  fastify.get('/v1/admin/fraud/signals', async () => {
    // Return events with severity 'CRITICAL' or specific anti-fraud signals
    return prisma.licenseEvent.findMany({
      where: {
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
      },
      orderBy: { createdAt: 'desc' },
      take: 100
    });
  });
}
