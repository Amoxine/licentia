import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import Fastify from 'fastify';
import { Prisma, type InstallationStatus, type LicenseStatus } from '@prisma/client';
import { stubHydra, unstubHydra } from '../support/hydra-stub';
import { app } from '../../src/app';
import { prisma } from '../../src/shared/infrastructure/database/prisma';
import { adminRoutes } from '../../src/modules/admin/admin.routes';
import { PERMISSIONS, permissionsFor } from '../../src/modules/admin/permissions';

// Flipping `on` makes every event write fail, to prove each admin mutation rolls back with its event.
const failEvents = vi.hoisted(() => ({ on: false }));
vi.mock('../../src/shared/signals', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/shared/signals')>();
  return {
    ...real,
    recordSignal: (...args: Parameters<typeof real.recordSignal>) =>
      failEvents.on ? Promise.reject(new Error('event insert failed')) : real.recordSignal(...args),
  };
});

const DAY = 24 * 3600 * 1000;
type Method = 'GET' | 'POST' | 'PATCH';

// The spec: every admin route and the permission it requires (ARCHITECTURE.md §22-23, plan D1).
const ROUTES: [Method, string, string][] = [
  ['POST', '/v1/admin/customers', 'license.customer.manage'],
  ['GET', '/v1/admin/customers', 'license.customer.read'],
  ['GET', '/v1/admin/customers/:id', 'license.customer.read'],
  ['PATCH', '/v1/admin/customers/:id', 'license.customer.manage'],
  ['POST', '/v1/admin/products', 'license.product.manage'],
  ['GET', '/v1/admin/products', 'license.product.read'],
  ['POST', '/v1/admin/licenses', 'license.license.create'],
  ['GET', '/v1/admin/licenses', 'license.license.read'],
  ['GET', '/v1/admin/licenses/:id', 'license.license.read'],
  ['PATCH', '/v1/admin/licenses/:id', 'license.license.update'],
  ['POST', '/v1/admin/licenses/:id/suspend', 'license.license.suspend'],
  ['POST', '/v1/admin/licenses/:id/resume', 'license.license.suspend'],
  ['POST', '/v1/admin/licenses/:id/revoke', 'license.license.revoke'],
  ['POST', '/v1/admin/licenses/:id/extend', 'license.license.update'],
  ['PATCH', '/v1/admin/licenses/:id/enforcement-level', 'license.license.enforce'],
  ['GET', '/v1/admin/licenses/:id/installations', 'license.installation.read'],
  ['POST', '/v1/admin/installations/:id/deactivate', 'license.installation.manage'],
  ['POST', '/v1/admin/installations/:id/reactivate', 'license.installation.manage'],
  ['POST', '/v1/admin/installations/:id/block', 'license.installation.manage'],
  ['GET', '/v1/admin/events', 'license.event.read'],
  ['GET', '/v1/admin/fraud/signals', 'license.event.read'],
  ['GET', '/v1/admin/authority/recovery-mode', 'license.authority.manage'],
  ['POST', '/v1/admin/authority/recovery-mode/clear', 'license.authority.manage'],
];

// The catalog: ARCHITECTURE.md §23 plus license.installation.unblock (decision D13).
const ALL = [
  'license.customer.read',
  'license.customer.manage',
  'license.product.read',
  'license.product.manage',
  'license.license.read',
  'license.license.create',
  'license.license.update',
  'license.license.suspend',
  'license.license.revoke',
  'license.license.enforce',
  'license.installation.read',
  'license.installation.manage',
  'license.installation.unblock',
  'license.event.read',
  'license.authority.manage',
];
const READS = ALL.filter((p) => p.endsWith('.read'));
// LICENSE_ADMIN: everything except revoke, enforce and authority.manage (SUPER_ADMIN only, decision D1/plan
// Option set 2C / pre-mortem 4).
const SUPER_ADMIN_ONLY = ['license.license.revoke', 'license.license.enforce', 'license.authority.manage'];
const NO_REVOKE = ALL.filter((p) => !SUPER_ADMIN_ONLY.includes(p));
const SUPPORT = [...READS, 'license.installation.manage'];

// What each stub token may do (plan D1). Tokens with no identity or no known role may do nothing.
const GRANTS: Record<string, string[]> = {
  'test-super-admin': ALL,
  'test-admin': NO_REVOKE,
  'test-support': SUPPORT,
  'test-auditor': READS,
  'test-scope-admin': NO_REVOKE,
  'test-scope-multi': SUPPORT, // LICENSE_AUDITOR + LICENSE_SUPPORT, unioned
  'test-ext-vs-scope': READS, // ext.role AUDITOR wins over a SUPER_ADMIN scope
  'test-both-ids': NO_REVOKE,
  'test-client-only': NO_REVOKE,
  'test-user-scope-admin': [],
  'test-empty-ext-role': [],
  'test-scope-not-string': [],
  'test-unknown-role': [],
  'test-no-sub': [],
};

const call = (token: string, method: Method, url: string, payload?: object) =>
  app.inject({ method, url, headers: { authorization: `Bearer ${token}` }, payload });

// Resolves once some statement in this database is queued behind a row/index lock
async function waitForLockWait() {
  for (let i = 0; i < 100; i++) {
    const [{ waiting }] = await prisma.$queryRaw<{ waiting: bigint }[]>`
      SELECT count(*) AS waiting FROM pg_stat_activity
      WHERE datname = current_database() AND wait_event_type = 'Lock'`;
    if (Number(waiting) > 0) return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error('request never queued behind the held lock');
}

async function reset() {
  await prisma.licenseEvent.deleteMany({});
  await prisma.licenseLease.deleteMany({});
  await prisma.installation.deleteMany({});
  await prisma.licenseEntitlement.deleteMany({});
  await prisma.licenseLimit.deleteMany({});
  await prisma.license.deleteMany({});
  await prisma.customer.deleteMany({});
  await prisma.product.deleteMany({});
}

let n = 0;

const addInstallation = (licenseId: string, status: InstallationStatus = 'ACTIVE') =>
  prisma.installation.create({
    data: { installationCode: `rbac_inst_${++n}`, licenseId, publicKey: 'pk', publicKeyThumbprint: 'tp', status },
  });

async function seed({ licenseStatus = 'ACTIVE' as LicenseStatus, installationStatus = 'ACTIVE' as InstallationStatus, activationLimit = 5 } = {}) {
  n++;
  const customer = await prisma.customer.create({ data: { code: `rbac_cust_${n}`, name: 'RBAC Customer' } });
  const product = await prisma.product.create({ data: { code: `rbac_prod_${n}`, name: 'RBAC Product' } });
  const license = await prisma.license.create({
    data: {
      customerId: customer.id,
      productId: product.id,
      keyPrefix: 'LICN-RBAC',
      keyHash: `rbac_hash_${n}`,
      edition: 'STARTER',
      status: licenseStatus,
      activationLimit,
      validFrom: new Date(Date.now() - DAY),
      validUntil: new Date(Date.now() + 30 * DAY),
    },
  });
  const installation = await addInstallation(license.id, installationStatus);
  return { customer, product, license, installation };
}
type Seed = Awaited<ReturnType<typeof seed>>;

// Fills :id with the seeded row the route is about.
function urlFor(url: string, s: Seed) {
  const id = url.startsWith('/v1/admin/customers') ? s.customer.id
    : url.startsWith('/v1/admin/installations') ? s.installation.id
      : s.license.id;
  return url.replace(':id', id);
}

beforeAll(async () => {
  stubHydra();
  await app.ready();
});

afterAll(async () => {
  unstubHydra();
  await prisma.$disconnect();
  await app.close();
});

describe('admin route permissions', () => {
  it('every registered admin route requires exactly the permission the spec table gives it', async () => {
    const instance = Fastify();
    const registered: string[] = [];
    instance.addHook('onRoute', (route) => {
      if (route.method !== 'HEAD') registered.push(`${route.method} ${route.url} ${route.config?.permission}`);
    });
    await instance.register(adminRoutes);
    await instance.ready();
    await instance.close();

    expect(registered.sort()).toEqual(ROUTES.map((r) => r.join(' ')).sort());
  });

  it('the permission catalog is exactly the spec list', () => {
    expect([...PERMISSIONS].sort()).toEqual([...ALL].sort());
  });

  it('denies a route registered without a permission to everyone, SUPER_ADMIN included', async () => {
    const instance = Fastify();
    await instance.register(async (scope) => {
      await adminRoutes(scope); // same encapsulation scope, so its auth hook covers the extra route
      scope.get('/v1/admin/unguarded', async () => ({ ok: true }));
    });

    const unguarded = await instance.inject({ method: 'GET', url: '/v1/admin/unguarded', headers: { authorization: 'Bearer test-super-admin' } });
    const guarded = await instance.inject({ method: 'GET', url: '/v1/admin/products', headers: { authorization: 'Bearer test-super-admin' } });
    await instance.close();

    expect(unguarded.statusCode).toBe(403);
    expect(guarded.statusCode).toBe(200);
  });

  it('answers a non-4xx error with the generic 500 and a unique-key violation with a logged 409, echoing neither', async () => {
    const lines: string[] = [];
    const instance = Fastify({ logger: { level: 'info', stream: { write: (line: string) => { lines.push(line); } } } });
    await instance.register(async (scope) => {
      await adminRoutes(scope);
      const read = { config: { permission: 'license.customer.read' as const } };
      scope.get('/v1/admin/throws-302', read, async () => {
        throw Object.assign(new Error('secret detail 302'), { statusCode: 302 });
      });
      scope.get('/v1/admin/throws-p2002', read, async () => {
        throw new Prisma.PrismaClientKnownRequestError('secret detail p2002', { code: 'P2002', clientVersion: 'test' });
      });
    });
    const get = (url: string) => instance.inject({ method: 'GET', url, headers: { authorization: 'Bearer test-auditor' } });

    const redirectish = await get('/v1/admin/throws-302');
    const conflict = await get('/v1/admin/throws-p2002');
    await instance.close();

    expect(redirectish.statusCode).toBe(500);
    expect(JSON.parse(redirectish.body)).toEqual({ code: 'INTERNAL_SERVER_ERROR', message: 'Internal server error.' });
    expect(conflict.statusCode).toBe(409);
    expect(JSON.parse(conflict.body)).toEqual({ code: 'CONFLICT', message: 'Resource already exists.' });
    const conflictLog = lines.find((line) => line.includes('admin unique-key conflict answered 409'));
    expect(JSON.parse(conflictLog ?? '{}')).toMatchObject({ level: 30, prismaCode: 'P2002' });
    expect(conflictLog).not.toContain('secret detail');
  });

  it('logs a denial with actor, permission and route pattern, never the token or the raw URL', async () => {
    const lines: string[] = [];
    const instance = Fastify({ logger: { level: 'warn', stream: { write: (line: string) => { lines.push(line); } } } });
    await instance.register(adminRoutes);
    const { installation } = await seed({ installationStatus: 'BLOCKED' });

    const revoke = await instance.inject({
      method: 'POST', url: '/v1/admin/licenses/lic_raw_id_42/revoke?trace=raw_query_77', headers: { authorization: 'Bearer test-both-ids' },
    });
    const unblock = await instance.inject({
      method: 'POST', url: `/v1/admin/installations/${installation.id}/reactivate`, headers: { authorization: 'Bearer test-support' },
    });
    await instance.close();

    expect([revoke.statusCode, unblock.statusCode]).toEqual([403, 403]);
    const denials = lines.map((line) => JSON.parse(line)).filter((entry) => entry.msg === 'admin permission denied');
    expect(denials).toMatchObject([
      { level: 40, actor: 'u-1', permission: 'license.license.revoke', method: 'POST', route: '/v1/admin/licenses/:id/revoke' },
      { level: 40, actor: 'test-support', permission: 'license.installation.unblock', method: 'POST', route: '/v1/admin/installations/:id/reactivate' },
    ]);
    const output = lines.join('');
    for (const leak of ['test-both-ids', 'lic_raw_id_42', 'raw_query_77', installation.id]) {
      expect(output).not.toContain(leak);
    }
  });

  it('unions recognised roles in any order and ignores unknown or non-string roles', () => {
    const sorted = (s: Set<string>) => [...s].sort();
    expect(sorted(permissionsFor(['LICENSE_AUDITOR', 'LICENSE_SUPPORT']))).toEqual([...SUPPORT].sort());
    expect(sorted(permissionsFor(['LICENSE_SUPPORT', 'LICENSE_AUDITOR']))).toEqual([...SUPPORT].sort());
    expect(sorted(permissionsFor(['openid', 'LICENSE_ADMIN']))).toEqual([...NO_REVOKE].sort());
    expect(permissionsFor(['openid', 'LICENSE_VIEWER', '', ['LICENSE_ADMIN'], '__proto__', 'constructor']).size).toBe(0);
  });
});

describe('RBAC matrix: every admin route x every token', () => {
  let s: Seed;

  beforeAll(async () => {
    await reset();
    s = await seed();
  });

  const cases = ROUTES.flatMap(([method, url, permission]) =>
    Object.entries(GRANTS).map(([token, grants]) => [method, url, token, grants.includes(permission)] as const));

  it.each(cases)('%s %s as %s (allowed: %s)', async (method, url, token, allowed) => {
    // Every case starts from an ACTIVE installation: the status-dependent unblock paths have their own matrix.
    await prisma.installation.update({ where: { id: s.installation.id }, data: { status: 'ACTIVE' } });
    const response = await call(token, method, urlFor(url, s), method === 'GET' ? undefined : {});

    if (!allowed) {
      expect(response.statusCode).toBe(403);
      expect(JSON.parse(response.body).code).toBe('FORBIDDEN');
    } else if (method === 'GET') {
      expect(response.statusCode).toBe(200);
    } else {
      // Empty bodies are rejected by validation or by a state guard, or succeed; never by auth.
      expect([401, 403]).not.toContain(response.statusCode);
      expect(response.statusCode).toBeLessThan(500);
    }
  });

  it('rejects a token without sub or client_id even when its role grants everything', async () => {
    const response = await call('test-no-sub', 'GET', '/v1/admin/customers');
    expect(response.statusCode).toBe(403);
    expect(JSON.parse(response.body)).toEqual({ code: 'FORBIDDEN', message: 'Token has no subject.' });
  });

  it.each([
    ['a role that is not a licensing role', 'test-unknown-role'],
    ['a user token whose only admin role is a scope', 'test-user-scope-admin'],
    ['a present but empty ext.role next to a machine SUPER_ADMIN scope', 'test-empty-ext-role'],
    ['a machine token whose scope is not a string', 'test-scope-not-string'],
  ])('rejects %s with 403', async (_label, token) => {
    const response = await call(token, 'GET', '/v1/admin/customers');
    expect(response.statusCode).toBe(403);
    expect(JSON.parse(response.body)).toEqual({ code: 'FORBIDDEN', message: 'Insufficient permissions.' });
  });

  it('treats a null introspection body as an inactive token', async () => {
    const response = await call('test-null-body', 'GET', '/v1/admin/customers');
    expect(response.statusCode).toBe(401);
    expect(JSON.parse(response.body).code).toBe('UNAUTHORIZED');
  });

  it.each([
    ['without a token', undefined, 401],
    ['for a forbidden role', 'Bearer test-auditor', 403],
  ])('decides %s before parsing the body', async (_label, authorization, status) => {
    const response = await app.inject({
      method: 'POST',
      url: '/v1/admin/customers',
      headers: { 'content-type': 'application/json', ...(authorization && { authorization }) },
      payload: '{not json',
    });
    expect(response.statusCode).toBe(status);
  });
});

describe('installation transitions x every token (unblock, decision D13)', () => {
  beforeAll(reset);

  // [action, from status, also needs license.installation.unblock]
  const PATHS = [
    ['deactivate', 'ACTIVE', false],
    ['deactivate', 'SUSPICIOUS', true], // frees the slot, so it is an unblock too
    ['deactivate', 'BLOCKED', true],
    ['reactivate', 'DEACTIVATED', false],
    ['reactivate', 'BLOCKED', true],
    ['reactivate', 'SUSPICIOUS', true],
    ['block', 'ACTIVE', false],
    ['block', 'SUSPICIOUS', false],
  ] as const;

  const cases = PATHS.flatMap(([action, from, unblock]) => Object.entries(GRANTS).map(([token, grants]) =>
    [action, from, token, grants.includes('license.installation.manage') && (!unblock || grants.includes('license.installation.unblock'))] as const));

  it.each(cases)('%s from %s as %s (allowed: %s)', async (action, from, token, allowed) => {
    const { installation } = await seed({ installationStatus: from });

    const response = await call(token, 'POST', `/v1/admin/installations/${installation.id}/${action}`);

    const after = await prisma.installation.findUniqueOrThrow({ where: { id: installation.id } });
    if (allowed) {
      expect(response.statusCode).toBe(200);
      expect(after.status).not.toBe(from);
    } else {
      expect(response.statusCode).toBe(403);
      expect(JSON.parse(response.body).code).toBe('FORBIDDEN');
      expect(after).toEqual(installation);
      expect(await prisma.licenseEvent.count({ where: { installationId: installation.id } })).toBe(0);
    }
  });
});

type Mutation = {
  name: string;
  token: string;
  method: Method;
  url: (s: Seed) => string;
  payload?: (s: Seed) => object;
  setup?: (s: Seed) => Promise<unknown>;
  event: string;
  // The rows the mutation writes, read before and after a failed attempt.
  state: (s: Seed) => Promise<unknown>;
};

const licenseRow = (s: Seed) => prisma.license.findUnique({ where: { id: s.license.id } });
const installationRow = (s: Seed) => prisma.installation.findUnique({ where: { id: s.installation.id } });

const MUTATIONS: Mutation[] = [
  {
    name: 'create customer', token: 'test-admin', method: 'POST', url: () => '/v1/admin/customers',
    payload: () => ({ code: 'rbac_new_customer', name: 'New' }), event: 'CUSTOMER_CREATED', state: () => prisma.customer.findMany(),
  },
  {
    name: 'update customer', token: 'test-admin', method: 'PATCH', url: (s) => `/v1/admin/customers/${s.customer.id}`,
    payload: () => ({ name: 'Renamed', status: 'SUSPENDED' }), event: 'CUSTOMER_UPDATED', state: () => prisma.customer.findMany(),
  },
  {
    name: 'create product', token: 'test-admin', method: 'POST', url: () => '/v1/admin/products',
    payload: () => ({ code: 'rbac_new_product', name: 'New' }), event: 'PRODUCT_CREATED', state: () => prisma.product.findMany(),
  },
  {
    name: 'create license', token: 'test-admin', method: 'POST', url: () => '/v1/admin/licenses',
    payload: (s) => ({
      customerId: s.customer.id, productId: s.product.id, edition: 'STARTER', activationLimit: 1,
      validUntil: new Date(Date.now() + 30 * DAY).toISOString(), entitlements: [{ feature: 'f', enabled: true }],
    }),
    event: 'LICENSE_CREATED', state: () => Promise.all([prisma.license.findMany(), prisma.licenseEntitlement.findMany()]),
  },
  {
    name: 'update license', token: 'test-admin', method: 'PATCH', url: (s) => `/v1/admin/licenses/${s.license.id}`,
    payload: () => ({ offlineGraceHours: 1, activationLimit: 2 }), event: 'LICENSE_UPDATED', state: licenseRow,
  },
  {
    name: 'suspend license', token: 'test-admin', method: 'POST', url: (s) => `/v1/admin/licenses/${s.license.id}/suspend`,
    event: 'LICENSE_SUSPENDED', state: licenseRow,
  },
  {
    name: 'resume license', token: 'test-admin', method: 'POST', url: (s) => `/v1/admin/licenses/${s.license.id}/resume`,
    setup: (s) => prisma.license.update({ where: { id: s.license.id }, data: { status: 'SUSPENDED', suspendedAt: new Date() } }),
    event: 'LICENSE_RESUMED', state: licenseRow,
  },
  {
    name: 'revoke license', token: 'test-super-admin', method: 'POST', url: (s) => `/v1/admin/licenses/${s.license.id}/revoke`,
    payload: () => ({ reason: 'chargeback' }), event: 'LICENSE_REVOKED', state: licenseRow,
  },
  {
    name: 'extend license', token: 'test-admin', method: 'POST', url: (s) => `/v1/admin/licenses/${s.license.id}/extend`,
    payload: () => ({ validUntil: new Date(Date.now() + 90 * DAY).toISOString() }), event: 'LICENSE_EXTENDED', state: licenseRow,
  },
  {
    name: 'set license enforcement level', token: 'test-super-admin', method: 'PATCH', url: (s) => `/v1/admin/licenses/${s.license.id}/enforcement-level`,
    payload: () => ({ enforcementLevel: 'readonly' }), event: 'LICENSE_ENFORCEMENT_LEVEL_CHANGED', state: licenseRow,
  },
  {
    name: 'clear authority recovery mode', token: 'test-super-admin', method: 'POST', url: () => '/v1/admin/authority/recovery-mode/clear',
    event: 'AUTHORITY_RECOVERY_MODE_CLEARED', state: () => prisma.authorityState.findUnique({ where: { id: 1 } }),
  },
  {
    name: 'deactivate installation', token: 'test-admin', method: 'POST', url: (s) => `/v1/admin/installations/${s.installation.id}/deactivate`,
    event: 'INSTALLATION_DEACTIVATED', state: installationRow,
  },
  {
    name: 'reactivate installation', token: 'test-admin', method: 'POST', url: (s) => `/v1/admin/installations/${s.installation.id}/reactivate`,
    setup: (s) => prisma.installation.update({ where: { id: s.installation.id }, data: { status: 'DEACTIVATED', deactivatedAt: new Date() } }),
    event: 'INSTALLATION_REACTIVATED', state: installationRow,
  },
  {
    name: 'block installation', token: 'test-admin', method: 'POST', url: (s) => `/v1/admin/installations/${s.installation.id}/block`,
    event: 'INSTALLATION_BLOCKED', state: installationRow,
  },
];

describe('admin mutations: audit actor and atomicity', () => {
  let s: Seed;

  beforeEach(async () => {
    failEvents.on = false;
    await reset();
    s = await seed();
  });

  it('covers every mutating admin route', () => {
    const mutating = ROUTES.filter(([method]) => method !== 'GET').map(([method, url]) => `${method} ${url}`);
    const tested = MUTATIONS.map((m) => `${m.method} ${m.url(s)}`
      .replace(s.customer.id, ':id').replace(s.license.id, ':id').replace(s.installation.id, ':id'));
    expect(tested.sort()).toEqual(mutating.sort());
  });

  it.each(MUTATIONS)('$name records $event with the caller as actor', async (m) => {
    await m.setup?.(s);
    const response = await call(m.token, m.method, m.url(s), m.payload?.(s));
    expect(response.statusCode).toBe(200);

    const events = await prisma.licenseEvent.findMany({ where: { type: m.event } });
    expect(events).toHaveLength(1);
    expect(events[0].actor).toBe(m.token);
  });

  it.each(MUTATIONS)('$name is rolled back when its event cannot be written', async (m) => {
    await m.setup?.(s);
    const before = await m.state(s);

    failEvents.on = true;
    const response = await call(m.token, m.method, m.url(s), m.payload?.(s));
    failEvents.on = false;

    expect(response.statusCode).toBe(500);
    // Generic body: the original error message never reaches the client
    expect(JSON.parse(response.body)).toEqual({ code: 'INTERNAL_SERVER_ERROR', message: 'Internal server error.' });
    expect(await m.state(s)).toEqual(before);
    expect(await prisma.licenseEvent.count({ where: { type: m.event } })).toBe(0);
  });

  it('answers a duplicate code that loses the unique-key race with 409, not 500', async () => {
    // The uncommitted insert holds the unique key: the request's own existence check passes, then its insert waits
    const { pending } = await prisma.$transaction(async (tx) => {
      await tx.customer.create({ data: { code: 'rbac_race', name: 'Winner' } });
      const pending = call('test-admin', 'POST', '/v1/admin/customers', { code: 'rbac_race', name: 'Loser' });
      await waitForLockWait();
      return { pending };
    });
    const response = await pending;

    expect(response.statusCode).toBe(409);
    expect(JSON.parse(response.body)).toEqual({ code: 'CONFLICT', message: 'Resource already exists.' });
    expect(await prisma.customer.count({ where: { code: 'rbac_race' } })).toBe(1);
    expect(await prisma.licenseEvent.count({ where: { type: 'CUSTOMER_CREATED' } })).toBe(0);
  });

  it('lets exactly one of two concurrent creates with the same code win', async () => {
    const create = () => call('test-admin', 'POST', '/v1/admin/customers', { code: 'rbac_twins', name: 'Twin' });
    const responses = await Promise.all([create(), create()]);

    expect(responses.map((r) => r.statusCode).sort()).toEqual([200, 409]);
    expect(JSON.parse(responses.find((r) => r.statusCode === 409)!.body).code).toBe('CONFLICT');
    expect(await prisma.customer.count({ where: { code: 'rbac_twins' } })).toBe(1);
  });

  it('keeps Fastify\'s 400 for a malformed JSON body from an authorized admin', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/v1/admin/customers',
      headers: { authorization: 'Bearer test-admin', 'content-type': 'application/json' },
      payload: '{not json',
    });
    expect(response.statusCode).toBe(400);
  });

  it.each([
    ['a machine token (sub === client_id)', 'test-scope-admin', 'test-scope-client', 'test-scope-client'],
    ['a token with both ids: sub wins', 'test-both-ids', 'u-1', 'c-1'],
    ['a token with client_id but no sub', 'test-client-only', 'test-client-only', 'test-client-only'],
    ['a token without client_id', 'test-admin', 'test-admin', undefined],
  ])('records the actor and clientId of %s', async (_label, token, actor, clientId) => {
    const response = await call(token, 'POST', '/v1/admin/customers', { code: 'rbac_client', name: 'Client' });
    expect(response.statusCode).toBe(200);
    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'CUSTOMER_CREATED' } });
    expect(event.actor).toBe(actor);
    expect((event.metadata as Record<string, unknown>).clientId).toBe(clientId);
  });

  it('LICENSE_CREATED records the full commercial terms', async () => {
    const validFrom = new Date(Date.now() + DAY).toISOString();
    const validUntil = new Date(Date.now() + 40 * DAY).toISOString();
    const terms = {
      customerId: s.customer.id,
      productId: s.product.id,
      edition: 'ENTERPRISE',
      validFrom,
      validUntil,
      activationLimit: 7,
      offlineGraceHours: 48,
      entitlements: [{ feature: 'fleet.tracking', enabled: true }, { feature: 'fleet.billing', enabled: false }],
      limits: [{ name: 'max_users', value: 250 }],
    };

    const response = await call('test-scope-admin', 'POST', '/v1/admin/licenses', terms);

    expect(response.statusCode).toBe(200);
    const created = JSON.parse(response.body);
    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'LICENSE_CREATED' } });
    expect(event.metadata).toEqual({
      ...terms,
      licenseId: created.id,
      keyPrefix: created.keyPrefix,
      clientId: 'test-scope-client',
    });
  });

  it('LICENSE_CREATED records empty entitlements and limits when none are given', async () => {
    const response = await call('test-admin', 'POST', '/v1/admin/licenses', {
      customerId: s.customer.id, productId: s.product.id, edition: 'STARTER', activationLimit: 1,
      validUntil: new Date(Date.now() + 30 * DAY).toISOString(),
    });
    expect(response.statusCode).toBe(200);
    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'LICENSE_CREATED' } });
    expect(event.metadata).toMatchObject({ offlineGraceHours: 72, entitlements: [], limits: [] });
  });

  it('LICENSE_UPDATED records the previous terms next to the updates', async () => {
    const updates = { activationLimit: 9, offlineGraceHours: 12, validUntil: new Date(Date.now() + 99 * DAY).toISOString() };

    const response = await call('test-admin', 'PATCH', `/v1/admin/licenses/${s.license.id}`, updates);

    expect(response.statusCode).toBe(200);
    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'LICENSE_UPDATED' } });
    expect(event.metadata).toEqual({
      updates,
      previous: {
        validFrom: s.license.validFrom.toISOString(),
        validUntil: s.license.validUntil.toISOString(),
        activationLimit: s.license.activationLimit,
        offlineGraceHours: s.license.offlineGraceHours,
      },
    });
  });

  it('CUSTOMER_UPDATED records the previous name and status', async () => {
    const response = await call('test-admin', 'PATCH', `/v1/admin/customers/${s.customer.id}`, { name: 'Renamed', status: 'SUSPENDED' });

    expect(response.statusCode).toBe(200);
    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'CUSTOMER_UPDATED' } });
    expect(event.metadata).toEqual({
      customerId: s.customer.id,
      updates: { name: 'Renamed', status: 'SUSPENDED' },
      previous: { name: s.customer.name, status: 'ACTIVE' },
    });
  });
});

describe('license state transitions', () => {
  beforeEach(reset);

  const statusOf = async (id: string) => (await prisma.license.findUniqueOrThrow({ where: { id } })).status;
  const future = () => new Date(Date.now() + 90 * DAY).toISOString();

  it.each([
    ['resume', 'ACTIVE'],
    ['resume', 'REVOKED'],
    ['suspend', 'REVOKED'],
    ['suspend', 'SUSPENDED'],
    ['revoke', 'REVOKED'],
    ['extend', 'REVOKED'],
  ] as const)('%s on a %s license answers 409 and changes nothing', async (action, status) => {
    const { license } = await seed({ licenseStatus: status });
    const payload = action === 'extend' ? { validUntil: future() } : undefined;

    const response = await call('test-super-admin', 'POST', `/v1/admin/licenses/${license.id}/${action}`, payload);

    expect(response.statusCode).toBe(409);
    expect(JSON.parse(response.body).code).toBe('INVALID_STATE_TRANSITION');
    expect(await statusOf(license.id)).toBe(status);
    expect(await prisma.licenseEvent.count()).toBe(0);
  });

  it('waits for the license row lock and decides on the row as committed by the lock holder', async () => {
    const { license } = await seed();

    // The uncommitted revoke holds the row: suspend must queue behind it, then see REVOKED. Without the lock it
    // would read the committed ACTIVE row, pass the guard, wait only at its UPDATE and overwrite REVOKED.
    const { pending } = await prisma.$transaction(async (tx) => {
      await tx.license.update({ where: { id: license.id }, data: { status: 'REVOKED' } });
      const pending = call('test-admin', 'POST', `/v1/admin/licenses/${license.id}/suspend`);
      await waitForLockWait();
      return { pending };
    });
    const response = await pending;

    expect(response.statusCode).toBe(409);
    expect(JSON.parse(response.body).code).toBe('INVALID_STATE_TRANSITION');
    expect(await statusOf(license.id)).toBe('REVOKED');
    expect(await prisma.licenseEvent.count()).toBe(0);
  });

  it('PATCH on a REVOKED license answers 409 and changes nothing (REVOKED is terminal)', async () => {
    const { license } = await seed({ licenseStatus: 'REVOKED' });

    const response = await call('test-super-admin', 'PATCH', `/v1/admin/licenses/${license.id}`, { activationLimit: 50 });

    expect(response.statusCode).toBe(409);
    expect(JSON.parse(response.body).code).toBe('INVALID_STATE_TRANSITION');
    expect(await prisma.license.findUniqueOrThrow({ where: { id: license.id } })).toEqual(license);
    expect(await prisma.licenseEvent.count()).toBe(0);
  });

  it('suspend sets suspendedAt and resume clears it', async () => {
    const { license } = await seed();

    const suspended = await call('test-admin', 'POST', `/v1/admin/licenses/${license.id}/suspend`);
    expect(suspended.statusCode).toBe(200);
    expect(JSON.parse(suspended.body).suspendedAt).not.toBeNull();

    const resumed = await call('test-admin', 'POST', `/v1/admin/licenses/${license.id}/resume`);
    expect(resumed.statusCode).toBe(200);
    expect(JSON.parse(resumed.body)).toMatchObject({ status: 'ACTIVE', suspendedAt: null });
  });

  it('revoke stores revokedAt and the reason, and a second revoke answers 409', async () => {
    const { license } = await seed({ licenseStatus: 'SUSPENDED' });

    const first = await call('test-super-admin', 'POST', `/v1/admin/licenses/${license.id}/revoke`, { reason: 'Fraud confirmed' });
    expect(first.statusCode).toBe(200);
    const row = await prisma.license.findUniqueOrThrow({ where: { id: license.id } });
    expect(row).toMatchObject({ status: 'REVOKED', revocationReason: 'Fraud confirmed' });
    expect(row.revokedAt).toBeInstanceOf(Date);
    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'LICENSE_REVOKED' } });
    expect(event.metadata).toEqual({ previousStatus: 'SUSPENDED', reason: 'Fraud confirmed' });

    const second = await call('test-super-admin', 'POST', `/v1/admin/licenses/${license.id}/revoke`);
    expect(second.statusCode).toBe(409);
    expect(JSON.parse(second.body).code).toBe('INVALID_STATE_TRANSITION');
  });

  it('revoke without a body stores no reason', async () => {
    const { license } = await seed();
    const response = await call('test-super-admin', 'POST', `/v1/admin/licenses/${license.id}/revoke`);
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.body)).toMatchObject({ status: 'REVOKED', revocationReason: null });
  });

  it('extend keeps reactivating an EXPIRED license', async () => {
    const { license } = await seed({ licenseStatus: 'EXPIRED' });
    const response = await call('test-admin', 'POST', `/v1/admin/licenses/${license.id}/extend`, { validUntil: future() });
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.body).status).toBe('ACTIVE');
  });
});

describe('installation state transitions', () => {
  beforeEach(reset);

  const post = (id: string, action: string, token = 'test-support') =>
    call(token, 'POST', `/v1/admin/installations/${id}/${action}`);
  const rowOf = (id: string) => prisma.installation.findUniqueOrThrow({ where: { id } });

  it.each([
    ['deactivate', 'DEACTIVATED'],
    ['reactivate', 'ACTIVE'],
    ['block', 'DEACTIVATED'],
    ['block', 'BLOCKED'],
  ] as const)('%s on a %s installation answers 409', async (action, status) => {
    const { installation } = await seed({ installationStatus: status });
    const response = await post(installation.id, action);
    expect(response.statusCode).toBe(409);
    expect(JSON.parse(response.body).code).toBe('INVALID_STATE_TRANSITION');
    expect((await rowOf(installation.id)).status).toBe(status);
  });

  it('deactivate sets deactivatedAt and reactivate clears it', async () => {
    const { installation } = await seed();

    expect((await post(installation.id, 'deactivate')).statusCode).toBe(200);
    expect((await rowOf(installation.id)).deactivatedAt).toBeInstanceOf(Date);

    expect((await post(installation.id, 'reactivate')).statusCode).toBe(200);
    expect(await rowOf(installation.id)).toMatchObject({ status: 'ACTIVE', deactivatedAt: null });
  });

  it('reactivating a DEACTIVATED installation needs a free slot', async () => {
    const { license, installation } = await seed({ installationStatus: 'DEACTIVATED', activationLimit: 1 });
    await addInstallation(license.id, 'ACTIVE');

    const response = await post(installation.id, 'reactivate');

    expect(response.statusCode).toBe(409);
    expect(JSON.parse(response.body).code).toBe('LICENSE_ACTIVATION_LIMIT_REACHED');
    expect((await rowOf(installation.id)).status).toBe('DEACTIVATED');
  });

  it('a BLOCKED installation keeps its slot, so it can be reactivated on a full license', async () => {
    const { installation } = await seed({ installationStatus: 'BLOCKED', activationLimit: 1 });
    // Unblocking needs license.installation.unblock, which SUPPORT lacks (D13)
    expect((await post(installation.id, 'reactivate', 'test-admin')).statusCode).toBe(200);
    expect((await rowOf(installation.id)).status).toBe('ACTIVE');
  });

  it('a SUSPICIOUS installation can be blocked', async () => {
    const { installation } = await seed({ installationStatus: 'SUSPICIOUS' });
    expect((await post(installation.id, 'block')).statusCode).toBe(200);
    expect((await rowOf(installation.id)).status).toBe('BLOCKED');
  });
});

describe('admin input validation', () => {
  let s: Seed;

  beforeEach(async () => {
    await reset();
    s = await seed();
  });

  const iso = (offsetMs: number) => new Date(Date.now() + offsetMs).toISOString();
  const createLicense = (body: object) => call('test-admin', 'POST', '/v1/admin/licenses', {
    customerId: s.customer.id, productId: s.product.id, edition: 'STARTER', activationLimit: 1, ...body,
  });

  // One clock read: two iso() calls can land on different milliseconds
  const inFiveDays = iso(5 * DAY);

  it.each([
    ['validUntil in the past', { validUntil: iso(-DAY) }],
    ['validUntil in the past after an earlier validFrom', { validFrom: iso(-10 * DAY), validUntil: iso(-DAY) }],
    ['validUntil before validFrom', { validFrom: iso(10 * DAY), validUntil: iso(5 * DAY) }],
    ['validUntil equal to validFrom', { validFrom: inFiveDays, validUntil: inFiveDays }],
  ])('create license rejects %s', async (_label, body) => {
    const response = await createLicense(body);
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
    expect(await prisma.license.count()).toBe(1);
  });

  it.each([
    ['validUntil before the stored validFrom', { validUntil: iso(-2 * DAY) }],
    ['validFrom after the stored validUntil', { validFrom: iso(60 * DAY) }],
    ['both bounds crossed', { validFrom: iso(10 * DAY), validUntil: iso(5 * DAY) }],
  ])('PATCH license rejects %s (checked on the merged row)', async (_label, body) => {
    const response = await call('test-admin', 'PATCH', `/v1/admin/licenses/${s.license.id}`, body);
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
  });

  it('PATCH license cannot lower activationLimit below the installations holding a slot', async () => {
    await addInstallation(s.license.id, 'BLOCKED');
    await addInstallation(s.license.id, 'DEACTIVATED');
    const patch = (activationLimit: number) => call('test-admin', 'PATCH', `/v1/admin/licenses/${s.license.id}`, { activationLimit });

    const below = await patch(1);
    expect(below.statusCode).toBe(409);
    expect(JSON.parse(below.body).code).toBe('ACTIVATION_LIMIT_BELOW_ACTIVE');

    expect((await patch(2)).statusCode).toBe(200);
  });

  it('extend rejects a validUntil that is not in the future', async () => {
    const response = await call('test-admin', 'POST', `/v1/admin/licenses/${s.license.id}/extend`, { validUntil: iso(-DAY) });
    expect(response.statusCode).toBe(400);
  });

  it('enforcement-level rejects a value outside report/readonly/full', async () => {
    const response = await call('test-super-admin', 'PATCH', `/v1/admin/licenses/${s.license.id}/enforcement-level`, { enforcementLevel: 'enforce' });
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
    expect((await prisma.license.findUniqueOrThrow({ where: { id: s.license.id } })).enforcementLevel).toBe('report');
  });

  it('revoke rejects a reason over 500 characters', async () => {
    const response = await call('test-super-admin', 'POST', `/v1/admin/licenses/${s.license.id}/revoke`, { reason: 'x'.repeat(501) });
    expect(response.statusCode).toBe(400);
    expect((await prisma.license.findUniqueOrThrow({ where: { id: s.license.id } })).status).toBe('ACTIVE');
  });

  it.each([
    'severity=BOGUS',
    `type=${'x'.repeat(129)}`,
    `licenseId=${'x'.repeat(65)}`,
    `installationId=${'x'.repeat(65)}`,
    'licenseId=',
  ])('GET /events rejects %s', async (query) => {
    const response = await call('test-auditor', 'GET', `/v1/admin/events?${query}`);
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
  });

  it.each([
    ['GET', '/v1/admin/customers/:id'],
    ['GET', '/v1/admin/licenses/:id'],
    ['POST', '/v1/admin/licenses/:id/suspend'],
    ['POST', '/v1/admin/installations/:id/block'],
  ] as const)('%s %s rejects an id longer than 64 characters', async (method, url) => {
    const response = await call('test-super-admin', method, url.replace(':id', 'x'.repeat(65)));
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
  });

  // Postgres TEXT/JSONB cannot hold NUL: before validation these reached Prisma and came back as 500s.
  it.each([
    ['an id param', 'GET', '/v1/admin/licenses/abc%00def'],
    ['an events filter', 'GET', '/v1/admin/events?type=X%00Y'],
    ['an events id filter', 'GET', '/v1/admin/events?licenseId=%00'],
    ['a cursor', 'GET', '/v1/admin/customers?cursor=a%00b'],
  ] as const)('rejects a NUL character in %s', async (_label, method, url) => {
    const response = await call('test-super-admin', method, url);
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
  });

  const validLicense = () => ({
    customerId: s.customer.id, productId: s.product.id, edition: 'STARTER', activationLimit: 1,
    validUntil: iso(30 * DAY),
  });

  it.each([
    ['a customer code over 64 chars', '/v1/admin/customers', () => ({ code: 'c'.repeat(65), name: 'N' })],
    ['a customer name over 200 chars', '/v1/admin/customers', () => ({ code: 'c_long_name', name: 'n'.repeat(201) })],
    ['a NUL in a customer name', '/v1/admin/customers', () => ({ code: 'c_nul', name: 'a\u0000b' })],
    ['a product code over 64 chars', '/v1/admin/products', () => ({ code: 'p'.repeat(65), name: 'N' })],
    // Installations sign the product code (printable ASCII only): any other product could never be activated
    ['a non-ASCII product code', '/v1/admin/products', () => ({ code: 'qbus-caf\u00e9', name: 'N' })],
    ['a newline in a product code', '/v1/admin/products', () => ({ code: 'qbus\nplatform', name: 'N' })],
    ['activationLimit over 100000', '/v1/admin/licenses', () => ({ ...validLicense(), activationLimit: 100_001 })],
    ['activationLimit 0', '/v1/admin/licenses', () => ({ ...validLicense(), activationLimit: 0 })],
    ['offlineGraceHours over 720', '/v1/admin/licenses', () => ({ ...validLicense(), offlineGraceHours: 721 })],
    ['a limit value over INT4', '/v1/admin/licenses', () => ({ ...validLicense(), limits: [{ name: 'l', value: 2_147_483_648 }] })],
    ['a feature over 128 chars', '/v1/admin/licenses', () => ({ ...validLicense(), entitlements: [{ feature: 'f'.repeat(129), enabled: true }] })],
    ['a NUL in a feature', '/v1/admin/licenses', () => ({ ...validLicense(), entitlements: [{ feature: 'f\u0000', enabled: true }] })],
    // A lone UTF-16 surrogate is not valid Unicode: Prisma would reject it with a 500 echoing the query
    ['a lone surrogate in a customer code', '/v1/admin/customers', () => ({ code: 'c_\ud800', name: 'N' })],
    ['a lone surrogate in a customer name', '/v1/admin/customers', () => ({ code: 'c_surrogate', name: 'a\udc00b' })],
    ['a lone surrogate in a product code', '/v1/admin/products', () => ({ code: '\ud800', name: 'N' })],
    ['a lone surrogate in a product name', '/v1/admin/products', () => ({ code: 'p_surrogate', name: '\udfff' })],
    ['a lone surrogate in a customerId', '/v1/admin/licenses', () => ({ ...validLicense(), customerId: '\ud800' })],
    ['a lone surrogate in a feature', '/v1/admin/licenses', () => ({ ...validLicense(), entitlements: [{ feature: 'f\ud800', enabled: true }] })],
    ['a lone surrogate in a limit name', '/v1/admin/licenses', () => ({ ...validLicense(), limits: [{ name: '\udc00', value: 1 }] })],
    ['201 entitlements', '/v1/admin/licenses', () => ({
      ...validLicense(), entitlements: Array.from({ length: 201 }, (_, i) => ({ feature: `f${i}`, enabled: true })),
    })],
    ['51 limits', '/v1/admin/licenses', () => ({
      ...validLicense(), limits: Array.from({ length: 51 }, (_, i) => ({ name: `l${i}`, value: 1 })),
    })],
    ['a duplicate feature', '/v1/admin/licenses', () => ({
      ...validLicense(), entitlements: [{ feature: 'f', enabled: true }, { feature: 'f', enabled: false }],
    })],
    ['a duplicate limit name', '/v1/admin/licenses', () => ({
      ...validLicense(), limits: [{ name: 'l', value: 1 }, { name: 'l', value: 2 }],
    })],
  ])('rejects %s with 400 and writes nothing', async (_label, url, body) => {
    const before = await Promise.all([prisma.customer.count(), prisma.product.count(), prisma.license.count()]);

    const response = await call('test-admin', 'POST', url, body());

    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
    expect(await Promise.all([prisma.customer.count(), prisma.product.count(), prisma.license.count()])).toEqual(before);
  });

  it('accepts the bounds themselves', async () => {
    const response = await call('test-admin', 'POST', '/v1/admin/licenses', {
      ...validLicense(),
      activationLimit: 100_000,
      offlineGraceHours: 720,
      limits: [{ name: 'l'.repeat(128), value: 2_147_483_647 }],
      entitlements: Array.from({ length: 200 }, (_, i) => ({ feature: `f${i}`, enabled: true })),
    });
    expect(response.statusCode).toBe(200);
  });

  it.each([
    ['activationLimit over 100000', { activationLimit: 100_001 }],
    ['offlineGraceHours over 720', { offlineGraceHours: 721 }],
  ])('PATCH license rejects %s', async (_label, body) => {
    const response = await call('test-admin', 'PATCH', `/v1/admin/licenses/${s.license.id}`, body);
    expect(response.statusCode).toBe(400);
  });

  const hugeFraction = `2030-01-01T00:00:00.${'1'.repeat(200_000)}Z`;

  it.each([
    ['create', 'POST', '/v1/admin/licenses', () => ({ ...validLicense(), validUntil: hugeFraction })],
    ['patch', 'PATCH', '/v1/admin/licenses/:id', () => ({ validUntil: hugeFraction })],
    ['extend', 'POST', '/v1/admin/licenses/:id/extend', () => ({ validUntil: hugeFraction })],
  ] as const)('%s rejects a datetime with 200k fractional digits', async (_label, method, url, body) => {
    const response = await call('test-admin', method, url.replace(':id', s.license.id), body());
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
  });

  it('stores normalised ISO timestamps in event metadata, not the raw strings', async () => {
    const patched = await call('test-admin', 'PATCH', `/v1/admin/licenses/${s.license.id}`, { validUntil: '2030-12-01T10:00:00.123456Z' });
    const extended = await call('test-admin', 'POST', `/v1/admin/licenses/${s.license.id}/extend`, { validUntil: '2031-01-01T00:00:00.5Z' });

    expect([patched.statusCode, extended.statusCode]).toEqual([200, 200]);
    const updated = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'LICENSE_UPDATED' } });
    expect(updated.metadata).toMatchObject({ updates: { validUntil: '2030-12-01T10:00:00.123Z' } });
    const extendedEvent = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'LICENSE_EXTENDED' } });
    expect(extendedEvent.metadata).toMatchObject({ newValidUntil: '2031-01-01T00:00:00.500Z' });
  });

  it('revoke rejects a NUL in the reason', async () => {
    const response = await call('test-super-admin', 'POST', `/v1/admin/licenses/${s.license.id}/revoke`, { reason: 'a\u0000b' });
    expect(response.statusCode).toBe(400);
    expect((await prisma.license.findUniqueOrThrow({ where: { id: s.license.id } })).status).toBe('ACTIVE');
  });

  it.each([
    ['a customer name update', 'PATCH', () => `/v1/admin/customers/${s.customer.id}`, { name: 'a\ud800' }],
    ['a revoke reason', 'POST', () => `/v1/admin/licenses/${s.license.id}/revoke`, { reason: '\udc00' }],
  ] as const)('rejects a lone surrogate in %s and changes nothing', async (_label, method, url, body) => {
    const response = await call('test-super-admin', method, url(), body);

    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
    expect((await prisma.customer.findUniqueOrThrow({ where: { id: s.customer.id } })).name).toBe(s.customer.name);
    expect((await prisma.license.findUniqueOrThrow({ where: { id: s.license.id } })).status).toBe('ACTIVE');
  });

  it('accepts a valid surrogate pair (emoji) in a customer name', async () => {
    const response = await call('test-admin', 'POST', '/v1/admin/customers', { code: 'c_emoji', name: 'Acme \u{1F600}' });

    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.body).name).toBe('Acme \u{1F600}');
  });
});

describe('admin list pagination', () => {
  beforeEach(reset);

  const ROWS = 7;
  const byNewest = { orderBy: [{ createdAt: 'desc' as const }, { id: 'desc' as const }] };

  // Each list: seeds ROWS matching rows (plus some that must not be listed) and returns its URL and expected ids.
  const LISTS: [string, () => Promise<{ url: string; ids: string[] }>][] = [
    ['customers', async () => {
      await prisma.customer.createMany({ data: Array.from({ length: ROWS }, (_, i) => ({ code: `page_c_${i}`, name: 'C' })) });
      return { url: '/v1/admin/customers', ids: (await prisma.customer.findMany(byNewest)).map((r) => r.id) };
    }],
    ['products', async () => {
      await prisma.product.createMany({ data: Array.from({ length: ROWS }, (_, i) => ({ code: `page_p_${i}`, name: 'P' })) });
      return { url: '/v1/admin/products', ids: (await prisma.product.findMany(byNewest)).map((r) => r.id) };
    }],
    ['licenses', async () => {
      const { customer, product } = await seed();
      await prisma.license.createMany({
        data: Array.from({ length: ROWS - 1 }, (_, i) => ({
          customerId: customer.id, productId: product.id, keyPrefix: 'LICN-PAGE', keyHash: `page_h_${i}`,
          edition: 'STARTER' as const, validFrom: new Date(), validUntil: new Date(Date.now() + DAY),
        })),
      });
      return { url: '/v1/admin/licenses', ids: (await prisma.license.findMany(byNewest)).map((r) => r.id) };
    }],
    ['license installations', async () => {
      const { license } = await seed();
      await seed(); // another license's installation must not be listed
      for (let i = 1; i < ROWS; i++) await addInstallation(license.id);
      const ids = (await prisma.installation.findMany({ ...byNewest, where: { licenseId: license.id } })).map((r) => r.id);
      return { url: `/v1/admin/licenses/${license.id}/installations`, ids };
    }],
    ['events', async () => {
      await prisma.licenseEvent.createMany({ data: Array.from({ length: ROWS }, () => ({ type: 'PAGE', severity: 'INFO' as const })) });
      await prisma.licenseEvent.create({ data: { type: 'OTHER', severity: 'INFO' } });
      return { url: '/v1/admin/events?type=PAGE', ids: (await prisma.licenseEvent.findMany({ ...byNewest, where: { type: 'PAGE' } })).map((r) => r.id) };
    }],
    ['fraud signals', async () => {
      await prisma.licenseEvent.createMany({ data: Array.from({ length: ROWS }, () => ({ type: 'PAGE', severity: 'CRITICAL' as const })) });
      await prisma.licenseEvent.create({ data: { type: 'NOT_FRAUD', severity: 'INFO' } });
      return { url: '/v1/admin/fraud/signals', ids: (await prisma.licenseEvent.findMany({ ...byNewest, where: { severity: 'CRITICAL' } })).map((r) => r.id) };
    }],
  ];

  it.each(LISTS)('%s: a limit/cursor walk returns every row once, newest first', async (_name, setup) => {
    const { url, ids } = await setup();
    expect(ids).toHaveLength(ROWS);

    const seen: string[] = [];
    const pageSizes: number[] = [];
    let cursor: string | undefined;
    do {
      const sep = url.includes('?') ? '&' : '?';
      const response = await call('test-super-admin', 'GET', `${url}${sep}limit=3${cursor ? `&cursor=${cursor}` : ''}`);
      expect(response.statusCode).toBe(200);
      const page: { id: string }[] = JSON.parse(response.body);
      pageSizes.push(page.length);
      seen.push(...page.map((r) => r.id));
      cursor = response.headers['x-next-cursor'] as string | undefined;
      if (cursor) expect(cursor).toBe(page[page.length - 1].id);
    } while (cursor);

    expect(pageSizes).toEqual([3, 3, 1]);
    expect(seen).toEqual(ids);
  });

  it('defaults to 100 rows and omits X-Next-Cursor on the last page', async () => {
    await prisma.customer.createMany({ data: Array.from({ length: 101 }, (_, i) => ({ code: `page_d_${i}`, name: 'C' })) });

    const first = await call('test-auditor', 'GET', '/v1/admin/customers');
    expect(JSON.parse(first.body)).toHaveLength(100);
    expect(first.headers['x-next-cursor']).toBeDefined();

    const last = await call('test-auditor', 'GET', `/v1/admin/customers?cursor=${first.headers['x-next-cursor']}`);
    expect(JSON.parse(last.body)).toHaveLength(1);
    expect(last.headers['x-next-cursor']).toBeUndefined();

    const all = await call('test-auditor', 'GET', '/v1/admin/customers?limit=500');
    expect(JSON.parse(all.body)).toHaveLength(101);
    expect(all.headers['x-next-cursor']).toBeUndefined();
  });

  it('sends no X-Next-Cursor when the last page is exactly full', async () => {
    await prisma.customer.createMany({ data: Array.from({ length: 6 }, (_, i) => ({ code: `page_full_${i}`, name: 'C' })) });

    const first = await call('test-auditor', 'GET', '/v1/admin/customers?limit=3');
    expect(first.headers['x-next-cursor']).toBeDefined();

    const second = await call('test-auditor', 'GET', `/v1/admin/customers?limit=3&cursor=${first.headers['x-next-cursor']}`);
    expect(JSON.parse(second.body)).toHaveLength(3);
    expect(second.headers['x-next-cursor']).toBeUndefined();
  });

  it('rejects an unknown (well-formed) cursor', async () => {
    await prisma.customer.create({ data: { code: 'page_unknown', name: 'C' } });
    const response = await call('test-auditor', 'GET', '/v1/admin/customers?cursor=no-such-id');
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body)).toEqual({ code: 'BAD_REQUEST', message: 'Invalid cursor.' });
  });

  it('rejects a cursor the active filter excludes, instead of silently dropping the next row', async () => {
    // Newest first: kept_new, excluded, kept_old. Paging after `excluded` would skip kept_old.
    const keptOld = await prisma.licenseEvent.create({ data: { type: 'KEPT', severity: 'INFO', createdAt: new Date(Date.now() - 3000) } });
    const excluded = await prisma.licenseEvent.create({ data: { type: 'OTHER', severity: 'INFO', createdAt: new Date(Date.now() - 2000) } });
    await prisma.licenseEvent.create({ data: { type: 'KEPT', severity: 'INFO', createdAt: new Date(Date.now() - 1000) } });

    const response = await call('test-auditor', 'GET', `/v1/admin/events?type=KEPT&cursor=${excluded.id}`);
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body)).toEqual({ code: 'BAD_REQUEST', message: 'Invalid cursor.' });

    // The same rows, unfiltered, page normally from that cursor
    const unfiltered = await call('test-auditor', 'GET', `/v1/admin/events?cursor=${excluded.id}`);
    expect(JSON.parse(unfiltered.body).map((e: { id: string }) => e.id)).toEqual([keptOld.id]);
  });

  it('rejects a cursor taken from another list', async () => {
    const { license } = await seed();
    const response = await call('test-auditor', 'GET', `/v1/admin/customers?cursor=${license.id}`);
    expect(response.statusCode).toBe(400);
  });

  it.each(['limit=0', 'limit=501', 'limit=abc', 'limit=1.5', 'limit=', 'cursor=', `cursor=${'x'.repeat(65)}`])(
    'rejects %s',
    async (query) => {
      const response = await call('test-auditor', 'GET', `/v1/admin/customers?${query}`);
      expect(response.statusCode).toBe(400);
      expect(JSON.parse(response.body).code).toBe('BAD_REQUEST');
    },
  );
});
