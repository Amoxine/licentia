import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { stubHydra, unstubHydra, lastIntrospectInit, lastIntrospectUrl } from '../support/hydra-stub';
import { app } from '../../src/app';
import { prisma } from '../../src/shared/infrastructure/database/prisma';

describe('Vendor Administration Integration Tests', () => {
  const adminToken = 'test-super-admin';

  beforeAll(async () => {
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
  });

  describe('Authentication and Authorization Gating', () => {
    it('should reject requests without authorization header', async () => {
      const response = await app.inject({
        method: 'GET',
        url: '/v1/admin/customers',
      });

      expect(response.statusCode).toBe(401);
      const body = JSON.parse(response.body);
      expect(body.code).toBe('UNAUTHORIZED');
    });

    it('should reject requests with invalid token', async () => {
      const response = await app.inject({
        method: 'GET',
        url: '/v1/admin/customers',
        headers: {
          authorization: 'Bearer invalid-token',
        },
      });

      expect(response.statusCode).toBe(401);
    });

    it.each(['mock-admin-token', 'admin-token'])('should reject the former hardcoded token %s', async (token) => {
      const response = await app.inject({
        method: 'GET',
        url: '/v1/admin/customers',
        headers: { authorization: `Bearer ${token}` },
      });

      expect(response.statusCode).toBe(401);
      expect(JSON.parse(response.body).code).toBe('UNAUTHORIZED');
    });

    it('should introspect with a bounded, non-redirecting form POST', async () => {
      await app.inject({
        method: 'GET',
        url: '/v1/admin/customers',
        headers: { authorization: `Bearer ${adminToken}` },
      });

      // Hydra 2.x only answers under /admin; the legacy path 307-redirects, which the app refuses.
      expect(lastIntrospectUrl()).toBe('http://hydra.test/admin/oauth2/introspect');
      const init = lastIntrospectInit();
      expect(init?.method).toBe('POST');
      expect(new Headers(init?.headers).get('content-type')).toBe('application/x-www-form-urlencoded');
      expect(new URLSearchParams(String(init?.body)).get('token')).toBe(adminToken);
      expect(init?.redirect).toBe('error');
      expect(init?.signal).toBeInstanceOf(AbortSignal);
    });

    it.each([
      ['a refresh token Hydra reports as active', 'test-refresh-token'],
      ['a truthy but non-boolean active flag', 'test-truthy-active'],
    ])('should reject %s', async (_label, token) => {
      const response = await app.inject({
        method: 'GET',
        url: '/v1/admin/customers',
        headers: { authorization: `Bearer ${token}` },
      });

      expect(response.statusCode).toBe(401);
      expect(JSON.parse(response.body).code).toBe('UNAUTHORIZED');
    });
  });

  describe('Customer APIs', () => {
    it('should create and retrieve customers', async () => {
      // Create customer
      const createRes = await app.inject({
        method: 'POST',
        url: '/v1/admin/customers',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          code: 'cust_acme',
          name: 'Acme Corp',
        },
      });

      expect(createRes.statusCode).toBe(200);
      const customer = JSON.parse(createRes.body);
      expect(customer.id).toBeDefined();
      expect(customer.code).toBe('cust_acme');
      expect(customer.name).toBe('Acme Corp');

      // List customers
      const listRes = await app.inject({
        method: 'GET',
        url: '/v1/admin/customers',
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(listRes.statusCode).toBe(200);
      const list = JSON.parse(listRes.body);
      expect(list.length).toBe(1);
      expect(list[0].id).toBe(customer.id);

      // Get customer details
      const detailRes = await app.inject({
        method: 'GET',
        url: `/v1/admin/customers/${customer.id}`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(detailRes.statusCode).toBe(200);
      const detail = JSON.parse(detailRes.body);
      expect(detail.code).toBe('cust_acme');

      // Patch customer
      const patchRes = await app.inject({
        method: 'PATCH',
        url: `/v1/admin/customers/${customer.id}`,
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          name: 'Acme International',
          status: 'SUSPENDED',
        },
      });
      expect(patchRes.statusCode).toBe(200);
      const updated = JSON.parse(patchRes.body);
      expect(updated.name).toBe('Acme International');
      expect(updated.status).toBe('SUSPENDED');
    });
  });

  describe('Product APIs', () => {
    it('should create and list products', async () => {
      const createRes = await app.inject({
        method: 'POST',
        url: '/v1/admin/products',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          code: 'qbus-platform',
          name: 'QBUS Transit Management Platform',
        },
      });

      expect(createRes.statusCode).toBe(200);
      const product = JSON.parse(createRes.body);
      expect(product.id).toBeDefined();
      expect(product.code).toBe('qbus-platform');

      const listRes = await app.inject({
        method: 'GET',
        url: '/v1/admin/products',
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(listRes.statusCode).toBe(200);
      const list = JSON.parse(listRes.body);
      expect(list.length).toBe(1);
    });
  });

  describe('License Lifecycle and Operations APIs', () => {
    let customer: any;
    let product: any;

    beforeEach(async () => {
      // Seed customer
      customer = await prisma.customer.create({
        data: { code: 'cust_life', name: 'Lifecycle Customer' }
      });
      // Seed product
      product = await prisma.product.create({
        data: { code: 'qbus-platform-life', name: 'Lifecycle Product' }
      });
    });

    it('should support full license creation, updates, and lifecycle operations', async () => {
      const validUntil = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(); // 30 days out

      // 1. Create License
      const createRes = await app.inject({
        method: 'POST',
        url: '/v1/admin/licenses',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          customerId: customer.id,
          productId: product.id,
          validUntil,
          edition: 'ENTERPRISE',
          activationLimit: 3,
          entitlements: [
            { feature: 'fleet.management', enabled: true },
            { feature: 'fleet.live_tracking', enabled: false }
          ],
          limits: [
            { name: 'max_users', value: 250 },
            { name: 'max_vehicles', value: 50 }
          ]
        }
      });

      expect(createRes.statusCode).toBe(200);
      const license = JSON.parse(createRes.body);
      expect(license.id).toBeDefined();
      expect(license.licenseKey).toBeDefined(); // Must return clear key on create
      expect(license.licenseKey.startsWith('LICN-')).toBe(true);
      expect(license.keyPrefix).toBeDefined();
      expect(license.status).toBe('ACTIVE');

      // 2. Get license details
      const detailRes = await app.inject({
        method: 'GET',
        url: `/v1/admin/licenses/${license.id}`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(detailRes.statusCode).toBe(200);
      const detail = JSON.parse(detailRes.body);
      expect(detail.edition).toBe('ENTERPRISE');
      expect(detail.entitlements.length).toBe(2);
      expect(detail.limits.length).toBe(2);
      expect(detail.enforcementLevel).toBe('report'); // default

      // 3. Update license parameters
      const patchRes = await app.inject({
        method: 'PATCH',
        url: `/v1/admin/licenses/${license.id}`,
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          activationLimit: 10,
          offlineGraceHours: 96,
        }
      });
      expect(patchRes.statusCode).toBe(200);
      const patched = JSON.parse(patchRes.body);
      expect(patched.activationLimit).toBe(10);
      expect(patched.offlineGraceHours).toBe(96);

      // 3b. Set enforcement level (dedicated license.license.enforce route, not the general PATCH above)
      const enforceRes = await app.inject({
        method: 'PATCH',
        url: `/v1/admin/licenses/${license.id}/enforcement-level`,
        headers: { authorization: `Bearer ${adminToken}` },
        payload: { enforcementLevel: 'full' },
      });
      expect(enforceRes.statusCode).toBe(200);
      expect(JSON.parse(enforceRes.body).enforcementLevel).toBe('full');
      const enforceEvents = await prisma.licenseEvent.findMany({
        where: { licenseId: license.id, type: 'LICENSE_ENFORCEMENT_LEVEL_CHANGED' }
      });
      expect(enforceEvents).toHaveLength(1);
      expect(enforceEvents[0].metadata).toEqual({ previous: 'report', enforcementLevel: 'full' });

      // 4. Suspend License
      const suspendRes = await app.inject({
        method: 'POST',
        url: `/v1/admin/licenses/${license.id}/suspend`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(suspendRes.statusCode).toBe(200);
      const suspended = JSON.parse(suspendRes.body);
      expect(suspended.status).toBe('SUSPENDED');

      // Verify log event is recorded
      const eventsBeforeResume = await prisma.licenseEvent.findMany({
        where: { licenseId: license.id, type: 'LICENSE_SUSPENDED' }
      });
      expect(eventsBeforeResume.length).toBe(1);

      // 5. Resume License
      const resumeRes = await app.inject({
        method: 'POST',
        url: `/v1/admin/licenses/${license.id}/resume`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(resumeRes.statusCode).toBe(200);
      const resumed = JSON.parse(resumeRes.body);
      expect(resumed.status).toBe('ACTIVE');

      // 6. Revoke License
      const revokeRes = await app.inject({
        method: 'POST',
        url: `/v1/admin/licenses/${license.id}/revoke`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(revokeRes.statusCode).toBe(200);
      const revoked = JSON.parse(revokeRes.body);
      expect(revoked.status).toBe('REVOKED');

      // Set to EXPIRED in DB for extension test
      await prisma.license.update({
        where: { id: license.id },
        data: { status: 'EXPIRED' }
      });

      // 7. Extend License
      const nextYearIso = new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString();
      const extendRes = await app.inject({
        method: 'POST',
        url: `/v1/admin/licenses/${license.id}/extend`,
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          validUntil: nextYearIso,
        }
      });
      expect(extendRes.statusCode).toBe(200);
      const extended = JSON.parse(extendRes.body);
      expect(extended.status).toBe('ACTIVE'); // Reactivates expired licenses
      expect(new Date(extended.validUntil).toISOString()).toBe(nextYearIso);
    });
  });

  describe('Installation Management APIs', () => {
    let customer: any;
    let product: any;
    let license: any;
    let installation: any;

    beforeEach(async () => {
      customer = await prisma.customer.create({
        data: { code: 'cust_inst', name: 'Inst Customer' }
      });
      product = await prisma.product.create({
        data: { code: 'qbus-platform-inst', name: 'Inst Product' }
      });
      license = await prisma.license.create({
        data: {
          customerId: customer.id,
          productId: product.id,
          keyPrefix: 'LICN-1234',
          keyHash: 'dummyhash',
          edition: 'STARTER',
          validFrom: new Date(),
          validUntil: new Date(Date.now() + 30 * 24 * 3600 * 1000),
          activationLimit: 5,
        }
      });
      installation = await prisma.installation.create({
        data: {
          installationCode: 'inst_acme_1',
          licenseId: license.id,
          publicKey: 'dummy-pubkey',
          publicKeyThumbprint: 'dummy-thumbprint',
          status: 'ACTIVE',
        }
      });
    });

    it('should deactivate, reactivate, block, and list installations', async () => {
      // List license installations
      const listRes = await app.inject({
        method: 'GET',
        url: `/v1/admin/licenses/${license.id}/installations`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(listRes.statusCode).toBe(200);
      const list = JSON.parse(listRes.body);
      expect(list.length).toBe(1);
      expect(list[0].id).toBe(installation.id);

      // Deactivate installation
      const deactivateRes = await app.inject({
        method: 'POST',
        url: `/v1/admin/installations/${installation.id}/deactivate`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(deactivateRes.statusCode).toBe(200);
      const deactivated = JSON.parse(deactivateRes.body);
      expect(deactivated.status).toBe('DEACTIVATED');

      // Reactivate installation
      const reactivateRes = await app.inject({
        method: 'POST',
        url: `/v1/admin/installations/${installation.id}/reactivate`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(reactivateRes.statusCode).toBe(200);
      const reactivated = JSON.parse(reactivateRes.body);
      expect(reactivated.status).toBe('ACTIVE');

      // Block installation
      const blockRes = await app.inject({
        method: 'POST',
        url: `/v1/admin/installations/${installation.id}/block`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(blockRes.statusCode).toBe(200);
      const blocked = JSON.parse(blockRes.body);
      expect(blocked.status).toBe('BLOCKED');
    });
  });

  describe('Events & Anti-fraud Logs', () => {
    it('should retrieve events and fraud signals with query filter support', async () => {
      // Seed some events
      await prisma.licenseEvent.create({
        data: {
          type: 'LICENSE_SUSPENDED',
          severity: 'WARNING',
        }
      });
      await prisma.licenseEvent.create({
        data: {
          type: 'LEASE_SEQUENCE_ROLLBACK',
          severity: 'CRITICAL',
        }
      });
      await prisma.licenseEvent.create({
        data: {
          type: 'CUSTOMER_CREATED',
          severity: 'INFO',
        }
      });

      // Get all events
      const eventsRes = await app.inject({
        method: 'GET',
        url: '/v1/admin/events',
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(eventsRes.statusCode).toBe(200);
      const events = JSON.parse(eventsRes.body);
      expect(events.length).toBe(3);

      // Get with query filter
      const filterRes = await app.inject({
        method: 'GET',
        url: '/v1/admin/events?severity=WARNING',
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(filterRes.statusCode).toBe(200);
      const filtered = JSON.parse(filterRes.body);
      expect(filtered.length).toBe(1);
      expect(filtered[0].type).toBe('LICENSE_SUSPENDED');

      // Get fraud signals (CRITICAL + specific anti-fraud types)
      const fraudRes = await app.inject({
        method: 'GET',
        url: '/v1/admin/fraud/signals',
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(fraudRes.statusCode).toBe(200);
      const fraud = JSON.parse(fraudRes.body);
      expect(fraud.length).toBe(1);
      expect(fraud[0].type).toBe('LEASE_SEQUENCE_ROLLBACK');
    });
  });
});
