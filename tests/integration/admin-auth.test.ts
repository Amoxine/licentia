import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { stubHydra, unstubHydra } from '../support/hydra-stub';

// src/config/env.ts reads process.env once at import, so each suite sets its env and loads a fresh app.
// env.ts is imported before prisma (via app) so a dev .env cannot re-add a deleted variable first.
async function loadApp() {
  vi.resetModules();
  const { app } = await import('../../src/app');
  const { prisma } = await import('../../src/shared/infrastructure/database/prisma');
  await app.ready();
  return { app, prisma };
}

describe('Admin authentication without Hydra configured', () => {
  let ctx: Awaited<ReturnType<typeof loadApp>>;
  const fetchSpy = vi.fn();

  beforeAll(async () => {
    delete process.env.HYDRA_ADMIN_URL;
    vi.stubGlobal('fetch', fetchSpy);
    ctx = await loadApp();
  });

  afterAll(async () => {
    vi.unstubAllGlobals();
    await ctx.app.close();
    await ctx.prisma.$disconnect();
  });

  it.each(['mock-admin-token', 'admin-token', 'test-super-admin'])(
    'should answer 503 ADMIN_AUTH_NOT_CONFIGURED for token %s and create nothing',
    async (token) => {
      const response = await ctx.app.inject({
        method: 'POST',
        url: '/v1/admin/customers',
        headers: { authorization: `Bearer ${token}` },
        payload: { code: `cust_noauth_${token}`, name: 'Should Not Exist' },
      });

      expect(response.statusCode).toBe(503);
      expect(JSON.parse(response.body).code).toBe('ADMIN_AUTH_NOT_CONFIGURED');
      expect(await ctx.prisma.customer.count({ where: { code: `cust_noauth_${token}` } })).toBe(0);
    },
  );

  it('should answer 503 even without an Authorization header, and never call an identity provider', async () => {
    const response = await ctx.app.inject({ method: 'GET', url: '/v1/admin/customers' });

    expect(response.statusCode).toBe(503);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe('Admin authentication audience check', () => {
  let ctx: Awaited<ReturnType<typeof loadApp>>;

  beforeAll(async () => {
    process.env.HYDRA_ADMIN_URL = 'http://hydra.test';
    process.env.HYDRA_AUDIENCE = 'licentia-admin';
    stubHydra();
    ctx = await loadApp();
  });

  afterAll(async () => {
    unstubHydra();
    await ctx.app.close();
    await ctx.prisma.$disconnect();
  });

  it('should accept a token whose aud includes HYDRA_AUDIENCE', async () => {
    const response = await ctx.app.inject({
      method: 'GET',
      url: '/v1/admin/customers',
      headers: { authorization: 'Bearer test-super-admin' },
    });

    expect(response.statusCode).toBe(200);
  });

  it('should reject a token issued for another audience', async () => {
    const response = await ctx.app.inject({
      method: 'GET',
      url: '/v1/admin/customers',
      headers: { authorization: 'Bearer test-wrong-audience' },
    });

    expect(response.statusCode).toBe(401);
    expect(JSON.parse(response.body)).toEqual({ code: 'UNAUTHORIZED', message: 'Token audience mismatch.' });
  });
});

describe('Admin authentication when the identity provider call fails', () => {
  let ctx: Awaited<ReturnType<typeof loadApp>>;
  const logged: string[] = [];

  beforeAll(async () => {
    process.env.HYDRA_ADMIN_URL = 'http://hydra.test';
    // fetch rejects with a message echoing credentials embedded in the URL, as undici does.
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(
        Object.assign(
          new TypeError('Request cannot be constructed from a URL that includes credentials: http://user:s3cret@hydra.test/oauth2/introspect'),
          { cause: { code: 'ECONNREFUSED' } },
        ),
      ),
    );
    // pino writes through process.stdout; capture it before the app (and its logger) exists.
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      logged.push(String(chunk));
      return true;
    });
    ctx = await loadApp();
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    await ctx.app.close();
    await ctx.prisma.$disconnect();
  });

  it('should answer 500 and log the failure without leaking the error message', async () => {
    const response = await ctx.app.inject({
      method: 'GET',
      url: '/v1/admin/customers',
      headers: { authorization: 'Bearer any-token' },
    });

    expect(response.statusCode).toBe(500);
    expect(JSON.parse(response.body).code).toBe('INTERNAL_SERVER_ERROR');

    const output = logged.join('');
    expect(output).toContain('Hydra introspection failed');
    expect(output).toContain('ECONNREFUSED');
    expect(output).not.toContain('s3cret');
    expect(output).not.toContain('any-token');
  });
});
