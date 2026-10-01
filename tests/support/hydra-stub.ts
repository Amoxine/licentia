import { vi } from 'vitest';

let lastInit: RequestInit | undefined;

// The options of the most recent introspection request, for asserting how the app calls Hydra.
export function lastIntrospectInit() {
  return lastInit;
}

// Stands in for Hydra's introspection endpoint; everything else hits the real fetch.
export function stubHydra() {
  const realFetch = globalThis.fetch;
  vi.stubGlobal('fetch', async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url !== 'http://hydra.test/oauth2/introspect') return realFetch(input, init);
    lastInit = init;
    const token = new URLSearchParams(String(init?.body)).get('token');
    const superAdmin = {
      active: true,
      token_use: 'access_token',
      sub: 'test-admin',
      aud: ['licentia-admin'],
      ext: { role: 'LICENSE_SUPER_ADMIN' },
    };
    if (token === 'test-super-admin') return Response.json(superAdmin);
    if (token === 'test-wrong-audience') return Response.json({ ...superAdmin, aud: ['some-other-audience'] });
    if (token === 'test-refresh-token') return Response.json({ ...superAdmin, token_use: 'refresh_token' });
    if (token === 'test-truthy-active') return Response.json({ ...superAdmin, active: 1 });
    return Response.json({ active: false });
  });
}

export function unstubHydra() {
  vi.unstubAllGlobals();
}
