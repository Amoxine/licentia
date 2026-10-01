import { vi } from 'vitest';

// Stands in for Hydra's introspection endpoint; everything else hits the real fetch.
export function stubHydra() {
  const realFetch = globalThis.fetch;
  vi.stubGlobal('fetch', async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url !== 'http://hydra.test/oauth2/introspect') return realFetch(input, init);
    const token = new URLSearchParams(String(init?.body)).get('token');
    return Response.json(
      token === 'test-super-admin'
        ? { active: true, sub: 'test-admin', ext: { role: 'LICENSE_SUPER_ADMIN' } }
        : { active: false },
    );
  });
}

export function unstubHydra() {
  vi.unstubAllGlobals();
}
