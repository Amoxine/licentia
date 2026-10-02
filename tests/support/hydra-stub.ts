import { vi } from 'vitest';

const INTROSPECT_URL = 'http://hydra.test/admin/oauth2/introspect';

let lastUrl: string | undefined;
let lastInit: RequestInit | undefined;

// The URL and options of the most recent request to the stubbed Hydra, for asserting how the app calls it.
export function lastIntrospectUrl() {
  return lastUrl;
}

export function lastIntrospectInit() {
  return lastInit;
}

// Stands in for Hydra's admin API; requests to any other host hit the real fetch.
export function stubHydra() {
  const realFetch = globalThis.fetch;
  vi.stubGlobal('fetch', async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    if (!url.startsWith('http://hydra.test/')) return realFetch(input, init);
    lastUrl = url;
    lastInit = init;
    // Like Hydra 2.x: only /admin/oauth2/introspect answers; the legacy path is a redirect to it.
    if (url !== INTROSPECT_URL) return new Response(null, { status: 307, headers: { location: '/admin/oauth2/introspect' } });
    const token = new URLSearchParams(String(init?.body)).get('token') ?? '';
    return Response.json(Object.hasOwn(TOKENS, token) ? TOKENS[token] : { active: false });
  });
}

export function unstubHydra() {
  vi.unstubAllGlobals();
}

const base = { active: true, token_use: 'access_token', aud: ['licentia-admin'] };
const superAdmin = { ...base, sub: 'test-super-admin', ext: { role: 'LICENSE_SUPER_ADMIN' } };

// Hydra's client_credentials tokens: sub === client_id, roles in scope, no ext.
const machine = (clientId: string, scope: string) => ({ ...base, sub: clientId, client_id: clientId, scope });

// Introspection responses by token. The sub of each role token is the token itself.
export const TOKENS: Record<string, unknown> = {
  'test-super-admin': superAdmin,
  'test-admin': { ...base, sub: 'test-admin', ext: { role: 'LICENSE_ADMIN' } },
  'test-support': { ...base, sub: 'test-support', ext: { role: 'LICENSE_SUPPORT' } },
  'test-auditor': { ...base, sub: 'test-auditor', ext: { role: 'LICENSE_AUDITOR' } },
  'test-unknown-role': { ...base, sub: 'test-unknown-role', ext: { role: 'LICENSE_VIEWER' } },
  'test-scope-admin': machine('test-scope-client', 'openid LICENSE_ADMIN'),
  'test-scope-multi': machine('test-scope-multi', 'LICENSE_AUDITOR LICENSE_SUPPORT'),
  // A user token whose client asked for an admin scope: scopes on user tokens grant nothing.
  'test-user-scope-admin': { ...base, sub: 'user-1', client_id: 'ui-client', scope: 'LICENSE_SUPER_ADMIN' },
  // A present ext.role, even empty, is the only role source: the machine scope is ignored.
  'test-empty-ext-role': { ...machine('test-empty-ext-role', 'LICENSE_SUPER_ADMIN'), ext: { role: '' } },
  'test-ext-vs-scope': { ...machine('test-ext-vs-scope', 'LICENSE_SUPER_ADMIN'), ext: { role: 'LICENSE_AUDITOR' } },
  'test-scope-not-string': { ...machine('test-scope-not-string', 'x'), scope: ['LICENSE_SUPER_ADMIN'] },
  'test-both-ids': { ...base, sub: 'u-1', client_id: 'c-1', ext: { role: 'LICENSE_ADMIN' } },
  'test-client-only': { ...base, client_id: 'test-client-only', ext: { role: 'LICENSE_ADMIN' } },
  'test-no-sub': { ...base, ext: { role: 'LICENSE_SUPER_ADMIN' } },
  'test-null-body': null,
  'test-wrong-audience': { ...superAdmin, aud: ['some-other-audience'] },
  'test-refresh-token': { ...superAdmin, token_use: 'refresh_token' },
  'test-truthy-active': { ...superAdmin, active: 1 },
};
