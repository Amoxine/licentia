import { describe, it, expect, vi } from 'vitest';
import { spawn } from 'node:child_process';
import path from 'node:path';

// Each case starts node + tsx: on a loaded machine that takes far longer than vitest's 5 s default.
vi.setConfig({ testTimeout: 60_000 });

const repoRoot = path.resolve(__dirname, '../..');

// env.ts exits the process on invalid config, so it is exercised in a child with a clean, explicit env. Children are
// spawned asynchronously so the (concurrent) cases below overlap their node/tsx startup.
function bootEnv(overrides: Record<string, string | undefined>) {
  // BOOT_MS times only the config load, so node/tsx startup does not count against the speed assertion.
  const script =
    "const t = performance.now(); process.on('exit', () => console.error('BOOT_MS=' + Math.round(performance.now() - t))); require('./src/config/env')";
  const child = spawn(process.execPath, ['--import', 'tsx', '-e', script], {
    cwd: repoRoot,
    stdio: ['ignore', 'ignore', 'pipe'],
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      DATABASE_URL: 'postgresql://x:y@127.0.0.1:5440/dummy_test',
      LICENSE_SIGNING_PRIVATE_KEY_PATH: '/dummy/private.pem',
      LICENSE_SIGNING_PUBLIC_KEY_PATH: '/dummy/public.pem',
      ...overrides,
    },
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk; });
  return new Promise<{ status: number | null; stderr: string; bootMs: number }>((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stderr, bootMs: Number(/BOOT_MS=(\d+)/.exec(stderr)?.[1]) }));
  });
}

const production = {
  NODE_ENV: 'production',
  HYDRA_ADMIN_URL: 'http://hydra:4445',
  HYDRA_AUDIENCE: 'licentia-admin',
  REDIS_URL: 'redis://redis:6379',
  LICENSE_ISSUER: 'https://licentia.vendor.com',
};

describe.concurrent('Production boot guard (src/config/env.ts)', () => {
  it('should boot in production when every required variable is valid', async () => {
    expect((await bootEnv(production)).status).toBe(0);
  });

  it.each(['HYDRA_ADMIN_URL', 'HYDRA_AUDIENCE', 'REDIS_URL'])('should refuse to boot in production without %s', async (key) => {
    const { status, stderr } = await bootEnv({ ...production, [key]: undefined });

    expect(status).toBe(1);
    expect(stderr).toContain(key);
  });

  it.each([
    ['LICENSE_ISSUER', undefined],
    ['LICENSE_ISSUER', 'https://licentia.example'],
    ['LICENSE_ISSUER', 'https://x.example.'],
    ['LICENSE_ISSUER', 'https://x.example...'],
    ['LICENSE_ISSUER', 'https://licentia.vendor.test'],
    ['LICENSE_ISSUER', 'https://licentia.invalid'],
    ['LICENSE_ISSUER', 'https://licentia.localhost'],
    ['LICENSE_ISSUER', 'https://localhost'],
    ['LICENSE_ISSUER', 'https://example'],
    ['LICENSE_ISSUER', 'http://licentia.vendor.com'],
    ['LICENSE_ISSUER', ' https://licentia.vendor.com'],
    ['LICENSE_ISSUER', 'https://licentia.vendor.com '],
    ['LICENSE_ISSUER', 'not a url'],
    ['LICENSE_ISSUER', 'https://admin:s3cret@licentia.vendor.com'],
    ['HYDRA_ADMIN_URL', ' '],
    ['HYDRA_ADMIN_URL', 'not a url'],
    ['HYDRA_ADMIN_URL', 'ftp://hydra:4445'],
    ['HYDRA_ADMIN_URL', 'http://admin:s3cret@hydra:4445'],
    ['HYDRA_ADMIN_URL', 'http://:s3cret@hydra:4445'],
    ['HYDRA_ADMIN_URL', ' http://hydra:4445'],
    ['HYDRA_ADMIN_URL', 'http://hydra:4445 '],
    ['HYDRA_ADMIN_URL', 'http://hydra:4445?x=1'],
    ['HYDRA_ADMIN_URL', 'http://hydra:4445/?'],
    ['HYDRA_ADMIN_URL', 'http://hydra:4445#frag'],
    // The admin root only: Hydra answers `//admin/...` with a 307 and `/admin/admin/...` with a 404
    ['HYDRA_ADMIN_URL', 'http://hydra:4445/'],
    ['HYDRA_ADMIN_URL', 'http://hydra:4445/admin'],
    ['HYDRA_ADMIN_URL', 'http://hydra:4445/admin/'],
    ['HYDRA_ADMIN_URL', 'https://iam.vendor.com/hydra'],
    ['HYDRA_AUDIENCE', '  '],
    ['HYDRA_AUDIENCE', ' licentia-admin'],
    ['HYDRA_AUDIENCE', 'licentia-admin '],
    ['REDIS_URL', ' '],
    ['REDIS_URL', ' redis://redis:6379'],
    ['REDIS_URL', 'redis://redis:6379 '],
  ])('should refuse to boot in production with %s=%j', async (key, value) => {
    const { status, stderr } = await bootEnv({ ...production, [key]: value });

    expect(status).toBe(1);
    expect(stderr).toContain(key);
    expect(stderr).not.toContain('s3cret');
  });

  it.each(['http://hydra:4445', 'https://hydra.internal:4445'])('should boot in production with HYDRA_ADMIN_URL=%s', async (url) => {
    expect((await bootEnv({ ...production, HYDRA_ADMIN_URL: url })).status).toBe(0);
  });

  it('should still boot in development without any of them', async () => {
    expect((await bootEnv({ NODE_ENV: 'development' })).status).toBe(0);
  });
});

// Not concurrent, so the timing is the config load alone. The bound is loose (a load takes ~0.1 s; a host scan that is
// quadratic in the dots takes far longer): it guards against pathological scans, not speed under machine load.
describe('LICENSE_ISSUER host scan', () => {
  it.each([
    ['leading dots', `https://${'.'.repeat(30_000)}x.example`],
    ['trailing dots', `https://x.example${'.'.repeat(30_000)}`],
  ])('should reject a LICENSE_ISSUER host with 30,000 %s without a pathological scan', async (_label, issuer) => {
    const { status, stderr, bootMs } = await bootEnv({ ...production, LICENSE_ISSUER: issuer });

    expect(status).toBe(1);
    expect(stderr).toContain('LICENSE_ISSUER');
    expect(bootMs).toBeLessThan(10_000);
  });
});

// Integer settings: [variable, refused values, accepted values]
describe.concurrent.each([
  ['HEARTBEAT_MAX_SKEW_SECONDS', ['0', '', '-300', 'Infinity', 'NaN', '1e9', '29', '3601', '300.5'], ['30', '3600']],
  ['LICENSE_LEASE_HOURS', ['0', '169', 'abc', '', '-1', '1.5'], ['1', '168']],
  ['LICENSE_RENEWAL_INTERVAL_MINUTES', ['0', '1441', 'abc', '', '29.5'], ['1', '1439']],
  ['LICENSE_DEFAULT_GRACE_HOURS', ['-1', '721', 'abc', '1.5'], ['0', '720']],
])('%s bounds', (variable, refused, accepted) => {
  it.each(refused)('should refuse to boot with %j', async (value) => {
    const { status, stderr } = await bootEnv({ NODE_ENV: 'development', [variable]: value });

    expect(status).toBe(1);
    expect(stderr).toContain(variable);
  });

  it.each(accepted)('should boot with %s', async (value) => {
    // A long lease, so these interval values stay below the lease lifetime
    expect((await bootEnv({ NODE_ENV: 'development', LICENSE_LEASE_HOURS: '168', [variable]: value })).status).toBe(0);
  });
});

describe.concurrent('LICENSE_RENEWAL_INTERVAL_MINUTES must be shorter than the lease lifetime', () => {
  it.each([
    ['1', '60'],
    ['1', '61'],
    ['24', '1440'],
  ])('should refuse to boot with LICENSE_LEASE_HOURS=%s and LICENSE_RENEWAL_INTERVAL_MINUTES=%s', async (hours, minutes) => {
    const { status, stderr } = await bootEnv({ NODE_ENV: 'development', LICENSE_LEASE_HOURS: hours, LICENSE_RENEWAL_INTERVAL_MINUTES: minutes });

    expect(status).toBe(1);
    expect(stderr).toContain('LICENSE_RENEWAL_INTERVAL_MINUTES must be shorter than LICENSE_LEASE_HOURS');
  });

  it.each([['1', '59'], ['24', '1439']])('should boot with LICENSE_LEASE_HOURS=%s and LICENSE_RENEWAL_INTERVAL_MINUTES=%s', async (hours, minutes) => {
    expect((await bootEnv({ NODE_ENV: 'development', LICENSE_LEASE_HOURS: hours, LICENSE_RENEWAL_INTERVAL_MINUTES: minutes })).status).toBe(0);
  });
});
