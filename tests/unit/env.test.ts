import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const repoRoot = path.resolve(__dirname, '../..');

// env.ts exits the process on invalid config, so it is exercised in a child with a clean, explicit env.
function bootEnv(overrides: Record<string, string | undefined>) {
  // BOOT_MS times only the config load, so node/tsx startup does not count against the speed assertions.
  const script =
    "const t = performance.now(); process.on('exit', () => console.error('BOOT_MS=' + Math.round(performance.now() - t))); require('./src/config/env')";
  const result = spawnSync(process.execPath, ['--import', 'tsx', '-e', script], {
    cwd: repoRoot,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      DATABASE_URL: 'postgresql://x:y@127.0.0.1:5440/dummy_test',
      LICENSE_SIGNING_PRIVATE_KEY_PATH: '/dummy/private.pem',
      LICENSE_SIGNING_PUBLIC_KEY_PATH: '/dummy/public.pem',
      ...overrides,
    },
  });
  return { status: result.status, stderr: result.stderr, bootMs: Number(/BOOT_MS=(\d+)/.exec(result.stderr)?.[1]) };
}

const production = {
  NODE_ENV: 'production',
  HYDRA_ADMIN_URL: 'http://hydra:4445',
  HYDRA_AUDIENCE: 'licentia-admin',
  REDIS_URL: 'redis://redis:6379',
  LICENSE_ISSUER: 'https://licentia.vendor.com',
};

describe('Production boot guard (src/config/env.ts)', () => {
  it('should boot in production when every required variable is valid', () => {
    expect(bootEnv(production).status).toBe(0);
  });

  it.each(['HYDRA_ADMIN_URL', 'HYDRA_AUDIENCE', 'REDIS_URL'])('should refuse to boot in production without %s', (key) => {
    const { status, stderr } = bootEnv({ ...production, [key]: undefined });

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
    ['HYDRA_AUDIENCE', '  '],
    ['HYDRA_AUDIENCE', ' licentia-admin'],
    ['HYDRA_AUDIENCE', 'licentia-admin '],
    ['REDIS_URL', ' '],
    ['REDIS_URL', ' redis://redis:6379'],
    ['REDIS_URL', 'redis://redis:6379 '],
  ])('should refuse to boot in production with %s=%j', (key, value) => {
    const { status, stderr } = bootEnv({ ...production, [key]: value });

    expect(status).toBe(1);
    expect(stderr).toContain(key);
    expect(stderr).not.toContain('s3cret');
  });

  it.each([
    ['leading dots', `https://${'.'.repeat(30_000)}x.example`],
    ['trailing dots', `https://x.example${'.'.repeat(30_000)}`],
  ])('should reject a LICENSE_ISSUER host with 30,000 %s in under a second', (_label, issuer) => {
    const { status, stderr, bootMs } = bootEnv({ ...production, LICENSE_ISSUER: issuer });

    expect(status).toBe(1);
    expect(stderr).toContain('LICENSE_ISSUER');
    expect(bootMs).toBeLessThan(1000);
  });

  it('should still boot in development without any of them', () => {
    expect(bootEnv({ NODE_ENV: 'development' }).status).toBe(0);
  });
});

describe('HEARTBEAT_MAX_SKEW_SECONDS (an integer from 30 to 3600)', () => {
  it.each(['0', '', '-300', 'Infinity', 'NaN', '1e9', '29', '3601', '300.5'])('should refuse to boot with %j', (value) => {
    const { status, stderr } = bootEnv({ NODE_ENV: 'development', HEARTBEAT_MAX_SKEW_SECONDS: value });

    expect(status).toBe(1);
    expect(stderr).toContain('HEARTBEAT_MAX_SKEW_SECONDS');
  });

  it.each(['30', '3600'])('should boot with %s', (value) => {
    expect(bootEnv({ NODE_ENV: 'development', HEARTBEAT_MAX_SKEW_SECONDS: value }).status).toBe(0);
  });
});
