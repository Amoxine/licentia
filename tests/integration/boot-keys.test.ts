import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

// Each case imports the whole app afresh (or starts a server process): slow on a loaded machine.
vi.setConfig({ hookTimeout: 60_000, testTimeout: 60_000 });

// src/config/env.ts reads the environment when it is first imported, so each case sets the key paths and then imports
// the app into a fresh module registry.
describe('Boot with bad authority signing keys', () => {
  const saved = {
    LICENSE_SIGNING_PRIVATE_KEY_PATH: process.env.LICENSE_SIGNING_PRIVATE_KEY_PATH,
    LICENSE_SIGNING_PUBLIC_KEY_PATH: process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH,
  };
  let dir: string;
  let missing: string;
  let otherPublic: string;

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'licentia-boot-keys-'));
    missing = path.join(dir, 'missing.pem');
    otherPublic = path.join(dir, 'other-public.pem');
    fs.writeFileSync(otherPublic, crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }));
  });

  afterAll(() => {
    Object.assign(process.env, saved);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  beforeEach(() => {
    Object.assign(process.env, saved);
    vi.resetModules();
  });

  const bootApp = async () => {
    const { app } = await import('../../src/app');
    try {
      await app.ready();
    } finally {
      await app.close().catch(() => undefined);
    }
  };

  it('should fail app.ready() when the private key file is missing', async () => {
    process.env.LICENSE_SIGNING_PRIVATE_KEY_PATH = missing;

    await expect(bootApp()).rejects.toThrow(/^LICENSE_SIGNING_PRIVATE_KEY_PATH: cannot read .*missing\.pem: ENOENT$/);
  });

  it('should fail app.ready() when the public key does not belong to the private key', async () => {
    process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH = otherPublic;

    await expect(bootApp()).rejects.toThrow(/^private and public signing key do not match/);
  });

  it('should boot with the configured pair', async () => {
    await expect(bootApp()).resolves.toBeUndefined();
  });

  // The real entry point: src/server.ts logs the error and exits 1 when app.listen() fails
  it('should make the server process exit 1 naming the problem', () => {
    const result = spawnSync(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
      cwd: path.resolve(__dirname, '../..'),
      encoding: 'utf8',
      // spawnSync blocks the event loop, so vitest's own timeout cannot stop a server that does boot: kill it here
      timeout: 50_000,
      killSignal: 'SIGKILL',
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        DATABASE_URL: process.env.DATABASE_URL,
        REDIS_URL: process.env.REDIS_URL,
        PORT: '0',
        HOST: '127.0.0.1',
        LICENSE_SIGNING_PRIVATE_KEY_PATH: missing,
        LICENSE_SIGNING_PUBLIC_KEY_PATH: saved.LICENSE_SIGNING_PUBLIC_KEY_PATH,
      },
    });

    expect(result.status).toBe(1);
    expect(result.stdout + result.stderr).toMatch(/LICENSE_SIGNING_PRIVATE_KEY_PATH: cannot read .*missing\.pem: ENOENT/);
  });
});
