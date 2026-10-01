import * as crypto from 'crypto';
import { execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { assertTestDatabaseUrl } from './support/test-env';

export default function setup() {
  // Validate first so a bad URL aborts before anything touches a database.
  const url = assertTestDatabaseUrl(process.env.TEST_DATABASE_URL);
  execSync('pnpm exec prisma migrate deploy', {
    stdio: 'inherit',
    cwd: path.resolve(__dirname, '..'),
    env: { ...process.env, DATABASE_URL: url },
  });

  if (process.env.LICENSE_SIGNING_PRIVATE_KEY_PATH && process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH) return;

  // Ephemeral signing keys so tests do not depend on the repo's secrets/.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'licentia-test-keys-'));
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const privatePath = path.join(dir, 'private.pem');
  const publicPath = path.join(dir, 'public.pem');
  fs.writeFileSync(privatePath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(publicPath, publicKey.export({ type: 'spki', format: 'pem' }));
  process.env.LICENSE_SIGNING_PRIVATE_KEY_PATH = privatePath;
  process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH = publicPath;
  return () => fs.rmSync(dir, { recursive: true, force: true });
}
