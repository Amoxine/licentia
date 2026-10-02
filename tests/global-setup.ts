import * as crypto from 'crypto';
import { execSync } from 'child_process';
import * as fs from 'fs';
import { createRequire } from 'module';
import * as os from 'os';
import * as path from 'path';
import { assertTestDatabaseUrl } from './support/test-env';

const root = path.resolve(__dirname, '..');

// Whether the generated Prisma client was built from prisma/schema.prisma. It keeps a copy of the schema, reformatted,
// so both are compared with whitespace collapsed; any other difference (or no client) just means regenerating.
function clientMatchesSchema() {
  const normalise = (schema: string) =>
    schema.split('\n').map((line) => line.trim().replace(/\s+/g, ' ')).filter(Boolean).join('\n');
  try {
    const require = createRequire(path.join(root, 'package.json'));
    const client = path.dirname(require.resolve('@prisma/client/package.json'));
    const generated = fs.readFileSync(require.resolve('.prisma/client/schema.prisma', { paths: [client] }), 'utf8');
    return normalise(generated) === normalise(fs.readFileSync(path.join(root, 'prisma', 'schema.prisma'), 'utf8'));
  } catch {
    return false;
  }
}

export default function setup() {
  // Validate first so a bad URL aborts before anything touches a database.
  const url = assertTestDatabaseUrl(process.env.TEST_DATABASE_URL);
  execSync('pnpm exec prisma migrate deploy', {
    stdio: 'inherit',
    cwd: root,
    env: { ...process.env, DATABASE_URL: url },
  });
  // The client must match the schema just migrated to: after a pull that changes it, tests would run a stale one.
  // Only regenerated when it does not (the CLI alone takes seconds to start).
  if (!clientMatchesSchema()) {
    execSync('pnpm exec prisma generate --no-hints', {
      stdio: 'inherit',
      cwd: root,
      env: { ...process.env, DATABASE_URL: url },
    });
  }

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
