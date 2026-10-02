import { assertTestDatabaseUrl } from '../support/test-env';

// Never read .env or an ambient DATABASE_URL: tests wipe every table.
process.env.DATABASE_URL = assertTestDatabaseUrl(process.env.TEST_DATABASE_URL);
process.env.REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6391';
process.env.NODE_ENV = 'test';
process.env.RATE_LIMIT_DISABLED = 'true';
process.env.HYDRA_ADMIN_URL = 'http://hydra.test';

// Prisma auto-loads .env without overriding, so pin the values src/config/env.ts defaults to.
process.env.LICENSE_ISSUER = 'https://licentia.example';
process.env.LICENSE_AUDIENCE = 'qbus-server';
process.env.LICENSE_PRODUCT_CODE = 'qbus-platform';
process.env.LICENSE_LEASE_HOURS = '24';
process.env.LICENSE_CHALLENGE_TTL_SECONDS = '300';
process.env.LICENSE_DEFAULT_GRACE_HOURS = '72';
process.env.HEARTBEAT_MAX_SKEW_SECONDS = '300';
process.env.LICENTIA_VERSION = '1.0.0';
process.env.LOG_LEVEL = 'info';
// Unset optional vars are pinned to '' (not deleted) for the same reason: a dev .env must not
// switch on the audience check or leak a Hydra URL into suites asserting default behaviour.
process.env.HYDRA_AUDIENCE = '';
process.env.HYDRA_PUBLIC_URL = '';

// tests/global-setup.ts generates the signing keys once and exports their paths.
if (!process.env.LICENSE_SIGNING_PRIVATE_KEY_PATH || !process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH) {
  throw new Error('LICENSE_SIGNING_*_KEY_PATH not set: tests/global-setup.ts did not run (use the repo vitest.config.ts).');
}
