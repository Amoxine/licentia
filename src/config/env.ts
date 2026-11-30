import { z } from 'zod';

const preprocessQuoteStripping = (val: unknown) => {
  if (typeof val !== 'string') return val;
  if (
    (val.startsWith('"') && val.endsWith('"')) ||
    (val.startsWith("'") && val.endsWith("'"))
  ) {
    return val.slice(1, -1);
  }
  return val;
};

const quotedString = z.preprocess(preprocessQuoteStripping, z.string());

const quotedNumber = z.preprocess(
  (val) => preprocessQuoteStripping(val),
  z.coerce.number()
);

const envSchema = z.object({
  PORT: quotedNumber.default(3010),
  HOST: quotedString.default('0.0.0.0'),
  NODE_ENV: z.preprocess(preprocessQuoteStripping, z.enum(['development', 'production', 'test'])).default('development'),
  DATABASE_URL: quotedString.refine((val) => val.length > 0, 'DATABASE_URL is required'),
  REDIS_URL: quotedString.optional(),
  LICENSE_ISSUER: quotedString.default('https://licentia.example'),
  LICENSE_AUDIENCE: quotedString.default('qbus-server'),
  LICENSE_SIGNING_PRIVATE_KEY_PATH: quotedString.refine((val) => val.length > 0, 'LICENSE_SIGNING_PRIVATE_KEY_PATH is required'),
  LICENSE_SIGNING_PUBLIC_KEY_PATH: quotedString.refine((val) => val.length > 0, 'LICENSE_SIGNING_PUBLIC_KEY_PATH is required'),
  // Lease lifetime (the only source of it) and how often an installation should renew (nextRefreshAt)
  LICENSE_LEASE_HOURS: quotedNumber.pipe(z.number().int().min(1).max(168)).default(24),
  LICENSE_RENEWAL_INTERVAL_MINUTES: quotedNumber.pipe(z.number().int().min(1).max(1440)).default(30),
  LICENSE_CHALLENGE_TTL_SECONDS: quotedNumber.default(300),
  HEARTBEAT_MAX_SKEW_SECONDS: quotedNumber.pipe(z.number().int().min(30).max(3600)).default(300),
  // offlineGraceHours of a license created without one (same bounds as the admin API's)
  LICENSE_DEFAULT_GRACE_HOURS: quotedNumber.pipe(z.number().int().min(0).max(720)).default(72),
  HYDRA_ADMIN_URL: quotedString.optional(),
  HYDRA_AUDIENCE: quotedString.optional(),
  LOG_LEVEL: quotedString.default('info')
}).superRefine((val, ctx) => {
  if (val.LICENSE_RENEWAL_INTERVAL_MINUTES >= val.LICENSE_LEASE_HOURS * 60) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['LICENSE_RENEWAL_INTERVAL_MINUTES'],
      message: 'LICENSE_RENEWAL_INTERVAL_MINUTES must be shorter than LICENSE_LEASE_HOURS',
    });
  }

  if (val.NODE_ENV !== 'production') return;

  const fail = (key: string, message: string) =>
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: [key], message: `${key} ${message} when NODE_ENV=production` });
  const urlOf = (s: string | undefined) => (s && URL.canParse(s) ? new URL(s) : undefined);

  for (const key of ['REDIS_URL', 'HYDRA_AUDIENCE'] as const) {
    if (!val[key]?.trim()) fail(key, 'is required');
  }

  const hydra = urlOf(val.HYDRA_ADMIN_URL);
  if (!hydra || !['http:', 'https:'].includes(hydra.protocol)) {
    fail('HYDRA_ADMIN_URL', 'must be set to an http(s) URL');
  } else if (hydra.username || hydra.password) {
    fail('HYDRA_ADMIN_URL', 'must not embed credentials');
  } else if (/[?#]/.test(val.HYDRA_ADMIN_URL ?? '')) {
    // `${HYDRA_ADMIN_URL}/admin/oauth2/introspect` would be built wrongly.
    fail('HYDRA_ADMIN_URL', 'must not contain a query or fragment');
  } else if (hydra.pathname !== '/' || val.HYDRA_ADMIN_URL?.trim().endsWith('/')) {
    // Hydra answers `//admin/...` with a 307 (refused) and `/admin/admin/...` with a 404: every admin call would fail.
    fail('HYDRA_ADMIN_URL', 'must be the Hydra admin root with no path or trailing slash (e.g. http://hydra:4445)');
  }

  const issuer = urlOf(val.LICENSE_ISSUER);
  let host = issuer?.hostname ?? '';
  while (host.endsWith('.')) host = host.slice(0, -1);
  const placeholderTlds = ['example', 'test', 'invalid', 'localhost'];
  if (issuer?.username || issuer?.password) {
    fail('LICENSE_ISSUER', 'must not embed credentials');
  } else if (
    issuer?.protocol !== 'https:' ||
    !host.includes('.') ||
    placeholderTlds.some((tld) => host.endsWith(`.${tld}`))
  ) {
    fail('LICENSE_ISSUER', 'must be the public https URL of this service (not a placeholder host such as *.example)');
  }

  // The runtime uses these values untrimmed, so surrounding whitespace is rejected rather than ignored.
  for (const key of ['HYDRA_ADMIN_URL', 'HYDRA_AUDIENCE', 'REDIS_URL', 'LICENSE_ISSUER'] as const) {
    const v = val[key];
    if (v?.trim() && v !== v.trim()) fail(key, 'must not have leading or trailing whitespace');
  }
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  console.error('❌ Invalid environment variables:', JSON.stringify(parsed.error.format(), null, 2));
  process.exit(1);
}

export const env = parsed.data;
export type Env = z.infer<typeof envSchema>;
