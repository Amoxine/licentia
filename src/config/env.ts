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
  LICENSE_PRODUCT_CODE: quotedString.default('qbus-platform'),
  LICENSE_SIGNING_PRIVATE_KEY_PATH: quotedString.refine((val) => val.length > 0, 'LICENSE_SIGNING_PRIVATE_KEY_PATH is required'),
  LICENSE_SIGNING_PUBLIC_KEY_PATH: quotedString.refine((val) => val.length > 0, 'LICENSE_SIGNING_PUBLIC_KEY_PATH is required'),
  LICENSE_LEASE_HOURS: quotedNumber.default(24),
  LICENSE_CHALLENGE_TTL_SECONDS: quotedNumber.default(300),
  LICENSE_DEFAULT_GRACE_HOURS: quotedNumber.default(72),
  LICENTIA_VERSION: quotedString.default('1.0.0'),
  HYDRA_ADMIN_URL: quotedString.optional(),
  HYDRA_PUBLIC_URL: quotedString.optional(),
  HYDRA_AUDIENCE: quotedString.optional(),
  LOG_LEVEL: quotedString.default('info')
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  console.error('❌ Invalid environment variables:', JSON.stringify(parsed.error.format(), null, 2));
  process.exit(1);
}

export const env = parsed.data;
export type Env = z.infer<typeof envSchema>;
