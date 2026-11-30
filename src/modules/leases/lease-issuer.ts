import { Customer, License, LicenseEntitlement, LicenseLimit, Prisma, Product } from '@prisma/client';
import { env } from '../../config/env';
import { signLease } from '../../shared/infrastructure/crypto/ed25519.service';

const LEASE_SECONDS = env.LICENSE_LEASE_HOURS * 60 * 60;
const REFRESH_INTERVAL_SECONDS = env.LICENSE_RENEWAL_INTERVAL_MINUTES * 60;
// The admin API's offlineGraceHours maximum: a legacy or restored row above it must not widen the offline window
const MAX_GRACE_HOURS = 720;

// validUntil and offlineGraceHours must come from the license row read under the license lock: an admin can change
// them while an activation or renewal waits for it.
type LeaseLicense = Pick<License, 'id' | 'edition' | 'validUntil' | 'offlineGraceHours' | 'enforcementLevel'> & {
  customer: Pick<Customer, 'code'>;
  product: Pick<Product, 'code'>;
  entitlements: Pick<LicenseEntitlement, 'feature' | 'enabled'>[];
  limits: Pick<LicenseLimit, 'name' | 'value'>[];
};

// An installation's current lease: activation and renewal replace its lease rows with the one they issue.
export const currentLeaseOf = (db: Pick<Prisma.TransactionClient, 'licenseLease'>, installationId: string) =>
  db.licenseLease.findFirst({ where: { installationId }, orderBy: { sequence: 'desc' } });

// Expiry of a lease issued at `now` (whole seconds), for the LicenseLease row and the `exp` claim: LICENSE_LEASE_HOURS
// later, but never past the license's validUntil.
export function leaseExpiry(now: Date, validUntil: Date): Date {
  const iat = Math.floor(now.getTime() / 1000);
  return new Date(Math.min(iat + LEASE_SECONDS, Math.floor(validUntil.getTime() / 1000)) * 1000);
}

export async function issueLease(
  license: LeaseLicense,
  lease: { leaseId: string; installationId: string; thumbprint: string; sequence: number; now: Date },
): Promise<{ lease: string; leaseExpiresAt: string; nextRefreshAt: string }> {
  const entitlements: Record<string, boolean> = {};
  for (const ent of license.entitlements) {
    entitlements[ent.feature] = ent.enabled;
  }

  const limits: Record<string, number> = {};
  for (const lim of license.limits) {
    limits[lim.name] = lim.value;
  }

  // One clock, in whole seconds, for every time in the lease and the response
  const iat = Math.floor(lease.now.getTime() / 1000);
  const exp = leaseExpiry(lease.now, license.validUntil).getTime() / 1000;
  // Offline grace never reaches past validUntil (exp + grace <= validUntil) nor past the 720 h maximum
  const hoursLeftAfterExp = Math.floor((Math.floor(license.validUntil.getTime() / 1000) - exp) / 3600);
  const graceHours = Math.min(license.offlineGraceHours, MAX_GRACE_HOURS, Math.max(0, hoursLeftAfterExp));
  // Renew after the interval, but with a tenth of the lease still left, and never before now
  const refreshAt = Math.max(iat, Math.min(iat + REFRESH_INTERVAL_SECONDS, exp - Math.ceil((exp - iat) / 10)));
  const token = await signLease({
    iss: env.LICENSE_ISSUER,
    aud: env.LICENSE_AUDIENCE,
    sub: license.id,
    jti: lease.leaseId,
    customerId: license.customer.code,
    productCode: license.product.code,
    edition: license.edition,
    installationId: lease.installationId,
    installationKeyThumbprint: lease.thumbprint,
    entitlements,
    limits,
    offlineGraceHours: graceHours,
    enforcementLevel: license.enforcementLevel,
    sequence: lease.sequence,
    iat,
    nbf: iat,
    exp,
  });

  return {
    lease: token,
    leaseExpiresAt: new Date(exp * 1000).toISOString(),
    nextRefreshAt: new Date(refreshAt * 1000).toISOString(),
  };
}
