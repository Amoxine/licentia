import { Customer, License, LicenseEntitlement, LicenseLimit, Prisma, Product } from '@prisma/client';
import { env } from '../../config/env';
import { signLease } from '../../shared/infrastructure/crypto/ed25519.service';

const LEASE_TTL_SECONDS = 24 * 60 * 60;
const REFRESH_INTERVAL_MS = 30 * 60 * 1000;

type LeaseLicense = Pick<License, 'id' | 'edition'> & {
  customer: Pick<Customer, 'code'>;
  product: Pick<Product, 'code'>;
  entitlements: Pick<LicenseEntitlement, 'feature' | 'enabled'>[];
  limits: Pick<LicenseLimit, 'name' | 'value'>[];
};

// An installation's current lease: activation and renewal replace its lease rows with the one they issue.
export const currentLeaseOf = (db: Pick<Prisma.TransactionClient, 'licenseLease'>, installationId: string) =>
  db.licenseLease.findFirst({ where: { installationId }, orderBy: { sequence: 'desc' } });

// Expiry of a lease issued at `now` (whole seconds), for the LicenseLease row and the `exp` claim.
export function leaseExpiry(now: Date): Date {
  return new Date((Math.floor(now.getTime() / 1000) + LEASE_TTL_SECONDS) * 1000);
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

  const expiresAt = leaseExpiry(lease.now);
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
    sequence: lease.sequence,
    iat: Math.floor(lease.now.getTime() / 1000),
    exp: expiresAt.getTime() / 1000,
  });

  return {
    lease: token,
    leaseExpiresAt: expiresAt.toISOString(),
    nextRefreshAt: new Date(lease.now.getTime() + REFRESH_INTERVAL_MS).toISOString(),
  };
}
