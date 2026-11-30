import { CustomerStatus, License } from '@prisma/client';

// A license ending sooner than this is treated as expired: a lease issued now would lapse before the client used it.
export const MIN_REMAINING_MS = 60_000;

// Why a license cannot be used at `now`, checked in this order; null when it is usable.
// A suspended customer suspends all of its licenses (same code and message as a suspended license); required, so
// no caller can skip the customer check by omission.
export function licenseUnusableReason(
  license: Pick<License, 'status' | 'validFrom' | 'validUntil'>,
  now: Date,
  customerStatus: CustomerStatus,
): { code: 'LICENSE_SUSPENDED' | 'LICENSE_REVOKED' | 'LICENSE_EXPIRED'; message: string } | null {
  if (license.status === 'REVOKED') {
    return { code: 'LICENSE_REVOKED', message: 'License has been revoked.' };
  }
  if (license.status === 'SUSPENDED' || customerStatus === 'SUSPENDED') {
    return { code: 'LICENSE_SUSPENDED', message: 'License has been suspended.' };
  }
  if (now < license.validFrom || license.validUntil.getTime() - now.getTime() < MIN_REMAINING_MS || license.status === 'EXPIRED') {
    return { code: 'LICENSE_EXPIRED', message: 'License has expired or is not yet valid.' };
  }
  return null;
}
