import { License } from '@prisma/client';

// Why a license cannot be used at `now`, checked in this order; null when it is usable.
export function licenseUnusableReason(
  license: Pick<License, 'status' | 'validFrom' | 'validUntil'>,
  now: Date,
): { code: 'LICENSE_SUSPENDED' | 'LICENSE_REVOKED' | 'LICENSE_EXPIRED'; message: string } | null {
  if (license.status === 'SUSPENDED') {
    return { code: 'LICENSE_SUSPENDED', message: 'License has been suspended.' };
  }
  if (license.status === 'REVOKED') {
    return { code: 'LICENSE_REVOKED', message: 'License has been revoked.' };
  }
  if (now < license.validFrom || now > license.validUntil || license.status === 'EXPIRED') {
    return { code: 'LICENSE_EXPIRED', message: 'License has expired or is not yet valid.' };
  }
  return null;
}
