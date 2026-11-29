import { describe, it, expect } from 'vitest';
import { licenseUnusableReason } from '../../src/modules/licenses/license-guard';

const now = new Date('2026-06-01T00:00:00Z');
const license = (over: Partial<Parameters<typeof licenseUnusableReason>[0]> = {}) => ({
  status: 'ACTIVE' as const,
  validFrom: new Date('2026-01-01T00:00:00Z'),
  validUntil: new Date('2027-01-01T00:00:00Z'),
  ...over,
});

describe('licenseUnusableReason', () => {
  it('returns null for an ACTIVE license inside its validity window', () => {
    expect(licenseUnusableReason(license(), now, 'ACTIVE')).toBeNull();
  });

  it('accepts validFrom itself and a validUntil exactly a minute away', () => {
    expect(licenseUnusableReason(license({ validFrom: now }), now, 'ACTIVE')).toBeNull();
    expect(licenseUnusableReason(license({ validUntil: new Date(now.getTime() + 60_000) }), now, 'ACTIVE')).toBeNull();
  });

  // A lease issued for less than a minute would lapse before the client could use it
  it.each([-1, 0, 999, 59_000, 59_999])('rejects a license whose validUntil is %i ms away', (left) => {
    expect(licenseUnusableReason(license({ validUntil: new Date(now.getTime() + left) }), now, 'ACTIVE')).toEqual({
      code: 'LICENSE_EXPIRED',
      message: 'License has expired or is not yet valid.',
    });
  });

  it('rejects one millisecond before validFrom', () => {
    const expired = { code: 'LICENSE_EXPIRED', message: 'License has expired or is not yet valid.' };
    expect(licenseUnusableReason(license({ validFrom: new Date(now.getTime() + 1) }), now, 'ACTIVE')).toEqual(expired);
  });

  it('maps each status to its code and message', () => {
    expect(licenseUnusableReason(license({ status: 'SUSPENDED' }), now, 'ACTIVE')).toEqual({
      code: 'LICENSE_SUSPENDED',
      message: 'License has been suspended.',
    });
    expect(licenseUnusableReason(license({ status: 'REVOKED' }), now, 'ACTIVE')).toEqual({
      code: 'LICENSE_REVOKED',
      message: 'License has been revoked.',
    });
    expect(licenseUnusableReason(license({ status: 'EXPIRED' }), now, 'ACTIVE')).toEqual({
      code: 'LICENSE_EXPIRED',
      message: 'License has expired or is not yet valid.',
    });
  });

  it('treats a SUSPENDED customer like a suspended license, and an ACTIVE one as no objection', () => {
    expect(licenseUnusableReason(license(), now, 'SUSPENDED')).toEqual({
      code: 'LICENSE_SUSPENDED',
      message: 'License has been suspended.',
    });
    expect(licenseUnusableReason(license(), now, 'ACTIVE')).toBeNull();
  });

  it('reports a revoked license of a suspended customer as revoked', () => {
    expect(licenseUnusableReason(license({ status: 'REVOKED' }), now, 'SUSPENDED')?.code).toBe('LICENSE_REVOKED');
  });

  it('reports a suspended customer before an expired window', () => {
    expect(licenseUnusableReason(license({ validUntil: new Date(now.getTime() - 1) }), now, 'SUSPENDED')?.code).toBe('LICENSE_SUSPENDED');
  });

  it('checks status before the validity window', () => {
    const outside = { validUntil: new Date(now.getTime() - 1) };
    expect(licenseUnusableReason(license({ status: 'SUSPENDED', ...outside }), now, 'ACTIVE')?.code).toBe('LICENSE_SUSPENDED');
    expect(licenseUnusableReason(license({ status: 'REVOKED', ...outside }), now, 'ACTIVE')?.code).toBe('LICENSE_REVOKED');
  });
});
