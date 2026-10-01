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
    expect(licenseUnusableReason(license(), now)).toBeNull();
  });

  it('accepts both window boundaries (inclusive)', () => {
    expect(licenseUnusableReason(license({ validFrom: now }), now)).toBeNull();
    expect(licenseUnusableReason(license({ validUntil: now }), now)).toBeNull();
  });

  it('rejects one millisecond outside either boundary', () => {
    const expired = { code: 'LICENSE_EXPIRED', message: 'License has expired or is not yet valid.' };
    expect(licenseUnusableReason(license({ validFrom: new Date(now.getTime() + 1) }), now)).toEqual(expired);
    expect(licenseUnusableReason(license({ validUntil: new Date(now.getTime() - 1) }), now)).toEqual(expired);
  });

  it('maps each status to its code and message', () => {
    expect(licenseUnusableReason(license({ status: 'SUSPENDED' }), now)).toEqual({
      code: 'LICENSE_SUSPENDED',
      message: 'License has been suspended.',
    });
    expect(licenseUnusableReason(license({ status: 'REVOKED' }), now)).toEqual({
      code: 'LICENSE_REVOKED',
      message: 'License has been revoked.',
    });
    expect(licenseUnusableReason(license({ status: 'EXPIRED' }), now)).toEqual({
      code: 'LICENSE_EXPIRED',
      message: 'License has expired or is not yet valid.',
    });
  });

  it('checks status before the validity window', () => {
    const outside = { validUntil: new Date(now.getTime() - 1) };
    expect(licenseUnusableReason(license({ status: 'SUSPENDED', ...outside }), now)?.code).toBe('LICENSE_SUSPENDED');
    expect(licenseUnusableReason(license({ status: 'REVOKED', ...outside }), now)?.code).toBe('LICENSE_REVOKED');
  });
});
