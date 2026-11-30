import { describe, it, expect } from 'vitest';
import { isAuthorityRecovering, recoveryAwareReply } from '../../src/shared/authority-state';

const fakeDb = (row: { recoveryMode: boolean } | null) =>
  ({ authorityState: { findUnique: async () => row } }) as unknown as Parameters<typeof isAuthorityRecovering>[0];

describe('isAuthorityRecovering', () => {
  it('is false when no row has ever been written (normal operation, never restored)', async () => {
    expect(await isAuthorityRecovering(fakeDb(null))).toBe(false);
  });

  it('reflects the stored flag', async () => {
    expect(await isAuthorityRecovering(fakeDb({ recoveryMode: true }))).toBe(true);
    expect(await isAuthorityRecovering(fakeDb({ recoveryMode: false }))).toBe(false);
  });
});

// The codes a restore can make look unknown/invalid, per plan pre-mortem 4.
const GUARDED_CODES = [
  'UNKNOWN_INSTALLATION', 'LICENSE_KEY_INVALID', 'LICENSE_LEASE_INVALID', 'LEASE_SEQUENCE_ROLLBACK', 'LEASE_INSTALLATION_MISMATCH',
];

describe('recoveryAwareReply', () => {
  it.each(GUARDED_CODES)('downgrades %s to the temporary AUTHORITY_RECOVERING (503) while recovering', async (code) => {
    const result = await recoveryAwareReply(fakeDb({ recoveryMode: true }), { code, message: 'original message' });
    expect(result.status).toBe(503);
    expect(result.body.code).toBe('AUTHORITY_RECOVERING');
    expect(result.body.message).not.toContain('original message');
  });

  it.each(GUARDED_CODES)('passes %s through unchanged at 400 while not recovering', async (code) => {
    const body = { code, message: 'original message' };
    expect(await recoveryAwareReply(fakeDb({ recoveryMode: false }), body)).toEqual({ status: 400, body });
  });

  it.each(['LICENSE_SUSPENDED', 'LICENSE_EXPIRED', 'LICENSE_REVOKED', 'DEACTIVATED_INSTALLATION_USAGE', 'BAD_REQUEST'])(
    'never downgrades %s, even while recovering: these reflect a real decision, not a restore artifact',
    async (code) => {
      const body = { code, message: 'x' };
      expect(await recoveryAwareReply(fakeDb({ recoveryMode: true }), body)).toEqual({ status: 400, body });
    },
  );

  it('never queries the database for a code outside the guarded set', async () => {
    let queried = false;
    const db = { authorityState: { findUnique: async () => { queried = true; return { recoveryMode: true }; } } } as unknown as Parameters<typeof recoveryAwareReply>[0];
    await recoveryAwareReply(db, { code: 'BAD_REQUEST', message: 'x' });
    expect(queried).toBe(false);
  });
});
