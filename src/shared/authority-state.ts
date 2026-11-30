import { Prisma } from '@prisma/client';

// A restore regresses/erases rows that did not exist at the backup point (plan pre-mortem 4): a
// post-backup installation or license comes back as "unknown"/"invalid", and a client that
// re-activated or renewed after the backup point has no matching lease row any more. Each of these is
// normally an explicit-immediate refusal (BLOCKED), but right after a restore it is at least as likely
// to be an artifact of the restore itself, so while recovery mode is on they are downgraded to the
// temporary AUTHORITY_RECOVERING instead, and a client goes GRACE rather than BLOCKED.
const RECOVERY_GUARDED_CODES = new Set([
  'UNKNOWN_INSTALLATION',
  'LICENSE_KEY_INVALID',
  'LICENSE_LEASE_INVALID',
  'LEASE_SEQUENCE_ROLLBACK',
  'LEASE_INSTALLATION_MISMATCH',
]);

export async function isAuthorityRecovering(db: Pick<Prisma.TransactionClient, 'authorityState'>): Promise<boolean> {
  const state = await db.authorityState.findUnique({ where: { id: 1 } });
  return state?.recoveryMode ?? false;
}

// Downgrades one of RECOVERY_GUARDED_CODES to AUTHORITY_RECOVERING (503) while recovery mode is on.
// Every other code, and every code while recovery mode is off, passes through at its normal 400.
export async function recoveryAwareReply(
  db: Pick<Prisma.TransactionClient, 'authorityState'>,
  body: { code: string; message: string },
): Promise<{ status: number; body: { code: string; message: string } }> {
  if (RECOVERY_GUARDED_CODES.has(body.code) && await isAuthorityRecovering(db)) {
    return {
      status: 503,
      body: {
        code: 'AUTHORITY_RECOVERING',
        message: 'The licensing authority is recovering from a restore. Treat this as temporary.',
      },
    };
  }
  return { status: 400, body };
}
