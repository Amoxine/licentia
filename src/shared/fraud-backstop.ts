import { FastifyInstance } from 'fastify';
import { Prisma } from '@prisma/client';
import { recordSignal } from './signals';

// Server-side half of Mirqab's clone defense (plan Option set 3): a re-activation window counted only on
// the client can be reset by whoever controls the host, so this counts independently, from signals only
// the server ever writes. DUPLICATE_CONCURRENT_INSTALLATION (an activation racing another still-live
// lease) and LEASE_SEQUENCE_ROLLBACK (a stale/cloned client's lease losing that race) are what a real
// clone produces on every collision.
//
// The threshold must clear ordinary concurrent-reactivation storms (a crash-loop or a load-balanced
// retry burst from one genuine device, same key throughout) without waiting for a slow, patient clone
// to accumulate many collisions: this codebase's own concurrency tests legitimately produce up to 10 of
// either signal for a single installation (10 concurrent re-activations; 10 rounds of "two concurrent
// renewals, one always loses"), so 15 within an hour clears that with margin while a client that keeps
// colliding this often for a full hour is well past what a one-off restart storm looks like.
export const BACKSTOP_SIGNAL_TYPES = ['DUPLICATE_CONCURRENT_INSTALLATION', 'LEASE_SEQUENCE_ROLLBACK'] as const;
const BACKSTOP_WINDOW_MS = 60 * 60 * 1000;
const BACKSTOP_THRESHOLD = 15;

// Called right after one of BACKSTOP_SIGNAL_TYPES is recorded for an installation. Flags it SUSPICIOUS
// (never downgrading BLOCKED/DEACTIVATED, never re-flagging an already-SUSPICIOUS row) once that many land
// within the window, and records why as its own CRITICAL event — manual review from here, same as any
// other SUSPICIOUS installation (admin.routes.ts).
//
// Returns whether THIS call just flagged the installation (false for "below threshold" and for the
// already-SUSPICIOUS/BLOCKED/DEACTIVATED no-op) — callers use that to abort whatever let the triggering
// signal happen (see activations.routes.ts) rather than let it complete regardless of the flag.
export async function flagRepeatedSignals(
  db: Pick<Prisma.TransactionClient, 'licenseEvent' | 'installation'>,
  metrics: FastifyInstance['metrics'],
  licenseId: string,
  installationId: string,
): Promise<boolean> {
  const count = await db.licenseEvent.count({
    where: {
      installationId,
      type: { in: [...BACKSTOP_SIGNAL_TYPES] },
      createdAt: { gte: new Date(Date.now() - BACKSTOP_WINDOW_MS) },
    },
  });
  if (count < BACKSTOP_THRESHOLD) return false;

  const { count: flagged } = await db.installation.updateMany({
    where: { id: installationId, status: 'ACTIVE' },
    data: { status: 'SUSPICIOUS' },
  });
  if (flagged === 0) return false;

  await recordSignal(db, metrics, {
    licenseId,
    installationId,
    type: 'INSTALLATION_FLAGGED_SUSPICIOUS',
    severity: 'CRITICAL',
    metadata: { signalCount: count, windowMs: BACKSTOP_WINDOW_MS },
  });
  return true;
}
