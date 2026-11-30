import { FastifyInstance } from 'fastify';
import { Prisma } from '@prisma/client';
// Type-only: brings in the `fastify.metrics` augmentation without a runtime require.
import type {} from '../plugins/metrics.plugin';

// Writes a LicenseEvent, then bumps the named counters (labels are explicit: they do not always equal `type`).
// `db` is the prisma client or a transaction client, so the row joins whatever transaction the caller is in.
// The fraud counter is labelled with the event's severity.
export async function recordSignal(
  db: Pick<Prisma.TransactionClient, 'licenseEvent'>,
  metrics: FastifyInstance['metrics'],
  event: Prisma.LicenseEventUncheckedCreateInput,
  count: { activationFailure?: string; renewalFailure?: string; heartbeatFailure?: string; fraud?: string } = {},
): Promise<void> {
  await db.licenseEvent.create({ data: event });
  if (count.activationFailure) metrics.activationFailure(count.activationFailure);
  if (count.renewalFailure) metrics.renewalFailure(count.renewalFailure);
  if (count.heartbeatFailure) metrics.heartbeatFailure(count.heartbeatFailure);
  if (count.fraud) metrics.recordFraud(count.fraud, event.severity);
}
