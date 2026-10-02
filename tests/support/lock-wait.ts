import { prisma } from '../../src/shared/infrastructure/database/prisma';

// Resolves once some statement in this database is queued behind a row/index lock (polls for up to ~5 s)
export async function waitForLockWait() {
  for (let i = 0; i < 500; i++) {
    const [{ waiting }] = await prisma.$queryRaw<{ waiting: bigint }[]>`
      SELECT count(*) AS waiting FROM pg_stat_activity
      WHERE datname = current_database() AND wait_event_type = 'Lock'`;
    if (Number(waiting) > 0) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('request never queued behind the held lock');
}
