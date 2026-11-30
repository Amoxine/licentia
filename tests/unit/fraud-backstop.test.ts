import { describe, it, expect } from 'vitest';
import { flagRepeatedSignals } from '../../src/shared/fraud-backstop';

// 15: comfortably above the 10-in-one-burst legitimate concurrency ceilings this codebase's own
// integration tests exercise (10 concurrent re-activations; 10 rounds of concurrent renewals).
const THRESHOLD = 15;

function fakes(eventCount: number, currentStatus: 'ACTIVE' | 'BLOCKED' | 'DEACTIVATED' | 'SUSPICIOUS' = 'ACTIVE') {
  const calls: unknown[][] = [];
  const db = {
    licenseEvent: {
      count: async (args: unknown) => { calls.push(['count', args]); return eventCount; },
      create: async (args: unknown) => { calls.push(['event', args]); },
    },
    installation: {
      // Mirrors Postgres: the WHERE clause's status filter only matches a row whose current status is ACTIVE.
      updateMany: async (args: { where: { status: string } }) => {
        calls.push(['updateMany', args]);
        return { count: args.where.status === currentStatus ? 1 : 0 };
      },
    },
  } as unknown as Parameters<typeof flagRepeatedSignals>[0];
  const metrics = {} as Parameters<typeof flagRepeatedSignals>[1];
  return { calls, db, metrics };
}

describe('flagRepeatedSignals', () => {
  it('does nothing below the threshold, and reports no new flag', async () => {
    const { calls, db, metrics } = fakes(THRESHOLD - 1);
    expect(await flagRepeatedSignals(db, metrics, 'lic_1', 'inst_1')).toBe(false);
    expect(calls.map((c) => c[0])).toEqual(['count']);
  });

  it('flags an ACTIVE installation SUSPICIOUS, records the event once the threshold is reached, and reports the new flag', async () => {
    const { calls, db, metrics } = fakes(THRESHOLD);
    expect(await flagRepeatedSignals(db, metrics, 'lic_1', 'inst_1')).toBe(true);
    expect(calls.map((c) => c[0])).toEqual(['count', 'updateMany', 'event']);
    expect(calls[1][1]).toMatchObject({ where: { id: 'inst_1', status: 'ACTIVE' }, data: { status: 'SUSPICIOUS' } });
    expect(calls[2][1]).toMatchObject({
      data: {
        licenseId: 'lic_1', installationId: 'inst_1', type: 'INSTALLATION_FLAGGED_SUSPICIOUS', severity: 'CRITICAL',
      },
    });
  });

  it.each(['BLOCKED', 'DEACTIVATED', 'SUSPICIOUS'] as const)(
    'never downgrades or re-flags a %s installation, even above the threshold, and reports no new flag',
    async (status) => {
      const { calls, db, metrics } = fakes(THRESHOLD, status);
      expect(await flagRepeatedSignals(db, metrics, 'lic_1', 'inst_1')).toBe(false);
      expect(calls.map((c) => c[0])).toEqual(['count', 'updateMany']);
    },
  );

  it('counts above the threshold too (not just the exact boundary)', async () => {
    const { calls, db, metrics } = fakes(THRESHOLD + 10);
    expect(await flagRepeatedSignals(db, metrics, 'lic_1', 'inst_1')).toBe(true);
    expect(calls.map((c) => c[0])).toEqual(['count', 'updateMany', 'event']);
  });
});
