import { describe, it, expect } from 'vitest';
import { recordSignal } from '../../src/shared/signals';

function fakes(createFails = false) {
  const calls: unknown[][] = [];
  const db = {
    licenseEvent: {
      create: async (args: unknown) => {
        calls.push(['event', args]);
        if (createFails) throw new Error('db down');
      },
    },
  } as unknown as Parameters<typeof recordSignal>[0];
  const metrics = {
    activationSuccess: () => calls.push(['activationSuccess']),
    activationFailure: (reason: string) => calls.push(['activationFailure', reason]),
    renewalSuccess: () => calls.push(['renewalSuccess']),
    renewalFailure: (reason: string) => calls.push(['renewalFailure', reason]),
    heartbeatFailure: (reason: string) => calls.push(['heartbeatFailure', reason]),
    recordFraud: (type: string, severity: string) => calls.push(['fraud', type, severity]),
  };
  return { calls, db, metrics };
}

const event = {
  licenseId: 'lic_1',
  installationId: 'inst_1',
  type: 'REVOKED_LICENSE_USAGE',
  severity: 'CRITICAL' as const,
  metadata: { installationCode: 'code-1' },
};

describe('recordSignal', () => {
  it('writes the event, then the failure counter, then the fraud counter with the event severity', async () => {
    const { calls, db, metrics } = fakes();
    await recordSignal(db, metrics, event, { renewalFailure: 'LICENSE_REVOKED', fraud: 'REVOKED_LICENSE_USAGE' });
    expect(calls).toEqual([
      ['event', { data: event }],
      ['renewalFailure', 'LICENSE_REVOKED'],
      ['fraud', 'REVOKED_LICENSE_USAGE', 'CRITICAL'],
    ]);
  });

  it('bumps only the counters it is given', async () => {
    const { calls, db, metrics } = fakes();
    await recordSignal(db, metrics, { ...event, severity: 'WARNING' }, { activationFailure: 'X' });
    expect(calls.slice(1)).toEqual([['activationFailure', 'X']]);
  });

  it('bumps the heartbeat failure counter', async () => {
    const { calls, db, metrics } = fakes();
    await recordSignal(db, metrics, event, { heartbeatFailure: 'DEACTIVATED_INSTALLATION_USAGE', fraud: 'DEACTIVATED_INSTALLATION_USAGE' });
    expect(calls.slice(1)).toEqual([
      ['heartbeatFailure', 'DEACTIVATED_INSTALLATION_USAGE'],
      ['fraud', 'DEACTIVATED_INSTALLATION_USAGE', 'CRITICAL'],
    ]);
  });

  it('bumps no counter when the event insert fails', async () => {
    const { calls, db, metrics } = fakes(true);
    await expect(
      recordSignal(db, metrics, event, { renewalFailure: 'LICENSE_REVOKED', fraud: 'REVOKED_LICENSE_USAGE' }),
    ).rejects.toThrow('db down');
    expect(calls).toHaveLength(1);
  });
});
