import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { stubHydra, unstubHydra } from '../support/hydra-stub';
import { app } from '../../src/app';
import { prisma } from '../../src/shared/infrastructure/database/prisma';

// End-to-end: restore.sh sets authority_state.recoveryMode (simulated here with a direct write, since the
// script itself is exercised by its own shell syntax check, not by this suite), the public lease API
// downgrades a guarded refusal while it is set, and the admin API clears it back to normal (plan pre-mortem 4).
describe('Authority recovery mode', () => {
  const adminToken = 'test-super-admin';

  beforeAll(async () => {
    stubHydra();
    await app.ready();
  });

  afterAll(async () => {
    unstubHydra();
    // Recovery mode left on downgrades guarded refusals in every later test file.
    await prisma.authorityState.deleteMany({});
    await prisma.$disconnect();
    await app.close();
  });

  beforeEach(async () => {
    await prisma.licenseEvent.deleteMany({});
    await prisma.authorityState.deleteMany({});
  });

  const renewalChallenge = (installationId: string) =>
    app.inject({ method: 'POST', url: '/v1/leases/renewal-challenges', payload: { installationId, leaseId: 'les_unknown' } });

  it('answers UNKNOWN_INSTALLATION normally when recovery mode has never been set', async () => {
    const response = await renewalChallenge('inst_never_restored');
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('UNKNOWN_INSTALLATION');
  });

  it('downgrades UNKNOWN_INSTALLATION to AUTHORITY_RECOVERING (503) while recovery mode is on', async () => {
    await prisma.authorityState.create({ data: { id: 1, recoveryMode: true, recoveryModeSetAt: new Date() } });

    const response = await renewalChallenge('inst_post_backup');

    expect(response.statusCode).toBe(503);
    expect(JSON.parse(response.body).code).toBe('AUTHORITY_RECOVERING');
  });

  it('GET /v1/admin/authority/recovery-mode reports the current flag, GET before any restore defaults to off', async () => {
    const before = await app.inject({ method: 'GET', url: '/v1/admin/authority/recovery-mode', headers: { authorization: `Bearer ${adminToken}` } });
    expect(JSON.parse(before.body)).toEqual({ recoveryMode: false, recoveryModeSetAt: null });

    await prisma.authorityState.create({ data: { id: 1, recoveryMode: true, recoveryModeSetAt: new Date() } });
    const after = await app.inject({ method: 'GET', url: '/v1/admin/authority/recovery-mode', headers: { authorization: `Bearer ${adminToken}` } });
    expect(JSON.parse(after.body)).toMatchObject({ recoveryMode: true });
  });

  it('a manual admin clear restores normal UNKNOWN_INSTALLATION classification', async () => {
    await prisma.authorityState.create({ data: { id: 1, recoveryMode: true, recoveryModeSetAt: new Date() } });
    expect((await renewalChallenge('inst_post_backup')).statusCode).toBe(503);

    const clear = await app.inject({ method: 'POST', url: '/v1/admin/authority/recovery-mode/clear', headers: { authorization: `Bearer ${adminToken}` } });
    expect(clear.statusCode).toBe(200);
    expect(JSON.parse(clear.body)).toMatchObject({ recoveryMode: false });

    const response = await renewalChallenge('inst_post_backup');
    expect(response.statusCode).toBe(400);
    expect(JSON.parse(response.body).code).toBe('UNKNOWN_INSTALLATION');

    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'AUTHORITY_RECOVERY_MODE_CLEARED' } });
    expect(event).toMatchObject({ severity: 'WARNING', actor: adminToken, licenseId: null, installationId: null });
  });

  it('never records a license event for a guarded refusal itself (only the business signals already covered elsewhere do)', async () => {
    await prisma.authorityState.create({ data: { id: 1, recoveryMode: true, recoveryModeSetAt: new Date() } });
    await renewalChallenge('inst_post_backup');
    expect(await prisma.licenseEvent.count()).toBe(0);
  });
});
