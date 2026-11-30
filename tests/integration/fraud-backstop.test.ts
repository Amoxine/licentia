import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { flagRepeatedSignals } from '../../src/shared/fraud-backstop';
import { prisma } from '../../src/shared/infrastructure/database/prisma';

// Confirms the real Prisma queries (count/updateMany/create against the actual schema), which
// tests/unit/fraud-backstop.test.ts's fakes cannot: that suite covers the decision logic.
describe('flagRepeatedSignals against a real database', () => {
  let licenseId: string;
  let installationId: string;
  const noopMetrics = {} as Parameters<typeof flagRepeatedSignals>[1];

  beforeAll(async () => {
    const customer = await prisma.customer.create({ data: { code: 'backstop_cust', name: 'Backstop Customer' } });
    const product = await prisma.product.create({ data: { code: 'backstop_prod', name: 'Backstop Product' } });
    const license = await prisma.license.create({
      data: {
        customerId: customer.id, productId: product.id, keyPrefix: 'LICN-BKS', keyHash: 'backstop_hash',
        edition: 'STARTER', validFrom: new Date(), validUntil: new Date(Date.now() + 86_400_000),
      },
    });
    licenseId = license.id;
  });

  afterAll(() => prisma.$disconnect());

  beforeEach(async () => {
    await prisma.licenseEvent.deleteMany({});
    await prisma.installation.deleteMany({});
    const installation = await prisma.installation.create({
      data: { installationCode: 'backstop_inst', licenseId, publicKey: 'pk', publicKeyThumbprint: 'tp', status: 'ACTIVE' },
    });
    installationId = installation.id;
  });

  const seedSignals = (type: 'DUPLICATE_CONCURRENT_INSTALLATION' | 'LEASE_SEQUENCE_ROLLBACK', count: number) =>
    prisma.licenseEvent.createMany({
      data: Array.from({ length: count }, () => ({ licenseId, installationId, type, severity: 'CRITICAL' as const })),
    });

  it('leaves the installation ACTIVE below the threshold', async () => {
    await seedSignals('LEASE_SEQUENCE_ROLLBACK', 14);
    await flagRepeatedSignals(prisma, noopMetrics, licenseId, installationId);

    expect((await prisma.installation.findUniqueOrThrow({ where: { id: installationId } })).status).toBe('ACTIVE');
    expect(await prisma.licenseEvent.count({ where: { type: 'INSTALLATION_FLAGGED_SUSPICIOUS' } })).toBe(0);
  });

  it('flags SUSPICIOUS and records the event once the combined signal count reaches the threshold', async () => {
    await seedSignals('DUPLICATE_CONCURRENT_INSTALLATION', 8);
    await seedSignals('LEASE_SEQUENCE_ROLLBACK', 7);

    await flagRepeatedSignals(prisma, noopMetrics, licenseId, installationId);

    expect((await prisma.installation.findUniqueOrThrow({ where: { id: installationId } })).status).toBe('SUSPICIOUS');
    const event = await prisma.licenseEvent.findFirstOrThrow({ where: { type: 'INSTALLATION_FLAGGED_SUSPICIOUS' } });
    expect(event).toMatchObject({ licenseId, installationId, severity: 'CRITICAL' });
    expect(event.metadata).toMatchObject({ signalCount: 15 });
  });

  it('does not count an unrelated signal type towards the threshold', async () => {
    await prisma.licenseEvent.createMany({
      data: Array.from({ length: 20 }, () => ({ licenseId, installationId, type: 'DEACTIVATED_INSTALLATION_USAGE', severity: 'CRITICAL' as const })),
    });

    await flagRepeatedSignals(prisma, noopMetrics, licenseId, installationId);

    expect((await prisma.installation.findUniqueOrThrow({ where: { id: installationId } })).status).toBe('ACTIVE');
  });
});
