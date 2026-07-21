import { PrismaClient } from '@prisma/client';
import {
  generateLicenseKey,
  hashLicenseKey,
  extractKeyPrefix,
} from '../src/shared/infrastructure/crypto/ed25519.service';

const prisma = new PrismaClient();

async function main() {
  console.log('Seeding database...');

  // 1. Seed Customer
  const customer = await prisma.customer.upsert({
    where: { code: 'test-cust' },
    update: {
      name: 'QBUS Test Customer',
      status: 'ACTIVE',
    },
    create: {
      code: 'test-cust',
      name: 'QBUS Test Customer',
      status: 'ACTIVE',
    },
  });
  console.log(`Seeded Customer: ${customer.name} (${customer.code})`);

  // 2. Seed Product
  const product = await prisma.product.upsert({
    where: { code: 'qbus-platform' },
    update: {
      name: 'QBUS Platform',
    },
    create: {
      code: 'qbus-platform',
      name: 'QBUS Platform',
    },
  });
  console.log(`Seeded Product: ${product.name} (${product.code})`);

  // Generate License Key
  const licenseKey = generateLicenseKey();
  const keyPrefix = extractKeyPrefix(licenseKey);
  const keyHash = hashLicenseKey(licenseKey);

  console.log('----------------------------------------------------');
  console.log(`GENERATED LICENSE KEY (save this for testing!):`);
  console.log(licenseKey);
  console.log('----------------------------------------------------');

  const validFrom = new Date();
  const validUntil = new Date();
  validUntil.setFullYear(validUntil.getFullYear() + 1);

  // 3. Seed Enterprise License
  // Clean up existing licenses for this customer and product to avoid clutter
  const existingLicenses = await prisma.license.findMany({
    where: {
      customerId: customer.id,
      productId: product.id,
    },
  });

  for (const lic of existingLicenses) {
    await prisma.licenseLease.deleteMany({ where: { licenseId: lic.id } });
    await prisma.licenseEvent.deleteMany({
      where: {
        OR: [
          { licenseId: lic.id },
          { installation: { licenseId: lic.id } },
        ],
      },
    });
    await prisma.installation.deleteMany({ where: { licenseId: lic.id } });
    await prisma.license.delete({ where: { id: lic.id } });
  }

  const license = await prisma.license.create({
    data: {
      customerId: customer.id,
      productId: product.id,
      keyPrefix,
      keyHash,
      status: 'ACTIVE',
      edition: 'ENTERPRISE',
      validFrom,
      validUntil,
      activationLimit: 5,
      offlineGraceHours: 72,
    },
  });
  console.log(`Created Enterprise License: id=${license.id}, prefix=${license.keyPrefix}`);

  // 4. Seed Entitlements
  const features = [
    'fleet.management',
    'fleet.live_tracking',
    'fleet.replay',
    'driver.management',
    'student.management',
    'student.attendance',
    'route.management',
    'incident.management',
    'notification.management',
    'reporting.basic',
    'reporting.advanced',
    'mobile.parent',
    'mobile.driver',
    'mobile.inspector',
  ];

  await prisma.licenseEntitlement.createMany({
    data: features.map(feature => ({
      licenseId: license.id,
      feature,
      enabled: true,
    })),
  });
  console.log(`Seeded ${features.length} Entitlements`);

  // 5. Seed Limits
  const limits = [
    { name: 'max_tenants', value: 5 },
    { name: 'max_users', value: 500 },
    { name: 'max_vehicles', value: 100 },
    { name: 'max_drivers', value: 150 },
    { name: 'max_students', value: 10000 },
    { name: 'max_mobile_devices', value: 800 },
  ];

  await prisma.licenseLimit.createMany({
    data: limits.map(limit => ({
      licenseId: license.id,
      name: limit.name,
      value: limit.value,
    })),
  });
  console.log(`Seeded ${limits.length} Limits`);

  console.log('Seeding completed successfully!');
}

main()
  .catch(e => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
