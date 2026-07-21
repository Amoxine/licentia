import fastify from 'fastify';
import { env } from './config/env';
import { prisma } from './shared/infrastructure/database/prisma';
import { redisPlugin } from './plugins/redis.plugin';
import { metricsPlugin } from './plugins/metrics.plugin';
import { rateLimitPlugin } from './plugins/rate-limit.plugin';
import { activationsRoutes } from './modules/activations/activations.routes';
import { leasesRoutes } from './modules/leases/leases.routes';
import { adminRoutes } from './modules/admin/admin.routes';

export const app = fastify({
  logger: {
    level: env.LOG_LEVEL,
  }
});

app.register(redisPlugin);
app.register(metricsPlugin);
app.register(rateLimitPlugin);
app.register(activationsRoutes);
app.register(leasesRoutes);
app.register(adminRoutes);

app.addHook('onClose', async () => {
  await prisma.$disconnect();
});

app.get('/health', async () => {
  return { status: 'ok' };
});



