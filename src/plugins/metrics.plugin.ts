import { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
import { Registry, collectDefaultMetrics, Counter, Gauge, Histogram } from 'prom-client';
import { prisma } from '../shared/infrastructure/database/prisma';

export const registry = new Registry();

collectDefaultMetrics({ register: registry });

// Define Metrics
export const licentiaActivationTotal = new Counter({
  name: 'licentia_activation_total',
  help: 'Total successful license activations',
  labelNames: ['productCode', 'edition'] as const,
  registers: [registry],
});

export const licentiaActivationFailureTotal = new Counter({
  name: 'licentia_activation_failure_total',
  help: 'Total failed license activations',
  labelNames: ['reason'] as const,
  registers: [registry],
});

export const licentiaRenewalTotal = new Counter({
  name: 'licentia_renewal_total',
  help: 'Total successful license renewals',
  labelNames: ['productCode', 'edition'] as const,
  registers: [registry],
});

export const licentiaRenewalFailureTotal = new Counter({
  name: 'licentia_renewal_failure_total',
  help: 'Total failed license renewals',
  labelNames: ['reason'] as const,
  registers: [registry],
});

export const licentiaHeartbeatFailureTotal = new Counter({
  name: 'licentia_heartbeat_failure_total',
  help: 'Total rejected heartbeats',
  labelNames: ['reason'] as const,
  registers: [registry],
});

export const licentiaActiveInstallations = new Gauge({
  name: 'licentia_active_installations',
  help: 'Number of active installations',
  registers: [registry],
});

export const licentiaSuspendedTotal = new Gauge({
  name: 'licentia_suspended_total',
  help: 'Number of suspended licenses',
  registers: [registry],
});

export const licentiaRevokedTotal = new Gauge({
  name: 'licentia_revoked_total',
  help: 'Number of revoked licenses',
  registers: [registry],
});

export const licentiaFraudSignalTotal = new Counter({
  name: 'licentia_fraud_signal_total',
  help: 'Total fraud signals/events detected',
  labelNames: ['type', 'severity'] as const,
  registers: [registry],
});

export const licentiaRequestDurationSeconds = new Histogram({
  name: 'licentia_request_duration_seconds',
  help: 'Request duration in seconds for license endpoints',
  labelNames: ['method', 'route', 'statusCode'] as const,
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
  registers: [registry],
});

declare module 'fastify' {
  interface FastifyInstance {
    metrics: {
      activationSuccess(productCode: string, edition: string): void;
      activationFailure(reason: string): void;
      renewalSuccess(productCode: string, edition: string): void;
      renewalFailure(reason: string): void;
      heartbeatFailure(reason: string): void;
      recordFraud(type: string, severity: string): void;
    };
  }
}

export const metricsPlugin = fp(async (fastify: FastifyInstance) => {
  fastify.decorate('metrics', {
    activationSuccess(productCode: string, edition: string) {
      licentiaActivationTotal.inc({ productCode, edition });
    },
    activationFailure(reason: string) {
      licentiaActivationFailureTotal.inc({ reason });
    },
    renewalSuccess(productCode: string, edition: string) {
      licentiaRenewalTotal.inc({ productCode, edition });
    },
    renewalFailure(reason: string) {
      licentiaRenewalFailureTotal.inc({ reason });
    },
    heartbeatFailure(reason: string) {
      licentiaHeartbeatFailureTotal.inc({ reason });
    },
    recordFraud(type: string, severity: string) {
      licentiaFraudSignalTotal.inc({ type, severity });
    },
  });

  // Global request duration hook
  fastify.addHook('onRequest', (request, _reply, done) => {
    (request as any).startTime = process.hrtime();
    done();
  });

  fastify.addHook('onResponse', (request, reply, done) => {
    const startTime = (request as any).startTime;
    if (startTime) {
      const diff = process.hrtime(startTime);
      const durationSeconds = diff[0] + diff[1] / 1e9;
      
      const routeUrl = request.routeOptions?.url || request.url;
      if (routeUrl !== '/metrics' && routeUrl !== '/health') {
        licentiaRequestDurationSeconds.observe(
          {
            method: request.method,
            route: routeUrl,
            statusCode: reply.statusCode.toString(),
          },
          durationSeconds
        );
      }
    }
    done();
  });

  // Metrics endpoint
  fastify.get('/metrics', async (_request, reply) => {
    try {
      const [activeInstCount, suspendedLicCount, revokedLicCount] = await Promise.all([
        prisma.installation.count({ where: { status: 'ACTIVE' } }),
        prisma.license.count({ where: { status: 'SUSPENDED' } }),
        prisma.license.count({ where: { status: 'REVOKED' } }),
      ]);

      licentiaActiveInstallations.set(activeInstCount);
      licentiaSuspendedTotal.set(suspendedLicCount);
      licentiaRevokedTotal.set(revokedLicCount);
    } catch (err) {
      fastify.log.error({ err }, 'Failed to update gauge metrics from database');
    }

    reply.header('Content-Type', registry.contentType);
    return registry.metrics();
  });
});
