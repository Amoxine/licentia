import { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
import rateLimit from '@fastify/rate-limit';

export const rateLimitPlugin = fp(async (fastify: FastifyInstance) => {
  if (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') {
    return;
  }

  await fastify.register(rateLimit, {
    global: true,
    max: 100,
    timeWindow: '1 minute',
    errorResponseBuilder: (_request: any, context: any) => {
      // Record fraud/abuse metric for rate limit hit
      fastify.metrics.recordFraud('RATE_LIMIT_EXCEEDED', 'WARNING');
      const err = new Error(`Too many requests. Please try again in ${context.after}.`);
      (err as any).statusCode = 429;
      (err as any).code = 'RATE_LIMIT_EXCEEDED';
      return err;
    },
  } as any);
});
