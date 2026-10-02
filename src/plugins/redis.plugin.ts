import { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
import Redis from 'ioredis';
import { env } from '../config/env';

export interface RedisService {
  set(key: string, val: string, ttlSeconds: number): Promise<void>;
  get(key: string): Promise<string | null>;
  // Reads and deletes in one step, so of concurrent callers only one gets the value (Redis GETDEL, needs Redis >= 6.2;
  // compose pins redis:7-alpine).
  getdel(key: string): Promise<string | null>;
  del(key: string): Promise<void>;
  isFallback: boolean;
  disconnect?(): Promise<void>;
}

export class InMemoryRedisService implements RedisService {
  private map = new Map<string, { val: string; expiresAt: number }>();
  isFallback = true;

  async set(key: string, val: string, ttlSeconds: number): Promise<void> {
    const expiresAt = Date.now() + ttlSeconds * 1000;
    this.map.set(key, { val, expiresAt });
  }

  async get(key: string): Promise<string | null> {
    const item = this.map.get(key);
    if (!item) return null;
    if (Date.now() > item.expiresAt) {
      this.map.delete(key);
      return null;
    }
    return item.val;
  }

  // No await between the read and the delete: nothing else runs in between.
  async getdel(key: string): Promise<string | null> {
    const item = this.map.get(key);
    this.map.delete(key);
    if (!item || Date.now() > item.expiresAt) return null;
    return item.val;
  }

  async del(key: string): Promise<void> {
    this.map.delete(key);
  }
}

class RealRedisService implements RedisService {
  isFallback = false;
  constructor(private client: Redis) {}

  async set(key: string, val: string, ttlSeconds: number): Promise<void> {
    await this.client.set(key, val, 'EX', ttlSeconds);
  }

  async get(key: string): Promise<string | null> {
    return await this.client.get(key);
  }

  async getdel(key: string): Promise<string | null> {
    return await this.client.getdel(key);
  }

  async del(key: string): Promise<void> {
    await this.client.del(key);
  }

  async disconnect(): Promise<void> {
    try {
      await this.client.quit();
    } catch {
      this.client.disconnect();
    }
  }
}

// Fastify type decoration
declare module 'fastify' {
  interface FastifyInstance {
    redis: RedisService;
  }
}

export const redisPlugin = fp(async (fastify: FastifyInstance) => {
  let redisService: RedisService;

  if (!env.REDIS_URL) {
    fastify.log.warn('REDIS_URL is omitted. Falling back to in-memory store.');
    redisService = new InMemoryRedisService();
  } else {
    fastify.log.info(`Connecting to Redis at ${env.REDIS_URL}...`);
    const client = new Redis(env.REDIS_URL, {
      lazyConnect: true,
      maxRetriesPerRequest: 0, // Fail fast
      connectTimeout: 1000,
    });

    client.on('error', (err) => {
      fastify.log.debug(`Redis error: ${err.message}`);
    });

    try {
      await client.connect();
      fastify.log.info('Successfully connected to Redis.');
      redisService = new RealRedisService(client);
      
      fastify.addHook('onClose', async () => {
        await redisService.disconnect?.();
      });
    } catch (err) {
      fastify.log.warn(`Failed to connect to Redis: ${(err as Error).message}. Falling back to in-memory store.`);
      client.disconnect();
      redisService = new InMemoryRedisService();
    }
  }

  fastify.decorate('redis', redisService);
});
