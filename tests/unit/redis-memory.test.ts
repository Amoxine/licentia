import { describe, it, expect } from 'vitest';
import { InMemoryRedisService } from '../../src/plugins/redis.plugin';

describe('InMemoryRedisService.getdel', () => {
  it('hands the value to exactly one of concurrent callers and deletes it', async () => {
    const redis = new InMemoryRedisService();
    await redis.set('k', 'v', 60);

    const got = await Promise.all(Array.from({ length: 20 }, () => redis.getdel('k')));

    expect(got.filter((v) => v === 'v')).toHaveLength(1);
    expect(await redis.get('k')).toBeNull();
  });

  it('returns null for an expired key', async () => {
    const redis = new InMemoryRedisService();
    await redis.set('k', 'v', -1);

    expect(await redis.getdel('k')).toBeNull();
  });
});
