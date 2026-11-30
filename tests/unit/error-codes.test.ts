import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';

const root = path.resolve(__dirname, '../..');

// Every code a response body can carry is written in src/ as `code: 'X'` or `.code = 'X'` (the rate limiter's error).
// Event types, metric reasons and sentinel Error messages are not response codes and are not matched.
function emittedCodes() {
  const codes = new Set<string>();
  for (const file of fs.readdirSync(path.join(root, 'src'), { recursive: true, encoding: 'utf8' })) {
    if (!file.endsWith('.ts')) continue;
    const source = fs.readFileSync(path.join(root, 'src', file), 'utf8');
    for (const [, code] of source.matchAll(/\bcode\s*[:=]\s*'([A-Z][A-Z0-9_]*)'/g)) codes.add(code);
  }
  return [...codes].sort();
}

function section32() {
  const doc = fs.readFileSync(path.join(root, 'ARCHITECTURE.md'), 'utf8');
  const start = doc.indexOf('\n# 32. ');
  const end = doc.indexOf('\n# 33. ', start);
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  return doc.slice(start, end);
}

describe('ARCHITECTURE.md §32 lists every error code the service emits', () => {
  it('should find the codes in src/ (the scan itself works)', () => {
    expect(emittedCodes()).toEqual(expect.arrayContaining([
      'BAD_REQUEST', 'LICENSE_REVOKED', 'LEASE_SEQUENCE_ROLLBACK', 'HEARTBEAT_TIMESTAMP_INVALID', 'RATE_LIMIT_EXCEEDED',
      'FORBIDDEN', 'INVALID_STATE_TRANSITION',
    ]));
  });

  // A row of its own in one of §32's tables, not just a mention: `| \`CODE\` | HTTP | meaning | ...`
  it('should give each one a table row in §32', () => {
    const section = section32();
    expect(emittedCodes().filter((code) => !new RegExp(`^\\| \`${code}\` \\| \\d`, 'm').test(section))).toEqual([]);
  });
});
