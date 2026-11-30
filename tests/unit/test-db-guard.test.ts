import { describe, it, expect } from 'vitest';
import { assertTestDatabaseUrl } from '../support/test-env';

describe('assertTestDatabaseUrl', () => {
  it('accepts local *_test databases', () => {
    const a = 'postgresql://licentia:test@127.0.0.1:5440/licentia_test';
    const b = 'postgresql://licentia:test@localhost:5440/x_test?schema=public';
    expect(assertTestDatabaseUrl(a)).toBe(a);
    expect(assertTestDatabaseUrl(b)).toBe(b);
  });

  it('rejects an unset url', () => {
    expect(() => assertTestDatabaseUrl(undefined)).toThrow(/TEST_DATABASE_URL/);
  });

  it('rejects a database name not ending in _test', () => {
    expect(() => assertTestDatabaseUrl('postgresql://licentia:test@127.0.0.1:5440/licentia')).toThrow(/_test/);
  });

  it('rejects a non-local host', () => {
    expect(() => assertTestDatabaseUrl('postgresql://licentia:test@db.example.com:5440/licentia_test')).toThrow(/non-local host/);
  });

  it.each(['?host=evil.com', '?hostaddr=1.2.3.4', '?HOST=evil.com'])('rejects host override %s', (query) => {
    expect(() => assertTestDatabaseUrl(`postgresql://licentia:test@127.0.0.1:5440/licentia_test${query}`)).toThrow(/override the host/);
  });
});
