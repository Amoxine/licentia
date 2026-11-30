// Refuses anything but a local `*_test` database: the suites call deleteMany({}) on every table.
// The port is intentionally not pinned (local runs use 5440, CI uses 5432).
export function assertTestDatabaseUrl(url: string | undefined): string {
  const fix = 'Set TEST_DATABASE_URL, e.g. postgresql://licentia:test@127.0.0.1:5440/licentia_test';
  if (!url) throw new Error(`TEST_DATABASE_URL is not set. ${fix}`);

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`TEST_DATABASE_URL is not a valid URL. ${fix}`);
  }

  if (parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') {
    throw new Error(`Refusing to run tests against non-local host "${parsed.hostname}". ${fix}`);
  }

  // ?host= / ?hostaddr= override the URL's host in the Postgres driver.
  for (const key of parsed.searchParams.keys()) {
    if (['host', 'hostaddr'].includes(key.toLowerCase())) {
      throw new Error(`Refusing to run tests: "${key}" query parameter can override the host. ${fix}`);
    }
  }

  const dbName = parsed.pathname.replace(/^\//, '');
  if (!dbName.endsWith('_test')) {
    throw new Error(`Refusing to run tests against database "${dbName}": name must end with "_test". ${fix}`);
  }

  return url;
}
