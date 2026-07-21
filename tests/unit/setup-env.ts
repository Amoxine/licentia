import * as fs from 'fs';
import * as path from 'path';

// Load .env file programmatically if it exists
try {
  const envPath = path.resolve(__dirname, '../../.env');
  if (fs.existsSync(envPath)) {
    const envContent = fs.readFileSync(envPath, 'utf8');
    for (const line of envContent.split('\n')) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith('#')) {
        const [key, ...valueParts] = trimmed.split('=');
        const value = valueParts.join('=');
        if (key && value) {
          let parsedValue = value.trim();
          if (
            (parsedValue.startsWith('"') && parsedValue.endsWith('"')) ||
            (parsedValue.startsWith("'") && parsedValue.endsWith("'"))
          ) {
            parsedValue = parsedValue.substring(1, parsedValue.length - 1);
          }
          process.env[key.trim()] = process.env[key.trim()] || parsedValue;
        }
      }
    }
  }
} catch (err) {
  // Ignore
}

// Fallback defaults
process.env.DATABASE_URL = process.env.DATABASE_URL || 'postgresql://licentia:postgres@localhost:5433/licentia';
process.env.REDIS_URL = process.env.REDIS_URL || 'redis://localhost:6379';
process.env.LICENSE_SIGNING_PRIVATE_KEY_PATH = process.env.LICENSE_SIGNING_PRIVATE_KEY_PATH || './secrets/license-private-key.pem';
process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH = process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH || './secrets/license-public-key.pem';
