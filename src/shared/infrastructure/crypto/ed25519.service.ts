import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import * as jose from 'jose';
import { env } from '../../../config/env';

/**
 * Base32 alphabet (RFC 4648)
 */
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Encodes a buffer to a base32 string without padding.
 */
export function encodeBase32(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

/**
 * Generates a high-entropy license key.
 * Generates at least 32 random bytes, base32 encodes it, and formats it with a LICN prefix.
 * Example format: LICN-XXXX-XXXX-...
 */
export function generateLicenseKey(): string {
  const randomBytes = crypto.randomBytes(32);
  const base32Str = encodeBase32(randomBytes);
  
  // Format with dashes every 4 characters
  const chunks: string[] = [];
  for (let i = 0; i < base32Str.length; i += 4) {
    chunks.push(base32Str.substring(i, i + 4));
  }
  
  return `LICN-${chunks.join('-')}`;
}

/**
 * Normalizes the key (removes spaces/dashes, uppercase) and returns a SHA-256 hash in hex format.
 */
export function hashLicenseKey(key: string): string {
  const normalized = key.replace(/[\s-]/g, '').toUpperCase();
  return crypto.createHash('sha256').update(normalized).digest('hex');
}

/**
 * Returns the first 12 characters of the key (including LICN- prefix) to identify it in database queries.
 */
export function extractKeyPrefix(key: string): string {
  return key.substring(0, 12);
}

let cachedKeys: { privateKeyPem: string; publicKeyPem: string } | null = null;
let cachedPrivateKey: Awaited<ReturnType<typeof jose.importPKCS8>> | null = null;

/**
 * Loads the vendor authority's Ed25519 private and public keys from file paths specified in environment variables.
 */
export function loadAuthorityKeys(): { privateKeyPem: string; publicKeyPem: string } {
  if (cachedKeys) {
    return cachedKeys;
  }

  const resolvePath = (filePath: string): string => {
    if (path.isAbsolute(filePath)) {
      return filePath;
    }
    // Try resolving relative to process.cwd()
    const cwdPath = path.resolve(process.cwd(), filePath);
    if (fs.existsSync(cwdPath)) {
      return cwdPath;
    }
    // Try resolving relative to the workspace root of licentia
    const serviceRoot = path.resolve(__dirname, '../../../../');
    const servicePath = path.resolve(serviceRoot, filePath);
    if (fs.existsSync(servicePath)) {
      return servicePath;
    }
    return cwdPath;
  };

  const privateKeyPath = resolvePath(env.LICENSE_SIGNING_PRIVATE_KEY_PATH);
  const publicKeyPath = resolvePath(env.LICENSE_SIGNING_PUBLIC_KEY_PATH);

  if (!fs.existsSync(privateKeyPath)) {
    throw new Error(`Private key file not found at: ${privateKeyPath}`);
  }
  if (!fs.existsSync(publicKeyPath)) {
    throw new Error(`Public key file not found at: ${publicKeyPath}`);
  }

  const privateKeyPem = fs.readFileSync(privateKeyPath, 'utf8');
  const publicKeyPem = fs.readFileSync(publicKeyPath, 'utf8');

  cachedKeys = { privateKeyPem, publicKeyPem };
  return cachedKeys;
}

/**
 * Signs a lease payload (JWT) using the authority's Ed25519 private key.
 */
export async function signLease(payload: object): Promise<string> {
  if (!cachedPrivateKey) {
    const { privateKeyPem } = loadAuthorityKeys();
    cachedPrivateKey = await jose.importPKCS8(privateKeyPem, 'EdDSA');
  }

  const jwtSigner = new jose.SignJWT(payload as jose.JWTPayload)
    .setProtectedHeader({ alg: 'EdDSA' });

  if (!('iss' in payload)) {
    jwtSigner.setIssuer(env.LICENSE_ISSUER);
  }
  if (!('aud' in payload)) {
    jwtSigner.setAudience(env.LICENSE_AUDIENCE);
  }
  if (!('exp' in payload)) {
    jwtSigner.setExpirationTime(`${env.LICENSE_LEASE_HOURS}h`);
  }
  if (!('iat' in payload)) {
    jwtSigner.setIssuedAt();
  }

  return await jwtSigner.sign(cachedPrivateKey);
}

/**
 * Verifies that a signed challenge payload matches the signature using the installation's public key (PEM format).
 */
export function verifyInstallationSignature(
  data: string,
  signature: string,
  publicKeyPem: string
): boolean {
  try {
    const dataBuffer = Buffer.from(data, 'utf8');
    const publicKey = crypto.createPublicKey(publicKeyPem);

    let signatureBuffer: Buffer;
    if (/^[0-9a-fA-F]+$/.test(signature)) {
      signatureBuffer = Buffer.from(signature, 'hex');
    } else {
      signatureBuffer = Buffer.from(signature, 'base64');
    }

    return crypto.verify(null, dataBuffer, publicKey, signatureBuffer);
  } catch (err) {
    return false;
  }
}

// Also export as a default service class for OOP consumer patterns
export class Ed25519Service {
  static generateLicenseKey = generateLicenseKey;
  static hashLicenseKey = hashLicenseKey;
  static extractKeyPrefix = extractKeyPrefix;
  static loadAuthorityKeys = loadAuthorityKeys;
  static signLease = signLease;
  static verifyInstallationSignature = verifyInstallationSignature;
}
