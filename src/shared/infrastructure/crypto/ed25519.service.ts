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

// A key path is absolute, or relative to the working directory, else to the service root.
function resolveKeyPath(filePath: string): string {
  if (path.isAbsolute(filePath)) {
    return filePath;
  }
  const cwdPath = path.resolve(process.cwd(), filePath);
  if (fs.existsSync(cwdPath)) {
    return cwdPath;
  }
  const servicePath = path.resolve(__dirname, '../../../../', filePath);
  if (fs.existsSync(servicePath)) {
    return servicePath;
  }
  return cwdPath;
}

function readKeyFile(variable: string, filePath: string): string {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'unknown error';
    const hint = code === 'EACCES'
      ? ' (the user running the service must be able to read it; under Docker that is the container user, see the signing key notes in .env.example and docker-compose.yml)'
      : '';
    throw new Error(`${variable}: cannot read ${filePath}: ${code}${hint}`);
  }
}

function ed25519Key(variable: string, filePath: string, parse: () => crypto.KeyObject): crypto.KeyObject {
  let key: crypto.KeyObject;
  try {
    key = parse();
  } catch {
    throw new Error(`${variable}: ${filePath} is not a valid PEM key`);
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error(`${variable}: ${filePath} is not an Ed25519 key (it is ${key.asymmetricKeyType ?? key.type})`);
  }
  return key;
}

type AuthorityKeys = { privateKey: Awaited<ReturnType<typeof jose.importPKCS8>>; kid: string };

/**
 * Reads and checks the vendor authority's Ed25519 key pair: both files readable, both Ed25519, and the public key the
 * one derived from the private key. `kid` names the key in lease headers: the first 16 hex characters of the SHA-256
 * of the public key's SPKI DER.
 */
export async function readAuthorityKeys(privateKeyPath: string, publicKeyPath: string): Promise<AuthorityKeys> {
  const privatePem = readKeyFile('LICENSE_SIGNING_PRIVATE_KEY_PATH', privateKeyPath);
  const publicPem = readKeyFile('LICENSE_SIGNING_PUBLIC_KEY_PATH', publicKeyPath);

  const privateKey = ed25519Key('LICENSE_SIGNING_PRIVATE_KEY_PATH', privateKeyPath, () => crypto.createPrivateKey(privatePem));
  // createPublicKey also accepts a private key PEM, and the public key file is the one handed out
  if (publicPem.includes('PRIVATE KEY')) {
    throw new Error(`LICENSE_SIGNING_PUBLIC_KEY_PATH: ${publicKeyPath} holds a private key`);
  }
  const publicKey = ed25519Key('LICENSE_SIGNING_PUBLIC_KEY_PATH', publicKeyPath, () => crypto.createPublicKey(publicPem));

  const spki = publicKey.export({ type: 'spki', format: 'der' });
  if (!crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).equals(spki)) {
    throw new Error(`private and public signing key do not match (${privateKeyPath}, ${publicKeyPath})`);
  }

  // Re-exported from the parsed key, so text around the PEM block (comments, a public key after it) never reaches jose
  let signingKey: AuthorityKeys['privateKey'];
  try {
    signingKey = await jose.importPKCS8(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, 'EdDSA');
  } catch {
    throw new Error(`LICENSE_SIGNING_PRIVATE_KEY_PATH: ${privateKeyPath} could not be imported as an EdDSA signing key`);
  }

  return {
    privateKey: signingKey,
    kid: crypto.createHash('sha256').update(spki).digest('hex').slice(0, 16),
  };
}

let authority: Promise<AuthorityKeys> | undefined;

/**
 * Loads the authority keys from LICENSE_SIGNING_*_KEY_PATH once. Awaited at boot (src/app.ts), so a missing, unreadable
 * or mismatched key stops the service from starting rather than failing the first activation after it committed.
 */
export async function initAuthorityKeys(): Promise<AuthorityKeys> {
  authority ??= readAuthorityKeys(
    resolveKeyPath(env.LICENSE_SIGNING_PRIVATE_KEY_PATH),
    resolveKeyPath(env.LICENSE_SIGNING_PUBLIC_KEY_PATH),
  );
  return authority;
}

/**
 * Signs a lease payload (JWT) using the authority's Ed25519 private key; the header names the key (`kid`).
 */
export async function signLease(payload: object): Promise<string> {
  const { privateKey, kid } = await initAuthorityKeys();

  const jwtSigner = new jose.SignJWT(payload as jose.JWTPayload)
    .setProtectedHeader({ alg: 'EdDSA', kid });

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

  return await jwtSigner.sign(privateKey);
}

// The 8 small-order Ed25519 points as encoded y coordinates (little-endian, x sign bit cleared): 0 (order 4), 1 (the
// identity), p-1 (order 2), the non-canonical p and p+1 (= 0 and 1), and the two order-8 values. A signature can
// verify against such a key without anyone holding a private key, so an installation must never register one.
const SMALL_ORDER_Y = new Set([
  '00'.repeat(32),
  `01${'00'.repeat(31)}`,
  `ec${'ff'.repeat(30)}7f`,
  `ed${'ff'.repeat(30)}7f`,
  `ee${'ff'.repeat(30)}7f`,
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
]);

/**
 * Whether an Ed25519 public key is a small-order point, in any of its encodings (either x sign bit, y >= p).
 */
export function isSmallOrderEd25519(key: crypto.KeyObject): boolean {
  const raw = Buffer.from(key.export({ type: 'spki', format: 'der' }).subarray(-32));
  raw[31] &= 0x7f;
  return SMALL_ORDER_Y.has(raw.toString('hex'));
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
  static initAuthorityKeys = initAuthorityKeys;
  static signLease = signLease;
  static verifyInstallationSignature = verifyInstallationSignature;
}
