import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as jose from 'jose';
import {
  generateLicenseKey,
  hashLicenseKey,
  extractKeyPrefix,
  isSmallOrderEd25519,
  readAuthorityKeys,
  signLease,
  verifyInstallationSignature
} from '../../src/shared/infrastructure/crypto/ed25519.service';
import { RSA_PRIVATE_KEY, RSA_PUBLIC_KEY } from '../support/rsa-fixture';

// jose as is, with importPKCS8 replaceable per test
vi.mock('jose', async (importOriginal) => {
  const actual = await importOriginal<typeof import('jose')>();
  return { ...actual, importPKCS8: vi.fn(actual.importPKCS8) };
});

// The SPKI DER of a PEM key (public, or the public half of a private one)
const spkiOf = (pem: string) => crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' });
const kidOf = (pem: string) => crypto.createHash('sha256').update(spkiOf(pem)).digest('hex').slice(0, 16);

describe('Ed25519 Cryptographic Utilities', () => {
  describe('generateLicenseKey', () => {
    it('should generate a license key with a LICN prefix', () => {
      const key = generateLicenseKey();
      expect(key.startsWith('LICN-')).toBe(true);
    });

    it('should contain base32 characters separated by dashes', () => {
      const key = generateLicenseKey();
      const parts = key.split('-');
      expect(parts[0]).toBe('LICN');
      expect(parts.length).toBeGreaterThan(5);
      
      const base32Regex = /^[A-Z2-7]{4}$/;
      for (let i = 1; i < parts.length; i++) {
        expect(parts[i]).toMatch(base32Regex);
      }
    });

    it('should generate high entropy (unique) keys', () => {
      const key1 = generateLicenseKey();
      const key2 = generateLicenseKey();
      expect(key1).not.toBe(key2);
    });
  });

  describe('hashLicenseKey', () => {
    it('should normalize and hash the license key using SHA-256', () => {
      const key = 'LICN-A7M4-KX93-ABCD';
      const hash = hashLicenseKey(key);
      expect(hash).toHaveLength(64);
      expect(hash).toMatch(/^[0-9a-f]{64}$/);

      const normalizedKey = 'licn a7m4 kx93 abcd';
      const hash2 = hashLicenseKey(normalizedKey);
      expect(hash).toBe(hash2);
    });
  });

  describe('extractKeyPrefix', () => {
    it('should extract the first 12 characters including LICN- prefix', () => {
      const key = 'LICN-A7M4-KX93-ABCD';
      const prefix = extractKeyPrefix(key);
      expect(prefix).toBe('LICN-A7M4-KX');
      expect(prefix).toHaveLength(12);
    });
  });

  describe('readAuthorityKeys', () => {
    let dir: string;
    const file = (name: string, content: string, mode = 0o600) => {
      const filePath = path.join(dir, name);
      fs.writeFileSync(filePath, content, { mode });
      return filePath;
    };
    const pemPair = () => {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      return {
        publicKey: publicKey.export({ type: 'spki', format: 'pem' }) as string,
        privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
      };
    };
    let pair: { publicKey: string; privateKey: string };
    let privatePath: string;
    let publicPath: string;

    beforeAll(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'licentia-authority-keys-'));
      pair = pemPair();
      privatePath = file('private.pem', pair.privateKey);
      publicPath = file('public.pem', pair.publicKey, 0o644);
    });

    afterAll(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });

    it('should load a matching Ed25519 pair with a stable kid: the first 16 hex of sha256(SPKI DER)', async () => {
      const keys = await readAuthorityKeys(privatePath, publicPath);
      const again = await readAuthorityKeys(privatePath, publicPath);

      expect(keys.kid).toMatch(/^[0-9a-f]{16}$/);
      expect(again.kid).toBe(keys.kid);
      expect(keys.kid).toBe(crypto.createHash('sha256').update(spkiOf(pair.publicKey)).digest('hex').slice(0, 16));
      expect(keys.kid).not.toBe(kidOf(pemPair().publicKey));
    });

    it.each([
      ['the private key file is missing', () => [path.join(dir, 'missing.pem'), publicPath],
        /^LICENSE_SIGNING_PRIVATE_KEY_PATH: cannot read .*missing\.pem: ENOENT$/],
      ['the public key file is missing', () => [privatePath, path.join(dir, 'missing.pem')],
        /^LICENSE_SIGNING_PUBLIC_KEY_PATH: cannot read .*missing\.pem: ENOENT$/],
      ['the keys are from different pairs', () => [privatePath, file('other-public.pem', pemPair().publicKey)],
        /^private and public signing key do not match/],
      ['the private key is RSA', () => [file('rsa-private.pem', RSA_PRIVATE_KEY), publicPath],
        /^LICENSE_SIGNING_PRIVATE_KEY_PATH: .*rsa-private\.pem is not an Ed25519 key \(it is rsa\)$/],
      ['the public key is RSA', () => [privatePath, file('rsa-public.pem', RSA_PUBLIC_KEY)],
        /^LICENSE_SIGNING_PUBLIC_KEY_PATH: .*rsa-public\.pem is not an Ed25519 key \(it is rsa\)$/],
      ['the private key file is garbage', () => [file('garbage.pem', '-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n'), publicPath],
        /^LICENSE_SIGNING_PRIVATE_KEY_PATH: .*garbage\.pem is not a valid PEM key$/],
      ['the public key file is garbage', () => [privatePath, file('garbage-public.pem', 'hello')],
        /^LICENSE_SIGNING_PUBLIC_KEY_PATH: .*garbage-public\.pem is not a valid PEM key$/],
      ['the private key file holds the public key', () => [publicPath, publicPath],
        /^LICENSE_SIGNING_PRIVATE_KEY_PATH: .*public\.pem is not a valid PEM key$/],
      ['the public key file holds the private key', () => [privatePath, privatePath],
        /^LICENSE_SIGNING_PUBLIC_KEY_PATH: .*private\.pem holds a private key$/],
    ])('should refuse to load when %s', async (_label, paths, message) => {
      const [privateKeyPath, publicKeyPath] = paths();
      await expect(readAuthorityKeys(privateKeyPath, publicKeyPath)).rejects.toThrow(message);
    });

    // How key files are commonly mangled: each still loads as the same key
    it.each([
      ['leading blank lines', (pem: string) => `\n\n\n${pem}`],
      ['a comment line before the PEM block', (pem: string) => `# licentia authority key, generated 2026-10-01\n${pem}`],
      ['a UTF-8 BOM', (pem: string) => `\uFEFF${pem}`],
      ['CRLF line endings', (pem: string) => pem.replace(/\n/g, '\r\n')],
    ])('should load key files with %s', async (_label, mangle) => {
      const keys = await readAuthorityKeys(
        file('mangled-private.pem', mangle(pair.privateKey)),
        file('mangled-public.pem', mangle(pair.publicKey), 0o644),
      );
      expect(keys.kid).toBe(kidOf(pair.publicKey));
    });

    it('should load a private key file that also holds the public key after it', async () => {
      const keys = await readAuthorityKeys(file('private-and-public.pem', pair.privateKey + pair.publicKey), publicPath);
      expect(keys.kid).toBe(kidOf(pair.publicKey));
      expect(jose.decodeProtectedHeader(await new jose.SignJWT({}).setProtectedHeader({ alg: 'EdDSA' }).sign(keys.privateKey)).alg)
        .toBe('EdDSA');
    });

    it('should name the variable and path, never the key, when jose cannot import the private key', async () => {
      vi.mocked(jose.importPKCS8).mockRejectedValueOnce(new Error(`bad key ${pair.privateKey}`));

      const failure = readAuthorityKeys(privatePath, publicPath);

      await expect(failure).rejects.toThrow(
        /^LICENSE_SIGNING_PRIVATE_KEY_PATH: .*private\.pem could not be imported as an EdDSA signing key$/);
      await expect(failure).rejects.not.toThrow(/PRIVATE KEY/);
    });

    // Root reads any file regardless of its mode, so the case cannot be produced when the suite runs as root
    it.skipIf(process.getuid?.() === 0)('should refuse an unreadable private key, with a hint about the container user', async () => {
      const unreadable = file('unreadable.pem', pair.privateKey, 0o000);

      await expect(readAuthorityKeys(unreadable, publicPath)).rejects.toThrow(
        /^LICENSE_SIGNING_PRIVATE_KEY_PATH: cannot read .*unreadable\.pem: EACCES \(.*container user.*\)$/);
    });
  });

  describe('isSmallOrderEd25519', () => {
    // The y coordinates of the 8 small-order points (little-endian, as encoded): 0, 1, p-1, the non-canonical p and
    // p+1, and the two order-8 values. Each is tried with both x sign bits: 14 encodings.
    const smallOrderY = [
      '00'.repeat(32),
      `01${'00'.repeat(31)}`,
      `ec${'ff'.repeat(30)}7f`,
      `ed${'ff'.repeat(30)}7f`,
      `ee${'ff'.repeat(30)}7f`,
      '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
    ];
    const keyOf = (raw: Buffer) =>
      crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' });
    const encodings = smallOrderY.flatMap((y) => [0, 0x80].map((sign) => {
      const raw = Buffer.from(y, 'hex');
      raw[31] |= sign;
      return raw.toString('hex');
    }));

    it.each(encodings)('should flag %s', (raw) => {
      expect(isSmallOrderEd25519(keyOf(Buffer.from(raw, 'hex')))).toBe(true);
    });

    it('should not flag real keys', () => {
      for (let i = 0; i < 200; i++) {
        expect(isSmallOrderEd25519(crypto.generateKeyPairSync('ed25519').publicKey)).toBe(false);
      }
    });

    // Neighbours of the blocked encodings are ordinary byte strings, not small-order points
    it('should not flag encodings next to the blocked ones', () => {
      for (const raw of encodings) {
        const neighbour = Buffer.from(raw, 'hex');
        neighbour[15] ^= 0x01; // (the low byte would turn p-1 into p+1, itself blocked)
        expect(isSmallOrderEd25519(keyOf(neighbour))).toBe(false);
      }
    });
  });

  describe('signLease', () => {
    it('should name the configured key in the header and verify against its public key', async () => {
      const publicKeyPem = fs.readFileSync(process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH!, 'utf8');

      const token = await signLease({ sub: 'lic_1' });

      expect(jose.decodeProtectedHeader(token)).toEqual({ alg: 'EdDSA', kid: kidOf(publicKeyPem) });
      await expect(jose.jwtVerify(token, await jose.importSPKI(publicKeyPem, 'EdDSA'))).resolves.toBeDefined();
    });

    it('should generate a valid JWT signed with Ed25519', async () => {
      const payload = {
        licenseId: 'test-license-id',
        organizationId: 'org-123'
      };

      const token = await signLease(payload);
      expect(token).toBeDefined();
      expect(typeof token).toBe('string');

      const publicKey = await jose.importSPKI(fs.readFileSync(process.env.LICENSE_SIGNING_PUBLIC_KEY_PATH!, 'utf8'), 'EdDSA');
      const { payload: verifiedPayload } = await jose.jwtVerify(token, publicKey);

      expect(verifiedPayload.licenseId).toBe(payload.licenseId);
      expect(verifiedPayload.organizationId).toBe(payload.organizationId);
      expect(verifiedPayload.iss).toBeDefined();
      expect(verifiedPayload.aud).toBeDefined();
      expect(verifiedPayload.exp).toBeDefined();
      expect(verifiedPayload.iat).toBeDefined();
    });
  });

  describe('verifyInstallationSignature', () => {
    let publicKeyPem: string;
    let privateKeyPem: string;

    beforeAll(() => {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
      publicKeyPem = publicKey;
      privateKeyPem = privateKey;
    });

    it('should verify a valid signature in hex format', () => {
      const data = 'challenge-data-123';
      const signature = crypto.sign(null, Buffer.from(data, 'utf8'), privateKeyPem);
      const signatureHex = signature.toString('hex');

      const isValid = verifyInstallationSignature(data, signatureHex, publicKeyPem);
      expect(isValid).toBe(true);
    });

    it('should verify a valid signature in base64 format', () => {
      const data = 'challenge-data-123';
      const signature = crypto.sign(null, Buffer.from(data, 'utf8'), privateKeyPem);
      const signatureBase64 = signature.toString('base64');

      const isValid = verifyInstallationSignature(data, signatureBase64, publicKeyPem);
      expect(isValid).toBe(true);
    });

    it('should return false for an invalid signature', () => {
      const data = 'challenge-data-123';
      const invalidSignature = Buffer.from('garbage-signature').toString('hex');

      const isValid = verifyInstallationSignature(data, invalidSignature, publicKeyPem);
      expect(isValid).toBe(false);
    });

    it('should return false for modified data', () => {
      const data = 'challenge-data-123';
      const signature = crypto.sign(null, Buffer.from(data, 'utf8'), privateKeyPem);
      const signatureHex = signature.toString('hex');

      const isValid = verifyInstallationSignature('modified-challenge-data', signatureHex, publicKeyPem);
      expect(isValid).toBe(false);
    });

    it('should return false if verifying with a different public key', () => {
      const data = 'challenge-data-123';
      const signature = crypto.sign(null, Buffer.from(data, 'utf8'), privateKeyPem);
      const signatureHex = signature.toString('hex');

      const otherPublicKey = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }) as string;

      const isValid = verifyInstallationSignature(data, signatureHex, otherPublicKey);
      expect(isValid).toBe(false);
    });
  });
});
