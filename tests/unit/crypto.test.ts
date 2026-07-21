import './setup-env';
import { describe, it, expect, beforeAll } from 'vitest';
import * as crypto from 'crypto';
import * as jose from 'jose';
import {
  generateLicenseKey,
  hashLicenseKey,
  extractKeyPrefix,
  loadAuthorityKeys,
  signLease,
  verifyInstallationSignature
} from '../../src/shared/infrastructure/crypto/ed25519.service';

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

  describe('loadAuthorityKeys', () => {
    it('should load public and private PEM keys successfully', () => {
      const keys = loadAuthorityKeys();
      expect(keys.privateKeyPem).toContain('BEGIN PRIVATE KEY');
      expect(keys.publicKeyPem).toContain('BEGIN PUBLIC KEY');
    });
  });

  describe('signLease', () => {
    it('should generate a valid JWT signed with Ed25519', async () => {
      const payload = {
        licenseId: 'test-license-id',
        organizationId: 'org-123'
      };

      const token = await signLease(payload);
      expect(token).toBeDefined();
      expect(typeof token).toBe('string');

      const keys = loadAuthorityKeys();
      const publicKey = await jose.importSPKI(keys.publicKeyPem, 'EdDSA');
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

      const { publicKey: otherPublicKey } = crypto.generateKeyPairSync('ed25519', {
        publicKeyEncoding: { type: 'spki', format: 'pem' }
      });

      const isValid = verifyInstallationSignature(data, signatureHex, otherPublicKey);
      expect(isValid).toBe(false);
    });
  });
});
