#!/usr/bin/env bash
set -euo pipefail

# Ensure target directory exists
mkdir -p "$(dirname "$0")/../secrets"

# Use Node.js crypto module to generate Ed25519 key pair in PEM format
node -e "
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
  publicKeyEncoding: { format: 'pem', type: 'spki' }
});

fs.writeFileSync(path.join('$(dirname "$0")/../secrets', 'license-private-key.pem'), privateKey);
fs.writeFileSync(path.join('$(dirname "$0")/../secrets', 'license-public-key.pem'), publicKey);
console.log('Successfully generated Ed25519 signing keys under secrets/');
"
