#!/usr/bin/env bash
set -euo pipefail

SECRETS_DIR="$(dirname "$0")/../secrets"
PRIVATE_KEY="$SECRETS_DIR/license-private-key.pem"
PUBLIC_KEY="$SECRETS_DIR/license-public-key.pem"

# Regenerating the root key silently invalidates every issued lease: never overwrite.
for key in "$PRIVATE_KEY" "$PUBLIC_KEY"; do
  if [ -e "$key" ] || [ -L "$key" ]; then
    echo "Error: refusing to overwrite existing signing key at $key; move it away explicitly if you really mean to rotate — this invalidates every issued lease." >&2
    exit 1
  fi
done

# Ensure target directory exists
mkdir -p -m 700 "$SECRETS_DIR"

# Use Node.js crypto module to generate Ed25519 key pair in PEM format
PRIVATE_KEY="$PRIVATE_KEY" PUBLIC_KEY="$PUBLIC_KEY" node -e "
const crypto = require('crypto');
const fs = require('fs');

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
  publicKeyEncoding: { format: 'pem', type: 'spki' }
});

fs.writeFileSync(process.env.PRIVATE_KEY, privateKey, { mode: 0o600, flag: 'wx' });
fs.writeFileSync(process.env.PUBLIC_KEY, publicKey, { mode: 0o644, flag: 'wx' });
fs.chmodSync(process.env.PUBLIC_KEY, 0o644);
console.log('Successfully generated Ed25519 signing keys under secrets/');
"
echo "Note: the private key is mode 600 and owned by you. If licentia runs under docker compose, the container user (uid 1001) must be able to read it, e.g.: sudo chown 1001 secrets/license-private-key.pem"
