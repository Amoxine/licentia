# Implementation Plan: QBUS License Service

## Overview
Implement a secure, vendor-controlled licensing and anti-fraud system (`qbus-license-service`) and integrate it as a license consumer/enforcement point in `qbus-server`, `qbus-web`, and `qbus-mobile`.

## Architecture Decisions
- **Dedicated Service:** Separate repository `qbus-license-service` built with Fastify, Prisma, PostgreSQL 16, and Redis to handle customer metadata, license keys, activation challenges, and lease signing.
- **Ed25519 Cryptography:** Vendor service holds private signing key to issue signed short-lived leases (JWT/PASETO). Consumer `qbus-server` holds public verification key.
- **Installation Identity:** Each `qbus-server` generates unique installation Ed25519 keypair stored securely in `/var/lib/qbus/license/`.
- **Runtime State Machine:** Local state machine in `qbus-server` transitions between ACTIVE, GRACE, READ_ONLY, and BLOCKED.
- **Fail-Secure Hook:** Fastify global guard in `qbus-server` blocks write operations in READ_ONLY state and blocks all access (except recovery/health) in BLOCKED state.

## Task List

### Phase 1: Foundation
- [x] Task 1: Bootstrap `qbus-license-service` Repository
- [x] Task 2: Define Prisma Schema & Migrations

### Checkpoint: Foundation
- [x] Database schema is created and migrated in PostgreSQL
- [x] Service container builds and starts cleanly

### Phase 2: Cryptographic Engine & Setup
- [x] Task 3: Implement Ed25519 Cryptographic Utilities
- [x] Task 4: Create DB Seed and Key-Generation Scripts

### Checkpoint: Cryptography
- [x] Unit tests pass for license key hashing and signature verification
- [x] Authority private/public keys load correctly from environment secrets

### Phase 3: Activation Challenge & Verification Flow
- [ ] Task 5: Implement Activation Challenge API
- [ ] Task 6: Implement License Activation API

### Checkpoint: Activation
- [ ] Verification tests for challenge issuance and signature verification pass
- [ ] Successful activation returns signed initial lease with sequence 0

### Phase 4: Renewal & Heartbeat Flow
- [ ] Task 7: Implement Renewal Challenge API
- [ ] Task 8: Implement Lease Renewal & Heartbeat API

### Checkpoint: Renewal
- [ ] Sequence numbers increment correctly without sequence rollback vulnerability
- [ ] Usage tracking updates in-memory or database records properly

### Phase 5: Vendor Administration
- [ ] Task 9: Implement Vendor Admin APIs & Audit Logging
- [ ] Task 10: Implement Suspension, Revocation, and Deactivation APIs

### Checkpoint: Admin & Audit
- [ ] Admin APIs block requests without the required vendor roles/permissions
- [ ] Revoked licenses reject subsequent renewals immediately

### Phase 6: `qbus-server` License Consumer Engine
- [ ] Task 11: Implement Installation Key Generation & Persistence
- [ ] Task 12: Implement HTTP License Client & Lease Verifier
- [ ] Task 13: Implement Local License State Machine & Lease Cache

### Checkpoint: Consumer Engine
- [ ] Keypair persists across container restarts
- [ ] Offline grace periods trigger correctly during connection timeout simulations

### Phase 7: `qbus-server` Hooks & Enforcement
- [ ] Task 14: Implement Global Fastify Enforcement Hook
- [ ] Task 15: Implement Feature and Limit Check Assertions
- [ ] Task 16: Implement License Status REST Endpoint

### Checkpoint: Server Enforcement
- [ ] Write routes reject requests with HTTP 423 in READ_ONLY mode
- [ ] Limit enforcement rejects entity creation (e.g. vehicles) when limit is exceeded

### Phase 8: Web UI & Mobile App Views
- [ ] Task 17: Build License settings view in `qbus-web`
- [ ] Task 18: Add banners & BLOCKED recovery screen in `qbus-web`
- [ ] Task 19: Implement Mobile error handling in `qbus-mobile`

### Checkpoint: Frontend Integration
- [ ] Web UI displays banners corresponding to GRACE and READ_ONLY states
- [ ] Mobile client handles LICENSE_BLOCKED API errors and displays clean error dialogs

### Phase 9: Hardening & Observability
- [ ] Task 20: Add Rate Limiting & Prometheus Metrics
- [ ] Task 21: Container Hardening & Backup Script Validation

### Checkpoint: Complete
- [ ] All unit, integration, contract, and security tests pass
- [ ] Production builds are generated and verified
- [ ] Ready for review

## Risks and Mitigations
| Risk | Impact | Mitigation |
|------|--------|------------|
| Authority key compromise | Critical | Signing key is never distributed to clients, mounted strictly as a Docker secret in the vendor environment. |
| Clock drift on client server | High | Use `nbf` and `exp` with sensible tolerances; rely on server clock synchronization or periodic NTP. |
| Replay attacks | High | Nonces are marked spent immediately in Redis and expire within 5 minutes. |
| Sequence rollback on renewal | High | Check sequence number is strictly greater than lastLeaseSequence in database. |

## Open Questions
- Should we use PASETO or is EdDSA-signed JWT sufficient for the lease token?
- What identity provider configuration should Hydra use for vendor administration routes?
