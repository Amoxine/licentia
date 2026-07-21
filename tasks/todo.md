## Task 1: Bootstrap qbus-license-service Repository

**Description:** Initialize a new Fastify service under `qbus-license-service` with TypeScript, environment variables parsing, standard package.json scripts, and a basic health check endpoint.

**Acceptance criteria:**
- [x] Project directory `qbus-license-service` contains valid `package.json`, `tsconfig.json`, and `.env.example`.
- [x] Fastify server runs locally and returns `{"status":"ok"}` on `GET /health`.
- [x] Dockerfile and docker-compose.yml are present for running the service.

**Verification:**
- [x] Build succeeds: `pnpm run build` inside `qbus-license-service`
- [x] Manual check: Run container and verify health check endpoint responds.

**Dependencies:** None
**Files likely touched:**
- `qbus-license-service/package.json`
- `qbus-license-service/tsconfig.json`
- `qbus-license-service/src/app.ts`
- `qbus-license-service/src/server.ts`
- `qbus-license-service/Dockerfile`
- `qbus-license-service/docker-compose.yml`
**Estimated scope:** Medium

---

## Task 2: Define Prisma Schema & Migrations

**Description:** Implement database models in `prisma/schema.prisma` for Customers, Products, Licenses, Entitlements, Limits, Installations, Leases, and Events as per the architecture spec, and run local migration.

**Acceptance criteria:**
- [x] `prisma/schema.prisma` contains all 8 models with relations.
- [x] Initial database migration completes successfully without errors.
- [x] Prisma client is generated successfully.

**Verification:**
- [x] Database migration: `npx prisma migrate dev` runs successfully.
- [x] Code check: `npx prisma validate` returns no issues.

**Dependencies:** Task 1
**Files likely touched:**
- `qbus-license-service/prisma/schema.prisma`
**Estimated scope:** Small

---

## Checkpoint: Foundation
- [x] `qbus-license-service` builds and runs database migrations.
- [x] Health check endpoint is accessible via Docker network.

---

## Task 3: Implement Ed25519 Cryptographic Utilities

**Description:** Build the core cryptographic helpers to generate high-entropy license keys, hash license keys, sign leases with the Ed25519 private key, and verify signatures.

**Acceptance criteria:**
- [x] Functions to generate 32-byte license keys with QBUS prefix.
- [x] Ed25519 private/public key loading and EdDSA signing for lease tokens.
- [x] License key hashing using SHA-256 before database storage.

**Verification:**
- [x] Tests pass: Run unit tests checking keys generation, validation, and signing.

**Dependencies:** Task 2
**Files likely touched:**
- `qbus-license-service/src/shared/infrastructure/crypto/ed25519.service.ts`
- `qbus-license-service/tests/unit/crypto.test.ts`
**Estimated scope:** Small

---

## Task 4: Create DB Seed and Key-Generation Scripts

**Description:** Create DB seed scripts to populate initial products, customer records, and licenses, and a shell script to generate authority signing keys.

**Acceptance criteria:**
- [x] `prisma/seed.ts` seeds at least one product, customer, and license key prefix/hash.
- [x] Shell script `generate-signing-keys.sh` successfully creates PEM files for Ed25519 keys.

**Verification:**
- [x] Database seed succeeds: `npx prisma db seed`
- [x] Keys generated: Verify PEM files output.

**Dependencies:** Task 3
**Files likely touched:**
- `qbus-license-service/prisma/seed.ts`
- `qbus-license-service/scripts/generate-signing-keys.sh`
**Estimated scope:** Small

---

## Checkpoint: Cryptography
- [x] Seed data populated correctly in PostgreSQL.
- [x] Key generation utility produces valid Ed25519 PEM keys.

---

## Task 5: Implement Activation Challenge API

**Description:** Implement `POST /v1/activations/challenges` to generate and persist a short-lived random challenge nonce.

**Acceptance criteria:**
- [x] Endpoint returns challenge ID, nonce, and expiration.
- [x] Nonces expire within 5 minutes and are persisted (in Redis or DB).

**Verification:**
- [x] Tests pass: Verify challenge generation and expiration endpoints.

**Dependencies:** Task 2
**Files likely touched:**
- `qbus-license-service/src/modules/activations/activations.routes.ts`
- `qbus-license-service/src/modules/activations/activations.controller.ts`
**Estimated scope:** Small

---

## Task 6: Implement License Activation API

**Description:** Implement `POST /v1/activations` to validate the challenge signature, record the installation public key, increment activation count, and return a signed lease.

**Acceptance criteria:**
- [x] Signature verification checks challenge, nonce, and installation identity.
- [x] Verification fails if activation limit is exceeded or license status is not ACTIVE.
- [x] Returns JWT/PASETO lease signed by authority private key.

**Verification:**
- [x] Tests pass: Verify signature verification and lease issuance on successful activation.

**Dependencies:** Task 5
**Files likely touched:**
- `qbus-license-service/src/modules/activations/activations.routes.ts`
- `qbus-license-service/src/modules/activations/activations.controller.ts`
- `qbus-license-service/src/modules/leases/leases.service.ts`
**Estimated scope:** Medium

---

## Checkpoint: Activation
- [x] End-to-end activation flow succeeds for valid key.
- [x] Activation limit is enforced and returns `LICENSE_ACTIVATION_LIMIT_REACHED`.

---

## Task 7: Implement Renewal Challenge API

**Description:** Implement `POST /v1/leases/renewal-challenges` to generate secure nonces for existing installations during lease renewal.

**Acceptance criteria:**
- [x] Endpoint verifies installation exists before issuing challenge.
- [x] Returns challenge ID and nonce with short expiration.

**Verification:**
- [x] Tests pass: Test challenge endpoint for active/non-active installations.

**Dependencies:** Task 6
**Files likely touched:**
- `qbus-license-service/src/modules/leases/leases.routes.ts`
- `qbus-license-service/src/modules/leases/leases.controller.ts`
**Estimated scope:** Small

---

## Task 8: Implement Lease Renewal & Heartbeat API

**Description:** Implement `POST /v1/leases/renew` to verify installation ownership via signed challenge, update usage metrics, and issue a fresh signed lease with incremented sequence.

**Acceptance criteria:**
- [x] Rejects if lease sequence is less than or equal to current sequence (sequence rollback protection).
- [x] Rejects renewal if license is expired, suspended, or revoked.
- [x] Updates installation's `lastSeenAt`, version, and records heartbeat usage metrics.

**Verification:**
- [x] Tests pass: Verify renewal sequence checks and output lease values.

**Dependencies:** Task 7
**Files likely touched:**
- `qbus-license-service/src/modules/leases/leases.controller.ts`
- `qbus-license-service/src/modules/leases/leases.service.ts`
- `qbus-license-service/src/modules/heartbeats/heartbeats.service.ts`
**Estimated scope:** Medium

---

## Checkpoint: Renewal
- [x] Renewal updates sequence number correctly in database.
- [x] Rolled back sequences reject renewal.

---

## Task 9: Implement Vendor Admin APIs & Audit Logging

**Description:** Implement CRUD APIs for customers, products, and licenses. Ensure all admin actions are recorded in the `license_events` table.

**Acceptance criteria:**
- [x] Endpoints under `/v1/admin/*` are gated behind Hydra administrative roles.
- [x] Actions write events to database with severity and metadata.

**Verification:**
- [x] Integration tests verify access control and database event logging.

**Dependencies:** Task 2
**Files likely touched:**
- `qbus-license-service/src/modules/audit/audit.service.ts`
- `qbus-license-service/src/modules/customers/customers.admin.ts`
- `qbus-license-service/src/modules/licenses/licenses.admin.ts`
**Estimated scope:** Medium

---

## Task 10: Implement Suspension, Revocation, and Deactivation APIs

**Description:** Implement administrative endpoints to suspend/revoke licenses and deactivate specific installations.

**Acceptance criteria:**
- [x] Endpoints `/v1/admin/licenses/:id/suspend`, `/revoke`, and `/v1/admin/installations/:id/deactivate`.
- [x] Changing state blocks any future renewals.

**Verification:**
- [x] Integration tests verify that deactivating an installation prevents it from renewing its lease.

**Dependencies:** Task 9
**Files likely touched:**
- `qbus-license-service/src/modules/licenses/licenses.admin.ts`
- `qbus-license-service/src/modules/installations/installations.admin.ts`
**Estimated scope:** Medium

---

## Checkpoint: Admin & Audit
- [x] All administration tasks have audit events generated.
- [x] Revocation propagates immediately to block renewals.

---

## Task 11: Implement Installation Key Generation & Persistence

**Description:** Add module to `qbus-server` to generate installation Ed25519 keypair and ID, and persist them in `/var/lib/qbus/license/` with strict permissions.

**Acceptance criteria:**
- [x] Keypair and ID are generated on first startup if missing.
- [x] Saved files use permissions 0600, directory uses 0700.
- [x] Values persist across service restarts.

**Verification:**
- [x] Unit tests verify initialization and permission checks.

**Dependencies:** None
**Files likely touched:**
- `qbus-server/src/modules/licensing/infrastructure/filesystem/filesystem-installation.store.ts`
- `qbus-server/src/modules/licensing/infrastructure/crypto/ed25519-installation-key.service.ts`
**Estimated scope:** Medium

---

## Task 12: Implement HTTP License Client & Lease Verifier

**Description:** Build client in `qbus-server` to call activation/renewal endpoints on `qbus-license-service` and locally verify lease signatures.

**Acceptance criteria:**
- [x] Challenge signing and API communication implemented with robust error handling.
- [x] Lease signature verification locally using authority public key.
- [x] Mismatching installation ID or key thumbprint rejects lease.

**Verification:**
- [x] Contract tests verify API payloads match expected schemas.

**Dependencies:** Task 11, Task 8
**Files likely touched:**
- `qbus-server/src/modules/licensing/infrastructure/http/qbus-license-service.client.ts`
- `qbus-server/src/modules/licensing/infrastructure/crypto/ed25519-lease-verifier.ts`
**Estimated scope:** Medium

---

## Task 13: Implement Local License State Machine & Lease Cache

**Description:** Implement local state evaluation logic inside `qbus-server` to transition state between ACTIVE, GRACE, READ_ONLY, and BLOCKED.

**Acceptance criteria:**
- [x] Offline grace logic handles transient service unreachable states.
- [x] Grace duration and read-only transitions are calculated correctly.
- [x] Cache the last valid lease token locally to persist state across server restarts.

**Verification:**
- [x] Tests verify correct state changes under mocked connection failures.

**Dependencies:** Task 12
**Files likely touched:**
- `qbus-server/src/modules/licensing/application/evaluate-license-state.use-case.ts`
- `qbus-server/src/modules/licensing/scheduler/license-refresh.scheduler.ts`
**Estimated scope:** Medium

---

## Checkpoint: Consumer Engine
- [x] `qbus-server` can boot, verify a local lease cache, and request renewal.
- [x] Simulation of network drop puts the server into GRACE mode.

---

## Task 14: Implement Global Fastify Enforcement Hook

**Description:** Register a Fastify global hook in `qbus-server` to enforce license limitations.

**Acceptance criteria:**
- [x] Rejects write requests (POST/PUT/PATCH/DELETE) with HTTP 423 when in READ_ONLY state.
- [x] Rejects all requests (except public/recovery/health routes) with HTTP 423 when in BLOCKED state.

**Verification:**
- [x] Integration tests verify mock requests are gated correctly per state.

**Dependencies:** Task 13
**Files likely touched:**
- `qbus-server/src/modules/licensing/presentation/license.guard.ts`
- `qbus-server/src/app.ts`
**Estimated scope:** Medium

---

## Task 15: Implement Feature and Limit Check Assertions

**Description:** Integrate feature checks (`assertFeature`) and limit checks (`assertLimit`) into the `qbus-server` route handlers and controllers.

**Acceptance criteria:**
- [x] Vehicle, User, Tenant, Driver, and Student creation routes assert against licensed limits.
- [x] Gated features (e.g. GPS Replay) check licensed entitlements before execution.

**Verification:**
- [x] Verify that creating entities beyond limits throws standard error `LICENSE_LIMIT_REACHED`.

**Dependencies:** Task 14
**Files likely touched:**
- `qbus-server/src/modules/licensing/application/require-feature.use-case.ts`
- `qbus-server/src/modules/licensing/application/require-limit.use-case.ts`
- Various controllers in `qbus-server/src/routes/*`
**Estimated scope:** Large

---

## Task 16: Implement License Status REST Endpoint

**Description:** Implement `GET /api/v1/system/license` inside `qbus-server` returning safe licensing metrics and current usage.

**Acceptance criteria:**
- [x] Returns edition, expiry dates, entitlements list, limits, and usage counts.
- [x] Never exposes secrets, plaintext keys, or private key material.

**Verification:**
- [x] Verify response matches spec schema.

**Dependencies:** Task 13
**Files likely touched:**
- `qbus-server/src/modules/licensing/presentation/license-status.routes.ts`
**Estimated scope:** Small

---

## Checkpoint: Server Enforcement
- [x] Server enforces limits and features globally.
- [x] REST API returns correct usage metrics and license status.

---

## Task 17: Build License settings view in qbus-web

**Description:** Implement the settings page under Settings > License to view QBUS installation status, limits, and active features.

**Acceptance criteria:**
- [x] Displays state, edition, expiry, limits vs usage metrics, and installation ID.
- [x] Translated into English, French, and Arabic.

**Verification:**
- [x] TypeScript check and CSS styling conform to design system.

**Dependencies:** Task 16
**Files likely touched:**
- `qbus-web/components/pages/license-settings-page.tsx`
- `qbus-web/messages/*`
**Estimated scope:** Medium

---

## Task 18: Add banners & BLOCKED recovery screen in qbus-web

**Description:** Implement visual indicators in `qbus-web` for grace/read-only states and blocking page when license is invalid.

**Acceptance criteria:**
- [x] Global banner indicates GRACE or READ_ONLY states.
- [x] BLOCKED state shows a full-screen layout allowing administrators to activate/retry.

**Verification:**
- [x] Verify display of banners under mock license states.

**Dependencies:** Task 17
**Files likely touched:**
- `qbus-web/components/layout/license-banner.tsx`
- `qbus-web/components/pages/license-blocked-page.tsx`
**Estimated scope:** Medium

---

## Task 19: Implement Mobile error handling in qbus-mobile

**Description:** Handle licensing errors returned by `qbus-server` inside `qbus-mobile`.

**Acceptance criteria:**
- [x] Interceptors handle `LICENSE_BLOCKED`, `LICENSE_READ_ONLY`, `FEATURE_NOT_LICENSED`, `LICENSE_LIMIT_REACHED` codes.
- [x] Shows descriptive notification/dialog indicating license problem.

**Verification:**
- [x] App builds cleanly on target mobile emulator.

**Dependencies:** Task 15
**Files likely touched:**
- `qbus-mobile/src/shared/api/error-handler.ts`
**Estimated scope:** Medium

---

## Checkpoint: Frontend Integration
- [x] Banners, block overlays, and mobile error prompts show correctly.

---

## Task 20: Add Rate Limiting & Prometheus Metrics

**Description:** Configure rate limiting on public license endpoints and setup Prometheus metrics for tracking activations and renewals.

**Acceptance criteria:**
- [ ] Rate limits applied on activations and renewals in `qbus-license-service`.
- [ ] Prometheus exports license metrics (activations, renewals, fraud counts).

**Verification:**
- [ ] Verify metrics endpoint returns correct values.

**Dependencies:** Task 8
**Files likely touched:**
- `qbus-license-service/src/plugins/rate-limit.plugin.ts`
- `qbus-license-service/src/plugins/metrics.plugin.ts`
**Estimated scope:** Small

---

## Task 21: Container Hardening & Backup Script Validation

**Description:** Harden docker containers, run services as non-root, and write backup/restore scripts for PostgreSQL.

**Acceptance criteria:**
- [ ] Services run under non-root users.
- [ ] Scripts `scripts/backup.sh` and `scripts/restore.sh` are present and functional.

**Verification:**
- [ ] Run scripts and confirm successful dump and reload of DB schema/content.

**Dependencies:** Task 10, Task 1
**Files likely touched:**
- `qbus-license-service/scripts/backup.sh`
- `qbus-license-service/scripts/restore.sh`
- `qbus-license-service/Dockerfile`
**Estimated scope:** Small

---

## Checkpoint: Complete
- [ ] All verification criteria met.
