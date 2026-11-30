# QBUS License Service Architecture

> **Purpose:** Implement a simple, secure, maintainable licensing and anti-fraud system for the QBUS platform as a dedicated service.
>
> **New repository:** `qbus-license-service`
>
> **Existing repositories:**
>
> - `qbus-server`
> - `qbus-web`
> - `qbus-mobile`
>
> **Main goal:** A copied QBUS installation must not remain operational without periodically obtaining a valid signed lease from the vendor-controlled `qbus-license-service`.

---

# 1. Architecture decision

Create a dedicated repository:

```text
qbus-license-service
```

This service is owned and hosted only by the QBUS vendor.

It is responsible for:

- Customer license management
- License-key generation
- Installation activation
- Installation limits
- Short-lived lease issuance
- Lease renewal
- Feature entitlements
- Resource limits
- License expiration
- Suspension
- Revocation
- Installation deactivation
- Signed heartbeats
- Basic clone and fraud detection
- Vendor administration APIs
- License audit logs

The existing `qbus-server` becomes a license consumer and enforcement point.

It is responsible for:

- Generating a local installation identity
- Activating with `qbus-license-service`
- Verifying signed leases locally
- Renewing leases periodically
- Caching the last valid lease
- Handling temporary internet outages
- Enforcing licensed features
- Enforcing licensed limits
- Entering `GRACE`, `READ_ONLY`, or `BLOCKED` mode
- Exposing safe license status to `qbus-web` and `qbus-mobile`

---

# 2. Final system architecture

```text
┌────────────────────────────────────────────────────────────────┐
│                    QBUS Vendor Infrastructure                  │
│                                                                │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │ qbus-license-service                                     │  │
│  │                                                          │  │
│  │ - License administration                                 │  │
│  │ - Activation challenges                                  │  │
│  │ - Installation registration                              │  │
│  │ - Lease issuance                                         │  │
│  │ - Lease renewal                                          │  │
│  │ - Suspension and revocation                              │  │
│  │ - Heartbeats                                             │  │
│  │ - Audit events                                           │  │
│  │ - Basic fraud detection                                  │  │
│  └───────────────────────────┬──────────────────────────────┘  │
│                              │                                 │
│  ┌───────────────────────────▼──────────────────────────────┐  │
│  │ PostgreSQL                                               │  │
│  │                                                          │  │
│  │ - customers                                              │  │
│  │ - licenses                                               │  │
│  │ - entitlements                                           │  │
│  │ - limits                                                 │  │
│  │ - installations                                          │  │
│  │ - leases                                                 │  │
│  │ - challenges                                             │  │
│  │ - events                                                 │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                │
│  Private signing key remains only here                          │
└──────────────────────────────┬─────────────────────────────────┘
                               │ HTTPS
                               │ Activation + renewal
                               │
┌──────────────────────────────▼─────────────────────────────────┐
│                    Customer Infrastructure                     │
│                                                                │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │ qbus-server                                              │  │
│  │                                                          │  │
│  │ - Generates installation ID and Ed25519 key pair         │  │
│  │ - Activates using a license key                          │  │
│  │ - Verifies signed leases locally                         │  │
│  │ - Renews lease every 30 minutes                          │  │
│  │ - Caches valid lease                                     │  │
│  │ - Enforces features and limits                           │  │
│  │ - Applies ACTIVE / GRACE / READ_ONLY / BLOCKED           │  │
│  └───────────────────────────┬──────────────────────────────┘  │
│                              │                                 │
│              ┌───────────────┴───────────────┐                 │
│              │                               │                 │
│      ┌───────▼────────┐             ┌────────▼────────┐        │
│      │ qbus-web       │             │ qbus-mobile     │        │
│      │                │             │                 │        │
│      │ Displays state │             │ Handles license │        │
│      │ and warnings   │             │ API errors      │        │
│      └────────────────┘             └─────────────────┘        │
└────────────────────────────────────────────────────────────────┘
```

---

# 3. Trust boundaries

The architecture has three important trust boundaries.

## 3.1 Vendor trust boundary

Only the QBUS vendor controls:

- `qbus-license-service`
- License signing private key
- License database
- License administration accounts
- Activation approvals
- Suspension and revocation
- License signing configuration

The customer must never receive:

- The signing private key
- License-generation code with production credentials
- Direct database access
- Vendor administration credentials
- A local bypass to issue leases

## 3.2 Customer server boundary

The customer controls:

- Host operating system
- Docker runtime
- QBUS deployment
- QBUS database
- Persistent volumes
- Network

Because the customer controls this environment, local code can eventually be inspected or modified.

Therefore, security must rely on:

```text
Signed short-lived leases issued by vendor infrastructure
```

and not only on:

```text
Obfuscation
Environment variables
Database flags
Hidden web menus
```

## 3.3 Browser and mobile boundary

`qbus-web` and `qbus-mobile` are not license authorities.

They must never:

- Generate licenses
- Validate license keys directly
- Store the QBUS customer license key
- Hold the service signing private key
- Decide final entitlement access

They only consume decisions from `qbus-server`.

---

# 4. Repository structure

Create:

```text
qbus-license-service/
├── src/
│   ├── app.ts
│   ├── server.ts
│   │
│   ├── config/
│   │   ├── env.ts
│   │   ├── licensing.config.ts
│   │   └── security.config.ts
│   │
│   ├── modules/
│   │   ├── customers/
│   │   ├── products/
│   │   ├── licenses/
│   │   ├── installations/
│   │   ├── activations/
│   │   ├── leases/
│   │   ├── heartbeats/
│   │   ├── fraud/
│   │   └── audit/
│   │
│   ├── shared/
│   │   ├── domain/
│   │   ├── application/
│   │   ├── infrastructure/
│   │   └── presentation/
│   │
│   └── plugins/
│       ├── prisma.plugin.ts
│       ├── auth.plugin.ts
│       ├── logging.plugin.ts
│       ├── error.plugin.ts
│       └── rate-limit.plugin.ts
│
├── prisma/
│   ├── schema.prisma
│   ├── migrations/
│   └── seed.ts
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── contract/
│   └── security/
│
├── docs/
│   ├── architecture/
│   ├── api/
│   ├── operations/
│   └── security/
│
├── scripts/
│   ├── generate-signing-keys.sh
│   ├── backup.sh
│   └── restore.sh
│
├── Dockerfile
├── docker-compose.yml
├── package.json
├── tsconfig.json
├── .env.example
├── README.md
└── AGENTS.md
```

---

# 5. Recommended stack

Use a stack aligned with `qbus-server`.

```text
Node.js 22
TypeScript
Fastify
Prisma
PostgreSQL 16
Redis
Zod
Pino
OpenTelemetry
Vitest
Docker
pnpm
```

Redis is optional for the first implementation but recommended for:

- Challenge storage
- Challenge expiration
- Rate limiting
- Temporary replay protection
- Distributed locks
- Short-lived activation state

PostgreSQL remains the source of truth.

---

# 6. Domain modules

## 6.1 Customers

Responsibilities:

- Store customer identity
- Store customer code
- Store commercial and support metadata
- Associate licenses with customers

Example:

```typescript
interface Customer {
  id: string;
  code: string;
  name: string;
  status: "ACTIVE" | "SUSPENDED";
  createdAt: Date;
  updatedAt: Date;
}
```

## 6.2 Products

The service should support future products, even if only QBUS exists today.

Example product:

```text
Product code: qbus-platform
Name: QBUS Platform
```

Example editions:

```text
STARTER
PROFESSIONAL
ENTERPRISE
```

## 6.3 Licenses

A license represents the commercial authorization granted to a customer.

```typescript
interface License {
  id: string;
  customerId: string;
  productCode: string;

  status:
    | "ACTIVE"
    | "SUSPENDED"
    | "REVOKED"
    | "EXPIRED";

  edition:
    | "STARTER"
    | "PROFESSIONAL"
    | "ENTERPRISE";

  validFrom: Date;
  validUntil: Date;

  activationLimit: number;
  offlineGraceHours: number;

  createdAt: Date;
  updatedAt: Date;
}
```

## 6.4 Installations

An installation represents one activated QBUS server.

```typescript
interface Installation {
  id: string;
  licenseId: string;

  installationCode: string;
  publicKey: string;
  publicKeyThumbprint: string;

  status:
    | "ACTIVE"
    | "DEACTIVATED"
    | "SUSPICIOUS"
    | "BLOCKED";

  activatedAt: Date;
  lastSeenAt?: Date;
  lastVersion?: string;
  lastLeaseSequence: number;

  createdAt: Date;
  updatedAt: Date;
}
```

## 6.5 Leases

A lease is a short-lived signed authorization.

```typescript
interface LicenseLease {
  id: string;
  licenseId: string;
  installationId: string;

  sequence: number;
  issuedAt: Date;
  expiresAt: Date;

  revokedAt?: Date;
}
```

## 6.6 Entitlements

Entitlements enable or disable modules.

Recommended names:

```text
dashboard
tenant.management
fleet.management
fleet.live_tracking
fleet.replay
driver.management
student.management
student.attendance
route.management
incident.management
notification.management
reporting.basic
reporting.advanced
mobile.parent
mobile.driver
mobile.inspector
```

## 6.7 Limits

Recommended limit names:

```text
max_tenants
max_users
max_vehicles
max_drivers
max_students
max_mobile_devices
```

---

# 7. Database model

Recommended Prisma models:

```prisma
model Customer {
  id        String   @id @default(cuid())
  code      String   @unique
  name      String
  status    CustomerStatus @default(ACTIVE)

  licenses  License[]

  createdAt DateTime @default(now())
  updatedAt DateTime @updatedAt

  @@map("customers")
}

model Product {
  id          String   @id @default(cuid())
  code        String   @unique
  name        String
  description String?

  licenses    License[]

  createdAt   DateTime @default(now())
  updatedAt   DateTime @updatedAt

  @@map("products")
}

model License {
  id                String        @id @default(cuid())
  customerId        String
  productId         String

  keyPrefix         String
  keyHash           String        @unique

  status            LicenseStatus @default(ACTIVE)
  edition           LicenseEdition

  validFrom         DateTime
  validUntil        DateTime

  activationLimit   Int           @default(1)
  offlineGraceHours Int           @default(72)

  suspendedAt       DateTime?
  revokedAt         DateTime?
  revocationReason  String?

  customer          Customer      @relation(fields: [customerId], references: [id])
  product           Product       @relation(fields: [productId], references: [id])

  entitlements      LicenseEntitlement[]
  limits            LicenseLimit[]
  installations     Installation[]
  leases            LicenseLease[]
  events            LicenseEvent[]

  createdAt         DateTime      @default(now())
  updatedAt         DateTime      @updatedAt

  @@index([customerId])
  @@index([productId])
  @@index([status])
  @@map("licenses")
}

model LicenseEntitlement {
  id         String   @id @default(cuid())
  licenseId  String
  feature    String
  enabled    Boolean  @default(true)

  license    License  @relation(fields: [licenseId], references: [id], onDelete: Cascade)

  createdAt  DateTime @default(now())
  updatedAt  DateTime @updatedAt

  @@unique([licenseId, feature])
  @@map("license_entitlements")
}

model LicenseLimit {
  id         String   @id @default(cuid())
  licenseId  String
  name       String
  value      Int

  license    License  @relation(fields: [licenseId], references: [id], onDelete: Cascade)

  createdAt  DateTime @default(now())
  updatedAt  DateTime @updatedAt

  @@unique([licenseId, name])
  @@map("license_limits")
}

model Installation {
  id                  String             @id @default(cuid())
  licenseId           String

  installationCode    String             @unique
  publicKey            String
  publicKeyThumbprint  String

  status              InstallationStatus @default(ACTIVE)

  activatedAt         DateTime           @default(now())
  lastSeenAt           DateTime?
  lastIpHash           String?
  lastVersion          String?
  lastLeaseSequence    Int                @default(0)

  deactivatedAt        DateTime?

  license              License            @relation(fields: [licenseId], references: [id])
  leases               LicenseLease[]
  events               LicenseEvent[]

  createdAt            DateTime           @default(now())
  updatedAt            DateTime           @updatedAt

  @@index([licenseId])
  @@index([status])
  @@map("installations")
}

model LicenseLease {
  id              String        @id @default(cuid())
  leaseId         String        @unique
  licenseId       String
  installationId  String

  sequence        Int
  issuedAt        DateTime
  expiresAt       DateTime
  revokedAt       DateTime?

  license         License       @relation(fields: [licenseId], references: [id])
  installation    Installation  @relation(fields: [installationId], references: [id])

  createdAt       DateTime      @default(now())

  @@unique([installationId, sequence])
  @@index([licenseId])
  @@index([installationId])
  @@index([expiresAt])
  @@map("license_leases")
}

model LicenseEvent {
  id              String        @id @default(cuid())
  licenseId       String?
  installationId  String?

  type            String
  severity        EventSeverity
  metadata        Json?

  license         License?      @relation(fields: [licenseId], references: [id])
  installation    Installation? @relation(fields: [installationId], references: [id])

  occurredAt      DateTime      @default(now())
  createdAt       DateTime      @default(now())

  @@index([licenseId])
  @@index([installationId])
  @@index([type])
  @@index([severity])
  @@index([occurredAt])
  @@map("license_events")
}

enum CustomerStatus {
  ACTIVE
  SUSPENDED
}

enum LicenseStatus {
  ACTIVE
  SUSPENDED
  REVOKED
  EXPIRED
}

enum LicenseEdition {
  STARTER
  PROFESSIONAL
  ENTERPRISE
}

enum InstallationStatus {
  ACTIVE
  DEACTIVATED
  SUSPICIOUS
  BLOCKED
}

enum EventSeverity {
  INFO
  WARNING
  CRITICAL
}
```

---

# 8. License key design

Generate one high-entropy license key.

Example format:

```text
QBUS-A7M4-KX93-VP2T-J8QN-W6LR-P9ZD
```

Generation requirements:

```text
32 random bytes
Base32 or Base64URL encoding
Human-readable grouping
Product prefix
```

Never use sequential or predictable license keys.

## Storage

Never store the plaintext key.

Store:

```text
keyPrefix
keyHash
```

Recommended:

```text
keyPrefix = first 8 to 12 visible characters
keyHash = SHA-256 or Argon2id hash of normalized full key
```

The plaintext key is shown only once to the vendor administrator when generated.

---

# 9. Cryptographic model

Use Ed25519.

## Authority signing keys

`qbus-license-service` owns:

```text
Ed25519 private signing key
Ed25519 public verification key
```

The private key signs leases.

The public key is distributed to customer `qbus-server` deployments.

The service loads both files (`LICENSE_SIGNING_PRIVATE_KEY_PATH`, `LICENSE_SIGNING_PUBLIC_KEY_PATH`) at boot and refuses to start when either is missing or unreadable (the error names the path and the OS error, e.g. `EACCES` when the container user cannot read the private key), is not an Ed25519 key, or when the public key is not the one derived from the private key.

Every lease names its signing key in the JWT header: `kid` is the first 16 hex characters of the SHA-256 of the authority public key's SPKI DER encoding. A verifier picks, among the authority public keys it has pinned locally, the one whose `kid` matches (§12, Verifying a lease).

## Emergency key rotation (minimum, today)

There is one signing key at a time, no JWKS endpoint, and the `kid` is not logged at boot. Rotating the authority key (compromise, or planned):

1. Generate the new key K2 at a new path: `scripts/generate-signing-keys.sh` refuses to overwrite an existing key. Its `kid` is `openssl pkey -pubin -in license-public-key.pem -outform DER | sha256sum | cut -c1-16`.
2. Order the switch and the client release:
   - Compromise: switch the service to K2 first (step 3). Clients that trust only K1 then see an unknown `kid` on a freshly received lease, which §12 treats as a temporary failure: they keep their current lease and run on grace. Then ship a `qbus-server` release that trusts K2 only (K1 dropped).
   - Planned: ship a release that trusts K1 and K2, switch the service to K2 once it has landed, and drop K1 in a later release.
3. Point `LICENSE_SIGNING_PRIVATE_KEY_PATH` and `LICENSE_SIGNING_PUBLIC_KEY_PATH` at K2 on every replica and restart them all: the key is loaded once at boot and cached until restart.
4. Check that a freshly issued lease's header carries K2's `kid`.
5. Destroy K1, including every GPG backup made with `scripts/backup.sh --include-secrets`.

Leases signed with K1 stay valid until their `exp`; the service cannot cancel a lease, forged or not, once it is issued. Clients that dropped K1 reject them at once. To shorten that window, lower `LICENSE_LEASE_HOURS` for a while, keeping `LICENSE_RENEWAL_INTERVAL_MINUTES` below `LICENSE_LEASE_HOURS` × 60 or the service refuses to boot. A client whose stored lease has an unknown `kid` at startup should try one renewal before treating itself as `BLOCKED`.

## Installation keys

Each customer `qbus-server` generates:

```text
Ed25519 private installation key
Ed25519 public installation key
```

The private key proves possession during activation and renewal.

The public key is stored in `qbus-license-service`.

## Key roles

```text
Authority private key:
Signs license leases

Authority public key:
Verifies leases in qbus-server

Installation private key:
Signs activation and renewal challenges

Installation public key:
Verifies installation identity in qbus-license-service
```

Never use the same key for both roles.

---

# 10. Installation identity in qbus-server

At first startup, `qbus-server` creates:

```text
/var/lib/qbus/license/installation.json
/var/lib/qbus/license/installation-private-key.pem
/var/lib/qbus/license/installation-public-key.pem
/var/lib/qbus/license/current-lease.jwt
/var/lib/qbus/license/license-state.json
```

Permissions:

```text
Directory: 0700
Files: 0600
```

Example `installation.json`:

```json
{
  "installationId": "inst_01K1ABCDXYZ",
  "publicKeyThumbprint": "sha256:9f1c...",
  "createdAt": "2026-07-16T10:00:00Z"
}
```

The installation identity must persist across:

- Container restarts
- Application updates
- Image upgrades
- Database migrations

It must not be regenerated on every startup.

---

# 11. Activation protocol

## Step 1 — Generate installation identity

`qbus-server` generates:

- Installation ID
- Ed25519 key pair
- Public-key thumbprint

## Step 2 — Request activation challenge

```http
POST /v1/activations/challenges
```

Request:

```json
{
  "installationId": "inst_01K1ABCDXYZ",
  "productCode": "qbus-platform"
}
```

Response:

```json
{
  "challengeId": "chl_01K...",
  "nonce": "base64url-random-nonce",
  "expiresAt": "2026-07-16T10:05:00Z"
}
```

A challenge is single-use and bound to its purpose: an activation challenge is accepted only by `POST /v1/activations`, a renewal challenge (§13) only by `POST /v1/leases/renew`. Presented anywhere else it is consumed and refused with `LICENSE_ACTIVATION_CHALLENGE_INVALID`.

## Step 3 — Sign challenge

`qbus-server` signs, with the installation private key, the UTF-8 bytes of these fields joined by a single `\n` (LF), with no trailing newline. The `signature` sent is the base64url encoding (no padding) of the raw 64-byte Ed25519 signature:

```text
licentia.v1.activate
{challengeId}
{nonce}
{installationId}
{productCode}
{publicKeyThumbprint}
{clientVersion}
```

- The first line is the domain tag. Each signed message has its own (`licentia.v1.activate`, `licentia.v1.renew`, `licentia.v1.heartbeat`), so a signature made for one never verifies as another.
- `challengeId` and `nonce` come from the challenge response, `productCode` from the challenge request; `installationId`, `publicKeyThumbprint` and `clientVersion` are the values sent in the activation request.
- `publicKeyThumbprint` is `sha256:` followed by the lowercase hex SHA-256 of the installation public key's SPKI DER encoding. The service recomputes it and requires an exact string match (any other case or format is `BAD_REQUEST`). It also refuses small-order Ed25519 public keys, in any encoding.
- Every field that enters a signed string is printable ASCII (0x20–0x7E). The service answers 400 `BAD_REQUEST` to any other character (newline, control character, non-ASCII) in `installationId`, `productCode`, `challengeId`, `leaseId`, `currentLeaseId`, `publicKeyThumbprint` or `clientVersion`, so the join is unambiguous.
- The client MUST sign exactly this string. The earlier dot-joined format (`challengeId.nonce.installationId.productCode`) is refused.

The signature does not cover `licenseKey` (accepted risk; revisit if a second authority or issuer is added). Whoever could swap the key in transit already sees it, and it is a bearer secret. What the signature binds is the installation key (through the thumbprint), the single-use challenge, the product and the client version.

Example (the fixed inputs of `tests/contract/signing-payloads.test.ts`, which checks this document quotes the strings the service verifies):

```text
licentia.v1.activate
chl_5f0c9a3e7b2d4c6a8e1f3b5d7a9c0e2f_1784196300000
yJ2b1Zx0Qe7vT4kS9mW3pL8rN6uA5cH1dF0gE2iK7oM
inst_01K1ABCDXYZ
qbus-platform
sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9
2.8.0
```

## Step 4 — Activate

```http
POST /v1/activations
```

Request:

```json
{
  "licenseKey": "QBUS-A7M4-KX93-VP2T-J8QN-W6LR-P9ZD",
  "installationId": "inst_01K1ABCDXYZ",
  "publicKey": "-----BEGIN PUBLIC KEY-----...",
  "publicKeyThumbprint": "sha256:9f1c...",
  "challengeId": "chl_01K...",
  "signature": "base64url-signature",
  "clientVersion": "2.8.0"
}
```

## Step 5 — Validate

`qbus-license-service` validates:

- Challenge exists
- Challenge is unused
- Challenge is not expired
- Signature is valid
- License key exists
- License status is active
- License validity period is active
- Product matches
- Activation limit is not exceeded
- Installation ID is not already associated incorrectly
- Public key is valid

## Step 6 — Register installation

Store:

- Installation ID
- Public key
- Public-key thumbprint
- License relationship
- Version
- Activation time

## Step 7 — Return signed lease

The response contains:

```json
{
  "installationId": "inst_01K1ABCDXYZ",
  "lease": "<signed-jwt-or-paseto-token>",
  "leaseExpiresAt": "2026-07-17T10:00:00Z",
  "nextRefreshAt": "2026-07-16T10:30:00Z"
}
```

---

# 12. Lease format

The lease is a JWT signed with the authority key (EdDSA, Ed25519).

Header:

```json
{ "alg": "EdDSA", "kid": "3f9a1c0e7b5d2a48" }
```

`kid` identifies the authority key (§9).

Example claims:

```json
{
  "iss": "https://license.qbus.example",
  "aud": "qbus-server",
  "sub": "cmg1qz4hx0001ab12cd34ef56",
  "jti": "les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b",

  "customerId": "ACME-TRANSPORT",
  "productCode": "qbus-platform",
  "edition": "ENTERPRISE",

  "installationId": "inst_01K1ABCDXYZ",
  "installationKeyThumbprint": "sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9",

  "entitlements": {
    "fleet.management": true,
    "fleet.live_tracking": true,
    "fleet.replay": true,
    "student.attendance": true,
    "mobile.parent": true,
    "mobile.driver": true,
    "mobile.inspector": true
  },

  "limits": {
    "max_tenants": 5,
    "max_users": 500,
    "max_vehicles": 100,
    "max_drivers": 150,
    "max_students": 10000,
    "max_mobile_devices": 800
  },

  "offlineGraceHours": 72,
  "enforcementLevel": "report",

  "sequence": 42,
  "iat": 1784196000,
  "nbf": 1784196000,
  "exp": 1784282400
}
```

Claims:

- `sub` is the license's (opaque) id.
- `jti` is the lease id, `les_` followed by 32 lowercase hex characters. It is the `leaseId` / `currentLeaseId` of heartbeat and renewal requests.
- `sequence` is the lease sequence, the `leaseSequence` / `currentLeaseSequence` of those requests.
- `customerId` carries the customer's code (as set by the vendor), not an internal id.
- `installationKeyThumbprint` is the thumbprint of §11.

Rules (all times are whole seconds from one clock reading):

- `iat` is the issue time; `nbf` equals `iat`.
- `exp` = min(`iat` + `LICENSE_LEASE_HOURS` × 3600, the license's `validUntil` truncated to whole seconds): a lease never outlives its license. The response's `leaseExpiresAt` and the stored lease row carry the same instant.
- A license with less than 60 seconds left is refused as `LICENSE_EXPIRED`; no lease is issued.
- `nextRefreshAt` (response) = min(`iat` + `LICENSE_RENEWAL_INTERVAL_MINUTES`, `exp` − ⌈(`exp` − `iat`) / 10⌉), never before `iat`: renew after the interval, or earlier while a tenth of the lease is left.
- `offlineGraceHours` = min(the license's offline grace, the whole hours from `exp` to `validUntil`), so `exp` + grace never passes `validUntil`. It and `validUntil` are read under the license row lock at issue time, so an admin change committed while the request waited is what the lease carries.
- `enforcementLevel` is a **top-level claim, sibling to `offlineGraceHours`** — never inside `entitlements`, which is boolean-typed (a string value there would be rejected by a spec-conformant verifier). It carries the license's `enforcementLevel` column (`'report' | 'readonly' | 'full'`, default `'report'`), read under the same license row lock. licentia only emits this claim; it is the sticky vendor-set ceiling a `qbus-server` guard applies to its own computed operational state — licentia itself never computes or acts on an operational state from it.

## Verifying a lease (qbus-server)

- Accept `alg` `EdDSA` only.
- Pick the key by `kid` among the authority public keys pinned locally (shipped with the release or configured by path); never fetch keys from the network. A missing or unknown `kid` on a lease just received from the service: keep the current lease, alert "authority key not trusted", and treat the response as a temporary failure (never `BLOCKED`). On a stored lease (for example at startup), the lease is invalid: try one renewal before treating the installation as `BLOCKED` (the authority key may have been rotated, §9).
- `iss` must equal the configured issuer exactly; `aud` must contain the configured audience.
- Require every claim listed above with its type (strings, booleans in `entitlements`, integers in `limits`, `offlineGraceHours`, `enforcementLevel`, `sequence`, `iat`, `nbf`, `exp`); ignore claims you do not know. `installationId` and `installationKeyThumbprint` must match the local identity.
- Clocks: verify with a clock tolerance of at least `HEARTBEAT_MAX_SKEW_SECONDS` (300 s). Most JWT libraries, `jose`'s `jwtVerify` included, enforce `nbf` and `exp` whenever they are present, so a verifier without tolerance rejects a lease issued by a server whose clock runs slightly ahead. A freshly received lease that fails `nbf`, `iat` or `exp` means the local clock is wrong: alert and fix NTP. It is never "signature invalid" and never `BLOCKED`.
- Renewal timing: renew at min(`nextRefreshAt`, `exp` − 10% of the lease), with a small random jitter so a fleet does not renew in step.
- Persist a lease-sequence high-water mark per `installationId` and accept only a lease with a strictly higher `sequence` (it continues across re-activation).
- Persist a time high-water mark, max(local time, `iat` of the newest lease), to detect the local clock being rolled back.
- Treat an unknown error code as a temporary failure and alert. Refusal bodies are not signed: act on an explicit code only when it came over verified TLS from the pinned authority host, with no redirect to another host.

## Offline grace

- Grace deadline = the last lease's `exp` + `offlineGraceHours` × 3600. The signed claim is authoritative: a local setting (`QBUS_LICENSE_GRACE_HOURS`) may only shorten it.
- Grace starts only after a temporary failure (§15, §32). An explicit refusal code never grants grace.
- The claim is already clamped so `exp` + grace never passes the license's `validUntil`.
- Revocation delay: an installation that reaches the service sees a revocation or suspension at its next renewal or heartbeat (at most `LICENSE_RENEWAL_INTERVAL_MINUTES`). One cut off from the service keeps working for up to the lease lifetime plus the grace (24 + 72 h by default; at most 168 + 720 h).

Defaults:

```text
Lease lifetime: 24 hours (LICENSE_LEASE_HOURS, 1-168)
Renewal interval: 30 minutes (LICENSE_RENEWAL_INTERVAL_MINUTES, 1-1440, shorter than the lease lifetime)
Request timeout: 10 seconds
Offline grace: 72 hours (per license, 0-720; LICENSE_DEFAULT_GRACE_HOURS for a license created without one)
```

---

# 13. Lease renewal protocol

## Step 1 — Request renewal challenge

```http
POST /v1/leases/renewal-challenges
```

Request:

```json
{
  "installationId": "inst_01K...",
  "leaseId": "les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b"
}
```

Response:

```json
{
  "challengeId": "chl_01K...",
  "nonce": "base64url-random-nonce",
  "expiresAt": "2026-07-16T10:35:00Z"
}
```

## Step 2 — Sign challenge

Sign, as in §11 (fields joined by `\n`, no trailing newline, printable ASCII):

```text
licentia.v1.renew
{challengeId}
{nonce}
{installationId}
{currentLeaseId}
{currentLeaseSequence}
{clientVersion}
{usage}
```

- `currentLeaseSequence` is a plain base-10 integer.
- `usage` has at most six keys, `tenants`, `users`, `vehicles`, `drivers`, `students` and `mobileDevices`, each an integer from 0 to 2147483647 (2^31 − 1). Any other key is refused with `BAD_REQUEST`.
- `{usage}` is the canonical encoding of the `usage` object sent in the request: only the counts present, in the fixed order `tenants`, `users`, `vehicles`, `drivers`, `students`, `mobileDevices`, each as `name:value`, joined by `,`. It is empty when `usage` is absent or has no counts (the string then ends with the `\n` before the empty field). A count reported as `0` is present (`drivers:0`); an absent count is not.
- The usage reported is the usage signed: the service refuses a renewal whose `usage` differs from the signed one with `INVALID_INSTALLATION_SIGNATURE`.
- The challenge must be a renewal challenge (§11, Step 2).

Examples (fixed inputs of `tests/contract/signing-payloads.test.ts`), with every count:

```text
licentia.v1.renew
chl_8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a
Rk3pX8vQ2mL7nT5wY1zA9cE4gH6jU0sD3fB8kM2nQ5r
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
tenants:3,users:219,vehicles:84,drivers:90,students:6230,mobileDevices:410
```

with `usage: { "users": 219, "tenants": 3 }`:

```text
licentia.v1.renew
chl_8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a
Rk3pX8vQ2mL7nT5wY1zA9cE4gH6jU0sD3fB8kM2nQ5r
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
tenants:3,users:219
```

and without `usage` (the last line is empty):

```text
licentia.v1.renew
chl_8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a
Rk3pX8vQ2mL7nT5wY1zA9cE4gH6jU0sD3fB8kM2nQ5r
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0

```

## Step 3 — Renew

```http
POST /v1/leases/renew
```

Request:

```json
{
  "installationId": "inst_01K...",
  "currentLeaseId": "les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b",
  "currentLeaseSequence": 42,
  "challengeId": "chl_01K...",
  "signature": "base64url-signature",
  "clientVersion": "2.8.0",
  "usage": {
    "tenants": 3,
    "users": 219,
    "vehicles": 84,
    "drivers": 90,
    "students": 6230,
    "mobileDevices": 410
  }
}
```

## Step 4 — Validate renewal

The service validates:

- Installation exists
- Installation is active
- License is active
- License is not expired
- Challenge is valid
- Signature is valid
- Current sequence is valid
- Current lease belongs to installation
- No sequence rollback
- Usage does not violate blocking rules
- Version is acceptable

## Step 5 — Issue next lease

Increment sequence:

```text
42 → 43
```

Return a newly signed lease.

---

# 14. License runtime states in qbus-server

```typescript
export type LicenseRuntimeState =
  | "ACTIVE"
  | "GRACE"
  | "READ_ONLY"
  | "BLOCKED";
```

## ACTIVE

Conditions:

- Lease signature is valid
- Lease is not expired
- Installation binding matches
- License was not explicitly rejected

Behavior:

- Normal operation
- Feature enforcement
- Limit enforcement
- Periodic renewal

## GRACE

Conditions:

- The last renewal or heartbeat failed temporarily (never after an explicit refusal code, §32)
- A previously valid lease exists
- The grace deadline (the lease's `exp` + its signed `offlineGraceHours`, §12) has not passed

Behavior:

- Continue normal school-transport operations
- Display warnings
- Retry renewal
- Continue active trips
- Record outage metrics

## READ_ONLY

Conditions:

- License service remains unreachable
- Grace deadline has passed
- There is no explicit suspension or revocation response

Behavior:

- Allow reads
- Allow data export
- Allow active trip completion
- Block normal writes
- Block new tenants
- Block new users
- Block new vehicles
- Block new drivers
- Block new students
- Block new routes
- Block imports and configuration updates

## BLOCKED

Conditions:

- License missing
- License invalid
- License expired
- License suspended
- License revoked
- Installation deactivated
- Lease signature invalid
- Installation binding mismatch
- Explicit license-service denial

Behavior:

- Block normal login and operation
- Allow health checks
- Allow license status
- Allow activation and recovery
- Allow vendor diagnostics
- Preserve data
- Never delete or encrypt customer records

---

# 15. Failure classification

This distinction is mandatory.

## Temporary communication failure

Examples:

- DNS failure
- Timeout
- HTTP 502
- HTTP 503
- Temporary connection reset

Permitted state progression:

```text
ACTIVE → GRACE → READ_ONLY
```

## Explicit license failure

Examples:

- License revoked
- License suspended
- License expired
- Installation disabled
- Signature invalid
- Activation rejected
- Product mismatch

Required state:

```text
BLOCKED
```

Do not grant offline grace after an explicit revocation or suspension response.

---

# 16. qbus-server integration

Add:

```text
qbus-server/src/modules/licensing/
├── domain/
│   ├── license-runtime-state.ts
│   ├── license-snapshot.ts
│   └── licensing-errors.ts
│
├── application/
│   ├── ports/
│   │   ├── license-authority-client.port.ts
│   │   ├── installation-store.port.ts
│   │   ├── lease-verifier.port.ts
│   │   └── clock.port.ts
│   │
│   ├── initialize-license.use-case.ts
│   ├── activate-license.use-case.ts
│   ├── refresh-license.use-case.ts
│   ├── evaluate-license-state.use-case.ts
│   ├── require-feature.use-case.ts
│   └── require-limit.use-case.ts
│
├── infrastructure/
│   ├── http/
│   │   └── qbus-license-service.client.ts
│   ├── filesystem/
│   │   └── filesystem-installation.store.ts
│   ├── crypto/
│   │   ├── ed25519-installation-key.service.ts
│   │   └── ed25519-lease-verifier.ts
│   └── scheduler/
│       └── license-refresh.scheduler.ts
│
├── presentation/
│   ├── license.plugin.ts
│   ├── license.guard.ts
│   └── license-status.routes.ts
│
└── licensing.module.ts
```

---

# 17. qbus-server service interface

```typescript
export interface LicenseService {
  initialize(): Promise<void>;

  activate(licenseKey: string): Promise<void>;

  refreshLease(): Promise<void>;

  getState(): LicenseRuntimeState;

  getSnapshot(): LicenseSnapshot;

  assertOperational(): void;

  assertWritable(): void;

  assertFeature(feature: string): void;

  assertLimit(
    limitName: string,
    currentValue: number,
    increment?: number
  ): void;
}
```

Example snapshot:

```typescript
export interface LicenseSnapshot {
  state: LicenseRuntimeState;

  edition?: string;
  licenseExpiresAt?: Date;
  leaseExpiresAt?: Date;
  lastValidatedAt?: Date;
  graceEndsAt?: Date;

  entitlements: Record<string, boolean>;
  limits: Record<string, number>;

  reason?: string;
}
```

---

# 18. Global Fastify enforcement

Register a global guard.

```typescript
fastify.addHook("preHandler", async (request, reply) => {
  if (isLicensePublicRoute(request)) {
    return;
  }

  const state = fastify.license.getState();

  if (state === "BLOCKED") {
    return reply.code(423).send({
      code: "LICENSE_BLOCKED",
      message: "The QBUS license is not active."
    });
  }

  if (
    state === "READ_ONLY" &&
    isWriteRequest(request) &&
    !isSafetyCriticalWrite(request)
  ) {
    return reply.code(423).send({
      code: "LICENSE_READ_ONLY",
      message: "QBUS is operating in read-only mode."
    });
  }
});
```

Public or recovery routes may include:

```text
/health
/ready
/api/v1/system/license
/api/v1/system/license/activate
/api/v1/system/license/recover
```

---

# 19. Feature enforcement

Example route:

```typescript
fastify.get(
  "/fleet/replay/:vehicleId",
  {
    preHandler: [
      requirePermission("fleet.replay.read"),
      requireLicensedFeature("fleet.replay")
    ]
  },
  replayController
);
```

Example service:

```typescript
licenseService.assertFeature("fleet.management");
```

The request must pass:

```text
Authentication
Authorization
Tenant scoping
License state
Feature entitlement
Resource limit
```

---

# 20. Limit enforcement

Example vehicle creation:

```typescript
const currentVehicles =
  await vehicleRepository.countActiveForLicensedScope();

licenseService.assertLimit(
  "max_vehicles",
  currentVehicles,
  1
);
```

Recommended enforcement points:

```text
Tenant creation
User creation
Vehicle creation
Driver creation
Student creation
Mobile device registration
Bulk import
```

Do not enforce limits only in the UI.

---

# 21. License status API in qbus-server

```http
GET /api/v1/system/license
```

Example response:

```json
{
  "state": "ACTIVE",
  "edition": "ENTERPRISE",
  "licenseExpiresAt": "2027-07-31T23:59:59Z",
  "leaseExpiresAt": "2026-07-17T10:00:00Z",
  "lastValidatedAt": "2026-07-16T10:00:00Z",
  "graceEndsAt": null,

  "entitlements": [
    "fleet.management",
    "fleet.live_tracking",
    "fleet.replay",
    "student.attendance",
    "mobile.parent",
    "mobile.driver",
    "mobile.inspector"
  ],

  "limits": {
    "maxTenants": 5,
    "maxUsers": 500,
    "maxVehicles": 100,
    "maxStudents": 10000
  },

  "usage": {
    "tenants": 3,
    "users": 219,
    "vehicles": 84,
    "students": 6230
  }
}
```

Never expose:

- License key
- Installation private key
- Authority private key
- Raw internal token secrets
- Database credentials

---

# 22. qbus-license-service API

## 22.1 Public installation APIs

```http
POST /v1/activations/challenges
POST /v1/activations
POST /v1/leases/renewal-challenges
POST /v1/leases/renew
POST /v1/heartbeats
```

These routes are called by customer `qbus-server`.

## 22.2 Vendor administration APIs

```http
POST   /v1/admin/customers
GET    /v1/admin/customers
GET    /v1/admin/customers/:id
PATCH  /v1/admin/customers/:id

POST   /v1/admin/products
GET    /v1/admin/products

POST   /v1/admin/licenses
GET    /v1/admin/licenses
GET    /v1/admin/licenses/:id
PATCH  /v1/admin/licenses/:id

POST   /v1/admin/licenses/:id/suspend
POST   /v1/admin/licenses/:id/resume
POST   /v1/admin/licenses/:id/revoke
POST   /v1/admin/licenses/:id/extend
PATCH  /v1/admin/licenses/:id/enforcement-level

GET    /v1/admin/licenses/:id/installations

POST   /v1/admin/installations/:id/deactivate
POST   /v1/admin/installations/:id/reactivate
POST   /v1/admin/installations/:id/block

GET    /v1/admin/events
GET    /v1/admin/fraud/signals

GET    /v1/admin/authority/recovery-mode
POST   /v1/admin/authority/recovery-mode/clear
```

---

# 23. Authentication and authorization

## Public installation routes

These routes are protected by:

- Challenge-response signatures
- License-key verification during activation
- Installation proof of possession during renewal
- Rate limiting
- Nonce expiration
- Replay prevention
- Strict payload validation

## Vendor administration routes

Use Hydra or the QBUS vendor identity provider.

Recommended roles:

```text
LICENSE_SUPER_ADMIN
LICENSE_ADMIN
LICENSE_SUPPORT
LICENSE_AUDITOR
```

Recommended permissions:

```text
license.customer.read
license.customer.manage
license.product.read
license.product.manage
license.license.read
license.license.create
license.license.update
license.license.suspend
license.license.revoke
license.license.enforce
license.authority.manage
license.installation.read
license.installation.manage
license.installation.unblock
license.event.read
```

Role → permissions:

| Role | Permissions |
|---|---|
| `LICENSE_SUPER_ADMIN` | all |
| `LICENSE_ADMIN` | all except `license.license.revoke`, `license.license.enforce` and `license.authority.manage` |
| `LICENSE_SUPPORT` | all `*.read` + `license.installation.manage` |
| `LICENSE_AUDITOR` | all `*.read` |

Unblocking an installation (reactivate from BLOCKED/SUSPICIOUS, deactivate from BLOCKED/SUSPICIOUS) additionally requires `license.installation.unblock` (`LICENSE_SUPER_ADMIN`, `LICENSE_ADMIN`).

`GET /v1/admin/authority/recovery-mode` and `POST /v1/admin/authority/recovery-mode/clear` require `license.authority.manage` (`LICENSE_SUPER_ADMIN` only) — a vendor-operations action, not scoped to any one license (§38).

`PATCH /v1/admin/licenses/:id/enforcement-level` sets the license's sticky `enforcementLevel` claim (`'report' | 'readonly' | 'full'`) and requires `license.license.enforce` (`LICENSE_SUPER_ADMIN` only) — never the general `license.license.update`, so an ordinary `LICENSE_ADMIN` cannot quietly raise a customer's enforcement. It is a dedicated route, not an extension of the general `PATCH /v1/admin/licenses/:id`, because each admin route carries exactly one permission.

All administration actions must be audited.

---

# 24. Configuration

## qbus-license-service

```dotenv
NODE_ENV=production
PORT=3010
HOST=0.0.0.0

DATABASE_URL=postgresql://qbus_license:password@postgres:5432/qbus_license
REDIS_URL=redis://redis:6379

LICENSE_ISSUER=https://license.qbus.example
LICENSE_AUDIENCE=qbus-server

LICENSE_SIGNING_PRIVATE_KEY_PATH=/run/secrets/license-private-key.pem
LICENSE_SIGNING_PUBLIC_KEY_PATH=/run/secrets/license-public-key.pem

# Lease lifetime (integer, 1-168) and renewal interval (integer minutes, 1-1440, shorter than the lifetime; sets
# nextRefreshAt). The service refuses to boot with values outside these bounds.
LICENSE_LEASE_HOURS=24
LICENSE_RENEWAL_INTERVAL_MINUTES=30
LICENSE_CHALLENGE_TTL_SECONDS=300
# offlineGraceHours of a license created without one (integer, 0-720)
LICENSE_DEFAULT_GRACE_HOURS=72
# Heartbeat timestamps further than this from server time are refused (integer seconds, 30-3600)
HEARTBEAT_MAX_SKEW_SECONDS=300

# Hydra ADMIN API root (admin port, no path); the service calls ${HYDRA_ADMIN_URL}/admin/oauth2/introspect
HYDRA_ADMIN_URL=http://hydra:4445
HYDRA_AUDIENCE=qbus-license-admin

LOG_LEVEL=info
```

## qbus-server

```dotenv
QBUS_LICENSE_ENABLED=true
QBUS_LICENSE_SERVICE_URL=https://license.qbus.example
QBUS_LICENSE_PRODUCT=qbus-platform

QBUS_LICENSE_INSTALLATION_DIR=/var/lib/qbus/license
QBUS_LICENSE_REFRESH_INTERVAL_MINUTES=30
QBUS_LICENSE_REQUEST_TIMEOUT_MS=10000
# May only shorten the lease's signed offlineGraceHours (§12)
QBUS_LICENSE_GRACE_HOURS=72

QBUS_LICENSE_AUTHORITY_PUBLIC_KEY_PATH=/run/secrets/license-public-key.pem
QBUS_LICENSE_ALLOW_ACTIVE_TRIP_COMPLETION=true
```

The license key is needed for activation and for recovery: after `LICENSE_LEASE_INVALID` or `LEASE_SEQUENCE_ROLLBACK` the client re-activates once with it (§32). Keep it in `QBUS_LICENSE_INSTALLATION_DIR` as a mode 0600 file, next to the installation key.

After activation, remove it from long-lived environment configuration.

---

# 25. qbus-license-service Docker Compose

```yaml
services:
  qbus-license-service:
    image: registry.qbus.example/qbus-license-service:${QBUS_LICENSE_VERSION}
    restart: unless-stopped

    environment:
      NODE_ENV: production
      PORT: 3010
      HOST: 0.0.0.0

      DATABASE_URL: postgresql://qbus_license:${QBUS_LICENSE_DB_PASSWORD}@qbus-license-db:5432/qbus_license
      REDIS_URL: redis://qbus-license-redis:6379

      LICENSE_ISSUER: https://license.qbus.example
      LICENSE_AUDIENCE: qbus-server

      LICENSE_SIGNING_PRIVATE_KEY_PATH: /run/secrets/license-private-key.pem
      LICENSE_SIGNING_PUBLIC_KEY_PATH: /run/secrets/license-public-key.pem

      LICENSE_LEASE_HOURS: 24
      LICENSE_CHALLENGE_TTL_SECONDS: 300
      LICENSE_DEFAULT_GRACE_HOURS: 72

    depends_on:
      qbus-license-db:
        condition: service_healthy

    secrets:
      - license-private-key
      - license-public-key

    networks:
      - qbus-license-network

  qbus-license-db:
    image: postgres:16-alpine
    restart: unless-stopped

    environment:
      POSTGRES_DB: qbus_license
      POSTGRES_USER: qbus_license
      POSTGRES_PASSWORD: ${QBUS_LICENSE_DB_PASSWORD}

    volumes:
      - qbus-license-db-data:/var/lib/postgresql/data

    healthcheck:
      test:
        [
          "CMD-SHELL",
          "pg_isready -U qbus_license -d qbus_license"
        ]
      interval: 10s
      timeout: 5s
      retries: 10

    networks:
      - qbus-license-network

  qbus-license-redis:
    image: redis:7-alpine
    restart: unless-stopped

    command:
      [
        "redis-server",
        "--appendonly",
        "yes"
      ]

    volumes:
      - qbus-license-redis-data:/data

    networks:
      - qbus-license-network

volumes:
  qbus-license-db-data:
  qbus-license-redis-data:

networks:
  qbus-license-network:

secrets:
  license-private-key:
    file: ./secrets/license-private-key.pem

  license-public-key:
    file: ./secrets/license-public-key.pem
```

Expose only through HTTPS reverse proxy.

---

# 26. qbus-server Docker changes

```yaml
services:
  api:
    image: registry.qbus.example/qbus-server:${QBUS_VERSION}
    restart: unless-stopped

    environment:
      QBUS_LICENSE_ENABLED: "true"
      QBUS_LICENSE_SERVICE_URL: "https://license.qbus.example"
      QBUS_LICENSE_PRODUCT: "qbus-platform"

      QBUS_LICENSE_INSTALLATION_DIR: "/var/lib/qbus/license"
      QBUS_LICENSE_REFRESH_INTERVAL_MINUTES: "30"
      QBUS_LICENSE_REQUEST_TIMEOUT_MS: "10000"
      QBUS_LICENSE_GRACE_HOURS: "72"

      QBUS_LICENSE_AUTHORITY_PUBLIC_KEY_PATH: "/run/secrets/license-public-key.pem"
      QBUS_LICENSE_ALLOW_ACTIVE_TRIP_COMPLETION: "true"

    volumes:
      - qbus-license-installation-data:/var/lib/qbus/license

    secrets:
      - license-public-key

volumes:
  qbus-license-installation-data:

secrets:
  license-public-key:
    file: ./secrets/license-public-key.pem
```

---

# 27. Heartbeats

Send a heartbeat during renewal or every 30 minutes.

Example:

```json
{
  "installationId": "inst_01K...",
  "leaseId": "les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b",
  "leaseSequence": 42,
  "clientVersion": "2.8.0",

  "usage": {
    "tenants": 3,
    "users": 219,
    "vehicles": 84,
    "drivers": 90,
    "students": 6230,
    "mobileDevices": 410
  },

  "timestamp": "2026-07-16T10:30:00Z",
  "signature": "base64url-installation-signature"
}
```

The signature covers, as in §11 (fields joined by `\n`, no trailing newline, printable ASCII):

```text
licentia.v1.heartbeat
{installationId}
{leaseId}
{leaseSequence}
{clientVersion}
{timestamp}
{usage}
```

`{timestamp}` is the request's `timestamp` exactly as sent: ISO 8601 in UTC with a `Z` suffix (`2026-07-16T10:30:00Z`, optionally with fractional seconds), at most 35 characters, within `HEARTBEAT_MAX_SKEW_SECONDS` of server time. An offset such as `+00:00`, a date alone or any other format is `BAD_REQUEST`. `{usage}` is the canonical usage encoding of §13, with the same six keys and bounds. The heartbeat must name the installation's current lease.

A renewal replaces the current lease, so a heartbeat sent while a renewal is in flight can name the lease just replaced and get `LICENSE_LEASE_INVALID`. The client must serialise renewals and heartbeats, and before acting on `LICENSE_LEASE_INVALID` check whether it now holds a newer lease.

Examples (fixed inputs of `tests/contract/signing-payloads.test.ts`), with the usage above:

```text
licentia.v1.heartbeat
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
2026-07-16T10:30:00Z
tenants:3,users:219,vehicles:84,drivers:90,students:6230,mobileDevices:410
```

and without `usage` (the last line is empty):

```text
licentia.v1.heartbeat
inst_01K1ABCDXYZ
les_3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1b
42
2.8.0
2026-07-16T10:30:00Z

```

Do not send customer business data.

Only send aggregated licensing usage.

---

# 28. Simple anti-fraud rules

Version 1 should remain understandable.

Record these signals:

```text
ACTIVATION_LIMIT_REACHED
INVALID_LICENSE_KEY
EXPIRED_ACTIVATION_CHALLENGE
INVALID_ACTIVATION_SIGNATURE
UNKNOWN_INSTALLATION
INVALID_INSTALLATION_SIGNATURE
LEASE_SEQUENCE_ROLLBACK
LEASE_INSTALLATION_MISMATCH
DEACTIVATED_INSTALLATION_USAGE
REVOKED_LICENSE_USAGE
DUPLICATE_CONCURRENT_INSTALLATION
REPEATED_FAILED_ACTIVATION
ABNORMAL_VERSION_CHANGE
```

Severity:

```text
INFO
WARNING
CRITICAL
```

Examples:

| Signal | Severity | Suggested action |
|---|---:|---|
| Invalid license key | Warning | Rate limit and audit |
| Activation limit reached | Critical | Reject activation |
| Invalid installation signature | Critical | Reject request |
| Lease sequence rollback | Critical | Reject renewal |
| License revoked | Critical | Block |
| IP address changed | Info | Do not block |
| Version changed normally | Info | Accept |
| Same installation active concurrently | Warning/Critical | Investigate |

A server-side backstop (the vendor-side half of clone detection, §29) flags an installation `SUSPICIOUS` once `DUPLICATE_CONCURRENT_INSTALLATION` and `LEASE_SEQUENCE_ROLLBACK` together reach 3 within an hour for it, recorded as a `CRITICAL` `INSTALLATION_FLAGGED_SUSPICIOUS` event. Counted independently from any client-side re-activation window, which a customer who controls the host can reset: a real clone produces one of these two signals on every collision, while a single flaky-network retry produces at most one, so 3 within an hour is already well above normal noise. `SUSPICIOUS` behaves like `DEACTIVATED`/`BLOCKED` for request handling (§32's `DEACTIVATED_INSTALLATION_USAGE`) until an admin reviews and reactivates or blocks it.

Do not block only because:

- Public IP changed
- Customer uses VPN
- Customer changed ISP
- Hostname changed
- Container restarted

---

# 29. Clone detection

Without TPM, a complete VM clone may contain the installation private key.

Use:

1. Activation limits
2. Short-lived leases
3. Lease sequence numbers
4. Signed heartbeats
5. Concurrent-use detection
6. Installation deactivation
7. Controlled migration process

A copied QBUS deployment may temporarily use the cached lease, but it cannot obtain indefinite new authorization without interacting with the vendor service.

---

# 30. qbus-web integration

Add:

```text
Settings
└── License
```

Display:

- State
- Edition
- Contract expiration
- Lease expiration
- Last successful validation
- Grace deadline
- Enabled features
- Limits
- Current usage
- Installation ID
- Support contact action

## GRACE banner

```text
QBUS cannot currently contact the license service.
Operations are temporarily continuing under the offline grace period.
```

## READ_ONLY banner

```text
QBUS is operating in read-only mode because license validation
could not be restored.
```

## BLOCKED screen

Display:

- Safe reason
- Installation ID
- Activation action
- Contact support action
- Retry validation action

Menu filtering is only for UX.

Backend enforcement remains mandatory.

---

# 31. qbus-mobile integration

Do not connect directly to `qbus-license-service`.

`qbus-mobile` continues to:

- Authenticate through Hydra
- Call `qbus-server`
- Use normal role and tenant scoping
- Receive licensing errors from `qbus-server`

Handle:

```text
LICENSE_BLOCKED
LICENSE_READ_ONLY
FEATURE_NOT_LICENSED
LICENSE_LIMIT_REACHED
```

Do not embed:

- License key
- Signing private key
- Installation private key
- Vendor administration credentials

---

# 32. Stable error codes

Every refusal from the service is a JSON body `{ "code": "...", "message": "..." }` (validation errors add `errors`). The message is for humans and may change; the `code` is the contract. Refusals on the installation APIs are HTTP 400, except the 503s below, so `qbus-server` MUST classify a response by its `code`, never by its status: treating every non-2xx as temporary keeps a revoked installation in `READ_ONLY` forever instead of `BLOCKED` (§15).

`tests/unit/error-codes.test.ts` fails when the code can emit a code this section does not list.

## Installation APIs

Handling: **explicit** = license failure, go `BLOCKED`, no offline grace (§15); **recoverable** = act as described, without changing the license state unless it says so; **temporary** = communication failure, `ACTIVE → GRACE → READ_ONLY` (§15); **client bug** = alert, do not retry the same request, do not change the license state.

| Code | HTTP | Meaning | Handling |
|---|---|---|---|
| `LICENSE_KEY_INVALID` | 400 | License key unknown, or issued for another product. | explicit |
| `LICENSE_REVOKED` | 400 | The license is revoked (takes precedence over suspended). | explicit |
| `LICENSE_SUSPENDED` | 400 | The license, or its customer, is suspended. | explicit |
| `LICENSE_EXPIRED` | 400 | The license is expired, or outside `validFrom`..`validUntil`, or with less than 60 s left (§12). | explicit |
| `LICENSE_ACTIVATION_LIMIT_REACHED` | 400 | No free activation slot (only DEACTIVATED installations free one). | explicit |
| `LICENSE_ACTIVATION_SIGNATURE_INVALID` | 400 | The activation signature does not verify over the activation string (§11). | explicit |
| `LICENSE_INSTALLATION_MISMATCH` | 400 | The installation ID is registered under another license. | explicit |
| `LICENSE_INSTALLATION_KEY_MISMATCH` | 400 | The installation ID is registered with another public key (a key change needs an admin deactivation and a new installation ID). | explicit |
| `DEACTIVATED_INSTALLATION_USAGE` | 400 | The installation is DEACTIVATED, BLOCKED or SUSPICIOUS. | explicit |
| `UNKNOWN_INSTALLATION` | 400 | The installation ID is not registered. | explicit |
| `INVALID_INSTALLATION_SIGNATURE` | 400 | A renewal or heartbeat signature does not verify over its string (§13, §27), including when the reported usage differs from the signed usage. | explicit |
| `LICENSE_LEASE_INVALID` | 400 | The lease named is unknown or is not the installation's current lease. | recoverable: re-activate once with the stored license key; if that fails, apply its code |
| `LEASE_INSTALLATION_MISMATCH` | 400 | Renewal challenge: the lease named belongs to another installation. | recoverable: as `LICENSE_LEASE_INVALID` |
| `LEASE_SEQUENCE_ROLLBACK` | 400 | Renewal: the lease or sequence presented is not the current one (an older lease, or another renewal replaced it). | recoverable: re-activate once (the sequence continues), then `BLOCKED` and alert as a possible clone |
| `LICENSE_LIMIT_EXCEEDED` | 400 | Renewal: a reported usage count is above the license limit. | recoverable: no new lease, the current one lapses at `exp`; enforce the limit locally and alert |
| `HEARTBEAT_TIMESTAMP_INVALID` | 400 | Heartbeat timestamp further than `HEARTBEAT_MAX_SKEW_SECONDS` from server time. | recoverable: fix the clock (NTP) and alert; no license state change |
| `LICENSE_ACTIVATION_CHALLENGE_INVALID` | 400 | Challenge unknown, already used, issued for another purpose (activation vs renewal), installation or lease, or (renewal) expired. | recoverable: request a new challenge, bounded retries |
| `LICENSE_ACTIVATION_CHALLENGE_EXPIRED` | 400 | Activation challenge past its TTL. | recoverable: request a new challenge |
| `BAD_REQUEST` | 400 | Malformed request: missing or out-of-bounds field, a character outside printable ASCII in a signed field, an invalid public key or thumbprint. | client bug |
| `FST_ERR_*` | 4xx | Rejected by the HTTP framework before the handler (malformed JSON, unsupported content type, body too large). | client bug |
| `RATE_LIMIT_EXCEEDED` | 429 | Too many requests from this client. | temporary: back off |
| `LICENSE_AUTHORITY_UNAVAILABLE` | 503 | Reserved for when the service cannot reach its database or Redis; not emitted yet (those failures are a 500 today). | temporary |
| `AUTHORITY_RECOVERING` | 503 | Recovery mode (set by `restore.sh` after every restore, cleared only by a manual admin action): downgraded from `UNKNOWN_INSTALLATION`, `LICENSE_KEY_INVALID`, or a `LEASE_*` code, since a restore can make a post-backup installation or license look unknown/invalid (pre-mortem 4). | temporary |
| any other 5xx | 5xx | Unexpected server failure. Until the public error handler is hardened, a 5xx body may carry an internal message. | temporary |

Only the explicit codes may move an installation to `BLOCKED`. A failed heartbeat changes the license state only through those codes. Before acting on `LICENSE_LEASE_INVALID` after a heartbeat, check for a newer lease from a renewal in flight (§27).

A signature failure (`INVALID_INSTALLATION_SIGNATURE`) caused by the client and the service canonicalising `usage` differently is the one case where a whole fleet could go `BLOCKED` at once. Strict usage validation (an unknown key or a non-integer is `BAD_REQUEST`, §13) removes the known cause; a client must still only ever send the six keys it signs.

## Vendor administration APIs

| Code | HTTP | Meaning |
|---|---|---|
| `UNAUTHORIZED` | 401 | Bearer token missing, inactive, not an access token, or (when `HYDRA_AUDIENCE` is set) not issued for it. |
| `FORBIDDEN` | 403 | The token's role lacks the route's permission (§23), or the token has no subject. |
| `ADMIN_AUTH_NOT_CONFIGURED` | 503 | `HYDRA_ADMIN_URL` is not set: every admin request is refused. |
| `BAD_REQUEST` | 400 | Invalid body, query or path parameter (e.g. `validUntil` not after `validFrom`, unknown customer). |
| `NOT_FOUND` | 404 | The customer, product, license or installation does not exist. |
| `CONFLICT` | 409 | A customer or product with this code already exists. |
| `INVALID_STATE_TRANSITION` | 409 | The action is not allowed from the current status (e.g. resuming a revoked license). |
| `ACTIVATION_LIMIT_BELOW_ACTIVE` | 409 | `activationLimit` lower than the installations holding a slot. |
| `LICENSE_ACTIVATION_LIMIT_REACHED` | 409 | Re-activating a DEACTIVATED installation with no free slot. |
| `INTERNAL_SERVER_ERROR` | 500 | Unexpected failure, including a failed token introspection. |

## qbus-server's own codes

Returned by `qbus-server` to its own clients (§18–§21, §30–§31), never by this service:

```text
LICENSE_BLOCKED
LICENSE_READ_ONLY
FEATURE_NOT_LICENSED
LICENSE_LIMIT_REACHED
```

Renamed from earlier drafts of this document (decision D7: the service's names are the contract): `LICENSE_INSTALLATION_UNKNOWN` is `UNKNOWN_INSTALLATION`, `LICENSE_INSTALLATION_DISABLED` is `DEACTIVATED_INSTALLATION_USAGE`, `LICENSE_LEASE_SEQUENCE_INVALID` is `LEASE_SEQUENCE_ROLLBACK`, and the service's `LICENSE_LIMIT_REACHED` is `LICENSE_LIMIT_EXCEEDED`. `LICENSE_LEASE_EXPIRED` is never sent: `qbus-server` checks the lease's `exp` itself.

Never expose internal stack traces to customer installations.

---

# 33. Observability

Add metrics:

```text
qbus_license_activation_total
qbus_license_activation_failure_total
qbus_license_renewal_total
qbus_license_renewal_failure_total
qbus_license_active_installations
qbus_license_suspended_total
qbus_license_revoked_total
qbus_license_fraud_signal_total
qbus_license_request_duration_seconds
```

Add logs for state transitions:

```text
LICENSE_ACTIVATED
LICENSE_RENEWED
LICENSE_RENEWAL_FAILED
LICENSE_ENTERED_GRACE
LICENSE_ENTERED_READ_ONLY
LICENSE_BLOCKED
LICENSE_SUSPENDED
LICENSE_REVOKED
INSTALLATION_DEACTIVATED
```

Never log:

- Plaintext license key
- Private key
- Full signed token
- Database password
- Hydra secret

---

# 34. Security controls

## qbus-license-service

- HTTPS only
- Strict request validation
- Rate limiting
- Challenge expiration
- One-time nonce consumption
- Replay prevention
- Signing private key mounted as secret
- Database backup
- Admin RBAC
- Audit logs
- Non-root container
- Read-only filesystem where possible
- Dependency scanning
- Secret scanning
- Request body size limits

## qbus-server

- Verify lease signature locally
- Verify issuer
- Verify audience
- Verify expiration
- Verify installation ID
- Verify installation-key thumbprint
- Verify lease sequence
- Restrict installation directory permissions
- Never log activation key
- Never expose private key

---

# 35. Reverse-engineering resistance

A customer controls the local QBUS environment.

Therefore, do not claim reverse engineering can be prevented completely.

Use practical controls:

## qbus-server

- Bundle TypeScript
- Minify production bundle
- Exclude source maps from distributed image
- Upload source maps privately to Sentry
- Remove tests and development tools
- Use private image registry
- Use immutable image tags or digests
- Run as non-root
- Use a read-only root filesystem where possible

## Actual protection

The real control is:

```text
The customer does not possess the qbus-license-service signing private key.
```

A modified local application cannot produce a valid future lease signed by the vendor.

---

# 36. License administration UI

Initially, administration may be provided through API plus a small internal page.

Recommended pages:

```text
Dashboard
Customers
Products
Licenses
Installations
Events
Fraud Signals
Settings
```

## License detail

Display:

- Customer
- Product
- Edition
- Status
- Start date
- Expiration
- Activation limit
- Active installations
- Entitlements
- Limits
- Recent leases
- Events

Actions:

- Suspend
- Resume
- Revoke
- Extend
- Change entitlements
- Change limits
- Deactivate installation

## Installation detail

Display:

- Installation ID
- License
- Public-key thumbprint
- Activated time
- Last seen
- Last version
- Last lease sequence
- Status
- Recent events

---

# 37. Customer migration workflow

When a customer changes server:

```text
1. Customer requests migration.
2. Vendor reviews the request.
3. Vendor deactivates the old installation.
4. Customer deploys QBUS on the new server.
5. New qbus-server generates a new installation key pair.
6. Customer activates using the authorized license key.
7. qbus-license-service registers the new installation.
8. Old installation can no longer renew.
```

Do not copy the installation private key to the new server.

A migration should create a new installation identity.

---

# 38. Backup and recovery

Back up:

- PostgreSQL database
- Signing private key
- Signing public key
- Deployment configuration
- Audit events

The signing private key backup must be:

- Encrypted
- Access controlled
- Stored separately
- Tested for recovery

Losing the signing private key prevents issuing leases compatible with the current public key.

Key rotation should be implemented later using key IDs and overlapping verification periods.

## Restoring (pre-mortem 4)

`scripts/restore.sh` restores the database, then, before any traffic resumes: bumps every installation's `lastLeaseSequence` by 100000 (a backup is always from before "now", so a client that renewed since the backup point holds a sequence the restored row no longer reflects — the margin must clear that gap without reaching far enough to look like a rollback itself), and sets `authority_state.recoveryMode` to `true`. Recovery mode downgrades `UNKNOWN_INSTALLATION`, `LICENSE_KEY_INVALID`, and any `LEASE_*` refusal to the temporary `AUTHORITY_RECOVERING` (§32) instead of their normal explicit classification, because a restore can also make an installation or license created after the backup point look unknown or invalid — not just sequence-stale — and that is indistinguishable, from inside this request, from an actual clone or a revoked customer. An operator clears recovery mode (`POST /v1/admin/authority/recovery-mode/clear`, `license.authority.manage`) only after re-applying, from an off-box audit-log copy, any revocation, suspension or `enforcementLevel` change made after the backup point — never automatically.

---

# 39. Testing strategy

## Unit tests

- License-key generation
- License-key hashing
- License validity
- Entitlement resolution
- Limit resolution
- State transitions
- Signature creation
- Signature verification
- Lease validation
- Sequence validation

## Integration tests

- Create customer
- Create license
- Activate installation
- Renew lease
- Suspend license
- Resume license
- Revoke license
- Deactivate installation
- Activation limit
- Challenge expiration
- Invalid signature

## Contract tests

Between:

```text
qbus-server
and
qbus-license-service
```

Validate:

- Request schemas
- Response schemas
- Error codes
- Version compatibility

## Security tests

- Replay challenge
- Reuse nonce
- Invalid key
- Tampered lease
- Wrong audience
- Wrong issuer
- Wrong installation binding
- Sequence rollback
- Brute-force activation
- Secret leakage in logs

---

# 40. Acceptance criteria

## Valid activation

```text
Given an active license with an available activation slot
When a new QBUS installation activates
Then the installation is registered
And a signed lease is returned
And qbus-server enters ACTIVE
```

## Activation limit

```text
Given a license permits one installation
And one installation is active
When a second installation activates
Then the request is rejected
With LICENSE_ACTIVATION_LIMIT_REACHED
```

## Invalid signature

```text
Given a valid challenge
When activation contains an invalid installation signature
Then activation is rejected
```

## Successful renewal

```text
Given an active installation
When it signs a renewal challenge correctly
Then the lease sequence increases
And a new lease is returned
```

## Temporary outage

```text
Given a previously valid lease
When qbus-license-service is temporarily unreachable
Then qbus-server enters GRACE
```

## Grace expiration

```text
Given qbus-license-service remains unreachable
When the grace deadline passes
Then qbus-server enters READ_ONLY
```

## Revocation

```text
Given an active license
When the vendor revokes it
Then the next renewal is rejected
And qbus-server enters BLOCKED
And no grace is granted
```

## Feature denial

```text
Given fleet.replay is disabled
When a user calls the replay API
Then qbus-server returns FEATURE_NOT_LICENSED
```

## Limit denial

```text
Given max_vehicles equals 100
And 100 vehicles exist
When another vehicle is created
Then qbus-server returns LICENSE_LIMIT_REACHED
```

## Restart persistence

```text
Given an activated qbus-server
When the container restarts
Then the same installation key pair is reused
And no new activation slot is consumed
```

---

# 41. Implementation phases

## Phase 1 — Bootstrap `qbus-license-service`

- Create repository
- Configure TypeScript
- Configure Fastify
- Configure Prisma
- Configure PostgreSQL
- Add environment validation
- Add logging
- Add health endpoints
- Add Docker support

## Phase 2 — Core domain

- Customers
- Products
- Licenses
- Entitlements
- Limits
- Installations
- Leases
- Events

## Phase 3 — Cryptography

- License-key generation
- License-key hashing
- Signing-key loading
- Ed25519 lease signing
- Installation signature verification
- Public-key thumbprints

## Phase 4 — Activation

- Challenge creation
- Challenge persistence
- Challenge expiration
- Activation validation
- Installation registration
- Initial lease

## Phase 5 — Renewal

- Renewal challenge
- Proof of possession
- Sequence validation
- Lease renewal
- Heartbeat storage

## Phase 6 — Vendor administration

- Customer APIs
- Product APIs
- License APIs
- Suspend
- Resume
- Revoke
- Installation administration
- Audit logs

## Phase 7 — qbus-server integration

- Installation identity
- Persistent key pair
- HTTP client
- Lease verification
- Startup initialization
- Refresh scheduler
- Runtime states
- Feature guards
- Limit guards
- Status endpoint

## Phase 8 — qbus-web and qbus-mobile

- License settings page
- Status banners
- Blocked page
- Mobile error handling

## Phase 9 — Hardening

- Rate limiting
- Security tests
- Backups
- Metrics
- Alerts
- Secret scanning
- Container hardening

---

# 42. Antigravity master prompt

Copy this prompt into Antigravity from the parent directory containing:

```text
qbus-server
qbus-web
qbus-mobile
qbus-license-service
```

```text
You are acting as a senior software architect and security-focused TypeScript
engineer.

Implement the dedicated QBUS licensing architecture described in:

QBUS-LICENSE-SERVICE-ARCHITECTURE.md

EXISTING REPOSITORIES

- qbus-server
- qbus-web
- qbus-mobile

NEW REPOSITORY

- qbus-license-service

Do not create a monorepo.
Do not rename existing repositories.
Do not replace Hydra.
Do not weaken existing RBAC, permission checks or tenant scoping.

MAIN ARCHITECTURE

qbus-license-service is a vendor-controlled service.

It manages:

- customers
- products
- licenses
- entitlements
- limits
- installations
- activation
- short-lived leases
- lease renewal
- suspension
- revocation
- heartbeats
- audit events
- simple fraud signals

qbus-server is only a license consumer and enforcement point.

qbus-web and qbus-mobile must never communicate directly with
qbus-license-service.

SECURITY BOUNDARY

The license signing private key exists only in qbus-license-service.

qbus-server receives only the public verification key.

Never place the private signing key in qbus-server, qbus-web or qbus-mobile.

TECHNOLOGY

Use:

- Node.js 22
- TypeScript
- Fastify
- Prisma
- PostgreSQL 16
- Redis
- Zod
- Pino
- Vitest
- pnpm
- Docker

Use the existing conventions from qbus-server where appropriate, but keep
qbus-license-service independently deployable.

QBUS-LICENSE-SERVICE STRUCTURE

Create modules for:

- customers
- products
- licenses
- installations
- activations
- leases
- heartbeats
- fraud
- audit

Use clean domain, application, infrastructure and presentation boundaries.

DATABASE

Implement Prisma models for:

- Customer
- Product
- License
- LicenseEntitlement
- LicenseLimit
- Installation
- LicenseLease
- LicenseEvent

Never store plaintext license keys.

LICENSE KEY

Generate at least 32 random bytes.

Use a human-readable QBUS prefix and grouping.

Store only:

- keyPrefix
- keyHash

CRYPTOGRAPHY

Use Ed25519.

qbus-license-service:

- loads the authority signing private key from a secret-mounted file
- signs leases
- exposes no private-key material

qbus-server:

- generates an installation Ed25519 key pair
- stores it in /var/lib/qbus/license
- signs activation and renewal challenges
- verifies leases using the authority public key

ACTIVATION FLOW

Implement:

POST /v1/activations/challenges
POST /v1/activations

Activation must validate:

- challenge existence
- challenge expiration
- one-time challenge use
- license key
- license state
- license validity dates
- product code
- activation limit
- installation signature
- installation public key

Return a signed initial lease.

LEASE RENEWAL

Implement:

POST /v1/leases/renewal-challenges
POST /v1/leases/renew

Renewal must validate:

- installation exists
- installation is active
- license is active
- challenge is valid
- signature is valid
- current lease belongs to installation
- lease sequence is correct
- no sequence rollback

Issue a new lease with an incremented sequence.

LEASE CLAIMS

Include:

- issuer
- audience
- license ID
- customer ID
- product code
- edition
- installation ID
- installation public-key thumbprint
- entitlements
- limits
- sequence
- issued-at
- not-before
- expiration

DEFAULTS

- Lease lifetime: 24 hours
- Refresh interval: 30 minutes
- Request timeout: 10 seconds
- Offline grace: 72 hours
- Challenge TTL: 5 minutes

ADMINISTRATION APIs

Implement vendor administration routes for:

- customers
- products
- licenses
- entitlements
- limits
- suspension
- resume
- revocation
- extension
- installation list
- installation deactivation
- installation reactivation
- events

Protect administration APIs using Hydra and vendor-only RBAC.

PUBLIC ROUTE SECURITY

For activation and renewal routes use:

- request schema validation
- rate limiting
- short-lived challenges
- one-time nonce consumption
- replay prevention
- installation signatures
- stable error codes

QBUS-SERVER MODULE

Add:

src/modules/licensing/
  domain/
  application/
  infrastructure/
  presentation/

Implement:

- persistent installation identity
- installation Ed25519 key generation
- qbus-license-service HTTP client
- lease signature verification
- lease installation binding verification
- startup license initialization
- periodic lease renewal with jitter
- local signed lease cache
- ACTIVE
- GRACE
- READ_ONLY
- BLOCKED
- global Fastify write guard
- feature checks
- numeric limit checks
- license status endpoint

Required service methods:

- initialize()
- activate(licenseKey)
- refreshLease()
- getState()
- getSnapshot()
- assertOperational()
- assertWritable()
- assertFeature(feature)
- assertLimit(limitName, currentValue, increment)

FAILURE RULES

Temporary communication failures may transition:

ACTIVE -> GRACE -> READ_ONLY

Explicit license failures must transition directly to BLOCKED:

- expired
- suspended
- revoked
- installation disabled
- invalid signature
- installation mismatch

Do not grant offline grace for explicit revocation or suspension.

QBUS-WEB

Add Settings > License.

Display:

- state
- edition
- license expiration
- lease expiration
- last validation
- grace deadline
- entitlements
- limits
- usage
- installation ID

Add:

- GRACE banner
- READ_ONLY banner
- BLOCKED recovery screen

Menu hiding is only for UX.
Backend enforcement remains mandatory.

QBUS-MOBILE

Do not connect directly to qbus-license-service.

Handle:

- LICENSE_BLOCKED
- LICENSE_READ_ONLY
- FEATURE_NOT_LICENSED
- LICENSE_LIMIT_REACHED

Do not embed licensing secrets.

STABLE ERROR CODES

Implement the error codes defined in the architecture document.

OBSERVABILITY

Add structured logs and metrics.

Never log:

- plaintext license key
- private key
- full lease token
- passwords
- Hydra secrets

TESTS

Add unit, integration, contract and security tests for:

- license-key generation
- license-key hashing
- valid activation
- invalid license key
- activation limit
- challenge expiration
- challenge replay
- invalid installation signature
- valid lease signature
- tampered lease
- wrong issuer
- wrong audience
- installation binding mismatch
- successful renewal
- sequence rollback
- temporary service outage
- grace period
- read-only transition
- explicit expiration
- suspension
- revocation
- feature denial
- limit denial
- restart preserving installation identity
- secret leakage prevention

WORKFLOW

1. Inspect all repositories.
2. Create qbus-license-service if empty.
3. Write docs/implementation/licensing-plan.md.
4. Implement qbus-license-service in phases.
5. Implement qbus-server integration.
6. Implement qbus-web integration.
7. Implement qbus-mobile error handling.
8. Add Docker and environment documentation.
9. Run formatting, linting, type checking and tests.
10. Produce a final implementation report.

Do not modify unrelated modules.
Do not hide failing tests.
Do not add temporary production bypass flags.
Do not expose signing private keys.
Begin by producing the implementation plan.
```

---

# 43. Definition of done

The licensing platform is complete when:

- `qbus-license-service` runs independently
- Vendor administrators can create licenses
- License keys are securely generated and hashed
- Customer installations can activate
- Activation limits are enforced
- Installation proof of possession works
- Signed leases are issued
- `qbus-server` verifies leases locally
- Lease renewal works
- Grace mode works
- Read-only mode works
- Explicit revocation blocks immediately
- Feature entitlements are enforced
- Resource limits are enforced
- `qbus-web` displays license state
- `qbus-mobile` handles licensing errors
- Audit events are recorded
- Secrets do not appear in logs
- Tests pass
- Backup and restore are documented
- Customer deployments never receive the signing private key

---

# 44. Final recommended architecture

```text
qbus-license-service
    Vendor controlled
    Holds signing private key
    Manages licenses
    Registers installations
    Issues signed 24-hour leases
    Renews every 30 minutes
    Suspends and revokes
    Records heartbeats

qbus-server
    Customer deployed
    Generates installation Ed25519 key pair
    Activates once
    Verifies leases locally
    Enforces features and limits
    Supports 72-hour offline grace
    Enters read-only mode after grace

qbus-web
    Displays licensing state

qbus-mobile
    Uses the licensed qbus-server API
```

This design is simple enough to implement and maintain while preserving the most important security boundary:

```text
Only qbus-license-service can create valid future licenses and leases.
```
