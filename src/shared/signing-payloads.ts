// The exact strings an installation signs with its key (ARCHITECTURE.md §11, §13, §27). Each is its fields joined by
// '\n', the first a versioned domain tag, so a signature made for one purpose never verifies for another. Every field
// is printable ASCII (asciiText on the request schemas; nonces are base64url), so the join is unambiguous.

const USAGE_KEYS = ['tenants', 'users', 'vehicles', 'drivers', 'students', 'mobileDevices'] as const;
type Usage = Partial<Record<(typeof USAGE_KEYS)[number], number>>;

// The reported counts only, in a fixed order: `tenants:3,users:219`; '' when there are none.
export const canonicalUsage = (usage?: Usage) =>
  USAGE_KEYS.flatMap((key) => (usage?.[key] === undefined ? [] : [`${key}:${usage[key]}`])).join(',');

export const activationPayload = (p: {
  challengeId: string;
  nonce: string;
  installationId: string;
  productCode: string;
  publicKeyThumbprint: string;
  clientVersion: string;
}) => ['licentia.v1.activate', p.challengeId, p.nonce, p.installationId, p.productCode, p.publicKeyThumbprint, p.clientVersion].join('\n');

export const renewalPayload = (p: {
  challengeId: string;
  nonce: string;
  installationId: string;
  currentLeaseId: string;
  currentLeaseSequence: number;
  clientVersion: string;
  usage?: Usage;
}) => [
  'licentia.v1.renew', p.challengeId, p.nonce, p.installationId, p.currentLeaseId, String(p.currentLeaseSequence),
  p.clientVersion, canonicalUsage(p.usage),
].join('\n');

export const heartbeatPayload = (p: {
  installationId: string;
  leaseId: string;
  leaseSequence: number;
  clientVersion: string;
  timestamp: string;
  usage?: Usage;
}) => [
  'licentia.v1.heartbeat', p.installationId, p.leaseId, String(p.leaseSequence), p.clientVersion, p.timestamp,
  canonicalUsage(p.usage),
].join('\n');
