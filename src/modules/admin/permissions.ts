// Permission catalog, ARCHITECTURE.md §23.
export const PERMISSIONS = [
  'license.customer.read',
  'license.customer.manage',
  'license.product.read',
  'license.product.manage',
  'license.license.read',
  'license.license.create',
  'license.license.update',
  'license.license.suspend',
  'license.license.revoke',
  // Sets the sticky enforcementLevel lease claim. Kept out of license.license.update so an ordinary admin
  // (LICENSE_ADMIN) cannot quietly raise a customer's enforcement.
  'license.license.enforce',
  'license.installation.read',
  'license.installation.manage',
  // On top of installation.manage: move an installation out of BLOCKED/SUSPICIOUS, by reactivating it or by
  // deactivating it (which frees its slot) (decision D13).
  'license.installation.unblock',
  'license.event.read',
  // Vendor-operations surface, not per-license: reading/clearing post-restore recovery mode (plan
  // pre-mortem 4). SUPER_ADMIN only, same reasoning as license.license.enforce.
  'license.authority.manage',
] as const;

export type Permission = (typeof PERMISSIONS)[number];

const READS = PERMISSIONS.filter((p) => p.endsWith('.read'));

// Role -> permissions (plan decision D1). A Map, so only an exact role-name string ever matches.
export const ROLE_PERMISSIONS = new Map<unknown, readonly Permission[]>([
  ['LICENSE_SUPER_ADMIN', PERMISSIONS],
  ['LICENSE_ADMIN', PERMISSIONS.filter((p) =>
    p !== 'license.license.revoke' && p !== 'license.license.enforce' && p !== 'license.authority.manage')],
  ['LICENSE_SUPPORT', [...READS, 'license.installation.manage']],
  ['LICENSE_AUDITOR', READS],
]);

// Union over every recognised role; unknown roles grant nothing.
export function permissionsFor(roles: unknown[]): Set<Permission> {
  return new Set(roles.flatMap((role) => ROLE_PERMISSIONS.get(role) ?? []));
}

declare module 'fastify' {
  interface FastifyContextConfig {
    // Every admin route declares one; a route without it is denied to everyone.
    permission?: Permission;
  }
  interface FastifyRequest {
    // Set by the admin auth hook; undefined outside the admin plane and before the hook succeeds.
    admin?: { actor: string; clientId?: string; permissions: Set<Permission> };
  }
}
