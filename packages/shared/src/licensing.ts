import { z } from 'zod';

/**
 * License data model + the on-the-wire signed-token format.
 *
 * The token is an Ed25519-signed, base64url JSON envelope. The developer's
 * *private* signing key lives only server-side (encrypted at rest). The Android
 * SDK ships only the *public* verification key and can validate tokens fully
 * offline. Keys are per-project and rotatable via `keyId`.
 */

export const LicenseType = z.enum([
  'per_device',
  'per_user',
  'per_server',
  'subscription',
  'lifetime',
  'trial',
  'time_limited',
  'activation_limited',
]);
export type LicenseType = z.infer<typeof LicenseType>;

export const LicenseStatus = z.enum(['active', 'suspended', 'revoked', 'expired']);
export type LicenseStatus = z.infer<typeof LicenseStatus>;

/** Server binding rule for domain, hardware fingerprint, or network CIDR. */
export const ServerBindingRule = z.object({
  domain: z.string().optional(),
  fingerprint: z.string().optional(),
  ipPrefix: z.string().optional(),
});
export type ServerBindingRule = z.infer<typeof ServerBindingRule>;

/** Feature flags the app/plugin can gate on. Free-form, developer-defined. */
export const FeatureFlags = z.record(z.string(), z.union([z.boolean(), z.string(), z.number()]));

export const LicenseCreateInput = z.object({
  type: LicenseType.default('subscription'),
  /** Human-readable license name / label. */
  name: z.string().max(120).optional(),
  /** Customer/licensee name or reference. */
  customerName: z.string().max(120).optional(),
  /** Package/plugin name the license is valid for, e.g. AuraClimate or com.acme.plugin. */
  product: z.string().min(1),
  tier: z.string().default('standard'),
  /** ISO date; null = never expires (lifetime/perpetual). */
  expiresAt: z.string().datetime().nullable().default(null),
  maxActivations: z.number().int().positive().nullable().default(null),
  maxDevices: z.number().int().positive().nullable().default(null),
  /** Allowed plugin version pattern or exact version string, e.g. "1.6.*" or ">=1.6.0". */
  allowedVersions: z.string().max(120).nullable().optional(),
  /** Server / domain / IP binding rules. */
  serverBinding: z.array(ServerBindingRule).default([]),
  /** Offline grace period in seconds (default 259200 = 72 hours). */
  gracePeriodSeconds: z.number().int().nonnegative().default(259200),
  features: FeatureFlags.default({}),
  metadata: z.record(z.string(), z.string()).default({}),
  /** Optional external customer reference (email, order id…). */
  subjectRef: z.string().max(256).optional(),
  notes: z.string().max(2000).optional(),
  protectedBuildId: z.string().uuid().nullable().optional(),
});
export type LicenseCreateInput = z.infer<typeof LicenseCreateInput>;

export const LicenseUpdateInput = z.object({
  name: z.string().max(120).optional(),
  customerName: z.string().max(120).optional(),
  tier: z.string().optional(),
  expiresAt: z.string().datetime().nullable().optional(),
  maxActivations: z.number().int().positive().nullable().optional(),
  maxDevices: z.number().int().positive().nullable().optional(),
  allowedVersions: z.string().max(120).nullable().optional(),
  serverBinding: z.array(ServerBindingRule).optional(),
  gracePeriodSeconds: z.number().int().nonnegative().optional(),
  features: FeatureFlags.optional(),
  metadata: z.record(z.string(), z.string()).optional(),
  notes: z.string().max(2000).optional(),
});
export type LicenseUpdateInput = z.infer<typeof LicenseUpdateInput>;

/**
 * Bulk administrative action over multiple licenses selected in the dashboard.
 * `extend` bumps each license's expiry by `extendDays` days (from the later of
 * the current expiry or now) and reactivates any that had lapsed to `expired`.
 */
export const LicenseBulkAction = z.enum(['revoke', 'suspend', 'reactivate', 'extend']);
export type LicenseBulkAction = z.infer<typeof LicenseBulkAction>;

export const LicenseBulkInput = z
  .object({
    ids: z.array(z.string().uuid()).min(1).max(500),
    projectId: z.string().uuid().optional(),
    action: LicenseBulkAction,
    /** Days to add; required when action is `extend`. */
    extendDays: z.number().int().positive().max(3650).optional(),
  })
  .refine((v) => v.action !== 'extend' || typeof v.extendDays === 'number', {
    message: 'extendDays is required when action is "extend"',
    path: ['extendDays'],
  });
export type LicenseBulkInput = z.infer<typeof LicenseBulkInput>;

/**
 * Claims embedded in the signed token. Kept deterministic and verified on-plugin/on-device.
 * Field names are short to reduce token overhead.
 */
export const LicenseClaims = z.object({
  /** Token format version. */
  v: z.literal(1),
  /** License id (stable across reissues). */
  lid: z.string(),
  /** Signing key id, so the client picks the right public key. */
  kid: z.string(),
  /** Project id. */
  pid: z.string().optional(),
  /** Product / plugin name or package id. */
  prd: z.string(),
  /** Bound protected build id (optional). */
  bid: z.string().nullable().optional(),
  typ: LicenseType,
  tier: z.string(),
  /** Issued-at, unix seconds. */
  iat: z.number().int(),
  /** Expiry, unix seconds; null = no expiry. */
  exp: z.number().int().nullable(),
  /** Bound device id or server fingerprint, when this is an activated entitlement. */
  did: z.string().nullable().default(null),
  /** Allowed version constraint or wildcard. */
  ver: z.string().nullable().optional(),
  /** Server / domain bindings. */
  bnd: z.array(ServerBindingRule).optional(),
  /** Offline grace period in seconds. */
  grc: z.number().int().optional(),
  /**
   * Request nonce echoed from activation, binding this token to one activation
   * exchange (replay resistance). Null for tokens issued without a nonce.
   */
  nonce: z.string().nullable().default(null),
  feat: FeatureFlags.default({}),
});
export type LicenseClaims = z.infer<typeof LicenseClaims>;

/**
 * Reasons a token can fail verification.
 */
export type LicenseVerdict =
  | { ok: true; claims: LicenseClaims; grace?: boolean }
  | {
      ok: false;
      reason:
        | 'malformed'
        | 'bad_signature'
        | 'unknown_key'
        | 'expired'
        | 'wrong_product'
        | 'wrong_device'
        | 'wrong_server'
        | 'wrong_version'
        | 'wrong_project'
        | 'wrong_build'
        | 'wrong_nonce'
        | 'revoked'
        | 'suspended'
        | 'rolled_back';
    };

export const ActivationInput = z.object({
  licenseKey: z.string().min(8),
  /** Stable, non-PII device/server fingerprint. */
  deviceId: z.string().min(4).max(256),
  deviceName: z.string().max(120).optional(),
  appVersion: z.string().max(64).optional(),
  /** Server hostname or domain name if applicable. */
  domain: z.string().max(256).optional(),
  /**
   * Client-generated random nonce for this activation exchange. When present it
   * is bound into the signed token so a captured token cannot be replayed.
   */
  nonce: z.string().min(8).max(128).optional(),
  /** Holder-authentication for the runtime protocol (HMAC keyed by the signed token). */
  token: z.string().min(16).optional(),
  timestamp: z.number().int().positive().optional(),
  requestSignature: z.string().min(32).max(128).optional(),
});
export type ActivationInput = z.infer<typeof ActivationInput>;

export const PluginValidationInput = z.object({
  licenseKey: z.string().min(8),
  serverFingerprint: z.string().min(4).max(256),
  domain: z.string().max(256).optional(),
  appVersion: z.string().max(64).optional(),
  nonce: z.string().min(8).max(128).optional(),
  token: z.string().min(16).optional(),
  timestamp: z.number().int().positive().optional(),
  requestSignature: z.string().min(32).max(128).optional(),
});
export type PluginValidationInput = z.infer<typeof PluginValidationInput>;

export const LicenseSecurityEvent = z.enum(['activation', 'tamper_detected', 'integrity_mismatch']);
export type LicenseSecurityEvent = z.infer<typeof LicenseSecurityEvent>;

export const LicenseSecurityEventInput = z.object({
  token: z.string().min(16),
  event: LicenseSecurityEvent,
  serverFingerprint: z.string().min(4).max(256),
  appVersion: z.string().max(64).optional(),
  /** Enumerated/short diagnostic only; never arbitrary logs, names, or file contents. */
  detail: z.string().max(120).optional(),
  timestamp: z.number().int().positive(),
  requestSignature: z.string().min(32).max(128),
});
export type LicenseSecurityEventInput = z.infer<typeof LicenseSecurityEventInput>;
