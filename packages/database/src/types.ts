import type { Plan } from '@bastion/shared';

/** Row shapes mirror the SQL schema. snake_case columns → camelCase in code
 *  is done at the repository layer; these are the raw column names. */
export interface UserRow {
  id: string;
  email: string;
  name: string;
  password_hash: string;
  mfa_secret: string | null;
  mfa_enabled: boolean;
  created_at: string;
}

export interface OrganizationRow {
  id: string;
  name: string;
  slug: string;
  plan: Plan;
  created_at: string;
}

export interface ProjectRow {
  id: string;
  organization_id: string;
  name: string;
  package_name: string | null;
  application_id: string | null;
  current_version: string | null;
  default_profile_id: string | null;
  license_signing_key_id: string | null;
  licensing_enabled: boolean;
  default_grace_period_seconds: number;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
  deleted_at: string | null;
}

export interface BuildRow {
  id: string;
  organization_id: string;
  project_id: string;
  build_number: number;
  upload_id: string | null;
  profile_id: string | null;
  license_id: string | null;
  config_snapshot: unknown;
  env: string;
  output_format: string;
  status: string;
  stage: string;
  worker_id: string | null;
  error_code: string | null;
  error_message: string | null;
  report: unknown;
  version: string | null;
  duration_ms: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface LicenseRow {
  id: string;
  organization_id: string;
  project_id: string;
  license_key: string;
  name: string | null;
  customer_name: string | null;
  type: string;
  product: string;
  tier: string;
  status: string;
  expires_at: string | null;
  max_activations: number | null;
  max_devices: number | null;
  allowed_versions: string | null;
  server_binding: Array<{ domain?: string; fingerprint?: string; ipPrefix?: string }>;
  grace_period_seconds: number;
  features: Record<string, unknown>;
  metadata: Record<string, string>;
  subject_ref: string | null;
  notes: string | null;
  protected_build_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface LicenseValidationRow {
  id: string;
  license_id: string;
  organization_id: string;
  project_id: string;
  server_fingerprint: string | null;
  domain: string | null;
  app_version: string | null;
  ip_prefix: string | null;
  verdict: string;
  reason: string | null;
  created_at: string;
}

export interface SigningKeyRow {
  id: string;
  organization_id: string;
  project_id: string;
  key_id: string;
  algorithm: string;
  public_key_pem: string;
  public_key_raw: string;
  private_key_enc: string;
  active: boolean;
  created_at: string;
}
