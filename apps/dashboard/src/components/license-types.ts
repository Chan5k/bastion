export interface License {
  id: string;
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
  notes: string | null;
  active_activations: number;
  total_validations: number;
  total_security_events: number;
  created_at: string;
  project_id?: string;
  project_name?: string | null;
  organization_id?: string;
  organization_name?: string;
}
export interface LicenseWorkspaceData {
  license: License;
  activations: Array<{
    id: string;
    device_id: string;
    device_name: string | null;
    app_version: string | null;
    ip_prefix: string | null;
    status: string;
    activated_at: string;
    last_seen_at: string;
  }>;
  validations: Array<{
    id: string;
    server_fingerprint: string | null;
    domain: string | null;
    app_version: string | null;
    ip_prefix: string | null;
    verdict: string;
    reason: string | null;
    created_at: string;
  }>;
  events: Array<{
    id: string;
    event_type: string;
    server_fingerprint: string;
    app_version: string | null;
    detail: string | null;
    created_at: string;
  }>;
  installations: Array<{
    installation_id: string;
    server_fingerprint: string;
    status: string;
    created_at: string;
  }>;
}
export interface LicenseCapabilities {
  edit: boolean;
  suspend: boolean;
  revoke: boolean;
  reactivate: boolean;
  reset: boolean;
  remove: boolean;
}
