-- Additive multi-product schema. No Protect rows, credits, sessions or keys change.
CREATE TABLE sentinel_entitlements (
  organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  plan TEXT NOT NULL DEFAULT 'developer' CHECK(plan IN ('developer','professional','enterprise')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended')),
  ai_consent_at TIMESTAMPTZ, ai_consent_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE sentinel_projects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120), created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(organization_id,id), UNIQUE(organization_id,name)
);
CREATE TABLE sentinel_scan_policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL, config JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(organization_id,id)
);
CREATE TABLE sentinel_scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id UUID NOT NULL, filename TEXT NOT NULL, input_kind TEXT NOT NULL CHECK(input_kind IN ('source','jar','minecraft')),
  sha256 TEXT NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'), size_bytes BIGINT NOT NULL CHECK(size_bytes>0),
  storage_key TEXT NOT NULL UNIQUE, status TEXT NOT NULL DEFAULT 'uploading' CHECK(status IN ('uploading','queued','running','succeeded','partial','failed','cancelled','deleting','deleted')),
  stage TEXT NOT NULL DEFAULT 'ingestion', stages JSONB NOT NULL DEFAULT '[]', policy JSONB NOT NULL,
  report JSONB, error_code TEXT, worker_id TEXT, lease_token UUID, attempts INT NOT NULL DEFAULT 0,
  heartbeat_at TIMESTAMPTZ, started_at TIMESTAMPTZ, finished_at TIMESTAMPTZ, expires_at TIMESTAMPTZ NOT NULL,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(organization_id,id), FOREIGN KEY(organization_id,project_id) REFERENCES sentinel_projects(organization_id,id) ON DELETE CASCADE
);
CREATE INDEX sentinel_queue ON sentinel_scans(created_at) WHERE status='queued';
CREATE INDEX sentinel_scan_org ON sentinel_scans(organization_id,created_at DESC);
CREATE TABLE sentinel_scan_artifacts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL, scan_id UUID NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('input','report')), storage_key TEXT NOT NULL UNIQUE, sha256 TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), FOREIGN KEY(organization_id,scan_id) REFERENCES sentinel_scans(organization_id,id) ON DELETE CASCADE
);
CREATE TABLE sentinel_findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL, scan_id UUID NOT NULL,
  finding_key TEXT NOT NULL, severity TEXT NOT NULL, cwe TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','accepted','resolved','false_positive')),
  data JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(organization_id,id), UNIQUE(scan_id,finding_key),
  FOREIGN KEY(organization_id,scan_id) REFERENCES sentinel_scans(organization_id,id) ON DELETE CASCADE
);
CREATE INDEX sentinel_finding_org ON sentinel_findings(organization_id,status,severity);
CREATE TABLE sentinel_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL, finding_id UUID NOT NULL, data JSONB NOT NULL,
  FOREIGN KEY(organization_id,finding_id) REFERENCES sentinel_findings(organization_id,id) ON DELETE CASCADE
);
CREATE TABLE sentinel_dependencies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL, scan_id UUID NOT NULL, data JSONB NOT NULL,
  FOREIGN KEY(organization_id,scan_id) REFERENCES sentinel_scans(organization_id,id) ON DELETE CASCADE
);
CREATE TABLE sentinel_ai_investigations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), organization_id UUID NOT NULL, scan_id UUID NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','running','complete','unavailable','cancelled')),
  attempts INT NOT NULL DEFAULT 0, next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(), lease_token UUID, heartbeat_at TIMESTAMPTZ,
  data JSONB, error_code TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(scan_id),
  FOREIGN KEY(organization_id,scan_id) REFERENCES sentinel_scans(organization_id,id) ON DELETE CASCADE
);
CREATE TABLE sentinel_usage (
  id BIGSERIAL PRIMARY KEY, organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  scan_id UUID REFERENCES sentinel_scans(id) ON DELETE SET NULL, metric TEXT NOT NULL CHECK(metric IN ('scan','bytes','ai')),
  quantity BIGINT NOT NULL CHECK(quantity>=0), period DATE NOT NULL DEFAULT date_trunc('month',now())::date,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sentinel_usage_period ON sentinel_usage(organization_id,period,metric);
CREATE TABLE sentinel_ai_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), investigation_id UUID REFERENCES sentinel_ai_investigations(id) ON DELETE SET NULL,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  provider_account TEXT NOT NULL, model TEXT NOT NULL, estimated_tokens INT NOT NULL, actual_tokens INT,
  status TEXT NOT NULL DEFAULT 'reserved' CHECK(status IN ('reserved','sent','complete','failed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), finished_at TIMESTAMPTZ
);
CREATE INDEX sentinel_ai_budget ON sentinel_ai_requests(provider_account,created_at);
CREATE TABLE sentinel_osv_cache (cache_key TEXT PRIMARY KEY, data JSONB NOT NULL, checked_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE sentinel_billing_events (id TEXT PRIMARY KEY, organization_id UUID NOT NULL REFERENCES organizations(id), created_at TIMESTAMPTZ NOT NULL DEFAULT now());
