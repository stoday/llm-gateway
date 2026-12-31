-- 金額皆為微美元整數；時間皆為 UTC timestamptz。
CREATE TABLE projects (
  id text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 軟性額度：版本化，不可覆寫舊版。NULL 表示未另設較低額度，仍受硬上限約束。
CREATE TABLE project_settings (
  project_id text NOT NULL REFERENCES projects(id),
  version int NOT NULL,
  allowed_aliases text[] NOT NULL,
  daily_microusd bigint CHECK (daily_microusd >= 0),
  monthly_microusd bigint CHECK (monthly_microusd >= 0),
  requests_per_minute int CHECK (requests_per_minute >= 0),
  concurrency int CHECK (concurrency >= 0),
  updated_by text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, version)
);

CREATE TABLE users (
  username text PRIMARY KEY,
  password_hash text,
  totp_secret text,
  totp_last_step bigint NOT NULL DEFAULT 0,
  oidc_subject text UNIQUE,
  roles text[] NOT NULL CHECK (roles <@ ARRAY['observer','project_admin','operator','reviewer']),
  projects text[] NOT NULL,
  disabled boolean NOT NULL DEFAULT false,
  failed_logins int NOT NULL DEFAULT 0,
  locked_until timestamptz
);

CREATE TABLE sessions (
  token_hash text PRIMARY KEY,
  username text NOT NULL REFERENCES users(username),
  csrf text NOT NULL,
  created_at timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  mfa_at timestamptz NOT NULL,
  revoked boolean NOT NULL DEFAULT false
);

CREATE TABLE credentials (
  public_id text PRIMARY KEY,
  digest bytea NOT NULL,
  project_id text NOT NULL REFERENCES projects(id),
  owner text NOT NULL,
  allowed_aliases text[],
  daily_microusd bigint,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  rotated_from text REFERENCES credentials(public_id),
  last_used_at timestamptz
);
CREATE INDEX ON credentials (project_id);

CREATE TABLE prices (
  version text PRIMARY KEY,
  provider text NOT NULL,
  model_id text NOT NULL,
  input_microusd_per_m bigint NOT NULL CHECK (input_microusd_per_m > 0),
  output_microusd_per_m bigint NOT NULL CHECK (output_microusd_per_m > 0),
  cached_input_microusd_per_m bigint CHECK (cached_input_microusd_per_m >= 0),
  sku_ids text[] NOT NULL DEFAULT '{}',
  effective_at timestamptz NOT NULL
);

CREATE TABLE provider_profiles (
  provider text NOT NULL,
  version int NOT NULL,
  endpoint_id text NOT NULL,
  adapter_type text NOT NULL DEFAULT 'openai_compatible' CHECK (adapter_type IN ('openai_compatible','native')),
  adapter_version int NOT NULL,
  capabilities jsonb NOT NULL,
  verification text NOT NULL CHECK (verification IN ('unverified','isolated_test','verified')),
  verification_report text,
  native_approval text,
  PRIMARY KEY (provider, version),
  CHECK (adapter_type <> 'native' OR (native_approval IS NOT NULL AND verification_report IS NOT NULL))
);

CREATE TABLE model_aliases (
  alias text NOT NULL,
  version int NOT NULL,
  provider text NOT NULL,
  profile_version int NOT NULL,
  model_id text NOT NULL,
  default_max_output int NOT NULL CHECK (default_max_output > 0),
  max_output int NOT NULL CHECK (max_output >= default_max_output),
  reasoning_token_bound int NOT NULL CHECK (reasoning_token_bound >= 0),
  price_version text NOT NULL REFERENCES prices(version),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (alias, version),
  FOREIGN KEY (provider, profile_version) REFERENCES provider_profiles(provider, version)
);
CREATE TABLE active_aliases (
  alias text PRIMARY KEY,
  version int NOT NULL,
  activated_by text NOT NULL,
  activated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (alias, version) REFERENCES model_aliases(alias, version)
);

-- 只存密文。明文金鑰不得寫入任何資料表。
CREATE TABLE provider_secrets (
  id text PRIMARY KEY,
  provider text NOT NULL,
  endpoint_id text NOT NULL,
  version int NOT NULL,
  environment text NOT NULL,
  ciphertext bytea NOT NULL,
  nonce bytea NOT NULL CHECK (length(nonce) = 12),
  tag bytea NOT NULL CHECK (length(tag) = 16),
  wrapped_dek bytea NOT NULL,
  kms_key text NOT NULL,
  external_key_name text NOT NULL,
  status text NOT NULL CHECK (status IN ('staged','active','retired','revoked')),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, version),
  UNIQUE (nonce, wrapped_dek)
);
CREATE UNIQUE INDEX one_active_secret ON provider_secrets (provider) WHERE status = 'active';
-- 已撤銷版本不可重新啟用（含還原流程）。
CREATE FUNCTION forbid_unrevoke() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
    RAISE EXCEPTION 'revoked secret cannot be re-enabled';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER provider_secrets_revoked BEFORE UPDATE ON provider_secrets
  FOR EACH ROW EXECUTE FUNCTION forbid_unrevoke();

CREATE TABLE budget_counters (
  scope_type text NOT NULL CHECK (scope_type IN ('global','provider','project','credential')),
  scope_id text NOT NULL,
  period text NOT NULL,           -- '2026-12-29' 或 '2026-12'
  settled bigint NOT NULL DEFAULT 0 CHECK (settled >= 0),
  reserved bigint NOT NULL DEFAULT 0 CHECK (reserved >= 0),
  PRIMARY KEY (scope_type, scope_id, period)
);

CREATE TABLE requests (
  request_id text PRIMARY KEY,
  credential_id text NOT NULL REFERENCES credentials(public_id),
  project_id text NOT NULL REFERENCES projects(id),
  idempotency_hash text,
  alias text NOT NULL,
  alias_version int NOT NULL,
  provider text NOT NULL,
  profile_version int NOT NULL,
  endpoint_id text NOT NULL,
  adapter_type text NOT NULL,
  adapter_version int NOT NULL,
  model_id text NOT NULL,
  price_version text NOT NULL REFERENCES prices(version),
  policy_version int NOT NULL,
  policy_digest text NOT NULL,
  fingerprint text NOT NULL,
  input_token_bound int NOT NULL,
  max_output int NOT NULL,
  token_bound int NOT NULL,
  reserved_microusd bigint NOT NULL,
  settled_microusd bigint,
  day text NOT NULL,
  month text NOT NULL,
  state text NOT NULL CHECK (state IN ('reserved','redeemed','sending','pending_review','settled','released')),
  reason text,
  ticket_hash text NOT NULL,
  ticket_expires_at timestamptz NOT NULL,
  secret_id text REFERENCES provider_secrets(id),
  worker_instance text,
  usage jsonb,
  created_at timestamptz NOT NULL,
  redeemed_at timestamptz,
  sent_at timestamptz,
  finished_at timestamptz,
  UNIQUE (credential_id, idempotency_hash)
);
CREATE INDEX ON requests (created_at);
CREATE INDEX ON requests (project_id, created_at);
CREATE INDEX ON requests (sent_at) WHERE sent_at IS NOT NULL;
CREATE INDEX requests_open ON requests (state) WHERE state IN ('reserved','redeemed','sending','pending_review');

CREATE TABLE ledger_entries (
  id bigserial PRIMARY KEY,
  request_id text NOT NULL REFERENCES requests(request_id),
  kind text NOT NULL CHECK (kind IN ('reserve','release','settle','adjust')),
  amount_microusd bigint NOT NULL,
  detail jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX ledger_once ON ledger_entries (request_id) WHERE kind IN ('settle','release');

CREATE TABLE outbox_events (
  event_id text PRIMARY KEY,
  type text NOT NULL,
  request_id text NOT NULL,
  project_id text NOT NULL,
  created_at timestamptz NOT NULL,
  consumed_at timestamptz
);
CREATE INDEX outbox_pending ON outbox_events (created_at) WHERE consumed_at IS NULL;
CREATE TABLE monitor_evaluations (
  event_id text PRIMARY KEY REFERENCES outbox_events(event_id),
  evaluated_at timestamptz NOT NULL,
  project_five_minute_microusd bigint NOT NULL,
  external_status text NOT NULL,
  outcome text NOT NULL
);

CREATE TABLE incidents (
  id text PRIMARY KEY,
  type text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('low','high','critical')),
  scope_type text NOT NULL,
  scope_id text NOT NULL,
  request_id text,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','claimed','closed')),
  owner text,
  summary text NOT NULL,
  occurrences int NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX one_open_incident ON incidents (type, scope_type, scope_id) WHERE status <> 'closed';
CREATE TABLE incident_events (
  id bigserial PRIMARY KEY,
  incident_id text NOT NULL REFERENCES incidents(id),
  actor text NOT NULL,
  action text NOT NULL,
  detail text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL
);

CREATE TABLE suspensions (
  id text PRIMARY KEY,
  scope_type text NOT NULL CHECK (scope_type IN ('global','provider','project','credential','model')),
  scope_id text NOT NULL,
  source text NOT NULL,
  reason text NOT NULL,
  incident_id text REFERENCES incidents(id),
  created_at timestamptz NOT NULL,
  lifted_at timestamptz,
  lifted_by text
);
CREATE UNIQUE INDEX one_active_suspension ON suspensions (scope_type, scope_id, source) WHERE lifted_at IS NULL;

-- E 的工作佇列。一把金鑰在同一事件只會有一筆。
CREATE TABLE revocation_jobs (
  id text PRIMARY KEY,
  incident_id text NOT NULL REFERENCES incidents(id),
  secret_id text NOT NULL REFERENCES provider_secrets(id),
  requested_by text NOT NULL,
  state text NOT NULL DEFAULT 'pending'
    CHECK (state IN ('pending','revoking','unknown','verified','failed','rejected')),
  operation text,
  attempts int NOT NULL DEFAULT 0,
  detail text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  UNIQUE (incident_id, secret_id)
);

CREATE TABLE change_requests (
  id text PRIMARY KEY,
  idempotency_key text NOT NULL,
  kind text NOT NULL,
  project_id text,
  payload jsonb NOT NULL,
  before jsonb NOT NULL,
  base_version text NOT NULL,
  reason text NOT NULL,
  requester text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','conflict')),
  reviewer text,
  review_note text,
  created_at timestamptz NOT NULL,
  reviewed_at timestamptz,
  UNIQUE (requester, idempotency_key),
  CHECK (reviewer IS NULL OR reviewer <> requester)
);

CREATE TABLE audit_log (
  id bigserial PRIMARY KEY,
  at timestamptz NOT NULL,
  actor text NOT NULL,
  action text NOT NULL,
  result text NOT NULL,
  project_id text,
  target text,
  request_id text,
  reason text,
  before jsonb,
  after jsonb,
  policy_version int
);
CREATE INDEX ON audit_log (at);
CREATE TABLE audit_exports (audit_id bigint PRIMARY KEY REFERENCES audit_log(id), exported_at timestamptz NOT NULL);

CREATE FUNCTION forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'append-only table'; END $$;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();
CREATE TRIGGER ledger_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON ledger_entries
  FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();
CREATE TRIGGER incident_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON incident_events
  FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();

-- 監控資料
CREATE TABLE heartbeats (
  component text PRIMARY KEY,
  at timestamptz NOT NULL,
  policy_version int,
  policy_digest text,
  detail jsonb NOT NULL DEFAULT '{}'
);
CREATE TABLE policy_versions (
  version int NOT NULL,
  digest text NOT NULL,
  component text NOT NULL,
  first_seen_at timestamptz NOT NULL,
  PRIMARY KEY (version, digest, component)
);
CREATE TABLE monitoring_budget (
  period text PRIMARY KEY,
  settled bigint NOT NULL DEFAULT 0,
  reserved bigint NOT NULL DEFAULT 0,
  series bigint NOT NULL DEFAULT 0,
  bigquery_bytes bigint NOT NULL DEFAULT 0
);
CREATE TABLE monitoring_jobs (
  id text PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('external_usage','billing_reconcile')),
  window_key text NOT NULL,
  day text NOT NULL,
  month text NOT NULL,
  attempts int NOT NULL DEFAULT 0,
  state text NOT NULL CHECK (state IN ('reserved','done','failed','unknown','denied')),
  reserved bigint NOT NULL DEFAULT 0,
  settled bigint,
  reserved_units bigint NOT NULL DEFAULT 0,
  used_units bigint,
  pricing_version text NOT NULL,
  detail text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL,
  finished_at timestamptz,
  UNIQUE (kind, window_key)
);
CREATE TABLE external_usage (
  provider text NOT NULL,
  window_start timestamptz NOT NULL,
  external_count int,
  gateway_count int NOT NULL,
  unexplained int NOT NULL,
  status text NOT NULL CHECK (status IN ('match','gateway_higher','external_higher','no_sample','incomplete')),
  checked_at timestamptz NOT NULL,
  PRIMARY KEY (provider, window_start)
);
CREATE TABLE reconciliation (
  window_start timestamptz NOT NULL,
  billing_project text NOT NULL,
  service_id text NOT NULL,
  currency text NOT NULL,
  version int NOT NULL,
  gateway_microusd bigint NOT NULL,
  external_microusd bigint,
  external_net_microusd bigint,
  credits_microusd bigint,
  delta_microusd bigint,
  skus jsonb NOT NULL,
  unmapped_skus text[] NOT NULL DEFAULT '{}',
  status text NOT NULL,
  source_export_time timestamptz,
  checked_at timestamptz NOT NULL,
  PRIMARY KEY (window_start, billing_project, service_id, currency, version)
);
CREATE TABLE reconcile_requests (
  id text PRIMARY KEY,
  requested_by text NOT NULL,
  lookback_hours int NOT NULL CHECK (lookback_hours BETWEEN 1 AND 1500),
  created_at timestamptz NOT NULL,
  handled_at timestamptz,
  result text
);
CREATE TABLE notifications (
  id bigserial PRIMARY KEY,
  dedupe_key text NOT NULL,
  severity text NOT NULL,
  summary text NOT NULL,
  delivered boolean NOT NULL,
  created_at timestamptz NOT NULL
);
CREATE INDEX ON notifications (dedupe_key, created_at);

-- 最小權限角色；密碼由部署程序另行設定。
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['gw_authz','gw_monitor','gw_breaker'] LOOP
    BEGIN
      EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE', r);
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
    END;
  END LOOP;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO gw_authz, gw_monitor, gw_breaker;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO gw_authz, gw_monitor, gw_breaker;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO gw_authz;
GRANT INSERT ON projects, project_settings, sessions, credentials, provider_secrets, budget_counters, requests,
  ledger_entries, outbox_events, incidents, incident_events, suspensions, revocation_jobs, change_requests,
  audit_log, audit_exports, heartbeats, policy_versions, active_aliases TO gw_authz;
GRANT UPDATE ON sessions, credentials, budget_counters, requests, incidents, suspensions, change_requests,
  heartbeats, active_aliases TO gw_authz;
GRANT INSERT ON reconcile_requests TO gw_authz;
GRANT UPDATE (state, updated_at) ON revocation_jobs TO gw_authz;
GRANT UPDATE (status) ON provider_secrets TO gw_authz;
GRANT UPDATE (totp_last_step, failed_logins, locked_until) ON users TO gw_authz;

GRANT SELECT ON projects, project_settings, budget_counters, requests, ledger_entries, outbox_events, prices,
  model_aliases, active_aliases, suspensions, incidents, heartbeats, monitor_evaluations, external_usage,
  reconciliation, monitoring_budget, monitoring_jobs, notifications, policy_versions, reconcile_requests TO gw_monitor;
GRANT UPDATE (handled_at, result) ON reconcile_requests TO gw_monitor;
GRANT UPDATE (consumed_at) ON outbox_events TO gw_monitor;
GRANT INSERT ON monitor_evaluations, external_usage, reconciliation, monitoring_budget, monitoring_jobs,
  notifications, policy_versions TO gw_monitor;
GRANT UPDATE ON external_usage, monitoring_budget, monitoring_jobs TO gw_monitor;

GRANT SELECT ON revocation_jobs, incidents, heartbeats, policy_versions TO gw_breaker;
GRANT SELECT (id, provider, external_key_name, status) ON provider_secrets TO gw_breaker;
GRANT UPDATE (state, operation, attempts, detail, updated_at) ON revocation_jobs TO gw_breaker;
GRANT UPDATE (status) ON provider_secrets TO gw_breaker;
GRANT INSERT ON incident_events, audit_log, heartbeats, policy_versions TO gw_breaker;
GRANT UPDATE ON heartbeats TO gw_breaker;
