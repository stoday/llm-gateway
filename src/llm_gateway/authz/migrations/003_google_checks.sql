-- 管理介面的「測試連線」：C 只登記需求，由 D 以自己的唯讀身分執行並回寫結果。
CREATE TABLE google_checks (
  id text PRIMARY KEY,
  requested_by text NOT NULL,
  created_at timestamptz NOT NULL,
  handled_at timestamptz,
  result jsonb
);
CREATE INDEX ON google_checks (created_at);
REVOKE ALL ON google_checks FROM PUBLIC;
GRANT SELECT, INSERT ON google_checks TO gw_authz;
GRANT SELECT, UPDATE (handled_at, result) ON google_checks TO gw_monitor;
