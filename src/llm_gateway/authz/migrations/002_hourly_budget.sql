-- 每小時軟性額度（滾動 60 分鐘）。NULL 表示未另設較低額度，仍受硬上限約束。
ALTER TABLE project_settings ADD COLUMN hourly_microusd bigint CHECK (hourly_microusd >= 0);
ALTER TABLE credentials ADD COLUMN hourly_microusd bigint CHECK (hourly_microusd >= 0);
-- 核發後可調整額度，以版本避免互相覆蓋。
ALTER TABLE credentials ADD COLUMN limits_version int NOT NULL DEFAULT 1;
CREATE INDEX ON requests (credential_id, created_at);
