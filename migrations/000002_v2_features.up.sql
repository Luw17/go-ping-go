-- 000002_v2_features.up.sql
-- Adds target types (http, tcp, dns, heartbeat), degraded latency thresholds,
-- keyword content validation, tags, maintenance windows, and scoped alert routing.

ALTER TABLE targets
    ADD COLUMN IF NOT EXISTS target_type          TEXT NOT NULL DEFAULT 'http'
                                                  CHECK (target_type IN ('http', 'tcp', 'dns', 'heartbeat')),
    ADD COLUMN IF NOT EXISTS degraded_ms          INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS keyword              TEXT,
    ADD COLUMN IF NOT EXISTS keyword_should_exist BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS heartbeat_token      TEXT UNIQUE,
    ADD COLUMN IF NOT EXISTS tags                 TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS maintenance_until    TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_targets_tags
    ON targets USING GIN (tags);

CREATE INDEX IF NOT EXISTS idx_targets_heartbeat_token
    ON targets (heartbeat_token)
    WHERE heartbeat_token IS NOT NULL;

ALTER TABLE alert_channels
    ADD COLUMN IF NOT EXISTS target_ids UUID[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS tags       TEXT[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_alert_channels_tags
    ON alert_channels USING GIN (tags);
