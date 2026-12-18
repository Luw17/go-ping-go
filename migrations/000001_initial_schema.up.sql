-- 000001_initial_schema.up.sql
-- Initial schema for Go Ping Go

-- 1. TARGETS: monitored sites, APIs, and services
CREATE TABLE IF NOT EXISTS targets (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                   TEXT NOT NULL,
    url                    TEXT NOT NULL,
    slug                   TEXT UNIQUE,
    method                 TEXT NOT NULL DEFAULT 'GET',
    expected_status        INT NOT NULL DEFAULT 200,
    headers                JSONB NOT NULL DEFAULT '{}'::jsonb,
    timeout_ms             INT NOT NULL DEFAULT 10000,
    check_interval_sec     INT NOT NULL DEFAULT 60,
    retry_count            INT NOT NULL DEFAULT 2,
    retry_delay_sec        INT NOT NULL DEFAULT 5,

    audit_enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    audit_interval_hours   INT NOT NULL DEFAULT 24,
    is_active              BOOLEAN NOT NULL DEFAULT TRUE,
    is_public              BOOLEAN NOT NULL DEFAULT FALSE,

    -- Denormalized operational state for fast dashboard & scheduler queries
    current_status         TEXT NOT NULL DEFAULT 'unknown'
                           CHECK (current_status IN ('unknown', 'up', 'down', 'degraded')),
    consecutive_failures   INT NOT NULL DEFAULT 0,
    last_checked_at        TIMESTAMPTZ,
    next_check_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_audited_at        TIMESTAMPTZ,
    next_audit_at          TIMESTAMPTZ,
    last_audit_score       SMALLINT CHECK (last_audit_score BETWEEN 0 AND 100),
    ssl_expires_at         TIMESTAMPTZ,
    ssl_alert_last_sent_at TIMESTAMPTZ,

    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_targets_next_check
    ON targets (next_check_at)
    WHERE is_active = TRUE;

CREATE INDEX IF NOT EXISTS idx_targets_next_audit
    ON targets (next_audit_at)
    WHERE is_active = TRUE AND audit_enabled = TRUE;

CREATE INDEX IF NOT EXISTS idx_targets_public
    ON targets (name)
    WHERE is_active = TRUE AND is_public = TRUE;


-- 2. CHECKS: time-series history of uptime checks
CREATE TABLE IF NOT EXISTS checks (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_id      UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    status         TEXT NOT NULL CHECK (status IN ('up', 'down', 'degraded')),
    status_code    INT,
    ttfb_ms        INT,
    total_ms       INT,
    tls_expires_at TIMESTAMPTZ,
    error_message  TEXT,
    checked_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_checks_target_checked_at
    ON checks (target_id, checked_at DESC);

CREATE INDEX IF NOT EXISTS idx_checks_checked_at
    ON checks (checked_at);


-- 3. AUDITS: technical, security, and SEO audit reports
CREATE TABLE IF NOT EXISTS audits (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id       UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    trigger_type    TEXT NOT NULL CHECK (trigger_type IN ('scheduled', 'manual')),
    status          TEXT NOT NULL CHECK (status IN ('completed', 'failed')),

    health_score    SMALLINT CHECK (health_score BETWEEN 0 AND 100),
    network_score   SMALLINT CHECK (network_score BETWEEN 0 AND 100),
    security_score  SMALLINT CHECK (security_score BETWEEN 0 AND 100),
    seo_score       SMALLINT CHECK (seo_score BETWEEN 0 AND 100),

    has_regressions BOOLEAN NOT NULL DEFAULT FALSE,
    report          JSONB NOT NULL DEFAULT '{}'::jsonb,
    regressions     JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_message   TEXT,
    duration_ms     INT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audits_target_created_at
    ON audits (target_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audits_regressions
    ON audits (target_id, created_at DESC)
    WHERE has_regressions = TRUE;

CREATE INDEX IF NOT EXISTS idx_audits_report_gin
    ON audits USING GIN (report jsonb_path_ops);


-- 4. INCIDENTS: downtime windows
CREATE TABLE IF NOT EXISTS incidents (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id            UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    status               TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
    cause                TEXT NOT NULL,
    started_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at          TIMESTAMPTZ,
    duration_sec         INT,
    notified_down_at     TIMESTAMPTZ,
    notified_recovery_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_incidents_target_started_at
    ON incidents (target_id, started_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_one_open_per_target
    ON incidents (target_id)
    WHERE status = 'open';


-- 5. ALERT_CHANNELS: pluggable notification channels (global in V1)
CREATE TABLE IF NOT EXISTS alert_channels (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL,
    type         TEXT NOT NULL CHECK (type IN ('discord', 'telegram', 'webhook', 'email')),
    config       JSONB NOT NULL DEFAULT '{}'::jsonb,
    events       TEXT[] NOT NULL DEFAULT ARRAY['down', 'recovery', 'ssl_expiring', 'audit_regression'],
    is_active    BOOLEAN NOT NULL DEFAULT TRUE,
    last_error   TEXT,
    last_sent_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_channels_active
    ON alert_channels (type)
    WHERE is_active = TRUE;
