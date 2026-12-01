CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Incidents (partial unique index enforces 1 open incident per fingerprint)
CREATE TABLE incidents (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    fingerprint    TEXT NOT NULL,
    alert_name     VARCHAR(128) NOT NULL,
    cluster        VARCHAR(64) NOT NULL DEFAULT 'default',
    namespace      VARCHAR(63) NOT NULL,
    service_name   VARCHAR(63) NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('CRITICAL','WARNING','INFO')),
    status         TEXT NOT NULL DEFAULT 'TRIGGERED' CHECK (status IN (
                       'TRIGGERED','ANALYZING','ANALYZED','AWAITING_APPROVAL',
                       'REMEDIATING','VERIFYING','RESOLVED','ESCALATED','ROLLED_BACK_BY_GUARD'
                   )),
    autonomy_level SMALLINT NOT NULL DEFAULT 0 CHECK (autonomy_level BETWEEN 0 AND 3),
    detected_at    TIMESTAMPTZ NOT NULL,
    analyzed_at    TIMESTAMPTZ,
    remediated_at  TIMESTAMPTZ,
    resolved_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_open_incident ON incidents (fingerprint)
    WHERE status NOT IN ('RESOLVED','ESCALATED');

-- 2. Unified change feed (Git, Helm, ConfigMaps, feature flags, images, nodes)
CREATE TABLE changes (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind          TEXT NOT NULL CHECK (kind IN ('GIT_COMMIT','HELM_RELEASE','CONFIG','FLAG','IMAGE','NODE')),
    ref           TEXT NOT NULL,
    service_name  VARCHAR(63),
    author        TEXT,
    summary       TEXT,
    diff_features JSONB NOT NULL DEFAULT '{}',
    occurred_at   TIMESTAMPTZ NOT NULL,
    UNIQUE (kind, ref)
);

-- 3. Ranked RCA hypotheses + calibrated confidence
CREATE TABLE diagnoses (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id           UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    rank                  SMALLINT NOT NULL,
    root_cause            TEXT NOT NULL,
    suspect_change_id     UUID REFERENCES changes(id),
    component_scores      JSONB NOT NULL,
    calibrated_confidence NUMERIC(4,3) NOT NULL CHECK (calibrated_confidence BETWEEN 0 AND 1),
    evidence              JSONB NOT NULL,
    abstained             BOOLEAN NOT NULL DEFAULT FALSE,
    model_name            TEXT,
    prompt_version        TEXT,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. Risk-tiered remediation actions (idempotent)
CREATE TABLE remediation_actions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id     UUID NOT NULL REFERENCES incidents(id),
    action_type     TEXT NOT NULL,
    params          JSONB NOT NULL DEFAULT '{}',
    risk_tier       SMALLINT NOT NULL CHECK (risk_tier BETWEEN 1 AND 4),
    idempotency_key TEXT NOT NULL UNIQUE,
    state           TEXT NOT NULL DEFAULT 'PROPOSED',
    policy_decision JSONB,
    approved_by     TEXT,
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    result          JSONB
);

-- 5. Statistical canary results (Mann-Whitney U)
CREATE TABLE canary_results (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id    UUID NOT NULL REFERENCES remediation_actions(id),
    metric       TEXT NOT NULL,
    baseline_n   INT,
    post_n       INT,
    p_value      DOUBLE PRECISION,
    verdict      TEXT NOT NULL CHECK (verdict IN ('PASS','FAIL','INCONCLUSIVE')),
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 6. Human feedback loop
CREATE TABLE feedback (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id     UUID NOT NULL REFERENCES incidents(id),
    reviewer        TEXT NOT NULL,
    verdict         TEXT NOT NULL CHECK (verdict IN ('CORRECT','PARTIAL','WRONG')),
    true_root_cause TEXT,
    notes           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 7. Tamper-evident append-only audit log
CREATE TABLE audit_log (
    id        BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    event     TEXT NOT NULL,
    payload   JSONB NOT NULL,
    prev_hash BYTEA,
    hash      BYTEA NOT NULL
);

CREATE OR REPLACE FUNCTION fn_audit_log_chain()
RETURNS TRIGGER AS $$
DECLARE
    last_hash BYTEA;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('audit_log_chain'));
    SELECT hash INTO last_hash FROM audit_log ORDER BY id DESC LIMIT 1;
    NEW.ts := COALESCE(NEW.ts, now());
    NEW.prev_hash := last_hash;
    NEW.hash := digest(
        COALESCE(last_hash, '\x'::bytea) ||
        convert_to(NEW.ts::text || '|' || NEW.actor || '|' || NEW.event || '|' || NEW.payload::text, 'UTF8'),
        'sha256'
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_log_chain
    BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log_chain();

CREATE OR REPLACE FUNCTION fn_audit_log_immutable()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only; UPDATE and DELETE are forbidden';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_log_immutable
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log_immutable();

-- 8. Hybrid RAG knowledge chunks (bge-m3 1024-d + Postgres FTS)
CREATE TABLE knowledge_chunks (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    doc_type       TEXT NOT NULL CHECK (doc_type IN ('RUNBOOK','POSTMORTEM','K8S_DOC','ARCH_NOTE')),
    title          VARCHAR(255) NOT NULL,
    content        TEXT NOT NULL,
    metadata       JSONB NOT NULL DEFAULT '{}',
    source_uri     TEXT,
    source_version TEXT,
    embedding      vector(1024) NOT NULL,
    embed_model    TEXT NOT NULL DEFAULT 'bge-m3',
    content_tsv    tsvector GENERATED ALWAYS AS (to_tsvector('english', title || ' ' || content)) STORED,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_kc_vec  ON knowledge_chunks USING hnsw (embedding vector_cosine_ops) WITH (m=16, ef_construction=64);
CREATE INDEX idx_kc_fts  ON knowledge_chunks USING gin (content_tsv);
CREATE INDEX idx_kc_meta ON knowledge_chunks USING gin (metadata);

-- 9. Per-service autonomy, freeze & two-strikes state
CREATE TABLE service_policies (
    namespace          VARCHAR(63) NOT NULL DEFAULT 'production',
    service_name       VARCHAR(63) NOT NULL,
    autonomy_level     SMALLINT NOT NULL DEFAULT 0 CHECK (autonomy_level BETWEEN 0 AND 3),
    consecutive_fails  SMALLINT NOT NULL DEFAULT 0,
    demoted_until      TIMESTAMPTZ,
    frozen             BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by         TEXT NOT NULL DEFAULT 'system',
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (namespace, service_name)
);

-- 10. Webhook replay protection (delivery ID dedupe)
CREATE TABLE webhook_deliveries (
    delivery_id TEXT PRIMARY KEY,
    source      TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 11. Persisted Drain3 log-parser state per namespace/service
CREATE TABLE drain3_state (
    state_key  TEXT PRIMARY KEY,
    snapshot   BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
