BEGIN;

-- Controlo da execução da extração/ingestão.
ALTER TABLE analyses
    ADD COLUMN run_token UUID,
    ADD COLUMN worker_id TEXT,
    ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN heartbeat_at TIMESTAMPTZ,
    ADD COLUMN lease_expires_at TIMESTAMPTZ,
    ADD COLUMN next_attempt_at TIMESTAMPTZ;

ALTER TABLE analyses
    ADD CONSTRAINT analyses_attempt_count_check
    CHECK (attempt_count >= 0);

CREATE INDEX analyses_processing_lease_idx
    ON analyses (lease_expires_at)
    WHERE status = 'processing';

CREATE INDEX analyses_queued_retry_idx
    ON analyses (next_attempt_at, created_at)
    WHERE status = 'queued';


-- Controlo independente dos módulos posteriores à ingestão.
ALTER TABLE analysis_modules
    ADD COLUMN run_token UUID,
    ADD COLUMN worker_id TEXT,
    ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN heartbeat_at TIMESTAMPTZ,
    ADD COLUMN lease_expires_at TIMESTAMPTZ,
    ADD COLUMN next_attempt_at TIMESTAMPTZ;

ALTER TABLE analysis_modules
    ADD CONSTRAINT analysis_modules_attempt_count_check
    CHECK (attempt_count >= 0);

CREATE INDEX analysis_modules_processing_lease_idx
    ON analysis_modules (lease_expires_at)
    WHERE status = 'processing';

CREATE INDEX analysis_modules_queued_retry_idx
    ON analysis_modules (next_attempt_at)
    WHERE status = 'queued';

COMMIT;
