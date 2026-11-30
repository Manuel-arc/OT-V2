BEGIN;

CREATE TABLE analysis_modules (
    analysis_id UUID NOT NULL
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    module_name TEXT NOT NULL,
    module_version TEXT NOT NULL,

    status TEXT NOT NULL
        CHECK (
            status IN (
                'queued',
                'processing',
                'completed',
                'failed'
            )
        ),

    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    error_summary TEXT,

    PRIMARY KEY (analysis_id, module_name)
);

COMMIT;
