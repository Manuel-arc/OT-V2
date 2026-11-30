BEGIN;

CREATE TABLE mac_vendor_sources (
    source_name TEXT PRIMARY KEY,
    file_sha256 TEXT NOT NULL,
    entry_count INTEGER NOT NULL CHECK (entry_count >= 0),
    imported_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE mac_vendor_prefixes (
    source_name TEXT NOT NULL
        REFERENCES mac_vendor_sources(source_name)
        ON DELETE CASCADE,

    prefix TEXT NOT NULL
        CHECK (prefix ~ '^[0-9A-F]{6}$'),

    organization TEXT NOT NULL,

    PRIMARY KEY (source_name, prefix)
);

COMMIT;
