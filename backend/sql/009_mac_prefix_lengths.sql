BEGIN;

ALTER TABLE mac_vendor_prefixes
    DROP CONSTRAINT mac_vendor_prefixes_prefix_check;

ALTER TABLE mac_vendor_prefixes
    ADD CONSTRAINT mac_vendor_prefixes_prefix_check
    CHECK (
        prefix ~ '^([0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9})$'
    );

COMMIT;
