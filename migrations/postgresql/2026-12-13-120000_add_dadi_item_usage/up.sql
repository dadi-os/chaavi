-- dadi: when and by whom each cipher's secret was last used. Kept off the ciphers row so a use
-- never changes revision dates, sync output or encrypted data.
CREATE TABLE dadi_item_usage (
    cipher_uuid CHAR(36) NOT NULL PRIMARY KEY REFERENCES ciphers (uuid) ON DELETE CASCADE,
    used_at     TIMESTAMP NOT NULL,
    used_by     TEXT,
    used_how    TEXT NOT NULL
);
