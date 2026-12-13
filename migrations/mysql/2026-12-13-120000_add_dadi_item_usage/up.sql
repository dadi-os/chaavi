-- dadi: when and by whom each cipher's secret was last used. Kept off the ciphers row so a use
-- never changes revision dates, sync output or encrypted data. DATETIME(3) keeps milliseconds.
CREATE TABLE dadi_item_usage (
    cipher_uuid CHAR(36) NOT NULL PRIMARY KEY,
    used_at     DATETIME(3) NOT NULL,
    used_by     VARCHAR(100),
    used_how    VARCHAR(16) NOT NULL,
    FOREIGN KEY (cipher_uuid) REFERENCES ciphers (uuid) ON DELETE CASCADE
);
