-- Version 0 rows are legacy plaintext and must never be presented as encrypted.
ALTER TABLE vault_files ADD COLUMN encryption_version INTEGER NOT NULL DEFAULT 0 CHECK (encryption_version IN (0, 1));
ALTER TABLE vault_files ADD COLUMN encryption_iv TEXT;
