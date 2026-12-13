-- vault_files already has encryption_version TEXT and encryption_metadata TEXT
-- from the initial schema. Add only the missing per-file AES-GCM IV.
-- Existing rows keep a NULL encryption_version and are treated as legacy plaintext.
ALTER TABLE vault_files ADD COLUMN encryption_iv TEXT;
