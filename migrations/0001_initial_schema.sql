-- TholsVault initial schema.
-- User IDs are opaque identifiers supplied by the authentication layer.
-- Actual file bytes are stored in private R2, never in D1.

CREATE TABLE IF NOT EXISTS vault_files (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  file_name TEXT NOT NULL,
  display_name TEXT,
  category TEXT,
  storage_type TEXT NOT NULL CHECK (storage_type IN ('permanent', 'temporary')),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'expired', 'deleting', 'deleted')),
  r2_object_key TEXT NOT NULL UNIQUE,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
  checksum_sha256 TEXT,
  encryption_version TEXT,
  encryption_metadata TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  deleted_at TEXT,
  CHECK (
    (storage_type = 'permanent' AND expires_at IS NULL)
    OR
    (storage_type = 'temporary' AND expires_at IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_vault_files_owner_created
  ON vault_files(owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_vault_files_owner_status
  ON vault_files(owner_id, status);

CREATE INDEX IF NOT EXISTS idx_vault_files_expiry
  ON vault_files(status, expires_at)
  WHERE storage_type = 'temporary';

CREATE TABLE IF NOT EXISTS file_shares (
  id TEXT PRIMARY KEY,
  file_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  password_hash TEXT,
  allow_view INTEGER NOT NULL DEFAULT 1 CHECK (allow_view IN (0, 1)),
  allow_download INTEGER NOT NULL DEFAULT 0 CHECK (allow_download IN (0, 1)),
  max_access_count INTEGER CHECK (max_access_count IS NULL OR max_access_count > 0),
  access_count INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0),
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (file_id) REFERENCES vault_files(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_file_shares_owner_created
  ON file_shares(owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_file_shares_file
  ON file_shares(file_id);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  actor_user_id TEXT,
  event_type TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  details_json TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_events_owner_created
  ON audit_events(owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_resource
  ON audit_events(resource_type, resource_id);
