-- Store only client-encrypted key envelopes. Never store raw vault or recovery keys.
CREATE TABLE IF NOT EXISTS vault_key_envelopes (
  owner_id TEXT PRIMARY KEY NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  passphrase_envelope TEXT NOT NULL,
  recovery_envelope TEXT NOT NULL,
  envelope_version INTEGER NOT NULL CHECK (envelope_version = 1),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

