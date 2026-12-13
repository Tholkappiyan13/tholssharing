-- Store a file's data key wrapped by a random share secret known only to the recipient link fragment.
ALTER TABLE file_shares ADD COLUMN share_key_iv TEXT;
ALTER TABLE file_shares ADD COLUMN share_wrapped_file_key TEXT;
