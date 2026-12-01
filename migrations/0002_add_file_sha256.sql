-- Add file checksum for duplicate slip protection
ALTER TABLE files ADD COLUMN sha256 TEXT;
CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(category, sha256);
