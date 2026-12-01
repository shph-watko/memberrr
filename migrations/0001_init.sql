PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, google_sub TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 name TEXT NOT NULL, avatar_url TEXT, role TEXT NOT NULL DEFAULT 'member', status TEXT NOT NULL DEFAULT 'active',
 permissions TEXT NOT NULL DEFAULT '{}', total_spend REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, owner_id TEXT, status TEXT NOT NULL DEFAULT 'active',
 sort_order INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_records_kind_created ON records(kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_records_kind_status ON records(kind, status);
CREATE INDEX IF NOT EXISTS idx_records_owner ON records(owner_id, kind, created_at DESC);
CREATE TABLE IF NOT EXISTS files (
 id TEXT PRIMARY KEY, owner_id TEXT, record_id TEXT, category TEXT NOT NULL, object_key TEXT NOT NULL UNIQUE,
 filename TEXT NOT NULL, content_type TEXT NOT NULL, size INTEGER NOT NULL, visibility TEXT NOT NULL DEFAULT 'private', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_record ON files(record_id, category);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id, created_at DESC);
CREATE TABLE IF NOT EXISTS notifications (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, link TEXT, read_at TEXT, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS activity_logs (
 id TEXT PRIMARY KEY, actor_id TEXT, action TEXT NOT NULL, kind TEXT, record_id TEXT, detail TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_logs(created_at DESC);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS email_logs (
 id TEXT PRIMARY KEY, recipient TEXT NOT NULL, subject TEXT NOT NULL, template TEXT, status TEXT NOT NULL, message TEXT, record_id TEXT, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_logs_created ON email_logs(created_at DESC);
INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES
('store','{"name":"ormorstore","tagline":"เติมเต็มทุกความต้องการดิจิทัล","currency":"THB","timezone":"Asia/Bangkok"}',datetime('now')),
('payment','{"promptpayId":"","promptpayType":"phone","recipientName":"","qrEnabled":false,"paymentExpiryMinutes":30}',datetime('now')),
('contact','{"email":"","line":"","facebook":"","phone":""}',datetime('now')),
('policies','{"terms":"","privacy":"","refund":""}',datetime('now'));