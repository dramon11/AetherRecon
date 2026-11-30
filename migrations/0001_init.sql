-- AetherRecon D1 / SQLite Initial Schema Migration
-- Compatible with Cloudflare D1 (`wrangler d1 migrations apply`) and local SQLite dev

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'analyst')),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  created_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_role_active ON users(role, is_active);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS recon_assets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  target TEXT NOT NULL,
  asset_type TEXT NOT NULL CHECK (asset_type IN ('ip', 'domain')),
  ownership_tag TEXT NOT NULL DEFAULT 'Propio' CHECK (ownership_tag IN ('Propio', 'Tercero', 'Proveedor', 'Crítico')),
  risk_score INTEGER NOT NULL DEFAULT 0,
  risk_grade TEXT NOT NULL DEFAULT 'F',
  threat_verdict TEXT NOT NULL DEFAULT 'Limpio',
  country_code TEXT NOT NULL DEFAULT '',
  country_name TEXT NOT NULL DEFAULT 'Desconocido',
  primary_ip TEXT NOT NULL DEFAULT '',
  open_ports_count INTEGER NOT NULL DEFAULT 0,
  cve_count INTEGER NOT NULL DEFAULT 0,
  subdomain_count INTEGER NOT NULL DEFAULT 0,
  takeover_risk_count INTEGER NOT NULL DEFAULT 0,
  ioc_count INTEGER NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL,
  analyst_notes TEXT NOT NULL DEFAULT '',
  analyzed_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_recon_assets_target ON recon_assets(target);
CREATE INDEX IF NOT EXISTS idx_recon_assets_user_id ON recon_assets(user_id);
CREATE INDEX IF NOT EXISTS idx_recon_assets_analyzed_at ON recon_assets(analyzed_at DESC);
CREATE INDEX IF NOT EXISTS idx_recon_assets_grade ON recon_assets(risk_grade);
CREATE INDEX IF NOT EXISTS idx_recon_assets_tag ON recon_assets(ownership_tag);
CREATE INDEX IF NOT EXISTS idx_recon_assets_type ON recon_assets(asset_type);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor_user_id TEXT,
  action TEXT NOT NULL,
  target_detail TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_user_id);

CREATE TABLE IF NOT EXISTS threat_feed_cache (
  feed_id TEXT PRIMARY KEY,
  feed_name TEXT NOT NULL,
  category TEXT NOT NULL,
  status TEXT NOT NULL,
  indicator_count INTEGER NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL,
  synced_at TEXT NOT NULL,
  error_message TEXT
);
