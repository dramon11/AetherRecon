-- AetherRecon OSINT API Providers Configuration (Migration 0003)
-- Allows administrators to enable/disable, prioritize, and swap external OSINT endpoints.

CREATE TABLE IF NOT EXISTS osint_providers (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  endpoint_template TEXT NOT NULL,
  default_endpoint TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 10,
  timeout_ms INTEGER NOT NULL DEFAULT 5000,
  updated_by TEXT,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_osint_providers_category_priority
  ON osint_providers(category, priority ASC);
