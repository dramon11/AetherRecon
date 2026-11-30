-- AetherRecon D1 / SQLite Migration 0002: Enterprise EASM & TPRM
-- Adds Attack Surface Drift snapshots, TPRM Vendor Profiles, Vendor-Asset links, and Remediation SLA tasks.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS asset_snapshots (
  id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL,
  target TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0,
  risk_grade TEXT NOT NULL DEFAULT 'F',
  open_ports_json TEXT NOT NULL DEFAULT '[]',
  cves_json TEXT NOT NULL DEFAULT '[]',
  subdomains_count INTEGER NOT NULL DEFAULT 0,
  takeover_risk_count INTEGER NOT NULL DEFAULT 0,
  ioc_count INTEGER NOT NULL DEFAULT 0,
  ssl_days_left INTEGER,
  diff_summary_json TEXT NOT NULL DEFAULT '{}',
  captured_at TEXT NOT NULL,
  FOREIGN KEY (asset_id) REFERENCES recon_assets(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_snapshots_asset_time ON asset_snapshots(asset_id, captured_at DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_target_time ON asset_snapshots(target, captured_at DESC);

CREATE TABLE IF NOT EXISTS vendors (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  tier TEXT NOT NULL DEFAULT 'Tier 2' CHECK (tier IN ('Tier 1', 'Tier 2', 'Tier 3')),
  category TEXT NOT NULL DEFAULT 'Tecnología / SaaS',
  data_classification TEXT NOT NULL DEFAULT 'Interna' CHECK (data_classification IN ('Pública', 'Interna', 'Confidencial', 'Regulada (PII/PCI)')),
  contact_name TEXT NOT NULL DEFAULT '',
  contact_email TEXT NOT NULL DEFAULT '',
  country_code TEXT NOT NULL DEFAULT '',
  country_name TEXT NOT NULL DEFAULT 'Desconocido',
  questionnaire_score INTEGER NOT NULL DEFAULT 0,
  questionnaire_json TEXT NOT NULL DEFAULT '[]',
  notes TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_vendors_tier ON vendors(tier);
CREATE INDEX IF NOT EXISTS idx_vendors_updated ON vendors(updated_at DESC);

CREATE TABLE IF NOT EXISTS vendor_assets (
  vendor_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  linked_at TEXT NOT NULL,
  PRIMARY KEY (vendor_id, asset_id),
  FOREIGN KEY (vendor_id) REFERENCES vendors(id) ON DELETE CASCADE,
  FOREIGN KEY (asset_id) REFERENCES recon_assets(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vendor_assets_asset ON vendor_assets(asset_id);

CREATE TABLE IF NOT EXISTS remediation_tasks (
  id TEXT PRIMARY KEY,
  asset_id TEXT,
  vendor_id TEXT,
  target TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'Alto' CHECK (severity IN ('Crítico', 'Alto', 'Medio', 'Bajo')),
  framework_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Abierto' CHECK (status IN ('Abierto', 'En remediación', 'Mitigado', 'Riesgo aceptado')),
  assignee TEXT NOT NULL DEFAULT '',
  due_date TEXT NOT NULL,
  evidence_notes TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (asset_id) REFERENCES recon_assets(id) ON DELETE CASCADE,
  FOREIGN KEY (vendor_id) REFERENCES vendors(id) ON DELETE SET NULL,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_remediation_asset ON remediation_tasks(asset_id);
CREATE INDEX IF NOT EXISTS idx_remediation_vendor ON remediation_tasks(vendor_id);
CREATE INDEX IF NOT EXISTS idx_remediation_status ON remediation_tasks(status);
CREATE INDEX IF NOT EXISTS idx_remediation_due ON remediation_tasks(due_date ASC);
