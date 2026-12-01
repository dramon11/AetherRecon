import type {
  AttackSurfaceDriftEntry,
  AuthUser,
  DataClassification,
  ReconPayload,
  RemediationSeverity,
  RemediationStatus,
  RemediationTask,
  RiskGrade,
  VendorLinkedAssetSummary,
  VendorQuestionnaireItem,
  VendorRecord,
  VendorTier,
} from '../shared/types.ts';
import type { WorkerEnv } from './types.ts';
import { generateId } from './crypto.ts';
import {
  calculateQuestionnaireScore,
  computeSnapshotDiff,
  computeVendorRiskScores,
  DEFAULT_TPRM_QUESTIONNAIRE,
  gradeFromScore,
  type SnapshotDiffSummary,
} from './enterpriseOsint.ts';

const VALID_TIERS: VendorTier[] = ['Tier 1', 'Tier 2', 'Tier 3'];
const VALID_DATA_CLASSES: DataClassification[] = [
  'Pública',
  'Interna',
  'Confidencial',
  'Regulada (PII/PCI)',
];
const VALID_REM_STATUS: RemediationStatus[] = [
  'Abierto',
  'En remediación',
  'Mitigado',
  'Riesgo aceptado',
];
const VALID_REM_SEVERITY: RemediationSeverity[] = ['Crítico', 'Alto', 'Medio', 'Bajo'];

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

async function parseJson<T>(request: Request): Promise<T | null> {
  try {
    return (await request.json()) as T;
  } catch {
    return null;
  }
}

function addDaysIsoDate(days: number): string {
  const d = new Date(Date.now() + days * 24 * 60 * 60 * 1000);
  return d.toISOString().slice(0, 10);
}

// ====================================================
// 1. ATTACK SURFACE DRIFT SNAPSHOT RECORDING
// ====================================================
export async function recordAssetSnapshot(
  env: WorkerEnv,
  assetId: string,
  target: string,
  payload: ReconPayload
): Promise<void> {
  const prev = await env.DB.prepare(
    `SELECT risk_score, open_ports_json, cves_json, subdomains_count, takeover_risk_count, ioc_count
     FROM asset_snapshots
     WHERE asset_id = ?
     ORDER BY captured_at DESC
     LIMIT 1`
  )
    .bind(assetId)
    .first<{
      risk_score: number;
      open_ports_json: string;
      cves_json: string;
      subdomains_count: number;
      takeover_risk_count: number;
      ioc_count: number;
    }>();

  const diff = computeSnapshotDiff(prev, payload);
  const openPorts = payload.shodan.ports
    .filter((p) => !p.state || p.state === 'Abierto')
    .map((p) => p.port);
  const cves = payload.shodan.vulns;
  const takeoverCount = payload.subdomains.filter((s) => s.takeoverRisk).length;

  await env.DB.prepare(
    `INSERT INTO asset_snapshots (
      id, asset_id, target, risk_score, risk_grade, open_ports_json, cves_json,
      subdomains_count, takeover_risk_count, ioc_count, ssl_days_left, diff_summary_json, captured_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateId(),
      assetId,
      target,
      payload.riskScore,
      payload.riskGrade,
      JSON.stringify(openPorts),
      JSON.stringify(cves),
      payload.subdomains.length,
      takeoverCount,
      payload.iocs.length,
      payload.ssl.daysUntilExpiry,
      JSON.stringify(diff),
      payload.analyzedAt
    )
    .run();
}

// ====================================================
// 2. ENTERPRISE EASM & TPRM ROUTE HANDLER
// ====================================================
interface VendorRow {
  id: string;
  name: string;
  tier: VendorTier;
  category: string;
  data_classification: DataClassification;
  contact_name: string;
  contact_email: string;
  country_code: string;
  country_name: string;
  questionnaire_score: number;
  questionnaire_json: string;
  notes: string;
  created_at: string;
  updated_at: string;
}

interface AssetLiteRow {
  id: string;
  target: string;
  asset_type: 'ip' | 'domain';
  risk_score: number;
  risk_grade: RiskGrade;
  threat_verdict: 'Limpio' | 'Sospechoso' | 'Comprometido';
  country_code: string;
  country_name: string;
  cve_count: number;
  payload_json: string;
}

interface RemediationRow {
  id: string;
  asset_id: string | null;
  vendor_id: string | null;
  vendor_name?: string | null;
  target: string;
  title: string;
  description: string;
  severity: RemediationSeverity;
  framework_ref: string;
  status: RemediationStatus;
  assignee: string;
  due_date: string;
  evidence_notes: string;
  created_at: string;
  updated_at: string;
}

function mapRemediationRow(r: RemediationRow): RemediationTask {
  const today = new Date().toISOString().slice(0, 10);
  const open = r.status === 'Abierto' || r.status === 'En remediación';
  return {
    id: r.id,
    assetId: r.asset_id,
    vendorId: r.vendor_id,
    vendorName: r.vendor_name ?? null,
    target: r.target,
    title: r.title,
    description: r.description,
    severity: r.severity,
    frameworkRef: r.framework_ref,
    status: r.status,
    assignee: r.assignee,
    dueDate: r.due_date,
    isOverdue: open && Boolean(r.due_date) && r.due_date < today,
    evidenceNotes: r.evidence_notes,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function parseQuestionnaire(raw: string): VendorQuestionnaireItem[] {
  try {
    const parsed = JSON.parse(raw) as VendorQuestionnaireItem[];
    if (Array.isArray(parsed) && parsed.length > 0) return parsed;
  } catch {
    // fallback
  }
  return DEFAULT_TPRM_QUESTIONNAIRE.map((q) => ({ ...q }));
}

async function hydrateVendors(env: WorkerEnv): Promise<VendorRecord[]> {
  const [vendorRows, linkRows, assetRows, taskCounts] = await Promise.all([
    env.DB.prepare('SELECT * FROM vendors ORDER BY updated_at DESC').all<VendorRow>(),
    env.DB.prepare('SELECT vendor_id, asset_id FROM vendor_assets').all<{ vendor_id: string; asset_id: string }>(),
    env.DB.prepare(
      'SELECT id, target, asset_type, risk_score, risk_grade, threat_verdict, country_code, country_name, cve_count, payload_json FROM recon_assets'
    ).all<AssetLiteRow>(),
    env.DB.prepare(
      `SELECT vendor_id, asset_id, status FROM remediation_tasks WHERE status IN ('Abierto', 'En remediación')`
    ).all<{ vendor_id: string | null; asset_id: string | null; status: string }>(),
  ]);

  const assetMap = new Map<string, VendorLinkedAssetSummary>();
  for (const a of assetRows.results) {
    let kevCount = 0;
    try {
      const parsed = JSON.parse(a.payload_json) as ReconPayload;
      kevCount = (parsed.cveIntel || []).filter((c) => c.inCisaKev).length;
    } catch {
      // ignore
    }
    assetMap.set(a.id, {
      id: a.id,
      target: a.target,
      assetType: a.asset_type,
      riskScore: a.risk_score,
      riskGrade: a.risk_grade,
      threatVerdict: a.threat_verdict,
      countryCode: a.country_code,
      countryName: a.country_name,
      cveCount: a.cve_count,
      kevCount,
    });
  }

  const linksByVendor = new Map<string, string[]>();
  for (const l of linkRows.results) {
    const list = linksByVendor.get(l.vendor_id) || [];
    list.push(l.asset_id);
    linksByVendor.set(l.vendor_id, list);
  }

  return vendorRows.results.map((v) => {
    const linkedIds = (linksByVendor.get(v.id) || []).filter((id) => assetMap.has(id));
    const linkedAssets = linkedIds.map((id) => assetMap.get(id)!);
    const linkedSet = new Set(linkedIds);

    const technicalScore = linkedAssets.length
      ? Math.round(linkedAssets.reduce((acc, a) => acc + a.riskScore, 0) / linkedAssets.length)
      : null;
    const technicalGrade = technicalScore !== null ? gradeFromScore(technicalScore) : null;
    const kevCount = linkedAssets.reduce((acc, a) => acc + a.kevCount, 0);

    const openTasksCount = taskCounts.results.filter(
      (t) => t.vendor_id === v.id || (t.asset_id && linkedSet.has(t.asset_id))
    ).length;

    const questionnaire = parseQuestionnaire(v.questionnaire_json);
    const questionnaireScore = calculateQuestionnaireScore(questionnaire);

    const { inherentRiskScore, residualRiskScore, residualRiskLevel } = computeVendorRiskScores({
      tier: v.tier,
      dataClassification: v.data_classification,
      technicalScore,
      questionnaireScore,
      kevCount,
    });

    // If vendor has no explicit country yet, inherit from primary linked asset
    const countryCode = v.country_code || linkedAssets[0]?.countryCode || '';
    const countryName =
      v.country_name && v.country_name !== 'Desconocido'
        ? v.country_name
        : linkedAssets[0]?.countryName || 'Desconocido';

    return {
      id: v.id,
      name: v.name,
      tier: v.tier,
      category: v.category,
      dataClassification: v.data_classification,
      contactName: v.contact_name,
      contactEmail: v.contact_email,
      countryCode,
      countryName,
      questionnaireScore,
      questionnaire,
      notes: v.notes,
      linkedAssetIds: linkedIds,
      linkedAssets,
      technicalScore,
      technicalGrade,
      inherentRiskScore,
      residualRiskScore,
      residualRiskLevel,
      openTasksCount,
      kevCount,
      createdAt: v.created_at,
      updatedAt: v.updated_at,
    };
  });
}

export async function handleEnterpriseRoutes(
  request: Request,
  path: string,
  method: string,
  url: URL,
  env: WorkerEnv,
  authUser: AuthUser,
  logAudit: (env: WorkerEnv, actorUserId: string | null, action: string, targetDetail: string) => Promise<void>
): Promise<Response | null> {
  // ----------------------------------------------------
  // A. ATTACK SURFACE DRIFT HISTORY
  // ----------------------------------------------------
  const driftMatch = /^\/api\/assets\/([^/]+)\/drift$/.exec(path);
  if (driftMatch && method === 'GET') {
    const assetId = decodeURIComponent(driftMatch[1]);
    const rows = (
      await env.DB.prepare(
        `SELECT * FROM asset_snapshots WHERE asset_id = ? ORDER BY captured_at DESC LIMIT 30`
      )
        .bind(assetId)
        .all<{
          id: string;
          asset_id: string;
          target: string;
          risk_score: number;
          risk_grade: RiskGrade;
          open_ports_json: string;
          cves_json: string;
          subdomains_count: number;
          takeover_risk_count: number;
          ioc_count: number;
          ssl_days_left: number | null;
          diff_summary_json: string;
          captured_at: string;
        }>()
    ).results;

    const entries: AttackSurfaceDriftEntry[] = rows.map((r) => {
      let portsCount = 0;
      let cveCount = 0;
      let diff: Partial<SnapshotDiffSummary> = {};
      try {
        portsCount = (JSON.parse(r.open_ports_json) as number[]).length;
        cveCount = (JSON.parse(r.cves_json) as string[]).length;
        diff = JSON.parse(r.diff_summary_json) as Partial<SnapshotDiffSummary>;
      } catch {
        // ignore
      }
      return {
        id: r.id,
        assetId: r.asset_id,
        target: r.target,
        capturedAt: r.captured_at,
        riskScore: r.risk_score,
        riskGrade: r.risk_grade,
        scoreDelta: diff.scoreDelta ?? 0,
        openPortsCount: portsCount,
        cveCount,
        subdomainsCount: r.subdomains_count,
        takeoverRiskCount: r.takeover_risk_count,
        iocCount: r.ioc_count,
        sslDaysLeft: r.ssl_days_left,
        newPorts: diff.newPorts || [],
        closedPorts: diff.closedPorts || [],
        newCves: diff.newCves || [],
        resolvedCves: diff.resolvedCves || [],
        subdomainDelta: diff.subdomainDelta ?? 0,
        takeoverDelta: diff.takeoverDelta ?? 0,
        iocDelta: diff.iocDelta ?? 0,
        alerts: diff.alerts || [],
      };
    });

    return jsonResponse({ snapshots: entries });
  }

  // ----------------------------------------------------
  // B. TPRM VENDOR PORTFOLIO CRUD
  // ----------------------------------------------------
  if (path === '/api/tprm/vendors' && method === 'GET') {
    const vendors = await hydrateVendors(env);
    return jsonResponse({ vendors });
  }

  if (path === '/api/tprm/vendors' && method === 'POST') {
    const body = await parseJson<{
      name?: string;
      tier?: VendorTier;
      category?: string;
      dataClassification?: DataClassification;
      contactName?: string;
      contactEmail?: string;
      countryCode?: string;
      countryName?: string;
      notes?: string;
      linkedAssetIds?: string[];
      questionnaire?: VendorQuestionnaireItem[];
    }>(request);

    const name = (body?.name || '').trim();
    if (name.length < 2) {
      return jsonResponse({ error: 'Ingresa el nombre del proveedor o tercero (mínimo 2 caracteres).' }, 400);
    }

    const tier: VendorTier = body?.tier && VALID_TIERS.includes(body.tier) ? body.tier : 'Tier 2';
    const dataClassification: DataClassification =
      body?.dataClassification && VALID_DATA_CLASSES.includes(body.dataClassification)
        ? body.dataClassification
        : 'Interna';
    const category = (body?.category || 'Tecnología / SaaS').trim().slice(0, 80);
    const contactName = (body?.contactName || '').trim().slice(0, 120);
    const contactEmail = (body?.contactEmail || '').trim().slice(0, 160);
    const countryCode = (body?.countryCode || '').trim().toUpperCase().slice(0, 2);
    const countryName = (body?.countryName || 'Desconocido').trim().slice(0, 80);
    const notes = (body?.notes || '').trim().slice(0, 3000);

    const questionnaire =
      Array.isArray(body?.questionnaire) && body.questionnaire.length > 0
        ? body.questionnaire
        : DEFAULT_TPRM_QUESTIONNAIRE.map((q) => ({ ...q }));
    const questionnaireScore = calculateQuestionnaireScore(questionnaire);

    const id = generateId();
    const now = new Date().toISOString();

    await env.DB.prepare(
      `INSERT INTO vendors (
        id, name, tier, category, data_classification, contact_name, contact_email,
        country_code, country_name, questionnaire_score, questionnaire_json, notes,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        id,
        name,
        tier,
        category,
        dataClassification,
        contactName,
        contactEmail,
        countryCode,
        countryName,
        questionnaireScore,
        JSON.stringify(questionnaire),
        notes,
        authUser.id,
        now,
        now
      )
      .run();

    if (Array.isArray(body?.linkedAssetIds)) {
      for (const assetId of Array.from(new Set(body.linkedAssetIds)).slice(0, 50)) {
        await env.DB.prepare(
          'INSERT OR IGNORE INTO vendor_assets (vendor_id, asset_id, linked_at) VALUES (?, ?, ?)'
        )
          .bind(id, assetId, now)
          .run()
          .catch(() => {});
      }
    }

    await logAudit(env, authUser.id, 'CREATE_VENDOR', `Creó perfil TPRM "${name}" (${tier} / ${dataClassification})`);
    const vendors = await hydrateVendors(env);
    const created = vendors.find((v) => v.id === id) || null;
    return jsonResponse({ vendor: created }, 201);
  }

  const vendorMatch = /^\/api\/tprm\/vendors\/([^/]+)$/.exec(path);
  if (vendorMatch && method === 'PATCH') {
    const vendorId = decodeURIComponent(vendorMatch[1]);
    const existing = await env.DB.prepare('SELECT * FROM vendors WHERE id = ?')
      .bind(vendorId)
      .first<VendorRow>();
    if (!existing) {
      return jsonResponse({ error: 'Proveedor no encontrado.' }, 404);
    }

    const body = await parseJson<{
      name?: string;
      tier?: VendorTier;
      category?: string;
      dataClassification?: DataClassification;
      contactName?: string;
      contactEmail?: string;
      countryCode?: string;
      countryName?: string;
      notes?: string;
      linkedAssetIds?: string[];
      questionnaire?: VendorQuestionnaireItem[];
    }>(request);

    const name = typeof body?.name === 'string' && body.name.trim().length >= 2 ? body.name.trim() : existing.name;
    const tier = body?.tier && VALID_TIERS.includes(body.tier) ? body.tier : existing.tier;
    const dataClassification =
      body?.dataClassification && VALID_DATA_CLASSES.includes(body.dataClassification)
        ? body.dataClassification
        : existing.data_classification;
    const category = typeof body?.category === 'string' ? body.category.trim().slice(0, 80) : existing.category;
    const contactName =
      typeof body?.contactName === 'string' ? body.contactName.trim().slice(0, 120) : existing.contact_name;
    const contactEmail =
      typeof body?.contactEmail === 'string' ? body.contactEmail.trim().slice(0, 160) : existing.contact_email;
    const countryCode =
      typeof body?.countryCode === 'string' ? body.countryCode.trim().toUpperCase().slice(0, 2) : existing.country_code;
    const countryName =
      typeof body?.countryName === 'string' ? body.countryName.trim().slice(0, 80) : existing.country_name;
    const notes = typeof body?.notes === 'string' ? body.notes.trim().slice(0, 3000) : existing.notes;

    const questionnaire =
      Array.isArray(body?.questionnaire) && body.questionnaire.length > 0
        ? body.questionnaire
        : parseQuestionnaire(existing.questionnaire_json);
    const questionnaireScore = calculateQuestionnaireScore(questionnaire);
    const now = new Date().toISOString();

    await env.DB.prepare(
      `UPDATE vendors SET
        name = ?, tier = ?, category = ?, data_classification = ?, contact_name = ?, contact_email = ?,
        country_code = ?, country_name = ?, questionnaire_score = ?, questionnaire_json = ?, notes = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(
        name,
        tier,
        category,
        dataClassification,
        contactName,
        contactEmail,
        countryCode,
        countryName,
        questionnaireScore,
        JSON.stringify(questionnaire),
        notes,
        now,
        vendorId
      )
      .run();

    if (Array.isArray(body?.linkedAssetIds)) {
      await env.DB.prepare('DELETE FROM vendor_assets WHERE vendor_id = ?').bind(vendorId).run();
      for (const assetId of Array.from(new Set(body.linkedAssetIds)).slice(0, 50)) {
        await env.DB.prepare(
          'INSERT OR IGNORE INTO vendor_assets (vendor_id, asset_id, linked_at) VALUES (?, ?, ?)'
        )
          .bind(vendorId, assetId, now)
          .run()
          .catch(() => {});
      }
    }

    await logAudit(env, authUser.id, 'UPDATE_VENDOR', `Actualizó proveedor TPRM "${name}" (${tier})`);
    const vendors = await hydrateVendors(env);
    const updated = vendors.find((v) => v.id === vendorId) || null;
    return jsonResponse({ vendor: updated });
  }

  if (vendorMatch && method === 'DELETE') {
    const vendorId = decodeURIComponent(vendorMatch[1]);
    const existing = await env.DB.prepare('SELECT id, name FROM vendors WHERE id = ?')
      .bind(vendorId)
      .first<{ id: string; name: string }>();
    if (!existing) {
      return jsonResponse({ error: 'Proveedor no encontrado.' }, 404);
    }
    await env.DB.prepare('DELETE FROM vendors WHERE id = ?').bind(vendorId).run();
    await logAudit(env, authUser.id, 'DELETE_VENDOR', `Eliminó proveedor TPRM "${existing.name}"`);
    return jsonResponse({ ok: true, deletedId: vendorId });
  }

  // ----------------------------------------------------
  // C. REMEDIATION & SLA ACTION PLANS
  // ----------------------------------------------------
  if (path === '/api/remediation' && method === 'GET') {
    const assetId = url.searchParams.get('assetId');
    const vendorId = url.searchParams.get('vendorId');

    let query = `
      SELECT t.*, v.name AS vendor_name
      FROM remediation_tasks t
      LEFT JOIN vendors v ON v.id = t.vendor_id
    `;
    const params: unknown[] = [];
    if (assetId) {
      query += ' WHERE t.asset_id = ?';
      params.push(assetId);
    } else if (vendorId) {
      query += ' WHERE t.vendor_id = ? OR t.asset_id IN (SELECT asset_id FROM vendor_assets WHERE vendor_id = ?)';
      params.push(vendorId, vendorId);
    }
    query += ' ORDER BY CASE t.status WHEN \'Abierto\' THEN 1 WHEN \'En remediación\' THEN 2 ELSE 3 END, t.due_date ASC LIMIT 300';

    const stmt = params.length > 0 ? env.DB.prepare(query).bind(...params) : env.DB.prepare(query);
    const rows = (await stmt.all<RemediationRow>()).results;
    return jsonResponse({ tasks: rows.map(mapRemediationRow) });
  }

  if (path === '/api/remediation' && method === 'POST') {
    const body = await parseJson<{
      assetId?: string | null;
      vendorId?: string | null;
      target?: string;
      title?: string;
      description?: string;
      severity?: RemediationSeverity;
      frameworkRef?: string;
      assignee?: string;
      dueDate?: string;
    }>(request);

    const title = (body?.title || '').trim();
    if (title.length < 3) {
      return jsonResponse({ error: 'Ingresa un título descriptivo para el plan de remediación.' }, 400);
    }

    const severity: RemediationSeverity =
      body?.severity && VALID_REM_SEVERITY.includes(body.severity) ? body.severity : 'Alto';
    const defaultDays = severity === 'Crítico' ? 7 : severity === 'Alto' ? 14 : severity === 'Medio' ? 30 : 60;
    const dueDate =
      body?.dueDate && /^\d{4}-\d{2}-\d{2}$/.test(body.dueDate) ? body.dueDate : addDaysIsoDate(defaultDays);
    const id = generateId();
    const now = new Date().toISOString();

    await env.DB.prepare(
      `INSERT INTO remediation_tasks (
        id, asset_id, vendor_id, target, title, description, severity, framework_ref,
        status, assignee, due_date, evidence_notes, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Abierto', ?, ?, '', ?, ?, ?)`
    )
      .bind(
        id,
        body?.assetId || null,
        body?.vendorId || null,
        (body?.target || '').trim().slice(0, 200),
        title.slice(0, 200),
        (body?.description || '').trim().slice(0, 2000),
        severity,
        (body?.frameworkRef || 'ISO 27001 / NIST CSF').trim().slice(0, 120),
        (body?.assignee || authUser.fullName).trim().slice(0, 120),
        dueDate,
        authUser.id,
        now,
        now
      )
      .run();

    const row = await env.DB.prepare(
      `SELECT t.*, v.name AS vendor_name FROM remediation_tasks t LEFT JOIN vendors v ON v.id = t.vendor_id WHERE t.id = ?`
    )
      .bind(id)
      .first<RemediationRow>();

    return jsonResponse({ task: row ? mapRemediationRow(row) : null }, 201);
  }

  const autoGenMatch = /^\/api\/remediation\/auto-generate\/([^/]+)$/.exec(path);
  if (autoGenMatch && method === 'POST') {
    const assetId = decodeURIComponent(autoGenMatch[1]);
    const assetRow = await env.DB.prepare('SELECT id, target, payload_json FROM recon_assets WHERE id = ?')
      .bind(assetId)
      .first<{ id: string; target: string; payload_json: string }>();
    if (!assetRow) {
      return jsonResponse({ error: 'Activo no encontrado.' }, 404);
    }

    const payload = JSON.parse(assetRow.payload_json) as ReconPayload;
    const linkedVendor = await env.DB.prepare(
      'SELECT vendor_id FROM vendor_assets WHERE asset_id = ? LIMIT 1'
    )
      .bind(assetId)
      .first<{ vendor_id: string }>();

    const existingTitles = new Set(
      (
        await env.DB.prepare('SELECT title FROM remediation_tasks WHERE asset_id = ?')
          .bind(assetId)
          .all<{ title: string }>()
      ).results.map((r) => r.title)
    );

    const candidates: Array<{
      title: string;
      description: string;
      severity: RemediationSeverity;
      frameworkRef: string;
      days: number;
    }> = [];

    // 1. CISA KEV CVEs (7-day emergency SLA)
    const kevList = (payload.cveIntel || []).filter((c) => c.inCisaKev);
    for (const k of kevList.slice(0, 5)) {
      candidates.push({
        title: `Parchear CVE CISA KEV ${k.cveId}`,
        description: `Vulnerabilidad activamente explotada (${k.kevName || k.cveId}). Fecha límite CISA: ${k.kevDueDate || 'Inmediata'}.`,
        severity: 'Crítico',
        frameworkRef: 'ISO A.8.8 / PCI Req 6.3',
        days: 7,
      });
    }

    // 2. Compromised IPs (7-day SLA)
    if (payload.compromisedIps.length > 0) {
      candidates.push({
        title: `Contener IP comprometida detectada en ${assetRow.target}`,
        description: `Se detectaron ${payload.compromisedIps.length} coincidencias de IP comprometida en feeds de amenazas/URLhaus. Aislar host y auditar tráfico.`,
        severity: 'Crítico',
        frameworkRef: 'NIST DE.CM-01 / ISO A.5.19',
        days: 7,
      });
    }

    // 3. Subdomain Takeover Risks (7-day SLA)
    const takeovers = payload.subdomains.filter((s) => s.takeoverRisk);
    if (takeovers.length > 0) {
      candidates.push({
        title: `Eliminar ${takeovers.length} CNAME colgante(s) con riesgo de Takeover`,
        description: `Subdominios en riesgo: ${takeovers.slice(0, 5).map((t) => `${t.hostname} (${t.takeoverProvider})`).join(', ')}.`,
        severity: 'Crítico',
        frameworkRef: 'NIST ID.AM-01 / SOC 2 CC6.6',
        days: 7,
      });
    }

    // 4. Critical Ports Exposed (14-day SLA — only actively open ports, not filtered/closed)
    const critPorts = payload.shodan.ports.filter(
      (p) => p.risk === 'Crítico' && (!p.state || p.state === 'Abierto')
    );
    if (critPorts.length > 0) {
      candidates.push({
        title: `Restringir puertos críticos expuestos (${critPorts.map((p) => p.port).join(', ')})`,
        description: `Servicios sensibles expuestos a Internet: ${critPorts.map((p) => `${p.port}/${p.service}`).join(', ')}. Mover detrás de VPN o Zero Trust.`,
        severity: 'Alto',
        frameworkRef: 'ISO A.8.20 / SOC 2 CC6.6',
        days: 14,
      });
    }

    // 5. Missing DMARC / SPF (30-day SLA)
    if (payload.dns && (!payload.dns.emailSecurity.dmarc.present || payload.dns.emailSecurity.dmarc.policy === 'none')) {
      candidates.push({
        title: `Endurecer política DMARC/SPF en ${assetRow.target}`,
        description: `DMARC actual: ${payload.dns.emailSecurity.dmarc.policy}. Configurar p=quarantine o p=reject con reporte RUA para evitar spoofing.`,
        severity: 'Medio',
        frameworkRef: 'NIST PR.DS-02 / ISO A.5.19',
        days: 30,
      });
    }

    // 6. Missing HTTP Security Headers (30-day SLA)
    if (payload.httpSecurity?.reachable && payload.httpSecurity.score < 60) {
      const missing = payload.httpSecurity.headers.filter((h) => h.status === 'missing').map((h) => h.name);
      candidates.push({
        title: `Configurar cabeceras HTTP de seguridad faltantes`,
        description: `Puntaje HTTP actual: ${payload.httpSecurity.score}/100. Faltan: ${missing.join(', ')}.`,
        severity: 'Medio',
        frameworkRef: 'ISO A.8.24 / PCI Req 4.2',
        days: 30,
      });
    }

    // 7. Missing DNSSEC / Transfer Lock (30-day SLA)
    if (payload.rdap?.available && (!payload.rdap.transferLock || !payload.rdap.dnssecSigned)) {
      candidates.push({
        title: `Habilitar DNSSEC y bloqueo de transferencia RDAP`,
        description: `Estado actual: DNSSEC=${payload.rdap.dnssecSigned ? 'Activo' : 'Inactivo'}, Transfer Lock=${payload.rdap.transferLock ? 'Activo' : 'Inactivo'}.`,
        severity: 'Bajo',
        frameworkRef: 'NIST ID.AM-01',
        days: 45,
      });
    }

    const now = new Date().toISOString();
    let createdCount = 0;
    for (const c of candidates) {
      if (existingTitles.has(c.title)) continue;
      await env.DB.prepare(
        `INSERT INTO remediation_tasks (
          id, asset_id, vendor_id, target, title, description, severity, framework_ref,
          status, assignee, due_date, evidence_notes, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Abierto', ?, ?, '', ?, ?, ?)`
      )
        .bind(
          generateId(),
          assetId,
          linkedVendor?.vendor_id || null,
          assetRow.target,
          c.title,
          c.description,
          c.severity,
          c.frameworkRef,
          authUser.fullName,
          addDaysIsoDate(c.days),
          authUser.id,
          now,
          now
        )
        .run();
      createdCount += 1;
    }

    const rows = (
      await env.DB.prepare(
        `SELECT t.*, v.name AS vendor_name FROM remediation_tasks t LEFT JOIN vendors v ON v.id = t.vendor_id WHERE t.asset_id = ? ORDER BY t.due_date ASC`
      )
        .bind(assetId)
        .all<RemediationRow>()
    ).results;

    return jsonResponse({ createdCount, tasks: rows.map(mapRemediationRow) });
  }

  const taskMatch = /^\/api\/remediation\/([^/]+)$/.exec(path);
  if (taskMatch && method === 'PATCH') {
    const taskId = decodeURIComponent(taskMatch[1]);
    const existing = await env.DB.prepare('SELECT * FROM remediation_tasks WHERE id = ?')
      .bind(taskId)
      .first<RemediationRow>();
    if (!existing) {
      return jsonResponse({ error: 'Tarea de remediación no encontrada.' }, 404);
    }

    const body = await parseJson<{
      status?: RemediationStatus;
      severity?: RemediationSeverity;
      assignee?: string;
      dueDate?: string;
      evidenceNotes?: string;
      title?: string;
    }>(request);

    const nextStatus =
      body?.status && VALID_REM_STATUS.includes(body.status) ? body.status : existing.status;
    const nextSeverity =
      body?.severity && VALID_REM_SEVERITY.includes(body.severity) ? body.severity : existing.severity;
    const nextAssignee =
      typeof body?.assignee === 'string' ? body.assignee.trim().slice(0, 120) : existing.assignee;
    const nextDue =
      body?.dueDate && /^\d{4}-\d{2}-\d{2}$/.test(body.dueDate) ? body.dueDate : existing.due_date;
    const nextEvidence =
      typeof body?.evidenceNotes === 'string'
        ? body.evidenceNotes.trim().slice(0, 3000)
        : existing.evidence_notes;
    const nextTitle =
      typeof body?.title === 'string' && body.title.trim().length >= 3
        ? body.title.trim().slice(0, 200)
        : existing.title;
    const now = new Date().toISOString();

    await env.DB.prepare(
      `UPDATE remediation_tasks SET
        title = ?, status = ?, severity = ?, assignee = ?, due_date = ?, evidence_notes = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(nextTitle, nextStatus, nextSeverity, nextAssignee, nextDue, nextEvidence, now, taskId)
      .run();

    const updated = await env.DB.prepare(
      `SELECT t.*, v.name AS vendor_name FROM remediation_tasks t LEFT JOIN vendors v ON v.id = t.vendor_id WHERE t.id = ?`
    )
      .bind(taskId)
      .first<RemediationRow>();

    return jsonResponse({ task: updated ? mapRemediationRow(updated) : null });
  }

  if (taskMatch && method === 'DELETE') {
    const taskId = decodeURIComponent(taskMatch[1]);
    await env.DB.prepare('DELETE FROM remediation_tasks WHERE id = ?').bind(taskId).run();
    return jsonResponse({ ok: true, deletedId: taskId });
  }

  return null;
}
