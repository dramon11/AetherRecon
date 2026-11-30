import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  Flame,
  Globe2,
  History,
  Loader2,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type {
  AttackSurfaceDriftEntry,
  ComplianceControlMapping,
  ComplianceFramework,
  CveRiskEnrichment,
  HttpSecurityAudit,
  RdapDomainInfo,
  ReconAssetRecord,
  RemediationSeverity,
  RemediationStatus,
  RemediationTask,
} from '../../shared/types';
import { api } from '../lib/api';
import { ScoreGauge, scoreBarBg, severityTextClass } from './ScoreGauge';

// ====================================================
// 1. HTTP SECURITY HEADERS, WAF/CDN, security.txt & RDAP/DNSSEC
// ====================================================
export const HttpAndRdapSection: React.FC<{
  httpSecurity?: HttpSecurityAudit;
  rdap?: RdapDomainInfo | null;
  assetType: 'ip' | 'domain';
}> = ({ httpSecurity, rdap, assetType }) => {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* HTTP Security Headers & WAF */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex items-center justify-between gap-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Lock className="h-4 w-4 text-sky-500" />
              Cabeceras HTTP, WAF &amp; security.txt
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Inspección en vivo de cabeceras de seguridad, cookies, WAF/CDN y RFC 9116.
            </p>
          </div>
          {httpSecurity?.reachable && (
            <span className="font-mono text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums shrink-0">
              {httpSecurity.score}/100
            </span>
          )}
        </div>

        {!httpSecurity ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
            Re-escanea este activo para ejecutar la auditoría de cabeceras HTTP, WAF y security.txt.
          </div>
        ) : !httpSecurity.reachable ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
            El objetivo no respondió a peticiones HTTP/HTTPS directas ({httpSecurity.url}).
          </div>
        ) : (
          <div className="p-6 space-y-4">
            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">WAF / CDN Detectado</dt>
                <dd className="mt-0.5 font-semibold text-slate-900 dark:text-slate-100">
                  {httpSecurity.wafDetected || 'No identificado'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Estado HTTP / Servidor</dt>
                <dd className="mt-0.5 font-mono text-slate-800 dark:text-slate-200 truncate">
                  {httpSecurity.statusCode ?? '—'} · {httpSecurity.serverHeader || 'Oculto'}
                </dd>
              </div>
              {httpSecurity.poweredBy && (
                <div className="col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400">Tecnología Expuesta (X-Powered-By)</dt>
                  <dd className="mt-0.5 font-mono text-amber-600 dark:text-amber-400">
                    {httpSecurity.poweredBy}
                  </dd>
                </div>
              )}
            </dl>

            <div className="divide-y divide-slate-100 dark:divide-slate-800/80 border-t border-slate-100 dark:border-slate-800/80 text-xs">
              {httpSecurity.headers.map((hdr) => (
                <div key={hdr.name} className="py-2.5 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {hdr.name}
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 break-all mt-0.5">
                      {hdr.value || hdr.recommendation}
                    </p>
                  </div>
                  <span
                    className={`shrink-0 font-semibold ${
                      hdr.status === 'ok'
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : hdr.status === 'warn'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {hdr.status === 'ok' ? 'Presente' : hdr.status === 'warn' ? 'Débil' : 'Ausente'}
                  </span>
                </div>
              ))}
            </div>

            {httpSecurity.cookieIssues.length > 0 && (
              <div className="rounded-lg border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/20 p-3 text-xs text-amber-800 dark:text-amber-300 space-y-1">
                <p className="font-semibold">Alertas en Cookies Set-Cookie:</p>
                {httpSecurity.cookieIssues.map((issue, idx) => (
                  <p key={idx}>• {issue}</p>
                ))}
              </div>
            )}

            <div className="border-t border-slate-100 dark:border-slate-800 pt-3 text-xs flex items-center justify-between gap-3">
              <div>
                <span className="font-semibold text-slate-800 dark:text-slate-200">/.well-known/security.txt</span>
                {httpSecurity.securityTxt.contact && (
                  <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-xs">
                    {httpSecurity.securityTxt.contact}
                  </p>
                )}
              </div>
              <span
                className={
                  httpSecurity.securityTxt.present
                    ? 'font-semibold text-emerald-600 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }
              >
                {httpSecurity.securityTxt.present ? 'Publicado (RFC 9116)' : 'No encontrado'}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* RDAP / WHOIS & DNSSEC */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Globe2 className="h-4 w-4 text-sky-500" />
            RDAP / WHOIS &amp; Validación DNSSEC
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Propiedad del dominio, vencimiento, bloqueo de transferencia y firma criptográfica DNSSEC.
          </p>
        </div>

        {assetType === 'ip' ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
            El registro RDAP de dominio y la firma de zona DNSSEC aplican a objetivos tipo dominio. Para direcciones IP, consulta los metadatos BGP y ASN (RIPEstat) superiores.
          </div>
        ) : !rdap ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
            Re-escanea este dominio para consultar su registro RDAP y estado DNSSEC en vivo.
          </div>
        ) : (
          <div className="p-6 space-y-4 text-xs">
            <dl className="grid grid-cols-2 gap-4">
              <div className="col-span-2">
                <dt className="text-slate-500 dark:text-slate-400">Registrador</dt>
                <dd className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                  {rdap.registrar || (rdap.available ? 'No especificado en RDAP' : 'RDAP no disponible para este TLD')}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Fecha de Creación</dt>
                <dd className="mt-1 font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                  {rdap.createdDate ? rdap.createdDate.slice(0, 10) : 'N/D'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Fecha de Expiración</dt>
                <dd className="mt-1 font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                  {rdap.expiryDate ? rdap.expiryDate.slice(0, 10) : 'N/D'}
                  {rdap.daysUntilExpiry !== null && (
                    <span
                      className={`ml-1.5 font-semibold ${
                        rdap.daysUntilExpiry <= 30
                          ? 'text-rose-600 dark:text-rose-400'
                          : rdap.daysUntilExpiry <= 90
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      ({rdap.daysUntilExpiry} días)
                    </span>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Bloqueo de Transferencia</dt>
                <dd
                  className={`mt-1 font-semibold ${
                    rdap.transferLock
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {rdap.transferLock ? 'Protegido (Prohibited)' : 'Sin bloqueo detectado'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Firma DNSSEC (DS / RDAP)</dt>
                <dd
                  className={`mt-1 font-semibold ${
                    rdap.dnssecSigned
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {rdap.dnssecSigned ? 'Firmado (Activo)' : 'No firmado'}
                </dd>
              </div>
            </dl>

            {rdap.statuses.length > 0 && (
              <div className="border-t border-slate-100 dark:border-slate-800 pt-3">
                <p className="text-slate-500 dark:text-slate-400 mb-1">Estados EPP / RDAP:</p>
                <p className="font-mono text-[11px] text-slate-700 dark:text-slate-300 leading-relaxed">
                  {rdap.statuses.join(' · ')}
                </p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

// ====================================================
// 2. CISA KEV + FIRST EPSS PRIORITIZED CVE TABLE
// ====================================================
export const CveKevEpssSection: React.FC<{
  assetId: string;
  target: string;
  vulns: string[];
  cveIntel?: CveRiskEnrichment[];
  onSelectCve: (cveId: string) => void;
}> = ({ assetId, target, vulns, cveIntel, onSelectCve }) => {
  const [creatingFor, setCreatingFor] = useState<string | null>(null);
  const [createdSet, setCreatedSet] = useState<Record<string, boolean>>({});

  const rows: CveRiskEnrichment[] =
    cveIntel && cveIntel.length > 0
      ? cveIntel
      : vulns.map((cveId) => ({
          cveId,
          inCisaKev: false,
          kevDateAdded: null,
          kevDueDate: null,
          kevRansomware: null,
          kevName: null,
          epssScore: null,
          epssPercentile: null,
          priority: 'Moderado',
        }));

  const kevCount = rows.filter((r) => r.inCisaKev).length;

  const handleQuickSlaTask = async (row: CveRiskEnrichment) => {
    setCreatingFor(row.cveId);
    try {
      const days = row.inCisaKev ? 7 : (row.epssScore ?? 0) >= 0.4 ? 14 : 30;
      const dueDate = new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
      await api.createRemediationTask({
        assetId,
        target,
        title: `Parchear ${row.cveId}${row.inCisaKev ? ' (CISA KEV)' : ''}`,
        description: row.inCisaKev
          ? `CVE en catálogo CISA KEV (${row.kevName || 'Explotado activamente'}). EPSS: ${row.epssScore !== null ? `${(row.epssScore * 100).toFixed(1)}%` : 'N/D'}.`
          : `Vulnerabilidad detectada en ${target}. Probabilidad EPSS a 30 días: ${row.epssScore !== null ? `${(row.epssScore * 100).toFixed(1)}%` : 'N/D'}.`,
        severity: row.inCisaKev ? 'Crítico' : (row.epssScore ?? 0) >= 0.4 ? 'Alto' : 'Medio',
        frameworkRef: 'ISO A.8.8 / PCI Req 6.3',
        dueDate,
      });
      setCreatedSet((prev) => ({ ...prev, [row.cveId]: true }));
    } finally {
      setCreatingFor(null);
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
      <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Flame className="h-4 w-4 text-rose-500" />
            Vulnerabilidades Priorizadas — CISA KEV &amp; FIRST EPSS ({rows.length})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Cruce real contra el catálogo de explotación activa CISA KEV y probabilidad de explotación EPSS a 30 días. Pulsa cualquier CVE para ver detalles en CVEdetails.com.
          </p>
        </div>
        {kevCount > 0 && (
          <span className="text-xs font-bold text-rose-600 dark:text-rose-400">
            {kevCount} en CISA KEV (Explotado activamente)
          </span>
        )}
      </div>

      {rows.length === 0 ? (
        <div className="p-6 text-sm text-emerald-600 dark:text-emerald-400">
          No se detectaron CVEs públicos asociados en Shodan InternetDB ni coincidencias en CISA KEV.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="px-4 py-2.5">CVE ID</th>
                <th className="px-4 py-2.5">Prioridad</th>
                <th className="px-4 py-2.5">CISA KEV</th>
                <th className="px-4 py-2.5 text-right">EPSS (30d)</th>
                <th className="px-4 py-2.5 text-right">Percentil</th>
                <th className="px-4 py-2.5 text-right">Plan SLA</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {rows.map((row) => (
                <tr key={row.cveId} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => onSelectCve(row.cveId)}
                      className="inline-flex items-center gap-1.5 font-mono font-semibold text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />
                      {row.cveId}
                    </button>
                    {row.kevName && (
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate max-w-xs">
                        {row.kevName}
                      </p>
                    )}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <span
                      className={
                        row.priority === 'Urgente (KEV)'
                          ? 'font-bold text-rose-600 dark:text-rose-400'
                          : row.priority === 'Crítico (EPSS)'
                            ? 'font-semibold text-orange-600 dark:text-orange-400'
                            : row.priority === 'Alto'
                              ? 'font-medium text-amber-600 dark:text-amber-400'
                              : 'text-slate-600 dark:text-slate-300'
                      }
                    >
                      {row.priority}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    {row.inCisaKev ? (
                      <span className="font-semibold text-rose-600 dark:text-rose-400">
                        SÍ{row.kevRansomware === 'Known' ? ' · Ransomware' : ''}
                      </span>
                    ) : (
                      <span className="text-slate-500 dark:text-slate-400">No listado</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {row.epssScore !== null ? `${(row.epssScore * 100).toFixed(2)}%` : '—'}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                    {row.epssPercentile !== null ? `P${Math.round(row.epssPercentile * 100)}` : '—'}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    {createdSet[row.cveId] ? (
                      <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                        Tarea creada
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={creatingFor === row.cveId}
                        onClick={() => handleQuickSlaTask(row)}
                        className="text-sky-600 dark:text-sky-400 hover:underline font-medium disabled:opacity-40 cursor-pointer"
                      >
                        {creatingFor === row.cveId ? 'Creando...' : '+ Crear SLA'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

// ====================================================
// 3. COMPLIANCE CONTROL MAPPING TAB
// ====================================================
const FRAMEWORKS: Array<'Todos' | ComplianceFramework> = [
  'Todos',
  'ISO 27001:2022',
  'NIST CSF 2.0',
  'SOC 2',
  'PCI-DSS 4.0',
];

export const ComplianceTabSection: React.FC<{
  compliance?: ComplianceControlMapping[];
}> = ({ compliance = [] }) => {
  const [fwFilter, setFwFilter] = useState<'Todos' | ComplianceFramework>('Todos');

  if (compliance.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-8 text-center text-sm text-slate-500 dark:text-slate-400">
        Re-escanea este activo para generar el mapeo automático a ISO 27001:2022, NIST CSF 2.0, SOC 2 y PCI-DSS 4.0.
      </div>
    );
  }

  const fwStats = (['ISO 27001:2022', 'NIST CSF 2.0', 'SOC 2', 'PCI-DSS 4.0'] as ComplianceFramework[]).map(
    (fw) => {
      const items = compliance.filter((c) => c.framework === fw);
      const avg = items.length
        ? Math.round(items.reduce((acc, c) => acc + c.score, 0) / items.length)
        : 0;
      const passing = items.filter((c) => c.status === 'Cumple').length;
      return { fw, avg, passing, total: items.length };
    }
  );

  const visible =
    fwFilter === 'Todos' ? compliance : compliance.filter((c) => c.framework === fwFilter);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {fwStats.map((s) => (
          <div
            key={s.fw}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5"
          >
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">{s.fw}</p>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                {s.avg}%
              </span>
              <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {s.passing}/{s.total} cumple
              </span>
            </div>
            <div className="mt-3 h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
              <div className={`h-full rounded-full ${scoreBarBg(s.avg)}`} style={{ width: `${s.avg}%` }} />
            </div>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <ClipboardCheck className="h-4 w-4 text-sky-500" />
              Matriz de Controles de Cumplimiento
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Traducción automática de los 10 factores técnicos, CISA KEV, HTTP y RDAP a controles de auditoría.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1">
            {FRAMEWORKS.map((fw) => (
              <button
                key={fw}
                type="button"
                onClick={() => setFwFilter(fw)}
                className={`rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  fwFilter === fw
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {fw}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="px-4 py-2.5">Marco</th>
                <th className="px-4 py-2.5">Control</th>
                <th className="px-4 py-2.5 text-right">Puntaje</th>
                <th className="px-4 py-2.5">Estado</th>
                <th className="px-4 py-2.5">Evidencia / Brecha Detectada</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {visible.map((c) => (
                <tr key={`${c.framework}-${c.controlId}`}>
                  <td className="px-4 py-3 font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {c.framework}
                  </td>
                  <td className="px-4 py-3">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {c.controlId}
                    </span>{' '}
                    <span className="text-slate-600 dark:text-slate-300">— {c.controlName}</span>
                  </td>
                  <td className="px-4 py-3 text-right font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
                    {c.score}%
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span
                      className={
                        c.status === 'Cumple'
                          ? 'font-semibold text-emerald-600 dark:text-emerald-400'
                          : c.status === 'Parcial'
                            ? 'font-semibold text-amber-600 dark:text-amber-400'
                            : 'font-semibold text-rose-600 dark:text-rose-400'
                      }
                    >
                      {c.status}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-600 dark:text-slate-400">{c.gapSummary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

// ====================================================
// 4. ATTACK SURFACE DRIFT & ASSET REMEDIATION SLA TAB
// ====================================================
export const DriftAndSlaTabSection: React.FC<{
  asset: ReconAssetRecord;
}> = ({ asset }) => {
  const [snapshots, setSnapshots] = useState<AttackSurfaceDriftEntry[]>([]);
  const [tasks, setTasks] = useState<RemediationTask[]>([]);
  const [loading, setLoading] = useState(true);
  const [autoGenerating, setAutoGenerating] = useState(false);
  const [showNewForm, setShowNewForm] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newSeverity, setNewSeverity] = useState<RemediationSeverity>('Alto');
  const [newDueDate, setNewDueDate] = useState(
    new Date(Date.now() + 14 * 86_400_000).toISOString().slice(0, 10)
  );
  const [newFramework, setNewFramework] = useState('ISO A.8.20 / NIST CSF');
  const [editingEvidenceId, setEditingEvidenceId] = useState<string | null>(null);
  const [evidenceDraft, setEvidenceDraft] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    Promise.all([api.getAssetDrift(asset.id), api.listRemediationTasks({ assetId: asset.id })])
      .then(([driftRes, taskRes]) => {
        if (!cancelled) {
          setSnapshots(driftRes.snapshots);
          setTasks(taskRes.tasks);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [asset.id, asset.analyzedAt]);

  const handleAutoGenerate = async () => {
    setAutoGenerating(true);
    try {
      const res = await api.autoGenerateRemediationTasks(asset.id);
      setTasks(res.tasks);
    } finally {
      setAutoGenerating(false);
    }
  };

  const handleCreateTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    const res = await api.createRemediationTask({
      assetId: asset.id,
      target: asset.target,
      title: newTitle.trim(),
      severity: newSeverity,
      dueDate: newDueDate,
      frameworkRef: newFramework,
    });
    if (res.task) setTasks((prev) => [res.task, ...prev]);
    setNewTitle('');
    setShowNewForm(false);
  };

  const handleStatusChange = async (id: string, status: RemediationStatus) => {
    const res = await api.updateRemediationTask(id, { status });
    if (res.task) {
      setTasks((prev) => prev.map((t) => (t.id === id ? res.task : t)));
    }
  };

  const handleSaveEvidence = async (id: string) => {
    const res = await api.updateRemediationTask(id, { evidenceNotes: evidenceDraft });
    if (res.task) {
      setTasks((prev) => prev.map((t) => (t.id === id ? res.task : t)));
    }
    setEditingEvidenceId(null);
  };

  const handleDeleteTask = async (id: string) => {
    await api.deleteRemediationTask(id);
    setTasks((prev) => prev.filter((t) => t.id !== id));
  };

  if (loading) {
    return (
      <div className="flex justify-center py-14">
        <Loader2 className="h-6 w-6 animate-spin text-sky-500" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Attack Surface Drift Timeline */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <History className="h-4 w-4 text-sky-500" />
            Historial de Deriva de Superficie (Attack Surface Drift — {snapshots.length} instantáneas)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Cada re-escaneo guarda una instantánea histórica y detecta cambios en puertos, CVEs, subdominios, SSL y puntaje.
          </p>
        </div>

        {snapshots.length === 0 ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
            Pulsa <strong>Re-escanear</strong> en la parte superior para registrar la primera instantánea de deriva de este activo.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {snapshots.map((snap) => (
              <div key={snap.id} className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="flex items-start gap-4 min-w-0">
                  <ScoreGauge score={snap.riskScore} grade={snap.riskGrade} size={48} />
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                        {new Date(snap.capturedAt).toLocaleString('es-ES')}
                      </span>
                      {snap.scoreDelta !== 0 && (
                        <span
                          className={`font-mono font-bold tabular-nums ${
                            snap.scoreDelta > 0
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-rose-600 dark:text-rose-400'
                          }`}
                        >
                          {snap.scoreDelta > 0 ? `+${snap.scoreDelta}` : snap.scoreDelta} pts
                        </span>
                      )}
                      <span className="text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                        Puertos: {snap.openPortsCount} · CVEs: {snap.cveCount} · Subdom: {snap.subdomainsCount} · IOCs: {snap.iocCount}
                      </span>
                    </div>
                    <div className="space-y-0.5 text-xs text-slate-600 dark:text-slate-300">
                      {snap.alerts.map((al, i) => (
                        <p key={i} className="flex items-center gap-1.5">
                          <AlertTriangle className="h-3 w-3 text-amber-500 shrink-0" />
                          <span>{al}</span>
                        </p>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Asset Remediation & SLA Action Plan */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <CalendarClock className="h-4 w-4 text-sky-500" />
              Plan de Remediación &amp; SLA ({tasks.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Seguimiento de remediación con plazos SLA, responsable y evidencia de cierre persistida.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={autoGenerating}
              onClick={handleAutoGenerate}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {autoGenerating ? 'Generando...' : 'Auto-generar desde hallazgos'}
            </button>
            <button
              type="button"
              onClick={() => setShowNewForm((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              Nueva tarea
            </button>
          </div>
        </div>

        {showNewForm && (
          <form onSubmit={handleCreateTask} className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 p-5 grid grid-cols-1 md:grid-cols-12 gap-3">
            <input
              type="text"
              required
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Ej: Cerrar puerto 3389 o aplicar parche CVE..."
              className="md:col-span-5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            />
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value as RemediationSeverity)}
              className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="Crítico">Crítico</option>
              <option value="Alto">Alto</option>
              <option value="Medio">Medio</option>
              <option value="Bajo">Bajo</option>
            </select>
            <input
              type="date"
              value={newDueDate}
              onChange={(e) => setNewDueDate(e.target.value)}
              className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={newFramework}
              onChange={(e) => setNewFramework(e.target.value)}
              placeholder="Control ISO/NIST"
              className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="md:col-span-1 rounded-lg bg-sky-600 px-3 py-2 text-xs font-semibold text-white hover:bg-sky-700 cursor-pointer"
            >
              Crear
            </button>
          </form>
        )}

        {tasks.length === 0 ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
            Sin tareas de remediación registradas para este activo. Usa "Auto-generar desde hallazgos" para crear planes SLA automáticamente.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {tasks.map((task) => (
              <div key={task.id} className="px-6 py-4 space-y-2">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
                      <span className={severityTextClass(task.severity)}>{task.severity}</span>
                      <span className="text-slate-300 dark:text-slate-700">·</span>
                      <span className="font-mono text-slate-500 dark:text-slate-400">{task.frameworkRef}</span>
                      <span className="text-slate-300 dark:text-slate-700">·</span>
                      <span
                        className={`inline-flex items-center gap-1 font-mono tabular-nums ${
                          task.isOverdue
                            ? 'font-bold text-rose-600 dark:text-rose-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        <Clock className="h-3 w-3" />
                        SLA {task.dueDate} {task.isOverdue ? '(Vencido)' : ''}
                      </span>
                    </div>
                    <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {task.title}
                    </p>
                    {task.description && (
                      <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{task.description}</p>
                    )}
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <select
                      value={task.status}
                      onChange={(e) => handleStatusChange(task.id, e.target.value as RemediationStatus)}
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-900 dark:text-slate-100"
                    >
                      <option value="Abierto">Abierto</option>
                      <option value="En remediación">En remediación</option>
                      <option value="Mitigado">Mitigado</option>
                      <option value="Riesgo aceptado">Riesgo aceptado</option>
                    </select>
                    <button
                      type="button"
                      onClick={() => {
                        setEditingEvidenceId(editingEvidenceId === task.id ? null : task.id);
                        setEvidenceDraft(task.evidenceNotes || '');
                      }}
                      className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      Evidencia
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteTask(task.id)}
                      className="rounded p-1 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                      aria-label={`Eliminar tarea ${task.title}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {task.evidenceNotes && editingEvidenceId !== task.id && (
                  <p className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                    Evidencia: {task.evidenceNotes}
                  </p>
                )}

                {editingEvidenceId === task.id && (
                  <div className="flex items-center gap-2 pt-1">
                    <input
                      type="text"
                      value={evidenceDraft}
                      onChange={(e) => setEvidenceDraft(e.target.value)}
                      placeholder="Registra ticket, evidencia de parcheo o justificación de aceptación..."
                      className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                    />
                    <button
                      type="button"
                      onClick={() => handleSaveEvidence(task.id)}
                      className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-700 cursor-pointer"
                    >
                      Guardar
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
