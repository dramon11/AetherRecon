import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  FileSpreadsheet,
  FileText,
  HelpCircle,
  Loader2,
  RefreshCw,
  Save,
  Search,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import type { OwnershipTag, ReconAssetRecord } from '../../shared/types';
import { api } from '../lib/api';
import { exportAssetExcel, exportAssetPdf } from '../lib/exports';
import {
  ScoreGauge,
  scoreBarBg,
  severityTextClass,
  verdictTextClass,
} from './ScoreGauge';
import { CountryFlag } from './CountryFlag';
import {
  ComplianceTabSection,
  CveKevEpssSection,
  DriftAndSlaTabSection,
  HttpAndRdapSection,
} from './AssetEnterprisePanels';
import { DarkWebDetailSection } from './DarkWebDetailSection';

interface AssetDetailViewProps {
  assetId: string;
  onBack: () => void;
  onSelectCve: (cveId: string) => void;
  onAssetUpdated: (asset: ReconAssetRecord) => void;
  onAssetDeleted: (id: string) => void;
  onRescan: (target: string, tag: OwnershipTag) => Promise<ReconAssetRecord | null>;
}

type DetailTab = 'scoring' | 'network' | 'dns' | 'threats' | 'compliance' | 'drift';

export const AssetDetailView: React.FC<AssetDetailViewProps> = ({
  assetId,
  onBack,
  onSelectCve,
  onAssetUpdated,
  onAssetDeleted,
  onRescan,
}) => {
  const [asset, setAsset] = useState<ReconAssetRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<DetailTab>('scoring');

  const [notes, setNotes] = useState('');
  const [ownershipTag, setOwnershipTag] = useState<OwnershipTag>('Propio');
  const [savingNotes, setSavingNotes] = useState(false);
  const [savedFeedback, setSavedFeedback] = useState(false);
  const [rescanning, setRescanning] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [exportingExcel, setExportingExcel] = useState(false);
  const [subQuery, setSubQuery] = useState('');
  const [showAllSubs, setShowAllSubs] = useState(false);
  const [verifyingPorts, setVerifyingPorts] = useState(false);
  const [portFilter, setPortFilter] = useState<'all' | 'open' | 'filtered' | 'closed' | 'unverified'>('all');
  const [customPortInput, setCustomPortInput] = useState('');
  const [portVerifyFeedback, setPortVerifyFeedback] = useState<{
    kind: 'ok' | 'error';
    message: string;
  } | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .getAsset(assetId)
      .then((res) => {
        if (!cancelled) {
          setAsset(res.asset);
          setNotes(res.asset.analystNotes || '');
          setOwnershipTag(res.asset.ownershipTag);
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Error cargando el activo.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [assetId]);

  const handleSaveNotes = async () => {
    if (!asset) return;
    setSavingNotes(true);
    setSavedFeedback(false);
    try {
      const res = await api.updateAssetNotes(asset.id, notes, ownershipTag);
      const updated: ReconAssetRecord = {
        ...asset,
        analystNotes: res.analystNotes,
        ownershipTag: res.ownershipTag,
        updatedAt: res.updatedAt,
      };
      setAsset(updated);
      onAssetUpdated(updated);
      setSavedFeedback(true);
      setTimeout(() => setSavedFeedback(false), 2500);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudieron guardar las notas.');
    } finally {
      setSavingNotes(false);
    }
  };

  const handleRescanClick = async () => {
    if (!asset) return;
    setRescanning(true);
    try {
      const fresh = await onRescan(asset.target, ownershipTag);
      if (fresh) {
        setAsset(fresh);
      }
    } finally {
      setRescanning(false);
    }
  };

  const handleDeleteClick = async () => {
    if (!asset) return;
    await api.deleteAsset(asset.id);
    onAssetDeleted(asset.id);
  };

  const handleExportPdf = async () => {
    if (!asset) return;
    setExportingPdf(true);
    try {
      await exportAssetPdf(asset);
    } finally {
      setExportingPdf(false);
    }
  };

  const handleExportExcel = async () => {
    if (!asset) return;
    setExportingExcel(true);
    try {
      await exportAssetExcel(asset);
    } finally {
      setExportingExcel(false);
    }
  };

  const handleVerifyPorts = async (extraPorts?: number[]) => {
    if (!asset || verifyingPorts) return;
    setVerifyingPorts(true);
    setPortVerifyFeedback(null);
    try {
      const res = await api.verifyAssetPorts(asset.id, extraPorts);
      setAsset(res.asset);
      onAssetUpdated(res.asset);
      setPortVerifyFeedback({
        kind: 'ok',
        message: `Verificación activa completada (${res.summary.total} evaluados): ${res.summary.open} abiertos, ${res.summary.filtered} filtrados, ${res.summary.closed} cerrados${res.summary.unverified > 0 ? `, ${res.summary.unverified} sin verificar` : ''}. Puntaje actualizado.`,
      });
    } catch (err) {
      setPortVerifyFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'No se pudo completar la verificación de puertos.',
      });
    } finally {
      setVerifyingPorts(false);
    }
  };

  const handleProbeCustomPorts = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = customPortInput
      .split(/[\s,;]+/)
      .map((t) => Number(t.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
    const unique = Array.from(new Set(parsed)).slice(0, 10);
    if (unique.length === 0) {
      setPortVerifyFeedback({
        kind: 'error',
        message: 'Ingresa uno o más puertos válidos entre 1 y 65535 (ej: 22, 443, 3389).',
      });
      return;
    }
    await handleVerifyPorts(unique);
    setCustomPortInput('');
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <Loader2 className="h-7 w-7 animate-spin text-sky-500" />
        <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">Cargando telemetría del activo...</p>
      </div>
    );
  }

  if (error || !asset || !asset.payload) {
    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
        >
          <ArrowLeft className="h-4 w-4" />
          Volver
        </button>
        <div className="rounded-xl border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 p-6 text-sm text-rose-700 dark:text-rose-300">
          {error || 'No se encontraron datos detallados para este activo.'}
        </div>
      </div>
    );
  }

  const p = asset.payload;

  return (
    <div className="space-y-6">
      {/* Top Back & Action Row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 dark:text-slate-300 hover:text-sky-600 dark:hover:text-sky-400 transition-colors cursor-pointer"
        >
          <ArrowLeft className="h-4 w-4" />
          Volver a la Bóveda
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={rescanning}
            onClick={handleRescanClick}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${rescanning ? 'animate-spin' : ''}`} />
            Re-escanear
          </button>

          <button
            type="button"
            disabled={exportingPdf}
            onClick={handleExportPdf}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
          >
            <FileText className="h-3.5 w-3.5 text-rose-500" />
            {exportingPdf ? 'Generando PDF...' : 'Exportar PDF'}
          </button>

          <button
            type="button"
            disabled={exportingExcel}
            onClick={handleExportExcel}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
          >
            <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-500" />
            {exportingExcel ? 'Generando...' : 'Exportar Excel (8 hojas)'}
          </button>

          {confirmDelete ? (
            <div className="inline-flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs">
              <button
                type="button"
                onClick={handleDeleteClick}
                className="font-semibold text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
              >
                Confirmar borrado
              </button>
              <button
                type="button"
                onClick={() => setConfirmDelete(false)}
                className="text-slate-500 hover:underline cursor-pointer"
              >
                Cancelar
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 dark:border-rose-900/60 px-3 py-1.5 text-xs font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Eliminar
            </button>
          )}
        </div>
      </div>

      {/* Asset Executive Header */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2 min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
              <span>{asset.assetType === 'ip' ? 'Dirección IP' : 'Dominio'}</span>
              <span aria-hidden="true">·</span>
              <span>Etiqueta TPRM: {asset.ownershipTag}</span>
              <span aria-hidden="true">·</span>
              <span className={verdictTextClass(asset.threatVerdict)}>{asset.threatVerdict}</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">Analizado {new Date(asset.analyzedAt).toLocaleString('es-ES')}</span>
            </div>

            <h1 className="font-mono text-2xl sm:text-3xl font-bold text-slate-900 dark:text-slate-50 break-all">
              {asset.target}
            </h1>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm text-slate-700 dark:text-slate-300">
              <span className="inline-flex items-center gap-2">
                <CountryFlag
                  code={p.geo.countryCode}
                  countryName={p.geo.countryName}
                  size="lg"
                />
                <span>
                  <strong>{p.geo.countryName}</strong>
                  {p.geo.city && p.geo.city !== 'N/D' && p.geo.city !== 'Desconocida' ? `, ${p.geo.city}` : ''}
                  {p.geo.countryCode ? ` (${p.geo.countryCode})` : ''}
                </span>
              </span>
              <span className="text-slate-300 dark:text-slate-700">|</span>
              <span className="font-mono text-xs">IP: {p.primaryIp || 'No resuelta'}</span>
              <span className="text-slate-300 dark:text-slate-700">|</span>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {p.geo.asn} · {p.geo.org}
              </span>
            </div>

            <div className="pt-3 flex flex-wrap gap-6 text-xs">
              <div>
                <span className="text-slate-500 dark:text-slate-400">Puertos abiertos</span>
                {(() => {
                  const activeOpen = p.shodan.ports.filter((pt) => !pt.state || pt.state === 'Abierto').length;
                  const filteredCnt = p.shodan.ports.filter(
                    (pt) => pt.state === 'Filtrado' || pt.state === 'Cerrado'
                  ).length;
                  return (
                    <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                      {activeOpen}
                      {filteredCnt > 0 && (
                        <span className="ml-1.5 text-[11px] font-normal text-slate-500 dark:text-slate-400">
                          ({filteredCnt} filtr.)
                        </span>
                      )}
                    </p>
                  );
                })()}
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">CVEs públicos</span>
                <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {p.shodan.vulns.length}
                </p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">Subdominios</span>
                <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {p.subdomains.length}
                </p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">Riesgos Takeover</span>
                <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {asset.takeoverRiskCount}
                </p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">IOCs / IPs Comp.</span>
                <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {p.iocs.length} / {p.compromisedIps.length}
                </p>
              </div>
            </div>
          </div>

          <div className="shrink-0 self-start md:self-center">
            <ScoreGauge score={asset.riskScore} grade={asset.riskGrade} size={124} label="Puntaje Global" />
          </div>
        </div>
      </div>

      {/* 6 Detail Tabs */}
      <div className="flex items-center gap-1 overflow-x-auto rounded-lg bg-slate-100 dark:bg-slate-900 p-1">
        {(
          [
            { id: 'scoring', label: 'Scoring (10) + Notas' },
            { id: 'network', label: 'Red, HTTP, RDAP & TLS' },
            { id: 'dns', label: 'DNS & Subdominios' },
            { id: 'threats', label: 'KEV/EPSS & Threat Intel' },
            { id: 'compliance', label: 'Cumplimiento' },
            { id: 'drift', label: 'Drift & SLA' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`flex-1 rounded-md px-3.5 py-2 text-xs sm:text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === tab.id
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: SCORING (10) + NOTES */}
      {activeTab === 'scoring' && (
        <div className="space-y-6">
          {(p.darkWebIntel || p.webObservatory || p.advancedSignals) && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
              <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Telemetría Avanzada (Dark Web, Observatory, RPKI &amp; Correo)
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Señales adicionales integradas al puntaje de 10 factores: infostealers corporativos, auditoría web oficial, validación criptográfica de rutas BGP y endurecimiento de correo.
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800">
                {/* 1. Dark Web & Infostealers (Hudson Rock Cavalier) */}
                <div className="p-5 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      Dark Web &amp; Infostealers
                    </h3>
                    <span className="text-[11px] font-mono text-slate-400">Hudson Rock</span>
                  </div>
                  {p.darkWebIntel?.available ? (
                    <>
                      <div className="grid grid-cols-2 gap-3 text-xs">
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">Empleados expuestos</span>
                          <p
                            className={`mt-0.5 font-mono text-lg font-bold tabular-nums ${
                              p.darkWebIntel.employeesCompromised > 0
                                ? 'text-rose-600 dark:text-rose-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {p.darkWebIntel.employeesCompromised.toLocaleString('es-ES')}
                          </p>
                        </div>
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">Usuarios expuestos</span>
                          <p
                            className={`mt-0.5 font-mono text-lg font-bold tabular-nums ${
                              p.darkWebIntel.usersCompromised > 0
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {p.darkWebIntel.usersCompromised.toLocaleString('es-ES')}
                          </p>
                        </div>
                      </div>
                      <div className="space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                        <p>
                          URLs / Servicios:{' '}
                          <span className="font-mono font-semibold text-slate-800 dark:text-slate-200 tabular-nums">
                            {p.darkWebIntel.totalUrls || p.darkWebIntel.totalCorporateServices}
                          </span>
                          {' · '}
                          Terceros:{' '}
                          <span className="font-mono font-semibold text-slate-800 dark:text-slate-200 tabular-nums">
                            {p.darkWebIntel.thirdPartyDomains}
                          </span>
                          {(p.darkWebIntel.exposedAccountsTotal || p.darkWebIntel.exposedAccounts?.length || 0) > 0 && (
                            <>
                              {' · '}
                              Correos:{' '}
                              <span className="font-mono font-semibold text-rose-600 dark:text-rose-400 tabular-nums">
                                {p.darkWebIntel.exposedAccountsTotal || p.darkWebIntel.exposedAccounts?.length || 0}
                              </span>
                            </>
                          )}
                        </p>
                        {p.darkWebIntel.topStealers.length > 0 && (
                          <p className="truncate">
                            Familias:{' '}
                            <span className="font-mono text-slate-800 dark:text-slate-200">
                              {p.darkWebIntel.topStealers.slice(0, 4).join(', ')}
                            </span>
                          </p>
                        )}
                        {p.darkWebIntel.lastStealerDate && (
                          <p>
                            Última infección:{' '}
                            <span className="font-mono text-slate-700 dark:text-slate-300">
                              {p.darkWebIntel.lastStealerDate.slice(0, 10)}
                            </span>
                          </p>
                        )}
                      </div>
                      {asset.assetType === 'domain' && (
                        <button
                          type="button"
                          onClick={() => {
                            setActiveTab('threats');
                            setTimeout(() => {
                              document
                                .getElementById('darkweb-infostealers-section')
                                ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                            }, 80);
                          }}
                          className="inline-flex items-center gap-1 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer pt-1"
                        >
                          Ver correos, URLs, terceros y verificador
                          <ArrowRight className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </>
                  ) : (
                    <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                      {p.darkWebIntel?.summary || 'Sin datos de infostealers disponibles para este activo.'}
                    </p>
                  )}
                </div>

                {/* 2. Mozilla MDN HTTP Observatory v2 & HSTS Preload */}
                <div className="p-5 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      HTTP Observatory &amp; HSTS
                    </h3>
                    <span className="text-[11px] font-mono text-slate-400">Mozilla MDN</span>
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <div>
                      <span className="text-slate-500 dark:text-slate-400">Grado / Puntaje</span>
                      {p.webObservatory?.observatoryAvailable && p.webObservatory.grade ? (
                        <p
                          className={`mt-0.5 font-mono text-lg font-bold tabular-nums ${
                            (p.webObservatory.score ?? 0) >= 80
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : (p.webObservatory.score ?? 0) >= 55
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-rose-600 dark:text-rose-400'
                          }`}
                        >
                          {p.webObservatory.grade}{' '}
                          <span className="text-xs font-normal text-slate-500 dark:text-slate-400">
                            ({p.webObservatory.score ?? 0}/100)
                          </span>
                        </p>
                      ) : (
                        <p className="mt-0.5 font-mono text-sm font-semibold text-slate-500 dark:text-slate-400">
                          No disponible
                        </p>
                      )}
                    </div>
                    <div>
                      <span className="text-slate-500 dark:text-slate-400">HSTS Preload</span>
                      <p
                        className={`mt-0.5 text-sm font-semibold ${
                          p.webObservatory?.hstsPreloadStatus === 'preloaded'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : p.webObservatory?.hstsPreloadStatus === 'pending'
                              ? 'text-sky-600 dark:text-sky-400'
                              : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {p.webObservatory?.hstsPreloadStatus === 'preloaded'
                          ? 'Preloaded'
                          : p.webObservatory?.hstsPreloadStatus === 'pending'
                            ? 'Pendiente'
                            : p.webObservatory?.hstsPreloadStatus === 'unknown'
                              ? 'No listado'
                              : 'No verificado'}
                      </p>
                    </div>
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400">
                    {p.webObservatory?.observatoryAvailable
                      ? `Pruebas aprobadas: ${p.webObservatory.testsPassed}/${p.webObservatory.testsQuantity} (${p.webObservatory.testsFailed} fallidas en CSP, cookies, HSTS y cabeceras).`
                      : 'Auditoría MDN Observatory aplica a dominios con servidor web accesible.'}
                  </p>
                </div>

                {/* 3. BGP RPKI/ROA & Advanced Email (MTA-STS / BIMI) */}
                <div className="p-5 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      BGP RPKI &amp; Correo Avanzado
                    </h3>
                    <span className="text-[11px] font-mono text-slate-400">RIPEstat / DoH</span>
                  </div>
                  <div className="space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-500 dark:text-slate-400">Validación RPKI / ROA</span>
                      <span
                        className={`font-semibold ${
                          p.advancedSignals?.rpkiStatus === 'valid'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : p.advancedSignals?.rpkiStatus === 'invalid'
                              ? 'text-rose-600 dark:text-rose-400'
                              : p.advancedSignals?.rpkiStatus === 'unknown'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {p.advancedSignals?.rpkiStatus === 'valid'
                          ? 'Válido (ROA)'
                          : p.advancedSignals?.rpkiStatus === 'invalid'
                            ? 'Inválido (Alerta Hijack)'
                            : p.advancedSignals?.rpkiStatus === 'unknown'
                              ? 'Sin ROA'
                              : 'No verificado'}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-500 dark:text-slate-400">MTA-STS (TLS correo)</span>
                      <span
                        className={`font-semibold ${
                          p.advancedSignals?.mtaStsPresent
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {p.assetType === 'domain'
                          ? p.advancedSignals?.mtaStsPresent
                            ? 'Activo'
                            : 'No detectado'
                          : 'N/A (IP)'}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-500 dark:text-slate-400">BIMI (Identidad marca)</span>
                      <span
                        className={`font-semibold ${
                          p.advancedSignals?.bimiPresent
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {p.assetType === 'domain'
                          ? p.advancedSignals?.bimiPresent
                            ? 'Activo'
                            : 'No detectado'
                          : 'N/A (IP)'}
                      </span>
                    </div>
                  </div>
                  {p.advancedSignals?.rpkiPrefix && (
                    <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                      Ruta: {p.advancedSignals.rpkiPrefix} ({p.advancedSignals.rpkiAsn || 'ASN N/D'})
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] divide-y divide-slate-100 dark:divide-slate-800/80">
            <div className="px-6 py-4">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Desglose Multi-Factor de Riesgo (10 Factores)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Ponderación de 0 a 100 con hallazgos reales y acciones de remediación priorizadas.
              </p>
            </div>
            {p.factors.map((f) => (
              <div key={f.id} className="px-6 py-4 space-y-2">
                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {f.id}. {f.name}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Peso {f.weight}% · Estado:{' '}
                      <span
                        className={
                          f.status === 'Óptimo'
                            ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                            : f.status === 'Moderado'
                              ? 'text-amber-600 dark:text-amber-400 font-medium'
                              : 'text-rose-600 dark:text-rose-400 font-semibold'
                        }
                      >
                        {f.status}
                      </span>
                    </p>
                  </div>
                  <span className="font-mono text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums shrink-0">
                    {f.score}/100
                  </span>
                </div>

                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div
                    className={`h-full rounded-full transition-all ${scoreBarBg(f.score)}`}
                    style={{ width: `${f.score}%` }}
                  />
                </div>

                <div className="pt-1 space-y-1 text-xs">
                  {f.findings.map((finding, idx) => (
                    <p key={idx} className="text-slate-700 dark:text-slate-300">
                      <span className="font-medium text-slate-500 dark:text-slate-400">Hallazgo:</span> {finding}
                    </p>
                  ))}
                  {f.recommendations.map((rec, idx) => (
                    <p key={idx} className="text-sky-700 dark:text-sky-400">
                      <span className="font-medium">Recomendación:</span> {rec}
                    </p>
                  ))}
                </div>
              </div>
            ))}
          </div>

          {/* Analyst Notes & TPRM Tag Panel */}
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Notas del Analista &amp; Clasificación TPRM
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Los cambios se guardan automáticamente y se incluyen en los reportes PDF y Excel.
                </p>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Etiqueta de Propiedad / Tercero (TPRM)
                </label>
                <select
                  value={ownershipTag}
                  onChange={(e) => setOwnershipTag(e.target.value as OwnershipTag)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
                >
                  <option value="Propio">Propio</option>
                  <option value="Tercero">Tercero</option>
                  <option value="Proveedor">Proveedor</option>
                  <option value="Crítico">Crítico</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Bitácora de hallazgos y seguimiento
                </label>
                <textarea
                  rows={8}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Documenta tickets de remediación, contacto del proveedor, ventanas de mantenimiento o excepciones aprobadas..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none resize-y"
                />
              </div>

              <button
                type="button"
                disabled={savingNotes}
                onClick={handleSaveNotes}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors cursor-pointer"
              >
                {savedFeedback ? (
                  <>
                    <Check className="h-4 w-4" />
                    Guardado
                  </>
                ) : (
                  <>
                    <Save className="h-4 w-4" />
                    {savingNotes ? 'Guardando...' : 'Guardar notas y etiqueta'}
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
        </div>
      )}

      {/* TAB 2: NETWORK, BGP & TLS */}
      {activeTab === 'network' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Shodan InternetDB + Active TCP/HTTP/Nmap Verified Ports */}
            {(() => {
              const allPorts = p.shodan.ports;
              const openCount = allPorts.filter((pt) => !pt.state || pt.state === 'Abierto').length;
              const filteredCount = allPorts.filter((pt) => pt.state === 'Filtrado').length;
              const closedCount = allPorts.filter((pt) => pt.state === 'Cerrado').length;
              const unverifiedCount = allPorts.filter((pt) => pt.state === 'No verificado').length;
              const filteredList = allPorts.filter((pt) => {
                const st = pt.state || 'Abierto';
                if (portFilter === 'open') return st === 'Abierto';
                if (portFilter === 'filtered') return st === 'Filtrado';
                if (portFilter === 'closed') return st === 'Cerrado';
                if (portFilter === 'unverified') return st === 'No verificado';
                return true;
              });

              return (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                  <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                          Puertos y Servicios — Verificación Activa (TCP / HTTP / Nmap)
                        </h2>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          IP: <span className="font-mono">{p.primaryIp || 'N/D'}</span>
                          {' · '}Tags: {p.shodan.tags.length ? p.shodan.tags.join(', ') : 'Ninguno'}
                          {' · '}Filtrados/cerrados no penalizan el puntaje.
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleVerifyPorts()}
                        disabled={verifyingPorts || !p.primaryIp}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        {verifyingPorts ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Activity className="h-3.5 w-3.5" />
                        )}
                        {verifyingPorts ? 'Verificando en vivo...' : 'Verificar puertos ahora'}
                      </button>
                    </div>

                    {/* Verification summary & interactive filter */}
                    <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                      <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1 text-[11px] font-medium tabular-nums">
                        {(
                          [
                            { id: 'all', label: `Todos (${allPorts.length})` },
                            { id: 'open', label: `Abiertos (${openCount})` },
                            { id: 'filtered', label: `Filtrados (${filteredCount})` },
                            { id: 'closed', label: `Cerrados (${closedCount})` },
                            ...(unverifiedCount > 0 ? [{ id: 'unverified' as const, label: `Sin verificar (${unverifiedCount})` }] : []),
                          ] as const
                        ).map((tab) => (
                          <button
                            key={tab.id}
                            type="button"
                            onClick={() => setPortFilter(tab.id)}
                            className={`rounded-md px-2.5 py-1 transition-colors whitespace-nowrap cursor-pointer ${
                              portFilter === tab.id
                                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                            }`}
                          >
                            {tab.label}
                          </button>
                        ))}
                      </div>

                      {/* Custom port probe form */}
                      <form onSubmit={handleProbeCustomPorts} className="flex items-center gap-1.5">
                        <input
                          type="text"
                          value={customPortInput}
                          onChange={(e) => setCustomPortInput(e.target.value)}
                          placeholder="Probar puerto (ej: 22, 3389)"
                          aria-label="Probar puertos específicos"
                          className="w-44 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
                        />
                        <button
                          type="submit"
                          disabled={verifyingPorts || !p.primaryIp || !customPortInput.trim()}
                          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
                        >
                          Probar
                        </button>
                      </form>
                    </div>

                    {portVerifyFeedback && (
                      <p
                        className={`rounded-lg border px-3 py-2 text-xs ${
                          portVerifyFeedback.kind === 'ok'
                            ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                            : 'border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 text-rose-700 dark:text-rose-300'
                        }`}
                      >
                        {portVerifyFeedback.message}
                      </p>
                    )}
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                          <th className="px-4 py-2.5">Puerto</th>
                          <th className="px-4 py-2.5">Servicio</th>
                          <th className="px-4 py-2.5">Estado Verificado</th>
                          <th className="px-4 py-2.5">Riesgo</th>
                          <th className="px-4 py-2.5">Verificación &amp; Banner</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                        {filteredList.length === 0 ? (
                          <tr>
                            <td colSpan={5} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                              {allPorts.length === 0
                                ? 'Sin puertos expuestos detectados. Usa "Verificar puertos ahora" o prueba un puerto específico.'
                                : 'No hay puertos en esta categoría de estado.'}
                            </td>
                          </tr>
                        ) : (
                          filteredList.map((pt) => {
                            const portState = pt.state || 'Abierto';
                            const stateClass =
                              portState === 'Abierto'
                                ? 'text-rose-600 dark:text-rose-400 font-semibold'
                                : portState === 'Filtrado'
                                  ? 'text-sky-600 dark:text-sky-400 font-semibold'
                                  : portState === 'Cerrado'
                                    ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                                    : 'text-amber-600 dark:text-amber-400 font-medium';
                            const StateIcon =
                              portState === 'Abierto'
                                ? CheckCircle2
                                : portState === 'Filtrado'
                                  ? ShieldCheck
                                  : portState === 'Cerrado'
                                    ? XCircle
                                    : HelpCircle;
                            return (
                              <tr
                                key={pt.port}
                                className={
                                  portState === 'Filtrado' || portState === 'Cerrado'
                                    ? 'opacity-85 bg-slate-50/40 dark:bg-slate-900/25'
                                    : ''
                                }
                              >
                                <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                                  {pt.port}
                                </td>
                                <td className="px-4 py-2.5 text-slate-700 dark:text-slate-300">{pt.service}</td>
                                <td className={`px-4 py-2.5 whitespace-nowrap ${stateClass}`}>
                                  <span className="inline-flex items-center gap-1.5">
                                    <StateIcon className="h-3.5 w-3.5 shrink-0" />
                                    <span>{portState}</span>
                                    {pt.latencyMs != null && pt.latencyMs > 0 ? (
                                      <span className="font-mono text-[10px] font-normal text-slate-400 tabular-nums">
                                        {pt.latencyMs}ms
                                      </span>
                                    ) : null}
                                  </span>
                                </td>
                                <td className={`px-4 py-2.5 whitespace-nowrap ${severityTextClass(pt.risk)}`}>
                                  {pt.risk}
                                </td>
                                <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">
                                  <p>{pt.note}</p>
                                  {pt.banner && (
                                    <p className="text-[11px] font-mono text-sky-700 dark:text-sky-300 mt-0.5 break-all">
                                      Banner: {pt.banner}
                                    </p>
                                  )}
                                  {pt.verificationSource && (
                                    <p className="text-[11px] font-mono text-slate-400 dark:text-slate-500 mt-0.5">
                                      {pt.verificationSource}
                                      {pt.verifiedAt
                                        ? ` · ${new Date(pt.verifiedAt).toLocaleTimeString('es-ES', {
                                            hour: '2-digit',
                                            minute: '2-digit',
                                            second: '2-digit',
                                          })}`
                                        : ''}
                                    </p>
                                  )}
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                  {(p.shodan.cpes.length > 0 || p.shodan.hostnames.length > 0) && (
                    <div className="border-t border-slate-200 dark:border-slate-800 px-6 py-4 space-y-2 text-xs">
                      {p.shodan.hostnames.length > 0 && (
                        <p className="text-slate-600 dark:text-slate-400">
                          <strong className="text-slate-800 dark:text-slate-200">Hostnames:</strong>{' '}
                          <span className="font-mono">{p.shodan.hostnames.join(', ')}</span>
                        </p>
                      )}
                      {p.shodan.cpes.length > 0 && (
                        <p className="text-slate-600 dark:text-slate-400">
                          <strong className="text-slate-800 dark:text-slate-200">CPEs:</strong>{' '}
                          <span className="font-mono">{p.shodan.cpes.join(', ')}</span>
                        </p>
                      )}
                    </div>
                  )}
                </div>
              );
            })()}

            {/* BGP RIPEstat & SSL/TLS */}
            <div className="space-y-6">
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Metadatos de Red &amp; BGP (RIPEstat)
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Enrutamiento global, vecinos ASN y verificación de nodo de salida Tor.
                  </p>
                </div>

                <dl className="grid grid-cols-2 gap-4 text-xs">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Prefijo Anunciado</dt>
                    <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {p.bgp.prefix || 'No anunciado'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">ASNs</dt>
                    <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {p.bgp.asns.length ? p.bgp.asns.join(', ') : p.geo.asn}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Titular / Organización</dt>
                    <dd className="mt-1 text-slate-800 dark:text-slate-200">
                      {p.bgp.holder || p.geo.org}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Nodo de Salida Tor</dt>
                    <dd
                      className={`mt-1 font-semibold ${
                        p.bgp.isTorExit
                          ? 'text-rose-600 dark:text-rose-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {p.bgp.isTorExit ? 'Detectado (Tor Exit)' : 'No detectado'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Vecinos Upstream ({p.bgp.upstreamNeighbors.length})</dt>
                    <dd className="mt-1 font-mono text-slate-700 dark:text-slate-300">
                      {p.bgp.upstreamNeighbors.length ? p.bgp.upstreamNeighbors.join(', ') : 'Sin datos'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Vecinos Downstream ({p.bgp.downstreamNeighbors.length})</dt>
                    <dd className="mt-1 font-mono text-slate-700 dark:text-slate-300">
                      {p.bgp.downstreamNeighbors.length ? p.bgp.downstreamNeighbors.join(', ') : 'Sin datos'}
                    </dd>
                  </div>
                  {p.advancedSignals && (
                    <div className="col-span-2 border-t border-slate-100 dark:border-slate-800 pt-3 flex items-center justify-between">
                      <dt className="text-slate-500 dark:text-slate-400">Validación BGP RPKI / ROA</dt>
                      <dd
                        className={`font-semibold ${
                          p.advancedSignals.rpkiStatus === 'valid'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : p.advancedSignals.rpkiStatus === 'invalid'
                              ? 'text-rose-600 dark:text-rose-400'
                              : p.advancedSignals.rpkiStatus === 'unknown'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {p.advancedSignals.rpkiStatus === 'valid'
                          ? 'Válido (Protegido contra BGP Hijacking)'
                          : p.advancedSignals.rpkiStatus === 'invalid'
                            ? 'Inválido (Alerta de secuestro de prefijo)'
                            : p.advancedSignals.rpkiStatus === 'unknown'
                              ? 'Sin ROA registrado'
                              : 'No verificado'}
                      </dd>
                    </div>
                  )}
                </dl>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Estado SSL/TLS &amp; Certificate Transparency (CT)
                </h2>
                <dl className="grid grid-cols-2 gap-4 text-xs">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Estado del Certificado</dt>
                    <dd className="mt-1 font-semibold text-slate-900 dark:text-slate-100">{p.ssl.status}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Certificados Históricos CT</dt>
                    <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                      {p.ssl.ctCertCount}
                    </dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-slate-500 dark:text-slate-400">Último Emisor</dt>
                    <dd className="mt-1 font-mono text-slate-700 dark:text-slate-300 break-all">
                      {p.ssl.latestIssuer || 'Sin datos CT registrados'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Vencimiento</dt>
                    <dd className="mt-1 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                      {p.ssl.notAfter ? p.ssl.notAfter.slice(0, 10) : 'N/D'}
                      {p.ssl.daysUntilExpiry !== null ? ` (${p.ssl.daysUntilExpiry} días)` : ''}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">HTTPS Accesible</dt>
                    <dd className="mt-1 font-semibold text-slate-800 dark:text-slate-200">
                      {p.ssl.httpsReachable ? 'Sí' : 'No verificado'}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          </div>

          <HttpAndRdapSection
            httpSecurity={p.httpSecurity}
            rdap={p.rdap}
            assetType={asset.assetType}
          />
        </div>
      )}

      {/* TAB 3: DNS & SUBDOMAINS */}
      {activeTab === 'dns' && (
        <div className="space-y-6">
          {p.dns ? (
            <>
              {/* Email Security Audit */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
                  <div className="flex items-center justify-between">
                    <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">SPF</h3>
                    <span className="font-mono text-xs font-bold tabular-nums text-slate-700 dark:text-slate-300">
                      {p.dns.emailSecurity.spf.score}/100
                    </span>
                  </div>
                  <p className="mt-1 text-xs font-medium text-sky-600 dark:text-sky-400">
                    Política: {p.dns.emailSecurity.spf.policy}
                  </p>
                  <p className="mt-2 font-mono text-[11px] text-slate-500 dark:text-slate-400 break-all">
                    {p.dns.emailSecurity.spf.record || 'Sin registro SPF detectado'}
                  </p>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
                  <div className="flex items-center justify-between">
                    <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">DKIM</h3>
                    <span className="font-mono text-xs font-bold tabular-nums text-slate-700 dark:text-slate-300">
                      {p.dns.emailSecurity.dkim.score}/100
                    </span>
                  </div>
                  <p className="mt-1 text-xs font-medium text-sky-600 dark:text-sky-400">
                    {p.dns.emailSecurity.dkim.present
                      ? `Selectores activos: ${p.dns.emailSecurity.dkim.selectorsFound.join(', ')}`
                      : 'Sin selectores comunes detectados'}
                  </p>
                  <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
                    Selectores verificados vía DoH: default, google, selector1, selector2, k1, s1, dkim, mail.
                  </p>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
                  <div className="flex items-center justify-between">
                    <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">DMARC</h3>
                    <span className="font-mono text-xs font-bold tabular-nums text-slate-700 dark:text-slate-300">
                      {p.dns.emailSecurity.dmarc.score}/100
                    </span>
                  </div>
                  <p className="mt-1 text-xs font-medium text-sky-600 dark:text-sky-400">
                    Política: {p.dns.emailSecurity.dmarc.policy}
                  </p>
                  <p className="mt-2 font-mono text-[11px] text-slate-500 dark:text-slate-400 break-all">
                    {p.dns.emailSecurity.dmarc.record || 'Sin registro _dmarc detectado'}
                  </p>
                </div>
              </div>

              {/* DNS Records */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 mb-4">
                  Registros DNS (DoH)
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  {(
                    [
                      ['A', p.dns.a],
                      ['AAAA', p.dns.aaaa],
                      ['MX', p.dns.mx],
                      ['NS', p.dns.ns],
                      ['CAA', p.dns.caa],
                      ['CNAME', p.dns.cname],
                      ['TXT', p.dns.txt],
                    ] as Array<[string, string[]]>
                  ).map(([type, vals]) => (
                    <div key={type} className="border-t border-slate-100 dark:border-slate-800 pt-3">
                      <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {type} ({vals.length})
                      </p>
                      {vals.length === 0 ? (
                        <p className="mt-1 text-slate-400">Sin registros</p>
                      ) : (
                        <ul className="mt-1 space-y-1 font-mono text-[11px] text-slate-600 dark:text-slate-300 break-all">
                          {vals.slice(0, 8).map((v, idx) => (
                            <li key={idx}>{v}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 text-sm text-slate-500 dark:text-slate-400">
              Este objetivo es una dirección IP. Los registros DNS de zona y correo (MX/SPF/DKIM/DMARC) aplican a dominios; todos los subdominios y hostnames asociados a esta IP se enumeran a continuación.
            </div>
          )}

          {/* Subdomains & Takeovers */}
          {(() => {
            const q = subQuery.trim().toLowerCase();
            const filteredSubs = q
              ? p.subdomains.filter(
                  (s) =>
                    s.hostname.toLowerCase().includes(q) ||
                    s.source.toLowerCase().includes(q) ||
                    (s.resolvedIp || '').toLowerCase().includes(q) ||
                    (s.cname || '').toLowerCase().includes(q)
                )
              : p.subdomains;
            const visibleSubs = showAllSubs ? filteredSubs : filteredSubs.slice(0, 60);

            return (
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                      Subdominios y Hostnames de la IP / Dominio ({p.subdomains.length})
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Descubrimiento pasivo combinado: Shodan InternetDB, Reverse DNS (PTR), Reverse IP, OTX Passive DNS, crt.sh y HackerTarget, con detección de CNAME colgantes.
                    </p>
                  </div>
                  {p.subdomains.length > 0 && (
                    <div className="relative w-full sm:w-64 shrink-0">
                      <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
                      <input
                        type="text"
                        value={subQuery}
                        onChange={(e) => setSubQuery(e.target.value)}
                        placeholder="Filtrar subdominio, IP o fuente..."
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
                      />
                    </div>
                  )}
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">Subdominio / Hostname</th>
                        <th className="px-4 py-2.5">Fuente</th>
                        <th className="px-4 py-2.5">IP Resuelta</th>
                        <th className="px-4 py-2.5">CNAME</th>
                        <th className="px-4 py-2.5">Takeover</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {visibleSubs.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                            {p.subdomains.length === 0
                              ? 'No se encontraron subdominios ni hostnames públicos para esta IP o dominio.'
                              : 'Ningún subdominio coincide con el filtro ingresado.'}
                          </td>
                        </tr>
                      ) : (
                        visibleSubs.map((sub) => (
                          <tr key={sub.hostname}>
                            <td className="px-4 py-2.5 font-mono text-slate-900 dark:text-slate-100">{sub.hostname}</td>
                            <td className="px-4 py-2.5 text-slate-500 dark:text-slate-400 whitespace-nowrap">{sub.source}</td>
                            <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">{sub.resolvedIp || '—'}</td>
                            <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400 break-all">{sub.cname || '—'}</td>
                            <td className="px-4 py-2.5 whitespace-nowrap">
                              {sub.takeoverRisk ? (
                                <span className="inline-flex items-center gap-1 font-semibold text-rose-600 dark:text-rose-400">
                                  <AlertTriangle className="h-3.5 w-3.5" />
                                  Posible Takeover ({sub.takeoverProvider})
                                </span>
                              ) : (
                                <span className="text-slate-500 dark:text-slate-400">Sin riesgo</span>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                {filteredSubs.length > 60 && (
                  <div className="border-t border-slate-200 dark:border-slate-800 px-6 py-3 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>
                      Mostrando {visibleSubs.length} de {filteredSubs.length} subdominios
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowAllSubs((v) => !v)}
                      className="font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      {showAllSubs ? 'Mostrar menos' : `Ver todos (${filteredSubs.length})`}
                    </button>
                  </div>
                )}
              </div>
            );
          })()}
        </div>
      )}

      {/* TAB 4: CVES (CISA KEV + EPSS) & THREAT INTEL */}
      {activeTab === 'threats' && (
        <div className="space-y-6">
          <CveKevEpssSection
            assetId={asset.id}
            target={asset.target}
            vulns={p.shodan.vulns}
            cveIntel={p.cveIntel}
            onSelectCve={onSelectCve}
          />

          <DarkWebDetailSection
            targetDomain={asset.target}
            darkWebIntel={p.darkWebIntel}
            assetType={asset.assetType}
            onRescan={handleRescanClick}
            rescanning={rescanning}
          />

          {/* Compromised IPs & Correlated IOCs */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
            <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                IPs Comprometidas &amp; IOCs Correlacionados ({p.iocs.length})
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Correlación en tiempo real contra los 8 feeds abiertos de amenazas (incl. OpenPhish), URLhaus y CVEs detectados.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="px-4 py-2.5">Indicador</th>
                    <th className="px-4 py-2.5">Categoría</th>
                    <th className="px-4 py-2.5">País</th>
                    <th className="px-4 py-2.5">Severidad</th>
                    <th className="px-4 py-2.5">Fuentes</th>
                    <th className="px-4 py-2.5">Detalle</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {p.iocs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-emerald-600 dark:text-emerald-400">
                        Sin IPs comprometidas ni IOCs maliciosos detectados para este activo.
                      </td>
                    </tr>
                  ) : (
                    p.iocs.map((ioc) => (
                      <tr key={ioc.id}>
                        <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {ioc.type === 'cve' ? (
                            <button
                              type="button"
                              onClick={() => onSelectCve(ioc.indicator)}
                              className="text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                            >
                              {ioc.indicator}
                            </button>
                          ) : (
                            ioc.indicator
                          )}
                        </td>
                        <td className="px-4 py-2.5">
                          <span className={ioc.isCompromisedIp ? 'font-semibold text-rose-600 dark:text-rose-400' : 'text-slate-700 dark:text-slate-300'}>
                            {ioc.isCompromisedIp ? 'IP Comprometida' : ioc.category}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 whitespace-nowrap text-slate-700 dark:text-slate-300">
                          <CountryFlag
                            code={ioc.countryCode}
                            countryName={ioc.countryName}
                            size="sm"
                            showText
                          />
                        </td>
                        <td className={`px-4 py-2.5 ${severityTextClass(ioc.severity)}`}>{ioc.severity}</td>
                        <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">{ioc.sources.join(', ')}</td>
                        <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">{ioc.description}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* DNSBL + External Threat APIs + Data Breaches */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Reputación DNSBL y APIs Externas
              </h2>
              <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                {p.dnsbl.map((d) => (
                  <div key={d.zone} className="py-2.5 flex items-center justify-between gap-4">
                    <div>
                      <p className="font-medium text-slate-900 dark:text-slate-100">{d.provider}</p>
                      <p className="font-mono text-[11px] text-slate-500">{d.zone}</p>
                    </div>
                    <span
                      className={
                        d.listed
                          ? 'font-semibold text-rose-600 dark:text-rose-400'
                          : 'font-medium text-emerald-600 dark:text-emerald-400'
                      }
                    >
                      {d.listed ? `Listado (${d.response})` : 'Limpio'}
                    </span>
                  </div>
                ))}
                {p.externalIntel.map((ext) => (
                  <div key={ext.provider} className="py-2.5 flex items-start justify-between gap-4">
                    <div>
                      <p className="font-medium text-slate-900 dark:text-slate-100">{ext.provider}</p>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">{ext.details}</p>
                    </div>
                    <span className="shrink-0 font-medium text-slate-700 dark:text-slate-300">{ext.verdict}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Historial de Filtraciones / Data Breaches
                </h2>
                <span className="text-xs text-slate-500 dark:text-slate-400">Fuente: {p.breaches.source}</span>
              </div>
              {p.breaches.breaches.length === 0 ? (
                <p className="text-sm text-emerald-600 dark:text-emerald-400">
                  No se encontraron filtraciones públicas asociadas a este objetivo.
                </p>
              ) : (
                <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                  {p.breaches.breaches.map((b, idx) => (
                    <div key={idx} className="py-3">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{b.name}</span>
                        <span className="font-mono text-slate-500">{b.date || 'Fecha N/D'}</span>
                      </div>
                      {b.records && (
                        <p className="mt-0.5 text-slate-500 dark:text-slate-400">
                          Registros expuestos: {b.records}
                        </p>
                      )}
                      {b.dataClasses && b.dataClasses.length > 0 && (
                        <p className="mt-1 text-slate-600 dark:text-slate-300">
                          Datos: {b.dataClasses.join(', ')}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: COMPLIANCE MAPPING */}
      {activeTab === 'compliance' && <ComplianceTabSection compliance={p.compliance} />}

      {/* TAB 6: ATTACK SURFACE DRIFT & REMEDIATION SLA */}
      {activeTab === 'drift' && <DriftAndSlaTabSection asset={asset} />}
    </div>
  );
};
