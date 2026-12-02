import React, { useMemo, useState } from 'react';
import { FileSpreadsheet, FileText, Loader2, RefreshCw, Search, Trash2 } from 'lucide-react';
import type { OwnershipTag, ReconAssetRecord, RiskGrade } from '../../shared/types';
import { api } from '../lib/api';
import { exportVaultPortfolioExcel, exportVaultPortfolioPdf } from '../lib/exports';
import { ScoreGauge, verdictTextClass } from './ScoreGauge';
import { CountryFlag } from './CountryFlag';

interface VaultViewProps {
  assets: ReconAssetRecord[];
  scanning: boolean;
  onOpenAsset: (id: string) => void;
  onRescanAsset: (target: string, tag: OwnershipTag) => Promise<void>;
  onDeleteAsset: (id: string) => Promise<void>;
}

export const VaultView: React.FC<VaultViewProps> = ({
  assets,
  scanning,
  onOpenAsset,
  onRescanAsset,
  onDeleteAsset,
}) => {
  const [query, setQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | 'ip' | 'domain'>('all');
  const [tagFilter, setTagFilter] = useState<'all' | OwnershipTag>('all');
  const [gradeFilter, setGradeFilter] = useState<'all' | RiskGrade>('all');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [rescanningId, setRescanningId] = useState<string | null>(null);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [exportingExcel, setExportingExcel] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return assets.filter((a) => {
      if (typeFilter !== 'all' && a.assetType !== typeFilter) return false;
      if (tagFilter !== 'all' && a.ownershipTag !== tagFilter) return false;
      if (gradeFilter !== 'all' && a.riskGrade !== gradeFilter) return false;
      if (!q) return true;
      return (
        a.target.toLowerCase().includes(q) ||
        a.primaryIp.toLowerCase().includes(q) ||
        a.countryName.toLowerCase().includes(q) ||
        a.countryCode.toLowerCase().includes(q) ||
        (a.org || '').toLowerCase().includes(q) ||
        (a.analystNotes || '').toLowerCase().includes(q)
      );
    });
  }, [assets, query, typeFilter, tagFilter, gradeFilter]);

  const hasActiveFilters =
    Boolean(query.trim()) || typeFilter !== 'all' || tagFilter !== 'all' || gradeFilter !== 'all';

  const buildScopeLabel = (): string | undefined => {
    if (!hasActiveFilters) return undefined;
    const parts: string[] = [];
    if (typeFilter !== 'all') parts.push(typeFilter === 'ip' ? 'Solo IPs' : 'Solo Dominios');
    if (tagFilter !== 'all') parts.push(`Etiqueta: ${tagFilter}`);
    if (gradeFilter !== 'all') parts.push(`Grado ${gradeFilter}`);
    if (query.trim()) parts.push(`Búsqueda: "${query.trim()}"`);
    return parts.join(' · ');
  };

  const fetchFullAssetsForExport = async (): Promise<ReconAssetRecord[]> => {
    const res = await api.listAssets(true);
    if (!hasActiveFilters) return res.assets;
    const visibleIds = new Set(filtered.map((a) => a.id));
    return res.assets.filter((a) => visibleIds.has(a.id));
  };

  const handleExportPdf = async () => {
    if (filtered.length === 0 || exportingPdf) return;
    setExportingPdf(true);
    setExportError(null);
    try {
      const fullList = await fetchFullAssetsForExport();
      await exportVaultPortfolioPdf(fullList, buildScopeLabel());
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'No se pudo generar el informe PDF.');
    } finally {
      setExportingPdf(false);
    }
  };

  const handleExportExcel = async () => {
    if (filtered.length === 0 || exportingExcel) return;
    setExportingExcel(true);
    setExportError(null);
    try {
      const fullList = await fetchFullAssetsForExport();
      await exportVaultPortfolioExcel(fullList, buildScopeLabel());
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'No se pudo generar el informe Excel.');
    } finally {
      setExportingExcel(false);
    }
  };

  const handleRescan = async (asset: ReconAssetRecord) => {
    setRescanningId(asset.id);
    try {
      await onRescanAsset(asset.target, asset.ownershipTag);
    } finally {
      setRescanningId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100">
            Bóveda de Activos
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Busca por IP, dominio, país, organización o notas del analista. Genera informes ejecutivos consolidados en PDF y Excel.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportPdf}
            disabled={exportingPdf || exportingExcel || filtered.length === 0}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
            title={
              hasActiveFilters
                ? `Exportar informe ejecutivo PDF de ${filtered.length} activo(s) filtrado(s)`
                : `Exportar informe ejecutivo PDF de todos los activos (${assets.length})`
            }
          >
            {exportingPdf ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <FileText className="h-3.5 w-3.5" />
            )}
            {exportingPdf ? 'Generando PDF...' : `Informe PDF (${filtered.length})`}
          </button>

          <button
            type="button"
            onClick={handleExportExcel}
            disabled={exportingExcel || exportingPdf || filtered.length === 0}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
            title={
              hasActiveFilters
                ? `Exportar libro Excel de ${filtered.length} activo(s) filtrado(s)`
                : `Exportar libro Excel completo de todos los activos (${assets.length})`
            }
          >
            {exportingExcel ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            )}
            {exportingExcel ? 'Generando Excel...' : `Informe Excel (${filtered.length})`}
          </button>
        </div>
      </div>

      {exportError && (
        <p
          role="alert"
          className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 px-4 py-2.5 text-xs text-rose-700 dark:text-rose-300"
        >
          {exportError}
        </p>
      )}

      {/* Filters Toolbar */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
        <div className="md:col-span-5 relative">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Buscar IP, dominio, país, organización o notas..."
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] pl-9 pr-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="md:col-span-3 flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1">
          {(['all', 'ip', 'domain'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTypeFilter(t)}
              className={`flex-1 rounded-md px-2 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                typeFilter === t
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {t === 'all' ? 'Todos' : t === 'ip' ? 'IPs' : 'Dominios'}
            </button>
          ))}
        </div>

        <div className="md:col-span-2">
          <select
            value={tagFilter}
            onChange={(e) => setTagFilter(e.target.value as 'all' | OwnershipTag)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
            aria-label="Filtrar por etiqueta TPRM"
          >
            <option value="all">Todas las etiquetas</option>
            <option value="Propio">Propio</option>
            <option value="Tercero">Tercero</option>
            <option value="Proveedor">Proveedor</option>
            <option value="Crítico">Crítico</option>
          </select>
        </div>

        <div className="md:col-span-2">
          <select
            value={gradeFilter}
            onChange={(e) => setGradeFilter(e.target.value as 'all' | RiskGrade)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
            aria-label="Filtrar por grado"
          >
            <option value="all">Todos los grados</option>
            <option value="A">Grado A</option>
            <option value="B">Grado B</option>
            <option value="C">Grado C</option>
            <option value="D">Grado D</option>
            <option value="F">Grado F</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
              <th className="px-4 py-3">Objetivo</th>
              <th className="px-4 py-3">País y Ubicación</th>
              <th className="px-4 py-3">Etiqueta</th>
              <th className="px-4 py-3 text-center">Evaluación</th>
              <th className="px-4 py-3">Veredicto</th>
              <th className="px-4 py-3 text-right">Puertos / CVEs / IOCs</th>
              <th className="px-4 py-3 text-right">Acciones</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-12 text-center text-sm text-slate-500 dark:text-slate-400">
                  No se encontraron activos que coincidan con los filtros seleccionados.
                </td>
              </tr>
            ) : (
              filtered.map((asset) => (
                <tr
                  key={asset.id}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <td className="px-4 py-3.5">
                    <button
                      type="button"
                      onClick={() => onOpenAsset(asset.id)}
                      className="text-left group cursor-pointer"
                    >
                      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 group-hover:text-sky-600 dark:group-hover:text-sky-400">
                        {asset.target}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400">
                        {asset.assetType === 'ip' ? 'IP' : 'Dominio'} · {asset.primaryIp || 'Sin IP'} {asset.org ? `· ${asset.org}` : ''}
                      </div>
                    </button>
                  </td>
                  <td className="px-4 py-3.5 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    <CountryFlag
                      code={asset.countryCode}
                      countryName={asset.countryName}
                      city={asset.city}
                      size="md"
                      showText
                    />
                  </td>
                  <td className="px-4 py-3.5 text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {asset.ownershipTag}
                  </td>
                  <td className="px-4 py-2.5 text-center whitespace-nowrap">
                    <ScoreGauge score={asset.riskScore} grade={asset.riskGrade} size={46} />
                  </td>
                  <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                    <span className={verdictTextClass(asset.threatVerdict)}>{asset.threatVerdict}</span>
                  </td>
                  <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
                    {asset.openPortsCount} / {asset.cveCount} / {asset.iocCount}
                  </td>
                  <td className="px-4 py-3.5 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onOpenAsset(asset.id)}
                        className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                      >
                        Detalle
                      </button>
                      <button
                        type="button"
                        disabled={scanning || rescanningId === asset.id}
                        onClick={() => handleRescan(asset)}
                        className="rounded p-1.5 text-slate-500 hover:text-sky-600 dark:hover:text-sky-400 disabled:opacity-40 cursor-pointer"
                        title="Re-escanear objetivo"
                        aria-label={`Re-escanear ${asset.target}`}
                      >
                        <RefreshCw className={`h-3.5 w-3.5 ${rescanningId === asset.id ? 'animate-spin' : ''}`} />
                      </button>
                      {confirmDeleteId === asset.id ? (
                        <span className="inline-flex items-center gap-1.5 text-xs">
                          <button
                            type="button"
                            onClick={async () => {
                              await onDeleteAsset(asset.id);
                              setConfirmDeleteId(null);
                            }}
                            className="font-semibold text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                          >
                            Eliminar
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="text-slate-500 hover:underline cursor-pointer"
                          >
                            No
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(asset.id)}
                          className="rounded p-1.5 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                          title="Eliminar de la bóveda"
                          aria-label={`Eliminar ${asset.target}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
