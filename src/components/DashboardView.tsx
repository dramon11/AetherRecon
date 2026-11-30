import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Globe,
  Loader2,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { OwnershipTag, ReconAssetRecord } from '../../shared/types';
import { ScoreGauge, verdictTextClass } from './ScoreGauge';
import { CountryFlag } from './CountryFlag';

interface DashboardViewProps {
  assets: ReconAssetRecord[];
  scanning: boolean;
  scanProgress: { current: number; total: number; target: string } | null;
  scanErrors: string[];
  onScanTargets: (targets: string[], tag: OwnershipTag) => Promise<void>;
  onOpenAsset: (id: string) => void;
  onDeleteAsset: (id: string) => Promise<void>;
  onGoVault: () => void;
}

const OWNERSHIP_TAGS: OwnershipTag[] = ['Propio', 'Tercero', 'Proveedor', 'Crítico'];

export const DashboardView: React.FC<DashboardViewProps> = ({
  assets,
  scanning,
  scanProgress,
  scanErrors,
  onScanTargets,
  onOpenAsset,
  onDeleteAsset,
  onGoVault,
}) => {
  const [inputTargets, setInputTargets] = useState('');
  const [selectedTag, setSelectedTag] = useState<OwnershipTag>('Propio');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const avgScore = assets.length
    ? Math.round(assets.reduce((acc, a) => acc + a.riskScore, 0) / assets.length)
    : 0;
  const compromisedCount = assets.filter((a) => a.threatVerdict === 'Comprometido').length;
  const totalCves = assets.reduce((acc, a) => acc + a.cveCount, 0);
  const totalTakeovers = assets.reduce((acc, a) => acc + a.takeoverRiskCount, 0);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const targets = inputTargets
      .split(/[\n,;]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    if (targets.length === 0) return;
    await onScanTargets(targets, selectedTag);
    setInputTargets('');
  };

  return (
    <div className="space-y-8">
      {/* Main Brand Header + Required Credit */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-6">
        <div>
          <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            AetherRecon
          </h1>
          <p className="mt-1 text-sm font-medium text-sky-600 dark:text-sky-400">
            Creado por Dionicio Hilario
          </p>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
            Inteligencia de superficie de ataque externa (EASM), evaluación de terceros (TPRM), correlación de amenazas y telemetría
          </p>
        </div>
      </div>

      {/* Global KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Activos en Bóveda</span>
            <Globe className="h-4 w-4 text-sky-500" />
          </div>
          <p className="mt-2.5 font-display text-3xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
            {assets.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            IPs y dominios almacenados en el inventario
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Puntaje Promedio</span>
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
          </div>
          <p className="mt-2.5 font-display text-3xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
            {assets.length ? `${avgScore}/100` : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Modelo multi-factor de 10 dimensiones
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Activos Comprometidos</span>
            <ShieldAlert className="h-4 w-4 text-rose-500" />
          </div>
          <p className="mt-2.5 font-display text-3xl font-bold text-rose-600 dark:text-rose-400 tabular-nums">
            {compromisedCount}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Detectados en feeds de amenazas / DNSBL
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>CVEs y Takeovers</span>
            <AlertTriangle className="h-4 w-4 text-amber-500" />
          </div>
          <p className="mt-2.5 font-display text-3xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
            {totalCves} <span className="text-base font-normal text-slate-400">/</span> {totalTakeovers}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Vulnerabilidades públicas / CNAME colgantes
          </p>
        </div>
      </div>

      {/* Multi-Target Recon Scanner */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              Escáner Multi-Objetivo EASM / TPRM
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Ingresa una IP pública, un dominio o una lista separada por comas o saltos de línea. Las direcciones privadas/locales están bloqueadas automáticamente.
            </p>
          </div>
          <div className="flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1 shrink-0">
            {OWNERSHIP_TAGS.map((tag) => (
              <button
                key={tag}
                type="button"
                onClick={() => setSelectedTag(tag)}
                className={`rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  selectedTag === tag
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {tag}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <textarea
            rows={2}
            value={inputTargets}
            onChange={(e) => setInputTargets(e.target.value)}
            placeholder="Ejemplo: cloudflare.com, 1.1.1.1, github.com (uno o varios objetivos)"
            disabled={scanning}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 px-4 py-3 font-mono text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none resize-y"
          />

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>Pruebas rápidas:</span>
              {['1.1.1.1', 'cloudflare.com', 'github.com'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => setInputTargets(sample)}
                  className="font-mono text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>

            <button
              type="submit"
              disabled={scanning || !inputTargets.trim()}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-sky-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Analizando {scanProgress ? `(${scanProgress.current}/${scanProgress.total})` : '...'}
                </>
              ) : (
                <>
                  <Radar className="h-4 w-4" />
                  Iniciar Análisis OSINT
                </>
              )}
            </button>
          </div>

          {scanning && scanProgress && (
            <div className="rounded-lg border border-sky-200 dark:border-sky-900/50 bg-sky-50 dark:bg-sky-950/20 px-4 py-2.5 text-xs text-sky-800 dark:text-sky-300 flex items-center justify-between gap-4">
              <span>
                Enriqueciendo <strong className="font-mono">{scanProgress.target}</strong> (Shodan InternetDB, Geo/ASN, DoH, crt.sh, DNSBL, RIPEstat BGP, Threat Feeds)...
              </span>
              <span className="font-mono tabular-nums shrink-0">
                {scanProgress.current}/{scanProgress.total}
              </span>
            </div>
          )}

          {scanErrors.length > 0 && (
            <div className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 px-4 py-3 text-xs text-rose-700 dark:text-rose-300 space-y-1">
              {scanErrors.map((err, i) => (
                <p key={i}>{err}</p>
              ))}
            </div>
          )}
        </form>
      </section>

      {/* Recent Analyzed Assets */}
      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              Activos Analizados Recientemente
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Haz clic en cualquier activo para explorar el desglose de 10 factores, BGP, subdominios y Threat Intel.
            </p>
          </div>
          {assets.length > 0 && (
            <button
              type="button"
              onClick={onGoVault}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              Ver toda la Bóveda ({assets.length})
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {assets.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] p-10 text-center">
            <Radar className="mx-auto h-8 w-8 text-slate-400" />
            <h3 className="mt-3 font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Tu bóveda de reconocimiento está vacía
            </h3>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400 max-w-md mx-auto">
              Ingresa una dirección IP pública o dominio corporativo en el escáner superior para generar tu primer informe EASM/TPRM de 10 factores.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {assets.slice(0, 6).map((asset) => (
              <div
                key={asset.id}
                className="group rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 hover:border-sky-500/50 transition-colors flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <button
                      type="button"
                      onClick={() => onOpenAsset(asset.id)}
                      className="text-left min-w-0 flex-1 cursor-pointer"
                    >
                      <h3 className="font-mono text-base font-semibold text-slate-900 dark:text-slate-100 truncate group-hover:text-sky-600 dark:group-hover:text-sky-400 transition-colors">
                        {asset.target}
                      </h3>
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 truncate">
                        {asset.assetType === 'ip' ? 'IP' : 'Dominio'} · {asset.ownershipTag} ·{' '}
                        <span className={verdictTextClass(asset.threatVerdict)}>{asset.threatVerdict}</span>
                      </p>
                    </button>

                    <ScoreGauge score={asset.riskScore} grade={asset.riskGrade} size={58} />
                  </div>

                  {/* Country flag + country + city always visible */}
                  <div className="mt-4 flex items-center justify-between text-xs text-slate-600 dark:text-slate-300 border-t border-slate-100 dark:border-slate-800/80 pt-3">
                    <CountryFlag
                      code={asset.countryCode}
                      countryName={asset.countryName}
                      city={asset.city}
                      size="md"
                      showText
                    />
                    <span className="font-mono text-slate-500 dark:text-slate-400 shrink-0 ml-2">
                      {asset.primaryIp || '—'}
                    </span>
                  </div>

                  <div className="mt-3 grid grid-cols-4 gap-2 text-center border-t border-slate-100 dark:border-slate-800/80 pt-3">
                    <div>
                      <p className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                        {asset.openPortsCount}
                      </p>
                      <p className="text-[11px] text-slate-500">Puertos</p>
                    </div>
                    <div>
                      <p className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                        {asset.cveCount}
                      </p>
                      <p className="text-[11px] text-slate-500">CVEs</p>
                    </div>
                    <div>
                      <p className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                        {asset.subdomainCount}
                      </p>
                      <p className="text-[11px] text-slate-500">Subdom.</p>
                    </div>
                    <div>
                      <p className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                        {asset.iocCount}
                      </p>
                      <p className="text-[11px] text-slate-500">IOCs</p>
                    </div>
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between border-t border-slate-100 dark:border-slate-800/80 pt-3">
                  <button
                    type="button"
                    onClick={() => onOpenAsset(asset.id)}
                    className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                  >
                    Abrir análisis detallado
                  </button>

                  {confirmDeleteId === asset.id ? (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={async () => {
                          await onDeleteAsset(asset.id);
                          setConfirmDeleteId(null);
                        }}
                        className="text-xs font-semibold text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                      >
                        Confirmar
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(null)}
                        className="text-xs text-slate-500 hover:underline cursor-pointer"
                      >
                        Cancelar
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(asset.id)}
                      className="rounded p-1 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 transition-colors cursor-pointer"
                      title="Eliminar activo de la bóveda"
                      aria-label={`Eliminar ${asset.target}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
