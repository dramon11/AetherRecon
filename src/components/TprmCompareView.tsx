import React, { useEffect, useState } from 'react';
import { ArrowLeftRight, Loader2 } from 'lucide-react';
import type { ReconAssetRecord } from '../../shared/types';
import { api } from '../lib/api';
import { ScoreGauge, scoreBarBg, verdictTextClass } from './ScoreGauge';
import { CountryFlag } from './CountryFlag';

interface TprmCompareViewProps {
  assets: ReconAssetRecord[];
}

export const TprmCompareView: React.FC<TprmCompareViewProps> = ({ assets }) => {
  const [idA, setIdA] = useState<string>(assets[0]?.id || '');
  const [idB, setIdB] = useState<string>(assets[1]?.id || assets[0]?.id || '');
  const [assetA, setAssetA] = useState<ReconAssetRecord | null>(null);
  const [assetB, setAssetB] = useState<ReconAssetRecord | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!idA && assets[0]) setIdA(assets[0].id);
    if (!idB && (assets[1] || assets[0])) setIdB((assets[1] || assets[0]).id);
  }, [assets, idA, idB]);

  useEffect(() => {
    if (!idA || !idB) return;
    let cancelled = false;
    setLoading(true);
    Promise.all([api.getAsset(idA), api.getAsset(idB)])
      .then(([resA, resB]) => {
        if (!cancelled) {
          setAssetA(resA.asset);
          setAssetB(resB.asset);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [idA, idB]);

  if (assets.length < 2) {
    return (
      <div className="space-y-6">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-5">
          <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100">
            Comparativa TPRM (Terceros y Proveedores)
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Compara lado a lado la postura de seguridad, país, métricas de exposición y los 10 factores de riesgo de dos activos.
          </p>
        </div>
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] p-10 text-center">
          <ArrowLeftRight className="mx-auto h-8 w-8 text-slate-400" />
          <h2 className="mt-3 font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Necesitas al menos 2 activos en tu Bóveda
          </h2>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Analiza dos dominios o direcciones IP desde el Panel para habilitar la matriz comparativa TPRM de 10 factores.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100">
          Comparativa TPRM
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Evaluación comparativa de riesgo de terceros, proveedores e infraestructura propia sobre los 10 factores de seguridad.
        </p>
      </div>

      {/* Asset Selectors */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
            Activo A (Referencia)
          </label>
          <select
            value={idA}
            onChange={(e) => setIdA(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
          >
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.flag} {a.target} — {a.riskGrade} ({a.riskScore}/100) [{a.ownershipTag}]
              </option>
            ))}
          </select>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
            Activo B (Comparado)
          </label>
          <select
            value={idB}
            onChange={(e) => setIdB(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
          >
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.flag} {a.target} — {a.riskGrade} ({a.riskScore}/100) [{a.ownershipTag}]
              </option>
            ))}
          </select>
        </div>
      </div>

      {loading || !assetA?.payload || !assetB?.payload ? (
        <div className="flex justify-center py-12">
          <Loader2 className="h-6 w-6 animate-spin text-sky-500" />
        </div>
      ) : (
        <>
          {/* Side-by-side Gauges & Key Metrics */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {[assetA, assetB].map((asset, idx) => (
              <div
                key={`${asset.id}-${idx}`}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6"
              >
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {idx === 0 ? 'Activo A' : 'Activo B'} · {asset.ownershipTag} ·{' '}
                      <span className={verdictTextClass(asset.threatVerdict)}>{asset.threatVerdict}</span>
                    </p>
                    <h2 className="mt-1 font-mono text-xl font-bold text-slate-900 dark:text-slate-100 truncate">
                      {asset.target}
                    </h2>
                    <div className="mt-1.5 text-sm text-slate-700 dark:text-slate-300">
                      <CountryFlag
                        code={asset.countryCode}
                        countryName={asset.countryName}
                        city={asset.payload?.geo?.city}
                        size="md"
                        showText
                      />
                    </div>
                    <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
                      {asset.primaryIp || 'Sin IP'} · {asset.payload?.geo?.asn} · {asset.payload?.geo?.org}
                    </p>
                  </div>
                  <ScoreGauge score={asset.riskScore} grade={asset.riskGrade} size={102} />
                </div>

                <div className="mt-5 grid grid-cols-4 gap-2 border-t border-slate-100 dark:border-slate-800 pt-4 text-center">
                  <div>
                    <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                      {asset.openPortsCount}
                    </p>
                    <p className="text-[11px] text-slate-500">Puertos</p>
                  </div>
                  <div>
                    <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                      {asset.cveCount}
                    </p>
                    <p className="text-[11px] text-slate-500">CVEs</p>
                  </div>
                  <div>
                    <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                      {asset.takeoverRiskCount}
                    </p>
                    <p className="text-[11px] text-slate-500">Takeovers</p>
                  </div>
                  <div>
                    <p className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                      {asset.iocCount}
                    </p>
                    <p className="text-[11px] text-slate-500">IOCs</p>
                  </div>
                </div>
              </div>
            ))}
          </div>

          {/* 10-Factor Comparison Matrix */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
            <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Matriz Comparativa de los 10 Factores de Riesgo
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="px-4 py-3">Factor</th>
                    <th className="px-4 py-3 font-mono">{assetA.target}</th>
                    <th className="px-4 py-3 font-mono">{assetB.target}</th>
                    <th className="px-4 py-3 text-right">Diferencia (A − B)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {assetA.payload.factors.map((fA, idx) => {
                    const fB = assetB.payload!.factors[idx];
                    const delta = fA.score - (fB?.score ?? 0);
                    return (
                      <tr key={fA.id}>
                        <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">
                          {fA.id}. {fA.name}
                        </td>
                        <td className="px-4 py-3 min-w-40">
                          <div className="flex items-center gap-2">
                            <div className="h-2 flex-1 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                              <div className={`h-full ${scoreBarBg(fA.score)}`} style={{ width: `${fA.score}%` }} />
                            </div>
                            <span className="font-mono font-semibold tabular-nums w-8 text-right">{fA.score}</span>
                          </div>
                        </td>
                        <td className="px-4 py-3 min-w-40">
                          <div className="flex items-center gap-2">
                            <div className="h-2 flex-1 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                              <div
                                className={`h-full ${scoreBarBg(fB?.score ?? 0)}`}
                                style={{ width: `${fB?.score ?? 0}%` }}
                              />
                            </div>
                            <span className="font-mono font-semibold tabular-nums w-8 text-right">
                              {fB?.score ?? 0}
                            </span>
                          </div>
                        </td>
                        <td className="px-4 py-3 text-right font-mono font-semibold tabular-nums">
                          <span
                            className={
                              delta > 0
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : delta < 0
                                  ? 'text-rose-600 dark:text-rose-400'
                                  : 'text-slate-500'
                            }
                          >
                            {delta > 0 ? `+${delta}` : delta}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
