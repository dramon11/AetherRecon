import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Loader2,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type {
  NetFlowAnalysisResponse,
  OwnershipTag,
  ThreatsOverviewResponse,
} from '../../shared/types';
import { api } from '../lib/api';
import { severityTextClass } from './ScoreGauge';
import { CountryFlag } from './CountryFlag';

interface ThreatsNetFlowViewProps {
  onQuickAnalyzeTarget: (target: string, tag: OwnershipTag) => Promise<void>;
  onSelectCve: (cveId: string) => void;
  scanning: boolean;
}

type SubTab = 'intel' | 'netflow';
type IocFilter = 'all' | 'compromised' | 'Crítico' | 'Alto' | 'Medio';

export const ThreatsNetFlowView: React.FC<ThreatsNetFlowViewProps> = ({
  onQuickAnalyzeTarget,
  onSelectCve,
  scanning,
}) => {
  const [subTab, setSubTab] = useState<SubTab>('intel');
  const [overview, setOverview] = useState<ThreatsOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [iocFilter, setIocFilter] = useState<IocFilter>('all');
  const [iocSearch, setIocSearch] = useState('');

  // NetFlow Analyzer state
  const [netflowInput, setNetflowInput] = useState('');
  const [analyzingFlow, setAnalyzingFlow] = useState(false);
  const [flowError, setFlowError] = useState<string | null>(null);
  const [flowResult, setFlowResult] = useState<NetFlowAnalysisResponse | null>(null);

  const loadOverview = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getThreatsOverview();
      setOverview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error cargando feeds de amenazas.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadOverview();
  }, []);

  const handleSync = async () => {
    setSyncing(true);
    setError(null);
    try {
      const data = await api.syncThreatFeeds();
      setOverview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error sincronizando feeds.');
    } finally {
      setSyncing(false);
    }
  };

  const filteredIocs = useMemo(() => {
    if (!overview) return [];
    const q = iocSearch.trim().toLowerCase();
    return overview.iocs.filter((ioc) => {
      if (iocFilter === 'compromised' && !ioc.isCompromisedIp) return false;
      if ((iocFilter === 'Crítico' || iocFilter === 'Alto' || iocFilter === 'Medio') && ioc.severity !== iocFilter) {
        return false;
      }
      if (!q) return true;
      return (
        ioc.indicator.toLowerCase().includes(q) ||
        ioc.sources.join(' ').toLowerCase().includes(q) ||
        (ioc.malwareFamily || '').toLowerCase().includes(q) ||
        ioc.countryName.toLowerCase().includes(q)
      );
    });
  }, [overview, iocFilter, iocSearch]);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setNetflowInput(reader.result);
      }
    };
    reader.readAsText(file);
  };

  const handleLoadSampleNetFlow = () => {
    const sampleBadIp = overview?.compromisedIps?.[0]?.ip || '185.220.101.1';
    const baseTs = Date.now() - 600_000;
    const rows = [
      'src_ip,dst_ip,dst_port,protocol,bytes,packets,timestamp',
      // Beaconing to an active compromised IP from live feeds
      `10.10.2.15,${sampleBadIp},443,TCP,1840,12,${new Date(baseTs).toISOString()}`,
      `10.10.2.15,${sampleBadIp},443,TCP,1860,12,${new Date(baseTs + 60_000).toISOString()}`,
      `10.10.2.15,${sampleBadIp},443,TCP,1820,12,${new Date(baseTs + 120_000).toISOString()}`,
      `10.10.2.15,${sampleBadIp},443,TCP,1850,12,${new Date(baseTs + 180_000).toISOString()}`,
      `10.10.2.15,${sampleBadIp},443,TCP,1845,12,${new Date(baseTs + 240_000).toISOString()}`,
      // Exfiltration to external IP
      `10.10.4.22,91.198.174.192,443,TCP,42500000,31200,${new Date(baseTs + 260_000).toISOString()}`,
      // Lateral movement on critical ports
      `10.10.2.15,10.10.2.50,445,TCP,64200,90,${new Date(baseTs + 270_000).toISOString()}`,
      `10.10.2.15,10.10.2.51,3389,TCP,48100,72,${new Date(baseTs + 280_000).toISOString()}`,
      // Port scan from single source
      ...([21, 22, 23, 25, 80, 135, 139, 443, 445, 3306, 3389, 6379].map(
        (port, idx) =>
          `10.10.9.88,10.10.1.10,${port},TCP,128,2,${new Date(baseTs + 300_000 + idx * 1000).toISOString()}`
      )),
    ];
    setNetflowInput(rows.join('\n'));
  };

  const handleAnalyzeNetFlow = async () => {
    setFlowError(null);
    setAnalyzingFlow(true);
    try {
      const res = await api.analyzeNetFlow(netflowInput);
      setFlowResult(res.analysis);
    } catch (err) {
      setFlowError(err instanceof Error ? err.message : 'Error analizando registros NetFlow.');
    } finally {
      setAnalyzingFlow(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100">
            Amenazas, Threat Feeds &amp; NetFlow Analyzer
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Sincronización de 8 fuentes abiertas de inteligencia de amenazas (incluyendo OpenPhish), IPs comprometidas activas y detección de anomalías en flujos NetFlow/IPFIX.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1 shrink-0">
          <button
            type="button"
            onClick={() => setSubTab('intel')}
            className={`rounded-md px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
              subTab === 'intel'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            Threat Feeds &amp; IOCs
          </button>
          <button
            type="button"
            onClick={() => setSubTab('netflow')}
            className={`rounded-md px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
              subTab === 'netflow'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            NetFlow Analyzer
          </button>
        </div>
      </div>

      {/* SUBTAB 1: THREAT INTEL & LUMU FEEDS */}
      {subTab === 'intel' && (
        <div className="space-y-6">
          {error && (
            <div className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 p-4 text-xs text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          {loading ? (
            <div className="flex flex-col items-center justify-center py-16">
              <Loader2 className="h-7 w-7 animate-spin text-sky-500" />
              <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
                Sincronizando caché de los 8 feeds de inteligencia de amenazas...
              </p>
            </div>
          ) : overview ? (
            <>
              {/* Feeds Table + Sync Action */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                  <div>
                    <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                      Estado de Feeds Abiertos de Inteligencia (8 Feeds + URLhaus)
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Última sincronización:{' '}
                      {overview.lastSyncedAt ? new Date(overview.lastSyncedAt).toLocaleString('es-ES') : 'Pendiente'}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={syncing}
                    onClick={handleSync}
                    className="inline-flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
                    {syncing ? 'Sincronizando...' : 'Sincronizar 7 Feeds'}
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">Fuente de Inteligencia</th>
                        <th className="px-4 py-2.5">Categoría</th>
                        <th className="px-4 py-2.5">Estado</th>
                        <th className="px-4 py-2.5 text-right">Indicadores</th>
                        <th className="px-4 py-2.5 text-right">Actualizado</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {overview.feeds.map((feed) => (
                        <tr key={feed.feedId}>
                          <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                            {feed.feedName}
                          </td>
                          <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">{feed.category}</td>
                          <td className="px-4 py-2.5">
                            <span
                              className={
                                feed.status === 'ok'
                                  ? 'font-medium text-emerald-600 dark:text-emerald-400'
                                  : feed.status === 'degraded'
                                    ? 'font-medium text-amber-600 dark:text-amber-400'
                                    : 'font-medium text-rose-600 dark:text-rose-400'
                              }
                            >
                              {feed.status === 'ok'
                                ? 'Activo'
                                : feed.status === 'degraded'
                                  ? 'Caché previo'
                                  : feed.errorMessage || 'Error'}
                            </span>
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                            {feed.indicatorCount.toLocaleString('es-ES')}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                            {feed.syncedAt ? new Date(feed.syncedAt).toLocaleTimeString('es-ES') : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Secrets readiness summary */}
                <div className="border-t border-slate-200 dark:border-slate-800 px-6 py-3 bg-slate-50/70 dark:bg-slate-900/40 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-slate-600 dark:text-slate-400">
                  <span className="font-medium text-slate-700 dark:text-slate-300">APIs de enriquecimiento (Secrets):</span>
                  {overview.integrations.map((intg) => (
                    <span key={intg.envKey}>
                      {intg.name}:{' '}
                      <strong className={intg.configured ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}>
                        {intg.configured ? 'Activa' : 'Opcional'}
                      </strong>
                    </span>
                  ))}
                </div>
              </div>

              {/* Dedicated Active Compromised IPs Section */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex items-center justify-between gap-3">
                  <div>
                    <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                      <ShieldAlert className="h-4 w-4 text-rose-500" />
                      IPs Comprometidas Activas ({overview.compromisedIps.length})
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Hosts C2 y direcciones comprometidas activas de Feodo Tracker, ThreatFox, SSLBL, URLhaus, CINS Army y Emerging Threats. Analiza cualquier IP en un clic.
                    </p>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">IP Comprometida</th>
                        <th className="px-4 py-2.5">País</th>
                        <th className="px-4 py-2.5">Malware / Clasificación</th>
                        <th className="px-4 py-2.5">Fuentes</th>
                        <th className="px-4 py-2.5">Severidad</th>
                        <th className="px-4 py-2.5 text-right">Acción</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {overview.compromisedIps.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                            Pulsa "Sincronizar 7 Feeds" para poblar el listado de IPs comprometidas activas.
                          </td>
                        </tr>
                      ) : (
                        overview.compromisedIps.slice(0, 15).map((item) => (
                          <tr key={item.ip} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                            <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                              {item.ip}
                            </td>
                            <td className="px-4 py-2.5 whitespace-nowrap text-slate-700 dark:text-slate-300">
                              <CountryFlag
                                code={item.countryCode}
                                countryName={item.countryName}
                                size="sm"
                                showText
                              />
                            </td>
                            <td className="px-4 py-2.5 text-slate-700 dark:text-slate-300">
                              {item.malwareFamily || 'Botnet / Compromised Host'}
                            </td>
                            <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">
                              {item.sources.join(', ')}
                            </td>
                            <td className={`px-4 py-2.5 ${severityTextClass(item.severity)}`}>
                              {item.severity}
                            </td>
                            <td className="px-4 py-2.5 text-right">
                              <button
                                type="button"
                                disabled={scanning}
                                onClick={() => onQuickAnalyzeTarget(item.ip, 'Crítico')}
                                className="inline-flex items-center gap-1 rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20 disabled:opacity-50 transition-colors cursor-pointer"
                              >
                                <Radar className="h-3 w-3" />
                                Analizar
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Filterable IOC Feed */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1">
                    {(
                      [
                        { id: 'all', label: 'Todos' },
                        { id: 'compromised', label: 'IPs Comprometidas' },
                        { id: 'Crítico', label: 'Crítico' },
                        { id: 'Alto', label: 'Alto' },
                        { id: 'Medio', label: 'Medio' },
                      ] as const
                    ).map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setIocFilter(f.id)}
                        className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                          iocFilter === f.id
                            ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>

                  <div className="relative w-full lg:w-72">
                    <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
                    <input
                      type="text"
                      value={iocSearch}
                      onChange={(e) => setIocSearch(e.target.value)}
                      placeholder="Filtrar indicador, malware o feed..."
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">Indicador</th>
                        <th className="px-4 py-2.5">Tipo</th>
                        <th className="px-4 py-2.5">País</th>
                        <th className="px-4 py-2.5">Severidad</th>
                        <th className="px-4 py-2.5">Fuentes</th>
                        <th className="px-4 py-2.5 text-right">Analizar</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {filteredIocs.slice(0, 60).map((ioc) => (
                        <tr key={ioc.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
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
                          <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">
                            {ioc.isCompromisedIp ? (
                              <span className="font-semibold text-rose-600 dark:text-rose-400">IP Comprometida</span>
                            ) : (
                              ioc.category
                            )}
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
                          <td className="px-4 py-2.5 text-right">
                            {(ioc.type === 'ip' || ioc.type === 'domain') && (
                              <button
                                type="button"
                                disabled={scanning}
                                onClick={() => onQuickAnalyzeTarget(ioc.indicator, 'Crítico')}
                                className="text-sky-600 dark:text-sky-400 hover:underline font-medium disabled:opacity-40 cursor-pointer"
                              >
                                Escanear
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* SUBTAB 2: NETFLOW ANALYZER */}
      {subTab === 'netflow' && (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  NetFlow / IPFIX Analyzer &amp; Correlación IOC
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Pega registros CSV o JSON (src_ip, dst_ip, dst_port, protocol, bytes, packets, timestamp) para detectar escaneos de puertos, beaconing, exfiltración, puertos críticos y tráfico hacia IPs en feeds de amenazas y URLhaus.
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleLoadSampleNetFlow}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                >
                  Cargar ejemplo CSV
                </button>
                <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer">
                  <Upload className="h-3.5 w-3.5" />
                  Subir archivo
                  <input type="file" accept=".csv,.json,.txt" onChange={handleFileUpload} className="hidden" />
                </label>
              </div>
            </div>

            <textarea
              rows={8}
              value={netflowInput}
              onChange={(e) => setNetflowInput(e.target.value)}
              placeholder={`src_ip,dst_ip,dst_port,protocol,bytes,packets,timestamp\n10.0.1.25,185.220.101.1,443,TCP,1840,12,2026-11-30T10:00:00Z`}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 p-4 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
            />

            {flowError && (
              <p className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 px-4 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                {flowError}
              </p>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                disabled={analyzingFlow || !netflowInput.trim()}
                onClick={handleAnalyzeNetFlow}
                className="inline-flex items-center gap-2 rounded-lg bg-sky-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors cursor-pointer"
              >
                {analyzingFlow ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Analizando flujos...
                  </>
                ) : (
                  <>
                    <Activity className="h-4 w-4" />
                    Ejecutar Análisis NetFlow
                  </>
                )}
              </button>
            </div>
          </div>

          {flowResult && (
            <div className="space-y-6">
              <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Flujos Procesados</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                    {flowResult.totalFlows}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Volumen Total</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                    {(flowResult.totalBytes / (1024 * 1024)).toFixed(2)} MB
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">IPs Externas Revisadas</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                    {flowResult.externalIpsChecked}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Matches Threat Feeds</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-rose-600 dark:text-rose-400 tabular-nums">
                    {flowResult.maliciousMatches}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Anomalías Detectadas</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-amber-600 dark:text-amber-400 tabular-nums">
                    {flowResult.anomalies.length}
                  </p>
                </div>
              </div>

              {/* Anomalies Table */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                  <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Anomalías y Correlaciones Detectadas ({flowResult.anomalies.length})
                  </h3>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">Tipo</th>
                        <th className="px-4 py-2.5">Severidad</th>
                        <th className="px-4 py-2.5">Origen → Destino</th>
                        <th className="px-4 py-2.5">Puerto</th>
                        <th className="px-4 py-2.5">Descripción</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {flowResult.anomalies.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="px-4 py-8 text-center text-emerald-600 dark:text-emerald-400">
                            No se detectaron anomalías ni coincidencias en feeds maliciosos.
                          </td>
                        </tr>
                      ) : (
                        flowResult.anomalies.map((an) => (
                          <tr key={an.id}>
                            <td className="px-4 py-2.5 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                              {an.type}
                            </td>
                            <td className={`px-4 py-2.5 whitespace-nowrap ${severityTextClass(an.severity)}`}>
                              {an.severity}
                            </td>
                            <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200 whitespace-nowrap">
                              <span className="inline-flex items-center gap-1.5">
                                <span>{an.sourceIp} → {an.destIp}</span>
                                {an.countryCode && (
                                  <CountryFlag
                                    code={an.countryCode}
                                    countryName={an.countryName}
                                    size="sm"
                                  />
                                )}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                              {an.destPort ?? '—'}
                            </td>
                            <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{an.description}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Top Talkers */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                  <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Top Talkers (Tráfico por IP)
                  </h3>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">IP</th>
                        <th className="px-4 py-2.5 text-right">Flujos</th>
                        <th className="px-4 py-2.5 text-right">Volumen</th>
                        <th className="px-4 py-2.5 text-right">Puertos Únicos</th>
                        <th className="px-4 py-2.5">Correlación Feeds</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {flowResult.topTalkers.map((t) => (
                        <tr key={t.ip}>
                          <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {t.ip}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono tabular-nums">{t.flows}</td>
                          <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                            {(t.bytes / 1024).toFixed(1)} KB
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono tabular-nums">{t.uniquePorts}</td>
                          <td className="px-4 py-2.5">
                            {t.matchedFeeds.length > 0 ? (
                              <span className="font-semibold text-rose-600 dark:text-rose-400">
                                {t.matchedFeeds.join(', ')}
                              </span>
                            ) : (
                              <span className="text-slate-500">Sin coincidencias</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
