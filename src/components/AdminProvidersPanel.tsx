import React, { useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Globe,
  KeyRound,
  Loader2,
  RotateCcw,
  Save,
  Server,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import type {
  OsintProviderCategory,
  OsintProviderConfig,
  OsintProviderTestResult,
  SecretServiceStatus,
} from '../../shared/types';
import { api } from '../lib/api';

const CATEGORY_META: Array<{ id: OsintProviderCategory; title: string; subtitle: string }> = [
  {
    id: 'geo',
    title: 'Geolocalización IP y ASN (Cascada por prioridad)',
    subtitle:
      'Si un proveedor falla o alcanza límite de peticiones, el motor pasa automáticamente al siguiente habilitado según su número de prioridad.',
  },
  {
    id: 'doh',
    title: 'Resolución DNS sobre HTTPS (DoH)',
    subtitle: 'Servidores DoH utilizados para registros A, AAAA, MX, TXT, NS, CNAME, CAA, SPF, DKIM y DMARC.',
  },
  {
    id: 'vuln',
    title: 'Puertos, CVEs y Priorización (Shodan / KEV / EPSS)',
    subtitle: 'Endpoints de exposición de servicios y catálogos de vulnerabilidades activas.',
  },
  {
    id: 'recon',
    title: 'Subdominios, Certificados CT, RDAP y BGP',
    subtitle: 'Fuentes pasivas de enumeración de subdominios, registro de dominio y enrutamiento.',
  },
];

interface DraftState {
  endpointTemplate: string;
  enabled: boolean;
  priority: number;
  timeoutMs: number;
}

export const AdminProvidersPanel: React.FC = () => {
  const [providers, setProviders] = useState<OsintProviderConfig[]>([]);
  const [secrets, setSecrets] = useState<SecretServiceStatus[]>([]);
  const [drafts, setDrafts] = useState<Record<string, DraftState>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, OsintProviderTestResult>>({});
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);

  const syncDrafts = (list: OsintProviderConfig[]) => {
    const next: Record<string, DraftState> = {};
    for (const p of list) {
      next[p.id] = {
        endpointTemplate: p.endpointTemplate,
        enabled: p.enabled,
        priority: p.priority,
        timeoutMs: p.timeoutMs,
      };
    }
    setDrafts(next);
  };

  const loadProviders = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.adminGetProviders();
      setProviders(res.providers);
      setSecrets(res.secrets);
      syncDrafts(res.providers);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudieron cargar las APIs OSINT.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadProviders();
  }, []);

  const flashNotice = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice(null), 3500);
  };

  const updateDraft = (id: string, patch: Partial<DraftState>) => {
    setDrafts((prev) => ({
      ...prev,
      [id]: { ...prev[id], ...patch },
    }));
  };

  const isDirty = (p: OsintProviderConfig): boolean => {
    const d = drafts[p.id];
    if (!d) return false;
    return (
      d.endpointTemplate.trim() !== p.endpointTemplate ||
      d.enabled !== p.enabled ||
      d.priority !== p.priority ||
      d.timeoutMs !== p.timeoutMs
    );
  };

  const handleSave = async (p: OsintProviderConfig) => {
    const d = drafts[p.id];
    if (!d) return;
    setError(null);
    setSavingId(p.id);
    try {
      const res = await api.adminUpdateProvider(p.id, {
        endpointTemplate: d.endpointTemplate.trim(),
        enabled: d.enabled,
        priority: Number(d.priority),
        timeoutMs: Number(d.timeoutMs),
      });
      setProviders(res.providers);
      syncDrafts(res.providers);
      flashNotice(`Configuración de ${p.name} guardada y aplicada de inmediato.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error guardando proveedor.');
    } finally {
      setSavingId(null);
    }
  };

  const handleToggleQuick = async (p: OsintProviderConfig) => {
    const d = drafts[p.id];
    const nextEnabled = !(d ? d.enabled : p.enabled);
    updateDraft(p.id, { enabled: nextEnabled });
    setError(null);
    setSavingId(p.id);
    try {
      const res = await api.adminUpdateProvider(p.id, {
        endpointTemplate: (d?.endpointTemplate || p.endpointTemplate).trim(),
        enabled: nextEnabled,
        priority: d?.priority ?? p.priority,
        timeoutMs: d?.timeoutMs ?? p.timeoutMs,
      });
      setProviders(res.providers);
      syncDrafts(res.providers);
      flashNotice(`${p.name} ${nextEnabled ? 'habilitado' : 'deshabilitado'}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error actualizando estado del proveedor.');
    } finally {
      setSavingId(null);
    }
  };

  const handleTest = async (p: OsintProviderConfig) => {
    const d = drafts[p.id];
    setError(null);
    setTestingId(p.id);
    try {
      const res = await api.adminTestProvider(p.id, d?.endpointTemplate?.trim());
      setTestResults((prev) => ({ ...prev, [p.id]: res.result }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [p.id]: {
          id: p.id,
          ok: false,
          statusCode: null,
          latencyMs: 0,
          testedUrl: d?.endpointTemplate || p.endpointTemplate,
          message: err instanceof Error ? err.message : 'Error ejecutando prueba de conexión.',
        },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleResetAll = async () => {
    setError(null);
    setResetting(true);
    try {
      const res = await api.adminResetProviders();
      setProviders(res.providers);
      syncDrafts(res.providers);
      setTestResults({});
      setConfirmReset(false);
      flashNotice('Todos los endpoints OSINT fueron restaurados a sus valores predeterminados.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudieron restaurar los valores predeterminados.');
    } finally {
      setResetting(false);
    }
  };

  if (loading) {
    return (
      <div className="flex justify-center py-16">
        <Loader2 className="h-7 w-7 animate-spin text-sky-500" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Info & Reset Action */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Server className="h-4 w-4 text-sky-500" />
            Proveedores y Endpoints OSINT Activos
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Cambia la URL HTTPS, ajusta la prioridad de respaldo o desactiva cualquier API externa que esté fallando o limitada. Solo se permiten dominios públicos HTTPS.
          </p>
        </div>

        <div className="shrink-0">
          {confirmReset ? (
            <div className="inline-flex items-center gap-2 rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 px-3 py-1.5 text-xs">
              <button
                type="button"
                disabled={resetting}
                onClick={handleResetAll}
                className="font-semibold text-amber-700 dark:text-amber-300 hover:underline cursor-pointer"
              >
                {resetting ? 'Restaurando...' : 'Confirmar restauración'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmReset(false)}
                className="text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
              >
                Cancelar
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Restaurar predeterminadas
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 px-4 py-3 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 px-4 py-3 text-xs text-emerald-700 dark:text-emerald-300">
          {notice}
        </div>
      )}

      {/* Categorized OSINT Providers */}
      {CATEGORY_META.map((cat) => {
        const items = providers
          .filter((p) => p.category === cat.id)
          .sort((a, b) => a.priority - b.priority);
        if (items.length === 0) return null;

        return (
          <section
            key={cat.id}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden"
          >
            <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <Globe className="h-4 w-4 text-sky-500" />
                {cat.title}
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{cat.subtitle}</p>
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {items.map((p) => {
                const d = drafts[p.id] || {
                  endpointTemplate: p.endpointTemplate,
                  enabled: p.enabled,
                  priority: p.priority,
                  timeoutMs: p.timeoutMs,
                };
                const dirty = isDirty(p);
                const testRes = testResults[p.id];

                return (
                  <div key={p.id} className="px-6 py-4 space-y-3">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                            {p.name}
                          </span>
                          <span className="text-xs text-slate-400">·</span>
                          <span
                            className={`text-xs font-medium ${
                              d.enabled
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-slate-400 dark:text-slate-500'
                            }`}
                          >
                            {d.enabled ? 'Activo' : 'Desactivado'}
                          </span>
                          {p.endpointTemplate !== p.defaultEndpoint && (
                            <>
                              <span className="text-xs text-slate-400">·</span>
                              <span className="text-xs font-medium text-sky-600 dark:text-sky-400">
                                URL personalizada
                              </span>
                            </>
                          )}
                        </div>
                        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                          {p.description}
                        </p>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={savingId === p.id}
                          onClick={() => handleToggleQuick(p)}
                          className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                            d.enabled
                              ? 'border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-50 dark:hover:bg-emerald-950/30'
                              : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
                          }`}
                        >
                          {d.enabled ? 'Desactivar' : 'Activar'}
                        </button>

                        <button
                          type="button"
                          disabled={testingId === p.id}
                          onClick={() => handleTest(p)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
                        >
                          {testingId === p.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-500" />
                          ) : (
                            <Activity className="h-3.5 w-3.5 text-sky-500" />
                          )}
                          Probar API
                        </button>

                        <button
                          type="button"
                          disabled={!dirty || savingId === p.id}
                          onClick={() => handleSave(p)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-40 transition-colors whitespace-nowrap cursor-pointer"
                        >
                          {savingId === p.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Save className="h-3.5 w-3.5" />
                          )}
                          Guardar
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                      <div className="md:col-span-8">
                        <label className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                          Endpoint HTTPS{' '}
                          {p.placeholders.length > 0 && (
                            <span className="font-mono text-slate-400">
                              (variables: {p.placeholders.join(', ')})
                            </span>
                          )}
                        </label>
                        <input
                          type="url"
                          value={d.endpointTemplate}
                          onChange={(e) => updateDraft(p.id, { endpointTemplate: e.target.value })}
                          placeholder={p.defaultEndpoint}
                          className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
                        />
                      </div>

                      <div className="md:col-span-2">
                        <label className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                          Prioridad (1 = primero)
                        </label>
                        <input
                          type="number"
                          min={1}
                          max={99}
                          value={d.priority}
                          onChange={(e) =>
                            updateDraft(p.id, { priority: Number.parseInt(e.target.value, 10) || 1 })
                          }
                          className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-900 dark:text-slate-100 tabular-nums focus:border-sky-500 focus:outline-none"
                        />
                      </div>

                      <div className="md:col-span-2">
                        <label className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                          Timeout (ms)
                        </label>
                        <input
                          type="number"
                          min={1500}
                          max={15000}
                          step={500}
                          value={d.timeoutMs}
                          onChange={(e) =>
                            updateDraft(p.id, { timeoutMs: Number.parseInt(e.target.value, 10) || 4500 })
                          }
                          className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-900 dark:text-slate-100 tabular-nums focus:border-sky-500 focus:outline-none"
                        />
                      </div>
                    </div>

                    {testRes && (
                      <div
                        className={`rounded-lg border px-3.5 py-2 text-xs flex items-center gap-2 ${
                          testRes.ok
                            ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                            : 'border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 text-rose-700 dark:text-rose-300'
                        }`}
                      >
                        {testRes.ok ? (
                          <CheckCircle2 className="h-4 w-4 shrink-0" />
                        ) : (
                          <XCircle className="h-4 w-4 shrink-0" />
                        )}
                        <span className="min-w-0 break-all">{testRes.message}</span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        );
      })}

      {/* Read-only status of optional server-side Secrets */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-sky-500" />
            Integraciones Opcionales con Secrets de Servidor (Solo lectura)
          </h3>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Por seguridad, las llaves privadas nunca se ingresan ni se muestran en el navegador. Configúralas en el panel de Cloudflare Workers (Settings → Variables and Secrets) o con <code className="font-mono">npx wrangler secret put NOMBRE</code>.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="px-6 py-2.5 font-medium">Servicio</th>
                <th className="px-6 py-2.5 font-medium">Categoría</th>
                <th className="px-6 py-2.5 font-medium">Variable de Entorno / Secret</th>
                <th className="px-6 py-2.5 font-medium">Estado en Servidor</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {secrets.map((s) => (
                <tr key={s.envKey}>
                  <td className="px-6 py-3 font-medium text-slate-900 dark:text-slate-100">{s.name}</td>
                  <td className="px-6 py-3 text-slate-600 dark:text-slate-300">{s.category}</td>
                  <td className="px-6 py-3 font-mono text-slate-600 dark:text-slate-300">{s.envKey}</td>
                  <td className="px-6 py-3">
                    {s.configured ? (
                      <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Configurado en servidor
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                        <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />
                        No configurado (opcional)
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
