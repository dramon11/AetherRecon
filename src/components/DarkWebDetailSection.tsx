import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Copy,
  Check,
  RefreshCw,
  ShieldAlert,
  Users,
  Globe,
  KeyRound,
  Bug,
  Mail,
  Search,
  Loader2,
  ShieldCheck,
} from 'lucide-react';
import type {
  DarkWebIdentityCheckResult,
  DarkWebInfostealerInfo,
  DarkWebPasswordStats,
} from '../../shared/types';
import { api } from '../lib/api';

interface DarkWebDetailSectionProps {
  targetDomain: string;
  darkWebIntel?: DarkWebInfostealerInfo;
  assetType: 'ip' | 'domain';
  onRescan?: () => Promise<void>;
  rescanning?: boolean;
}

const PasswordBar: React.FC<{ label: string; stats: DarkWebPasswordStats }> = ({ label, stats }) => (
  <div className="space-y-1.5">
    <div className="flex items-center justify-between text-xs">
      <span className="font-medium text-slate-800 dark:text-slate-200">{label}</span>
      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
        {stats.total.toLocaleString('es-ES')} contraseñas analizadas
      </span>
    </div>
    <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
      {stats.tooWeakPct > 0 && (
        <div
          className="bg-rose-600"
          style={{ width: `${Math.min(100, stats.tooWeakPct)}%` }}
          title={`Muy débil: ${stats.tooWeakPct}% (${stats.tooWeakQty})`}
        />
      )}
      {stats.weakPct > 0 && (
        <div
          className="bg-amber-500"
          style={{ width: `${Math.min(100, stats.weakPct)}%` }}
          title={`Débil: ${stats.weakPct}% (${stats.weakQty})`}
        />
      )}
      {stats.mediumPct > 0 && (
        <div
          className="bg-sky-500"
          style={{ width: `${Math.min(100, stats.mediumPct)}%` }}
          title={`Media: ${stats.mediumPct}% (${stats.mediumQty})`}
        />
      )}
      {stats.strongPct > 0 && (
        <div
          className="bg-emerald-500"
          style={{ width: `${Math.min(100, stats.strongPct)}%` }}
          title={`Fuerte: ${stats.strongPct}% (${stats.strongQty})`}
        />
      )}
    </div>
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-400">
      <span className="text-rose-600 dark:text-rose-400">Muy débil: {stats.tooWeakPct}%</span>
      <span className="text-amber-600 dark:text-amber-400">Débil: {stats.weakPct}%</span>
      <span className="text-sky-600 dark:text-sky-400">Media: {stats.mediumPct}%</span>
      <span className="text-emerald-600 dark:text-emerald-400">Fuerte: {stats.strongPct}%</span>
    </div>
  </div>
);

export const DarkWebDetailSection: React.FC<DarkWebDetailSectionProps> = ({
  targetDomain,
  darkWebIntel,
  assetType,
  onRescan,
  rescanning,
}) => {
  const exposedAccounts = darkWebIntel?.exposedAccounts || [];
  const [urlTab, setUrlTab] = useState<'accounts' | 'employees' | 'thirdParties' | 'users'>(
    exposedAccounts.length > 0 ? 'accounts' : 'accounts'
  );
  const [accountFilter, setAccountFilter] = useState('');
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // On-demand identity lookup state
  const [identityInput, setIdentityInput] = useState('');
  const [checkingIdentity, setCheckingIdentity] = useState(false);
  const [identityError, setIdentityError] = useState<string | null>(null);
  const [identityResult, setIdentityResult] = useState<DarkWebIdentityCheckResult | null>(null);

  const handleCopy = (val: string) => {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(val).catch(() => {});
      setCopiedText(val);
      setTimeout(() => setCopiedText((prev) => (prev === val ? null : prev)), 1500);
    }
  };

  const runIdentityCheck = async (queryOverride?: string) => {
    const q = (queryOverride ?? identityInput).trim();
    if (!q) return;
    if (queryOverride) setIdentityInput(queryOverride);
    setCheckingIdentity(true);
    setIdentityError(null);
    try {
      const { result } = await api.checkDarkWebIdentity(q);
      setIdentityResult(result);
    } catch (err) {
      setIdentityError(err instanceof Error ? err.message : 'No se pudo verificar la identidad.');
    } finally {
      setCheckingIdentity(false);
    }
  };

  const filteredAccounts = useMemo(() => {
    const q = accountFilter.trim().toLowerCase();
    if (!q) return exposedAccounts;
    return exposedAccounts.filter(
      (a) => a.email.toLowerCase().includes(q) || a.username.toLowerCase().includes(q)
    );
  }, [exposedAccounts, accountFilter]);

  if (assetType !== 'domain') {
    return (
      <div
        id="darkweb-infostealers-section"
        className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6"
      >
        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
          Dark Web &amp; Infostealers (Hudson Rock Cavalier)
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          La telemetría de infostealers y correos expuestos por dominio aplica únicamente a activos tipo dominio.
        </p>
      </div>
    );
  }

  const d = darkWebIntel;
  const employeeUrls = d?.employeeUrls || [];
  const userUrls = d?.userUrls || [];
  const thirdPartyList = d?.thirdPartyList || [];
  const stealerFamilies = d?.stealerFamilies || [];
  const applications = d?.applications || [];
  const hasCounts =
    (d?.employeesCompromised ?? 0) > 0 ||
    (d?.usersCompromised ?? 0) > 0 ||
    (d?.thirdPartyDomains ?? 0) > 0;
  const hasExtendedData =
    exposedAccounts.length > 0 ||
    employeeUrls.length > 0 ||
    userUrls.length > 0 ||
    thirdPartyList.length > 0 ||
    stealerFamilies.length > 0 ||
    Boolean(d?.employeePasswords || d?.userPasswords || d?.antiviruses);

  const maxStealerCount = Math.max(1, ...stealerFamilies.map((s) => s.count));

  return (
    <div
      id="darkweb-infostealers-section"
      className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden"
    >
      {/* Header */}
      <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-rose-500" />
            Telemetría Dark Web &amp; Infostealers (Hudson Rock + Correos Expuestos)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Correos y usuarios corporativos identificados (sin credenciales), portales afectados, dominios de terceros, familias de stealers y verificador individual en vivo.
          </p>
        </div>
        {onRescan && (
          <button
            type="button"
            disabled={rescanning}
            onClick={() => onRescan()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${rescanning ? 'animate-spin' : ''}`} />
            {rescanning ? 'Actualizando...' : 'Actualizar telemetría'}
          </button>
        )}
      </div>

      {!d?.available ? (
        <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
          {d?.summary || 'No hay datos de Dark Web disponibles para este activo. Re-escanea el dominio para consultar la telemetría.'}
        </div>
      ) : (
        <div className="p-6 space-y-6">
          {/* Summary KPI Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 border-b border-slate-100 dark:border-slate-800/80 pb-5">
            <div>
              <span className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Empleados expuestos
              </span>
              <p
                className={`mt-1 font-mono text-xl font-bold tabular-nums ${
                  d.employeesCompromised > 0
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {d.employeesCompromised.toLocaleString('es-ES')}
              </p>
            </div>
            <div>
              <span className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Usuarios expuestos
              </span>
              <p
                className={`mt-1 font-mono text-xl font-bold tabular-nums ${
                  d.usersCompromised > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {d.usersCompromised.toLocaleString('es-ES')}
              </p>
            </div>
            <div>
              <span className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Correos identificados
              </span>
              <p
                className={`mt-1 font-mono text-xl font-bold tabular-nums ${
                  (d.exposedAccountsTotal || exposedAccounts.length) > 0
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-slate-900 dark:text-slate-100'
                }`}
              >
                {(d.exposedAccountsTotal || exposedAccounts.length).toLocaleString('es-ES')}
              </p>
            </div>
            <div>
              <span className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Terceros afectados
              </span>
              <p
                className={`mt-1 font-mono text-xl font-bold tabular-nums ${
                  d.thirdPartyDomains > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-900 dark:text-slate-100'
                }`}
              >
                {d.thirdPartyDomains.toLocaleString('es-ES')}
              </p>
            </div>
            <div>
              <span className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                URLs / Servicios
              </span>
              <p className="mt-1 font-mono text-xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                {(d.totalUrls || d.totalCorporateServices || 0).toLocaleString('es-ES')}
              </p>
            </div>
            <div>
              <span className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Último compromiso
              </span>
              <p className="mt-1 font-mono text-sm font-semibold text-slate-800 dark:text-slate-200 tabular-nums">
                {d.lastEmployeeCompromised
                  ? d.lastEmployeeCompromised.slice(0, 10)
                  : d.lastStealerDate
                    ? d.lastStealerDate.slice(0, 10)
                    : '—'}
              </p>
            </div>
          </div>

          {/* Prompt to refresh if old scan lacks extended arrays */}
          {hasCounts && !hasExtendedData && (
            <div className="rounded-lg border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/20 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-start gap-2 text-amber-800 dark:text-amber-300">
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>
                  Este escaneo fue guardado antes de habilitar el listado de correos expuestos y el desglose detallado. Haz clic en <strong>Actualizar telemetría</strong> para traer los correos, URLs, terceros y familias de stealers.
                </span>
              </div>
            </div>
          )}

          {/* Explorer Tabs: Exposed Emails/Users, Employee URLs, Third Parties, User URLs */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1 text-xs">
                <button
                  type="button"
                  onClick={() => setUrlTab('accounts')}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors cursor-pointer ${
                    urlTab === 'accounts'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  <Mail className="h-3.5 w-3.5" />
                  Correos / Usuarios ({exposedAccounts.length})
                </button>
                <button
                  type="button"
                  onClick={() => setUrlTab('employees')}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors cursor-pointer ${
                    urlTab === 'employees'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  <Users className="h-3.5 w-3.5" />
                  Portales Empleados ({employeeUrls.length})
                </button>
                <button
                  type="button"
                  onClick={() => setUrlTab('thirdParties')}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors cursor-pointer ${
                    urlTab === 'thirdParties'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  <Globe className="h-3.5 w-3.5" />
                  Terceros ({thirdPartyList.length})
                </button>
                <button
                  type="button"
                  onClick={() => setUrlTab('users')}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors cursor-pointer ${
                    urlTab === 'users'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Portales Usuarios ({userUrls.length})
                </button>
              </div>

              {urlTab === 'accounts' && exposedAccounts.length > 0 ? (
                <div className="relative w-full sm:w-60">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
                  <input
                    type="text"
                    value={accountFilter}
                    onChange={(e) => setAccountFilter(e.target.value)}
                    placeholder="Filtrar correo o usuario..."
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              ) : applications.length > 0 ? (
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Servicios detectados:{' '}
                  <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                    {applications.join(', ')}
                  </span>
                </p>
              ) : null}
            </div>

            <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
              <div className="overflow-x-auto max-h-72 overflow-y-auto">
                {urlTab === 'accounts' ? (
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 dark:bg-slate-900/60 sticky top-0">
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">Correo Corporativo (Sin Credencial)</th>
                        <th className="px-4 py-2.5">Usuario</th>
                        <th className="px-4 py-2.5">Fuente OSINT</th>
                        <th className="px-4 py-2.5 text-right">Verificación en Vivo</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {filteredAccounts.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="px-4 py-6 text-center text-slate-500 dark:text-slate-400 space-y-1">
                            <p>
                              {exposedAccounts.length === 0
                                ? `No se encontraron correos públicos en filtraciones históricas (ProxyNova COMB) para @${targetDomain}.`
                                : 'Ningún correo coincide con el filtro ingresado.'}
                            </p>
                            {exposedAccounts.length === 0 && (
                              <p className="text-[11px] text-slate-400">
                                Hudson Rock gratuito solo expone conteos y URLs por dominio; usa el verificador individual abajo para consultar un correo o usuario específico (ej. nombre@{targetDomain}).
                              </p>
                            )}
                          </td>
                        </tr>
                      ) : (
                        filteredAccounts.map((acc) => (
                          <tr key={acc.email}>
                            <td className="px-4 py-2 font-mono font-medium text-slate-900 dark:text-slate-100">
                              {acc.email}
                            </td>
                            <td className="px-4 py-2 font-mono text-slate-600 dark:text-slate-400">
                              {acc.username}
                            </td>
                            <td className="px-4 py-2 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                              {acc.source} · Redactado
                            </td>
                            <td className="px-4 py-2 text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-2">
                                <button
                                  type="button"
                                  disabled={checkingIdentity}
                                  onClick={() => runIdentityCheck(acc.email)}
                                  className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline disabled:opacity-50 cursor-pointer"
                                >
                                  Verificar en Hudson Rock
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleCopy(acc.email)}
                                  className="text-slate-400 hover:text-sky-600 dark:hover:text-sky-400 cursor-pointer"
                                  title="Copiar correo"
                                >
                                  {copiedText === acc.email ? (
                                    <Check className="h-3.5 w-3.5 text-emerald-500 inline" />
                                  ) : (
                                    <Copy className="h-3.5 w-3.5 inline" />
                                  )}
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                ) : urlTab === 'thirdParties' ? (
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 dark:bg-slate-900/60 sticky top-0">
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">Dominio de Tercero / SaaS Relacionado</th>
                        <th className="px-4 py-2.5 text-right">Ocurrencias</th>
                        <th className="px-4 py-2.5 text-right w-16">Copiar</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {thirdPartyList.length === 0 ? (
                        <tr>
                          <td colSpan={3} className="px-4 py-6 text-center text-slate-500 dark:text-slate-400">
                            Sin dominios de terceros listados públicamente en Hudson Rock para este activo.
                          </td>
                        </tr>
                      ) : (
                        thirdPartyList.map((tp) => (
                          <tr key={tp.domain}>
                            <td className="px-4 py-2 font-mono font-medium text-slate-900 dark:text-slate-100">
                              {tp.domain}
                            </td>
                            <td className="px-4 py-2 text-right font-mono font-semibold text-amber-600 dark:text-amber-400 tabular-nums">
                              {tp.occurrence.toLocaleString('es-ES')}
                            </td>
                            <td className="px-4 py-2 text-right">
                              <button
                                type="button"
                                onClick={() => handleCopy(tp.domain)}
                                className="text-slate-400 hover:text-sky-600 dark:hover:text-sky-400 cursor-pointer"
                                title="Copiar dominio"
                              >
                                {copiedText === tp.domain ? (
                                  <Check className="h-3.5 w-3.5 text-emerald-500 inline" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5 inline" />
                                )}
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 dark:bg-slate-900/60 sticky top-0">
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="px-4 py-2.5">
                          {urlTab === 'employees' ? 'URL / Portal Corporativo Comprometido' : 'URL / Portal de Usuarios Comprometido'}
                        </th>
                        <th className="px-4 py-2.5 text-right">Infecciones</th>
                        <th className="px-4 py-2.5 text-right w-16">Copiar</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {(urlTab === 'employees' ? employeeUrls : userUrls).length === 0 ? (
                        <tr>
                          <td colSpan={3} className="px-4 py-6 text-center text-slate-500 dark:text-slate-400">
                            Sin URLs de {urlTab === 'employees' ? 'empleados' : 'usuarios'} expuestas en esta categoría.
                          </td>
                        </tr>
                      ) : (
                        (urlTab === 'employees' ? employeeUrls : userUrls).map((entry, idx) => (
                          <tr key={`${entry.url}-${idx}`}>
                            <td className="px-4 py-2 font-mono text-slate-800 dark:text-slate-200 break-all">
                              {entry.url}
                            </td>
                            <td className="px-4 py-2 text-right font-mono font-semibold text-rose-600 dark:text-rose-400 tabular-nums whitespace-nowrap">
                              {entry.occurrence.toLocaleString('es-ES')}
                            </td>
                            <td className="px-4 py-2 text-right">
                              <button
                                type="button"
                                onClick={() => handleCopy(entry.url)}
                                className="text-slate-400 hover:text-sky-600 dark:hover:text-sky-400 cursor-pointer"
                                title="Copiar URL"
                              >
                                {copiedText === entry.url ? (
                                  <Check className="h-3.5 w-3.5 text-emerald-500 inline" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5 inline" />
                                )}
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>

          {/* Interactive On-Demand Corporate Email / Username Verifier */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/40 p-4 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-200 flex items-center gap-1.5">
                  <Search className="h-3.5 w-3.5 text-sky-500" />
                  Verificador Individual de Correo o Usuario (Hudson Rock + XposedOrNot + LeakCheck)
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  Consulta si un correo corporativo o usuario específico aparece en equipos infectados por infostealers o brechas públicas (nunca muestra contraseñas).
                </p>
              </div>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                runIdentityCheck();
              }}
              className="flex flex-col sm:flex-row gap-2"
            >
              <input
                type="text"
                value={identityInput}
                onChange={(e) => setIdentityInput(e.target.value)}
                placeholder={`Ej: usuario@${targetDomain} o nombre_usuario`}
                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={checkingIdentity || !identityInput.trim()}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50 transition-colors cursor-pointer shrink-0"
              >
                {checkingIdentity ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    Consultando...
                  </>
                ) : (
                  <>
                    <Search className="h-3.5 w-3.5" />
                    Verificar identidad
                  </>
                )}
              </button>
            </form>

            {identityError && (
              <p className="text-xs text-rose-600 dark:text-rose-400">{identityError}</p>
            )}

            {identityResult && (
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 dark:border-slate-800 pb-3">
                  <div>
                    <p className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {identityResult.query}
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      Tipo: {identityResult.queryType === 'email' ? 'Correo electrónico' : 'Usuario'} · Verificado:{' '}
                      {new Date(identityResult.checkedAt).toLocaleTimeString('es-ES')}
                    </p>
                  </div>
                  {identityResult.hudsonRock.compromised ||
                  identityResult.xposedOrNot.breachCount > 0 ||
                  identityResult.leakCheck.foundCount > 0 ? (
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-600 dark:text-rose-400">
                      <AlertTriangle className="h-3.5 w-3.5" />
                      Exposición detectada — Se recomienda rotar contraseña y activar MFA
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Sin exposiciones registradas en las 3 fuentes
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                  {/* Hudson Rock Individual Result */}
                  <div className="space-y-2">
                    <p className="font-semibold text-slate-800 dark:text-slate-200">
                      Hudson Rock (Infostealers)
                    </p>
                    <p
                      className={
                        identityResult.hudsonRock.compromised
                          ? 'text-rose-600 dark:text-rose-400 font-medium'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }
                    >
                      {identityResult.hudsonRock.message}
                    </p>
                    {identityResult.hudsonRock.stealers.length > 0 && (
                      <div className="space-y-2 pt-1">
                        {identityResult.hudsonRock.stealers.slice(0, 3).map((st, idx) => (
                          <div
                            key={idx}
                            className="rounded border border-rose-200/70 dark:border-rose-900/50 bg-rose-50/40 dark:bg-rose-950/20 p-2 text-[11px] space-y-0.5"
                          >
                            <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                              {st.stealerFamily || 'Infostealer'} · {st.dateCompromised ? st.dateCompromised.slice(0, 10) : 'Fecha N/D'}
                            </p>
                            {st.computerName && (
                              <p className="text-slate-600 dark:text-slate-300">
                                Equipo: <span className="font-mono">{st.computerName}</span>
                              </p>
                            )}
                            {st.operatingSystem && (
                              <p className="text-slate-600 dark:text-slate-300">SO: {st.operatingSystem}</p>
                            )}
                            {st.ip && (
                              <p className="text-slate-600 dark:text-slate-300">
                                IP infectada: <span className="font-mono">{st.ip}</span>
                              </p>
                            )}
                            {st.antiviruses.length > 0 && (
                              <p className="text-slate-500 dark:text-slate-400">
                                AV: {st.antiviruses.join(', ')}
                              </p>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* XposedOrNot Result */}
                  <div className="space-y-2">
                    <p className="font-semibold text-slate-800 dark:text-slate-200">
                      XposedOrNot (Brechas)
                    </p>
                    {!identityResult.xposedOrNot.checked ? (
                      <p className="text-slate-500 dark:text-slate-400">
                        Solo aplica a búsquedas por correo electrónico.
                      </p>
                    ) : identityResult.xposedOrNot.breachCount === 0 ? (
                      <p className="text-emerald-600 dark:text-emerald-400">
                        Sin filtraciones registradas en XposedOrNot.
                      </p>
                    ) : (
                      <>
                        <p className="text-amber-600 dark:text-amber-400 font-medium">
                          {identityResult.xposedOrNot.breachCount} brecha(s) detectada(s):
                        </p>
                        <p className="font-mono text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                          {identityResult.xposedOrNot.breaches.slice(0, 16).join(', ')}
                        </p>
                      </>
                    )}
                  </div>

                  {/* LeakCheck Public Result */}
                  <div className="space-y-2">
                    <p className="font-semibold text-slate-800 dark:text-slate-200">
                      LeakCheck Público (Metadatos)
                    </p>
                    {!identityResult.leakCheck.checked ? (
                      <p className="text-slate-500 dark:text-slate-400">Sin respuesta en esta consulta.</p>
                    ) : identityResult.leakCheck.foundCount === 0 ? (
                      <p className="text-emerald-600 dark:text-emerald-400">
                        Sin registros encontrados en LeakCheck.
                      </p>
                    ) : (
                      <>
                        <p className="text-amber-600 dark:text-amber-400 font-medium">
                          {identityResult.leakCheck.foundCount.toLocaleString('es-ES')} aparición(es) en filtraciones
                        </p>
                        {identityResult.leakCheck.exposedFields.length > 0 && (
                          <p className="text-[11px] text-slate-600 dark:text-slate-300">
                            Campos expuestos:{' '}
                            <span className="font-mono">{identityResult.leakCheck.exposedFields.slice(0, 10).join(', ')}</span>
                          </p>
                        )}
                        {identityResult.leakCheck.sources.length > 0 && (
                          <p className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                            Fuentes:{' '}
                            {identityResult.leakCheck.sources
                              .slice(0, 8)
                              .map((s) => (s.date ? `${s.name} (${s.date})` : s.name))
                              .join(', ')}
                          </p>
                        )}
                      </>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Bottom Grid: Stealer Families + Password Hygiene & Antivirus */}
          {(stealerFamilies.length > 0 || d.employeePasswords || d.userPasswords || d.antiviruses) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-2">
              {stealerFamilies.length > 0 && (
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                    <Bug className="h-3.5 w-3.5 text-rose-500" />
                    Familias de Malware Infostealer Detectadas
                  </h3>
                  <div className="space-y-2">
                    {stealerFamilies.slice(0, 8).map((sf) => (
                      <div key={sf.name} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                            {sf.name}
                          </span>
                          <span className="font-mono text-[11px] font-semibold text-slate-600 dark:text-slate-400 tabular-nums">
                            {sf.count.toLocaleString('es-ES')}
                          </span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                          <div
                            className="h-full rounded-full bg-rose-500 dark:bg-rose-400"
                            style={{ width: `${Math.max(4, Math.round((sf.count / maxStealerCount) * 100))}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(d.employeePasswords || d.userPasswords || d.antiviruses) && (
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Higiene de Contraseñas &amp; Postura de Endpoints Infectados
                  </h3>
                  {d.employeePasswords && (
                    <PasswordBar label="Fortaleza de Contraseñas (Empleados)" stats={d.employeePasswords} />
                  )}
                  {d.userPasswords && (
                    <PasswordBar label="Fortaleza de Contraseñas (Usuarios)" stats={d.userPasswords} />
                  )}
                  {d.antiviruses && (
                    <div className="border-t border-slate-100 dark:border-slate-800 pt-3 space-y-1.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-slate-800 dark:text-slate-200">
                          Antivirus en equipos comprometidos ({d.antiviruses.total})
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                          Detectado: {d.antiviruses.foundPct}% · Sin AV: {d.antiviruses.notFoundPct}%
                        </span>
                      </div>
                      {d.antiviruses.topList.length > 0 && (
                        <p className="text-[11px] text-slate-600 dark:text-slate-400 font-mono">
                          Observados:{' '}
                          {d.antiviruses.topList
                            .slice(0, 5)
                            .map((av) => `${av.name} (${av.count})`)
                            .join(', ')}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Privacy & OSINT Scope Note */}
          <p className="text-[11px] text-slate-500 dark:text-slate-400 border-t border-slate-100 dark:border-slate-800 pt-3">
            Resguardo de privacidad: las contraseñas se descartan estrictamente en el servidor y nunca se almacenan ni muestran. Hudson Rock gratuito reporta conteos y portales por dominio (los correos se identifican vía ProxyNova COMB redactado y pueden verificarse individualmente contra Hudson Rock, XposedOrNot y LeakCheck).
          </p>
        </div>
      )}
    </div>
  );
};
