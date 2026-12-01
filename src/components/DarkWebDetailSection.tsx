import React, { useState } from 'react';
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
} from 'lucide-react';
import type { DarkWebInfostealerInfo, DarkWebPasswordStats } from '../../shared/types';

interface DarkWebDetailSectionProps {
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
  darkWebIntel,
  assetType,
  onRescan,
  rescanning,
}) => {
  const [urlTab, setUrlTab] = useState<'employees' | 'users' | 'thirdParties'>('employees');
  const [copiedText, setCopiedText] = useState<string | null>(null);

  const handleCopy = (val: string) => {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(val).catch(() => {});
      setCopiedText(val);
      setTimeout(() => setCopiedText((prev) => (prev === val ? null : prev)), 1500);
    }
  };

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
          La telemetría de infostealers por dominio aplica únicamente a activos tipo dominio.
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
            Telemetría Dark Web &amp; Infostealers (Hudson Rock Cavalier)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Credenciales corporativas, portales de inicio de sesión expuestos, dominios de terceros afectados y familias de malware infostealer detectadas.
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
          {d?.summary || 'No hay datos de Hudson Rock Cavalier disponibles para este activo. Re-escanea el dominio para consultar la telemetría.'}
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
                Último empleado
              </span>
              <p className="mt-1 font-mono text-sm font-semibold text-slate-800 dark:text-slate-200 tabular-nums">
                {d.lastEmployeeCompromised ? d.lastEmployeeCompromised.slice(0, 10) : d.lastStealerDate ? d.lastStealerDate.slice(0, 10) : '—'}
              </p>
            </div>
            <div>
              <span className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Último usuario
              </span>
              <p className="mt-1 font-mono text-sm font-semibold text-slate-800 dark:text-slate-200 tabular-nums">
                {d.lastUserCompromised ? d.lastUserCompromised.slice(0, 10) : '—'}
              </p>
            </div>
          </div>

          {/* Prompt to refresh if old scan has counts but lacks detailed arrays */}
          {hasCounts && !hasExtendedData && (
            <div className="rounded-lg border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/20 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-start gap-2 text-amber-800 dark:text-amber-300">
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>
                  Este escaneo fue guardado antes de habilitar el desglose detallado de URLs, terceros y familias de infostealers. Haz clic en <strong>Actualizar telemetría</strong> para traer el detalle completo de Hudson Rock.
                </span>
              </div>
            </div>
          )}

          {/* Compromised URLs & Third-Party Domains Explorer */}
          {(employeeUrls.length > 0 || userUrls.length > 0 || thirdPartyList.length > 0) && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1 text-xs">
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
                    Dominios de Terceros ({thirdPartyList.length})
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

                {applications.length > 0 && (
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Servicios detectados:{' '}
                    <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                      {applications.join(', ')}
                    </span>
                  </p>
                )}
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                <div className="overflow-x-auto max-h-72 overflow-y-auto">
                  {urlTab === 'thirdParties' ? (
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
          )}

          {/* Bottom Grid: Stealer Families + Password Hygiene & Antivirus */}
          {(stealerFamilies.length > 0 || d.employeePasswords || d.userPasswords || d.antiviruses) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-2">
              {/* Stealer Families */}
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

              {/* Password Hygiene & Antivirus Coverage */}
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
            Nota OSINT: La API pública de Hudson Rock Cavalier expone métricas agregadas, portales de inicio de sesión afectados, dominios de terceros y familias de stealers sin divulgar contraseñas en texto plano ni correos personales completos.
          </p>
        </div>
      )}
    </div>
  );
};
