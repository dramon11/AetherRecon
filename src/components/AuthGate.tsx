import React, { useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, Shield, UserPlus } from 'lucide-react';
import type { AuthUser } from '../../shared/types';
import { api } from '../lib/api';
import loginBackdropImg from '../assets/images/aetherrecon_login_backdrop_1796170714226.jpg';

interface AuthGateProps {
  needsBootstrap: boolean;
  onAuthenticated: (user: AuthUser) => void;
}

const CAPABILITIES = [
  {
    index: '01.',
    title: 'Superficie de ataque y sondeo activo',
    description:
      'Verificación en vivo de puertos TCP/HTTP/Nmap, auditoría TLS y cabeceras HTTP Observatory, RPKI/DNSSEC y priorización CVE con CISA KEV y EPSS.',
  },
  {
    index: '02.',
    title: 'Inteligencia de amenazas y Dark Web',
    description:
      'Correlación continua contra 8 feeds OSINT, análisis NetFlow/BGP y monitoreo de exposición corporativa en infostealers.',
  },
  {
    index: '03.',
    title: 'Portafolio TPRM y gobierno ejecutivo',
    description:
      'Evaluación consolidada de riesgo de terceros, planes de remediación con control de SLA y reportes ejecutivos en PDF y Excel.',
  },
];

export const AuthGate: React.FC<AuthGateProps> = ({ needsBootstrap, onAuthenticated }) => {
  // Login state
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);

  // Bootstrap state
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bgLoadError, setBgLoadError] = useState(false);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const user = await api.login(identifier, password);
      onAuthenticated(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error al iniciar sesión.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password !== confirmPassword) {
      setError('Las contraseñas no coinciden.');
      return;
    }
    setSubmitting(true);
    try {
      const user = await api.bootstrapAdmin({ fullName, username, email, password });
      onAuthenticated(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo crear la cuenta inicial.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative min-h-screen w-full overflow-hidden bg-[#0B1120] text-slate-100">
      {/* Full-bleed enterprise cybersecurity backdrop preserving #0B1120 + sky palette */}
      <div className="pointer-events-none absolute inset-0" aria-hidden="true">
        {!bgLoadError ? (
          <img
            src={loginBackdropImg}
            alt=""
            referrerPolicy="no-referrer"
            onError={() => setBgLoadError(true)}
            className="h-full w-full object-cover object-center opacity-55"
          />
        ) : (
          <div className="h-full w-full bg-[radial-gradient(ellipse_at_25%_35%,rgba(14,165,233,0.16),transparent_60%),radial-gradient(ellipse_at_80%_75%,rgba(2,132,199,0.12),transparent_55%)]" />
        )}
        {/* Subtle technical grid overlay + measured contrast scrim */}
        <div
          className="absolute inset-0 opacity-[0.07]"
          style={{
            backgroundImage:
              'linear-gradient(to right, rgba(56,189,248,0.45) 1px, transparent 1px), linear-gradient(to bottom, rgba(56,189,248,0.45) 1px, transparent 1px)',
            backgroundSize: '64px 64px',
          }}
        />
        <div className="absolute inset-0 bg-gradient-to-r from-[#0B1120]/92 via-[#0B1120]/68 to-[#0B1120]/95" />
        <div className="absolute inset-0 bg-gradient-to-t from-[#0B1120] via-transparent to-[#0B1120]/60" />
      </div>

      {/* Executive 2-column split */}
      <div className="relative z-10 grid min-h-screen w-full lg:grid-cols-12">
        {/* Left column: Platform identity & executive overview */}
        <section className="hidden lg:flex lg:col-span-7 flex-col justify-between px-12 xl:px-20 py-12">
          {/* Brand lockup */}
          <div className="flex items-center gap-3.5">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-sky-500/35 bg-sky-500/12 text-sky-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <span className="block font-display text-xl font-bold tracking-tight text-slate-50 leading-none">
                AetherRecon
              </span>
              <span className="mt-1 block text-xs text-slate-400">
                Creado por Dionicio Hilario
              </span>
            </div>
          </div>

          {/* Core editorial value proposition */}
          <div className="max-w-xl py-8">
            <p className="text-xs font-medium tracking-wide text-sky-400">
              Plataforma EASM · TPRM · Threat Intelligence
            </p>
            <h1 className="mt-3 font-display text-4xl xl:text-[44px] font-bold tracking-tight leading-[1.12] text-slate-50">
              Visibilidad continua sobre tu superficie de ataque externa.
            </h1>
            <p className="mt-4 text-[15px] leading-relaxed text-slate-300 max-w-lg">
              Centraliza el reconocimiento de infraestructura expuesta, verificación activa de servicios y evaluación de terceros desde una sola consola operativa.
            </p>

            <div className="mt-10 divide-y divide-slate-800/80 border-t border-slate-800/80">
              {CAPABILITIES.map((cap) => (
                <div key={cap.index} className="grid grid-cols-[2.25rem_1fr] gap-3 py-4">
                  <span className="font-mono text-xs font-semibold text-sky-400 tabular-nums pt-0.5">
                    {cap.index}
                  </span>
                  <div>
                    <h2 className="text-sm font-semibold text-slate-100">{cap.title}</h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">{cap.description}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Quiet institutional footer */}
          <footer className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
            <span>AetherRecon</span>
            <span aria-hidden="true">·</span>
            <span>Superficie de Ataque Externa &amp; TPRM</span>
            <span aria-hidden="true">·</span>
            <span>Creado por Dionicio Hilario</span>
          </footer>
        </section>

        {/* Right column: Authentication / Initial bootstrap workspace */}
        <section className="flex lg:col-span-5 flex-col justify-center bg-[#0E1525]/92 backdrop-blur-md lg:border-l border-slate-800/90 px-6 sm:px-10 xl:px-14 py-12">
          <div className="mx-auto w-full max-w-[400px]">
            {/* Compact brand header for mobile / tablet viewports */}
            <div className="mb-8 flex items-center gap-3 lg:hidden">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-500/35 bg-sky-500/12 text-sky-400 shrink-0">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h1 className="font-display text-xl font-bold tracking-tight text-slate-50 leading-none">
                  AetherRecon
                </h1>
                <p className="mt-1 text-xs text-slate-400">
                  Creado por Dionicio Hilario · EASM &amp; TPRM
                </p>
              </div>
            </div>

            {needsBootstrap ? (
              <>
                <div className="mb-7">
                  <div className="inline-flex items-center gap-2 text-xs font-medium text-sky-400">
                    <UserPlus className="h-4 w-4" />
                    <span>Configuración inicial única</span>
                  </div>
                  <h2 className="mt-2 font-display text-2xl font-semibold tracking-tight text-slate-50">
                    Crear cuenta de Administrador
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">
                    No existen usuarios registrados en la plataforma. Crea el primer administrador para desbloquear el sistema; después esta pantalla quedará deshabilitada permanentemente.
                  </p>
                </div>

                <form onSubmit={handleBootstrap} className="space-y-4">
                  <div>
                    <label
                      htmlFor="bootstrap-fullname"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      Nombre completo
                    </label>
                    <input
                      id="bootstrap-fullname"
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Dionicio Hilario"
                      className="w-full min-h-[44px] rounded-lg border border-slate-700/90 bg-[#0B1120]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none transition-colors"
                    />
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                    <div>
                      <label
                        htmlFor="bootstrap-username"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Usuario
                      </label>
                      <input
                        id="bootstrap-username"
                        type="text"
                        required
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="admin"
                        autoComplete="username"
                        className="w-full min-h-[44px] rounded-lg border border-slate-700/90 bg-[#0B1120]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none transition-colors"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="bootstrap-email"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Correo electrónico
                      </label>
                      <input
                        id="bootstrap-email"
                        type="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="admin@empresa.com"
                        autoComplete="email"
                        className="w-full min-h-[44px] rounded-lg border border-slate-700/90 bg-[#0B1120]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none transition-colors"
                      />
                    </div>
                  </div>
                  <div>
                    <label
                      htmlFor="bootstrap-password"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      Contraseña (mínimo 8 caracteres)
                    </label>
                    <div className="relative">
                      <input
                        id="bootstrap-password"
                        type={showPass ? 'text' : 'password'}
                        required
                        minLength={8}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="new-password"
                        className="w-full min-h-[44px] rounded-lg border border-slate-700/90 bg-[#0B1120]/90 px-3.5 py-2.5 pr-11 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none transition-colors"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPass(!showPass)}
                        className="absolute right-1 top-1/2 -translate-y-1/2 flex h-9 w-9 items-center justify-center rounded-md text-slate-400 hover:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 cursor-pointer"
                        aria-label={showPass ? 'Ocultar contraseña' : 'Mostrar contraseña'}
                      >
                        {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                  </div>
                  <div>
                    <label
                      htmlFor="bootstrap-confirm"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      Confirmar contraseña
                    </label>
                    <input
                      id="bootstrap-confirm"
                      type={showPass ? 'text' : 'password'}
                      required
                      minLength={8}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      autoComplete="new-password"
                      className="w-full min-h-[44px] rounded-lg border border-slate-700/90 bg-[#0B1120]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none transition-colors"
                    />
                  </div>

                  {error && (
                    <p
                      role="alert"
                      className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-200"
                    >
                      {error}
                    </p>
                  )}

                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#0E1525] transition-colors cursor-pointer"
                  >
                    <KeyRound className="h-4 w-4" />
                    {submitting ? 'Configurando...' : 'Crear Administrador e Ingresar'}
                  </button>
                </form>
              </>
            ) : (
              <>
                <div className="mb-7">
                  <p className="text-xs font-medium text-sky-400">
                    Consola de Seguridad
                  </p>
                  <h2 className="mt-1.5 font-display text-2xl font-semibold tracking-tight text-slate-50">
                    Iniciar sesión
                  </h2>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    Acceso restringido a analistas y administradores autorizados.
                  </p>
                </div>

                <form onSubmit={handleLogin} className="space-y-4">
                  <div>
                    <label
                      htmlFor="login-identifier"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      Correo electrónico o usuario
                    </label>
                    <input
                      id="login-identifier"
                      type="text"
                      required
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      placeholder="analista@empresa.com"
                      autoComplete="username"
                      className="w-full min-h-[44px] rounded-lg border border-slate-700/90 bg-[#0B1120]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none transition-colors"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="login-password"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      Contraseña
                    </label>
                    <div className="relative">
                      <input
                        id="login-password"
                        type={showPass ? 'text' : 'password'}
                        required
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="••••••••••••"
                        autoComplete="current-password"
                        className="w-full min-h-[44px] rounded-lg border border-slate-700/90 bg-[#0B1120]/90 px-3.5 py-2.5 pr-11 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none transition-colors"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPass(!showPass)}
                        className="absolute right-1 top-1/2 -translate-y-1/2 flex h-9 w-9 items-center justify-center rounded-md text-slate-400 hover:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 cursor-pointer"
                        aria-label={showPass ? 'Ocultar contraseña' : 'Mostrar contraseña'}
                      >
                        {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                  </div>

                  {error && (
                    <p
                      role="alert"
                      className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-200"
                    >
                      {error}
                    </p>
                  )}

                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#0E1525] transition-colors cursor-pointer"
                  >
                    <Lock className="h-4 w-4" />
                    {submitting ? 'Verificando credenciales...' : 'Ingresar a AetherRecon'}
                  </button>
                </form>
              </>
            )}

            <div className="mt-8 border-t border-slate-800/80 pt-5 text-xs text-slate-400">
              <p>Sesiones cifradas con control de acceso basado en roles y auditoría administrativa.</p>
              <p className="mt-2 text-slate-500 lg:hidden">
                AetherRecon · Creado por Dionicio Hilario
              </p>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
