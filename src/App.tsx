import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeftRight,
  Building2,
  Database,
  LayoutDashboard,
  Loader2,
  LogOut,
  Menu,
  Moon,
  Shield,
  ShieldAlert,
  Sun,
  Users,
  X,
} from 'lucide-react';
import type { AuthUser, OwnershipTag, ReconAssetRecord } from '../shared/types';
import { api } from './lib/api';
import { AuthGate } from './components/AuthGate';
import { DashboardView } from './components/DashboardView';
import { VaultView } from './components/VaultView';
import { AssetDetailView } from './components/AssetDetailView';
import { ThreatsNetFlowView } from './components/ThreatsNetFlowView';
import { TprmCompareView } from './components/TprmCompareView';
import { TprmPortfolioView } from './components/TprmPortfolioView';
import { AdminUsersView } from './components/AdminUsersView';
import { CveModal } from './components/CveModal';
import { PWAInstallButton } from './components/PWAInstallButton';
import { OfflineIndicator } from './components/OfflineIndicator';

type NavView = 'dashboard' | 'vault' | 'portfolio' | 'compare' | 'threats' | 'admin';

export default function App() {
  const [darkMode, setDarkMode] = useState(true);
  const [authLoading, setAuthLoading] = useState(true);
  const [needsBootstrap, setNeedsBootstrap] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);

  const [activeView, setActiveView] = useState<NavView>('dashboard');
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [assets, setAssets] = useState<ReconAssetRecord[]>([]);
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<{ current: number; total: number; target: string } | null>(null);
  const [scanErrors, setScanErrors] = useState<string[]>([]);

  const [selectedCve, setSelectedCve] = useState<string | null>(null);

  // Sync Tailwind v4 dark class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  const loadAssets = useCallback(async () => {
    try {
      const res = await api.listAssets(false);
      setAssets(res.assets);
    } catch {
      // Ignore if session expired
    }
  }, []);

  useEffect(() => {
    api
      .getAuthStatus()
      .then((res) => {
        setNeedsBootstrap(res.needsBootstrap);
        setUser(res.user);
      })
      .catch(() => {
        setNeedsBootstrap(false);
        setUser(null);
      })
      .finally(() => setAuthLoading(false));
  }, []);

  useEffect(() => {
    if (user) {
      loadAssets();
    }
  }, [user, loadAssets]);

  const handleAuthenticated = (authUser: AuthUser) => {
    setNeedsBootstrap(false);
    setUser(authUser);
    setActiveView('dashboard');
    setSelectedAssetId(null);
  };

  const handleLogout = async () => {
    await api.logout();
    setUser(null);
    setAssets([]);
    setSelectedAssetId(null);
    setActiveView('dashboard');
  };

  const handleScanTargets = async (targets: string[], tag: OwnershipTag) => {
    setScanning(true);
    setScanErrors([]);
    const errors: string[] = [];
    let lastScanned: ReconAssetRecord | null = null;

    for (let i = 0; i < targets.length; i++) {
      const t = targets[i];
      setScanProgress({ current: i + 1, total: targets.length, target: t });
      try {
        const res = await api.scanTarget(t, tag);
        lastScanned = res.asset;
        setAssets((prev) => [res.asset, ...prev.filter((a) => a.id !== res.asset.id)]);
      } catch (err) {
        errors.push(`${t}: ${err instanceof Error ? err.message : 'Error de análisis'}`);
      }
    }

    setScanErrors(errors);
    setScanProgress(null);
    setScanning(false);

    if (targets.length === 1 && lastScanned) {
      setSelectedAssetId(lastScanned.id);
    }
  };

  const handleSingleRescan = async (target: string, tag: OwnershipTag): Promise<ReconAssetRecord | null> => {
    setScanning(true);
    try {
      const res = await api.scanTarget(target, tag);
      setAssets((prev) => [res.asset, ...prev.filter((a) => a.id !== res.asset.id)]);
      return res.asset;
    } catch {
      return null;
    } finally {
      setScanning(false);
    }
  };

  const handleDeleteAsset = async (id: string) => {
    await api.deleteAsset(id);
    setAssets((prev) => prev.filter((a) => a.id !== id));
    if (selectedAssetId === id) {
      setSelectedAssetId(null);
    }
  };

  const handleQuickAnalyzeFromThreats = async (target: string, tag: OwnershipTag) => {
    setScanning(true);
    try {
      const res = await api.scanTarget(target, tag);
      setAssets((prev) => [res.asset, ...prev.filter((a) => a.id !== res.asset.id)]);
      setSelectedAssetId(res.asset.id);
    } finally {
      setScanning(false);
    }
  };

  const navItems: Array<{ id: NavView; label: string; icon: React.FC<{ className?: string }> }> = [
    { id: 'dashboard', label: 'Panel', icon: LayoutDashboard },
    { id: 'vault', label: 'Bóveda', icon: Database },
    { id: 'portfolio', label: 'Portafolio TPRM', icon: Building2 },
    { id: 'compare', label: 'Comparativa TPRM', icon: ArrowLeftRight },
    { id: 'threats', label: 'Amenazas & NetFlow', icon: ShieldAlert },
    ...(user?.role === 'admin' ? [{ id: 'admin' as const, label: 'Admin', icon: Users }] : []),
  ];

  const handleNavClick = (id: NavView) => {
    setActiveView(id);
    setSelectedAssetId(null);
    setMobileMenuOpen(false);
  };

  if (authLoading) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center bg-slate-50 dark:bg-[#0B1120]">
        <Loader2 className="h-7 w-7 animate-spin text-sky-500" />
        <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">Iniciando AetherRecon...</p>
      </div>
    );
  }

  if (!user) {
    return (
      <>
        <AuthGate needsBootstrap={needsBootstrap} onAuthenticated={handleAuthenticated} />
        <OfflineIndicator />
      </>
    );
  }

  const currentSectionLabel = selectedAssetId
    ? 'Detalle de Activo'
    : navItems.find((n) => n.id === activeView)?.label || 'Panel';

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar (248px) */}
      <aside className="hidden lg:flex lg:w-62 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E1525]">
        <div className="flex items-center gap-2.5 px-5 py-5 border-b border-slate-200 dark:border-slate-800">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:text-sky-400 shrink-0">
            <Shield className="h-4 w-4" />
          </div>
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap">
            AetherRecon
          </span>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = !selectedAssetId && activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavClick(item.id)}
                className={`w-full flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  isActive
                    ? 'bg-sky-500/12 text-sky-700 dark:text-sky-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 dark:border-slate-800 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                {user.fullName}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                @{user.username} · {user.role === 'admin' ? 'Admin' : 'Analista'}
              </p>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              className="rounded-lg p-2 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-rose-600 dark:hover:text-rose-400 transition-colors cursor-pointer"
              title="Cerrar sesión"
              aria-label="Cerrar sesión"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setDarkMode(!darkMode)}
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap cursor-pointer"
            >
              {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              {darkMode ? 'Tema Claro' : 'Tema Oscuro'}
            </button>
          </div>
          <PWAInstallButton />
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col lg:pl-62 min-w-0">
        {/* Contextual Top Bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#0B1120]/95 backdrop-blur-xs px-4 sm:px-6 lg:px-8 h-14">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden rounded-lg p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              aria-label="Abrir menú"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-xs sm:text-sm min-w-0">
              <span className="font-display font-bold text-slate-900 dark:text-slate-100 lg:hidden whitespace-nowrap">
                AetherRecon
              </span>
              <span className="text-slate-300 dark:text-slate-700 lg:hidden">/</span>
              <span className="font-medium text-slate-600 dark:text-slate-300 truncate">
                {currentSectionLabel}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="lg:hidden">
              <PWAInstallButton />
            </div>
            <button
              type="button"
              onClick={() => setDarkMode(!darkMode)}
              className="lg:hidden rounded-lg p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              aria-label="Alternar tema"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div
            className="fixed inset-0 z-50 lg:hidden bg-slate-950/70 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
          >
            <div
              className="h-full w-72 bg-white dark:bg-[#0E1525] border-r border-slate-200 dark:border-slate-800 flex flex-col"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
                <span className="font-display text-lg font-bold text-slate-900 dark:text-slate-50">
                  AetherRecon
                </span>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                  aria-label="Cerrar menú"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
              <nav className="flex-1 p-3 space-y-1">
                {navItems.map((item) => {
                  const Icon = item.icon;
                  const isActive = !selectedAssetId && activeView === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => handleNavClick(item.id)}
                      className={`w-full flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                        isActive
                          ? 'bg-sky-500/12 text-sky-700 dark:text-sky-300'
                          : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>
              <div className="border-t border-slate-200 dark:border-slate-800 p-4 flex items-center justify-between">
                <div className="min-w-0">
                  <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">{user.fullName}</p>
                  <p className="text-[11px] text-slate-500 truncate">@{user.username}</p>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-rose-600 dark:text-rose-400"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Salir
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Viewport Content */}
        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-7xl w-full mx-auto">
          {selectedAssetId ? (
            <AssetDetailView
              assetId={selectedAssetId}
              onBack={() => setSelectedAssetId(null)}
              onSelectCve={(cve) => setSelectedCve(cve)}
              onAssetUpdated={(updated) =>
                setAssets((prev) => prev.map((a) => (a.id === updated.id ? updated : a)))
              }
              onAssetDeleted={(deletedId) => {
                setAssets((prev) => prev.filter((a) => a.id !== deletedId));
                setSelectedAssetId(null);
              }}
              onRescan={handleSingleRescan}
            />
          ) : activeView === 'dashboard' ? (
            <DashboardView
              assets={assets}
              scanning={scanning}
              scanProgress={scanProgress}
              scanErrors={scanErrors}
              onScanTargets={handleScanTargets}
              onOpenAsset={(id) => setSelectedAssetId(id)}
              onDeleteAsset={handleDeleteAsset}
              onGoVault={() => setActiveView('vault')}
            />
          ) : activeView === 'vault' ? (
            <VaultView
              assets={assets}
              scanning={scanning}
              onOpenAsset={(id) => setSelectedAssetId(id)}
              onRescanAsset={async (target, tag) => {
                await handleSingleRescan(target, tag);
              }}
              onDeleteAsset={handleDeleteAsset}
            />
          ) : activeView === 'portfolio' ? (
            <TprmPortfolioView
              assets={assets}
              onOpenAsset={(id) => setSelectedAssetId(id)}
            />
          ) : activeView === 'threats' ? (
            <ThreatsNetFlowView
              onQuickAnalyzeTarget={handleQuickAnalyzeFromThreats}
              onSelectCve={(cve) => setSelectedCve(cve)}
              scanning={scanning}
            />
          ) : activeView === 'compare' ? (
            <TprmCompareView assets={assets} />
          ) : activeView === 'admin' && user.role === 'admin' ? (
            <AdminUsersView
              currentUser={user}
              onCurrentUserUpdated={(updated) => setUser(updated)}
            />
          ) : null}
        </main>
      </div>

      <CveModal cveId={selectedCve} onClose={() => setSelectedCve(null)} />
      <OfflineIndicator />
    </div>
  );
}
