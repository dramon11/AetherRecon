import type {
  AttackSurfaceDriftEntry,
  AuditLogEntry,
  AuthUser,
  CveDetailResponse,
  DarkWebIdentityCheckResult,
  DataClassification,
  NetFlowAnalysisResponse,
  OsintProviderConfig,
  OsintProviderTestResult,
  OwnershipTag,
  ReconAssetRecord,
  RemediationSeverity,
  RemediationStatus,
  RemediationTask,
  SecretServiceStatus,
  ThreatsOverviewResponse,
  UserRole,
  VendorQuestionnaireItem,
  VendorRecord,
  VendorTier,
} from '../../shared/types';

// In-memory session token fallback for cross-origin iframe previews; never persisted to localStorage/sessionStorage
let memorySessionToken: string | null = null;

export function setMemorySessionToken(token: string | null): void {
  memorySessionToken = token;
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {});
  headers.set('X-Requested-With', 'AetherRecon');
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (memorySessionToken) {
    headers.set('Authorization', `Bearer ${memorySessionToken}`);
  }

  const res = await fetch(path, {
    ...init,
    headers,
    credentials: 'include',
  });

  const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) {
    throw new Error(data.error || `Error HTTP ${res.status}`);
  }
  return data;
}

// Auth
export const api = {
  getAuthStatus: () => apiFetch<{ needsBootstrap: boolean; user: AuthUser | null }>('/api/auth/status'),

  bootstrapAdmin: async (payload: {
    fullName: string;
    username: string;
    email: string;
    password: string;
  }) => {
    const res = await apiFetch<{ user: AuthUser; token: string }>('/api/auth/bootstrap', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setMemorySessionToken(res.token);
    return res.user;
  },

  login: async (identifier: string, password: string) => {
    const res = await apiFetch<{ user: AuthUser; token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ identifier, password }),
    });
    setMemorySessionToken(res.token);
    return res.user;
  },

  logout: async () => {
    try {
      await apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' });
    } finally {
      setMemorySessionToken(null);
    }
  },

  // Assets & Recon
  listAssets: (full = false) =>
    apiFetch<{ assets: ReconAssetRecord[] }>(`/api/assets${full ? '?full=1' : ''}`),

  getAsset: (id: string) =>
    apiFetch<{ asset: ReconAssetRecord }>(`/api/assets/${encodeURIComponent(id)}`),

  scanTarget: (target: string, ownershipTag: OwnershipTag) =>
    apiFetch<{ asset: ReconAssetRecord }>('/api/recon/scan', {
      method: 'POST',
      body: JSON.stringify({ target, ownershipTag }),
    }),

  updateAssetNotes: (id: string, analystNotes: string, ownershipTag?: OwnershipTag) =>
    apiFetch<{ ok: boolean; updatedAt: string; analystNotes: string; ownershipTag: OwnershipTag }>(
      `/api/assets/${encodeURIComponent(id)}/notes`,
      {
        method: 'PATCH',
        body: JSON.stringify({ analystNotes, ownershipTag }),
      }
    ),

  deleteAsset: (id: string) =>
    apiFetch<{ ok: boolean; deletedId: string }>(`/api/assets/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  verifyAssetPorts: (id: string, extraPorts?: number[]) =>
    apiFetch<{
      asset: ReconAssetRecord;
      verifiedAt: string;
      summary: { open: number; filtered: number; closed: number; unverified: number; total: number };
    }>(`/api/assets/${encodeURIComponent(id)}/verify-ports`, {
      method: 'POST',
      body: JSON.stringify(extraPorts && extraPorts.length ? { extraPorts } : {}),
    }),

  // Threats & NetFlow
  getThreatsOverview: () => apiFetch<ThreatsOverviewResponse>('/api/threats/overview'),

  syncThreatFeeds: () =>
    apiFetch<ThreatsOverviewResponse>('/api/threats/sync', { method: 'POST' }),

  analyzeNetFlow: (content: string) =>
    apiFetch<{ analysis: NetFlowAnalysisResponse }>('/api/netflow/analyze', {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),

  // CVE interactive lookup
  lookupCve: (cveId: string) =>
    apiFetch<{ cve: CveDetailResponse }>(`/api/cve/${encodeURIComponent(cveId)}`),

  // Dark Web identity verification (email or username — strictly no credentials)
  checkDarkWebIdentity: (query: string) =>
    apiFetch<{ result: DarkWebIdentityCheckResult }>('/api/darkweb/check-identity', {
      method: 'POST',
      body: JSON.stringify({ query }),
    }),

  // Admin
  adminListUsers: () => apiFetch<{ users: AuthUser[] }>('/api/admin/users'),

  adminCreateUser: (payload: {
    fullName: string;
    username: string;
    email: string;
    password: string;
    role: UserRole;
    isActive: boolean;
  }) =>
    apiFetch<{ user: AuthUser }>('/api/admin/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  adminUpdateUser: (
    id: string,
    payload: {
      role?: UserRole;
      isActive?: boolean;
      fullName?: string;
      username?: string;
      email?: string;
      password?: string;
    }
  ) =>
    apiFetch<{ ok: boolean; user: AuthUser }>(`/api/admin/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  adminResetPassword: (id: string, newPassword: string) =>
    apiFetch<{ ok: boolean }>(`/api/admin/users/${encodeURIComponent(id)}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ newPassword }),
    }),

  adminDeleteUser: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/admin/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  adminAuditLogs: () => apiFetch<{ logs: AuditLogEntry[] }>('/api/admin/audit-logs'),

  // Attack Surface Drift
  getAssetDrift: (assetId: string) =>
    apiFetch<{ snapshots: AttackSurfaceDriftEntry[] }>(
      `/api/assets/${encodeURIComponent(assetId)}/drift`
    ),

  // TPRM Vendor Portfolio
  listVendors: () => apiFetch<{ vendors: VendorRecord[] }>('/api/tprm/vendors'),

  createVendor: (payload: {
    name: string;
    tier: VendorTier;
    category: string;
    dataClassification: DataClassification;
    contactName?: string;
    contactEmail?: string;
    countryCode?: string;
    countryName?: string;
    notes?: string;
    linkedAssetIds?: string[];
    questionnaire?: VendorQuestionnaireItem[];
  }) =>
    apiFetch<{ vendor: VendorRecord }>('/api/tprm/vendors', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateVendor: (
    id: string,
    payload: {
      name?: string;
      tier?: VendorTier;
      category?: string;
      dataClassification?: DataClassification;
      contactName?: string;
      contactEmail?: string;
      countryCode?: string;
      countryName?: string;
      notes?: string;
      linkedAssetIds?: string[];
      questionnaire?: VendorQuestionnaireItem[];
    }
  ) =>
    apiFetch<{ vendor: VendorRecord }>(`/api/tprm/vendors/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteVendor: (id: string) =>
    apiFetch<{ ok: boolean; deletedId: string }>(`/api/tprm/vendors/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Remediation Action Plans & SLA
  listRemediationTasks: (filters?: { assetId?: string; vendorId?: string }) => {
    const qs = new URLSearchParams();
    if (filters?.assetId) qs.set('assetId', filters.assetId);
    if (filters?.vendorId) qs.set('vendorId', filters.vendorId);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiFetch<{ tasks: RemediationTask[] }>(`/api/remediation${suffix}`);
  },

  createRemediationTask: (payload: {
    assetId?: string | null;
    vendorId?: string | null;
    target?: string;
    title: string;
    description?: string;
    severity?: RemediationSeverity;
    frameworkRef?: string;
    assignee?: string;
    dueDate?: string;
  }) =>
    apiFetch<{ task: RemediationTask }>('/api/remediation', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  autoGenerateRemediationTasks: (assetId: string) =>
    apiFetch<{ createdCount: number; tasks: RemediationTask[] }>(
      `/api/remediation/auto-generate/${encodeURIComponent(assetId)}`,
      { method: 'POST' }
    ),

  updateRemediationTask: (
    id: string,
    payload: {
      status?: RemediationStatus;
      severity?: RemediationSeverity;
      assignee?: string;
      dueDate?: string;
      evidenceNotes?: string;
      title?: string;
    }
  ) =>
    apiFetch<{ task: RemediationTask }>(`/api/remediation/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteRemediationTask: (id: string) =>
    apiFetch<{ ok: boolean; deletedId: string }>(`/api/remediation/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Admin OSINT API Providers Management
  adminGetProviders: () =>
    apiFetch<{ providers: OsintProviderConfig[]; secrets: SecretServiceStatus[] }>('/api/admin/providers'),

  adminUpdateProvider: (
    id: string,
    payload: {
      endpointTemplate?: string;
      enabled?: boolean;
      priority?: number;
      timeoutMs?: number;
    }
  ) =>
    apiFetch<{ provider: OsintProviderConfig; providers: OsintProviderConfig[] }>(
      `/api/admin/providers/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    ),

  adminTestProvider: (id: string, endpointTemplate?: string) =>
    apiFetch<{ result: OsintProviderTestResult }>(
      `/api/admin/providers/${encodeURIComponent(id)}/test`,
      {
        method: 'POST',
        body: JSON.stringify(endpointTemplate ? { endpointTemplate } : {}),
      }
    ),

  adminResetProviders: () =>
    apiFetch<{ providers: OsintProviderConfig[] }>('/api/admin/providers/reset', {
      method: 'POST',
    }),
};
