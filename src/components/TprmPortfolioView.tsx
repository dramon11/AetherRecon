import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  CalendarClock,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  Edit3,
  FileSpreadsheet,
  FileText,
  Flame,
  Loader2,
  Plus,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import type {
  ComplianceFramework,
  DataClassification,
  QuestionnaireAnswer,
  ReconAssetRecord,
  RemediationSeverity,
  RemediationStatus,
  RemediationTask,
  VendorQuestionnaireItem,
  VendorRecord,
  VendorTier,
} from '../../shared/types';
import { api } from '../lib/api';
import { exportTprmPortfolioExcel, exportTprmPortfolioPdf } from '../lib/exports';
import { CountryFlag } from './CountryFlag';
import { ScoreGauge, scoreBarBg, severityTextClass } from './ScoreGauge';

interface TprmPortfolioViewProps {
  assets: ReconAssetRecord[];
  onOpenAsset: (id: string) => void;
}

type PortfolioTab = 'vendors' | 'remediation' | 'compliance';

const DEFAULT_QUESTIONS: VendorQuestionnaireItem[] = [
  { id: 'q1', category: 'Gobierno & Cumplimiento', question: '¿Cuenta con certificación ISO 27001 o informe SOC 2 Tipo II vigente?', answer: 'Pendiente' },
  { id: 'q2', category: 'Control de Acceso', question: '¿Exige MFA resistente a phishing para todos los accesos administrativos y remotos?', answer: 'Pendiente' },
  { id: 'q3', category: 'Criptografía', question: '¿Cifra los datos en tránsito (TLS 1.2+) y en reposo (AES-256)?', answer: 'Pendiente' },
  { id: 'q4', category: 'Vulnerabilidades', question: '¿Realiza pentesting anual y aplica parches críticos/KEV en menos de 15 días?', answer: 'Pendiente' },
  { id: 'q5', category: 'Respuesta a Incidentes', question: '¿Dispone de plan de respuesta a incidentes con notificación de brechas < 72 horas?', answer: 'Pendiente' },
  { id: 'q6', category: 'Continuidad (BCP/DRP)', question: '¿Ejecuta respaldos inmutables y pruebas periódicas de recuperación ante desastres?', answer: 'Pendiente' },
  { id: 'q7', category: 'Cadena de Suministro', question: '¿Evalúa y documenta la seguridad de sus subprocesadores críticos?', answer: 'Pendiente' },
  { id: 'q8', category: 'Seguridad de Correo', question: '¿Aplica políticas SPF estrictas, firma DKIM y DMARC en modo quarantine/reject?', answer: 'Pendiente' },
];

const CUSTOM_CATEGORY_VALUE = '__custom__';

const VENDOR_CATEGORY_GROUPS: Array<{ group: string; options: string[] }> = [
  {
    group: 'Cloud & Infraestructura',
    options: [
      'Cloud & Infraestructura',
      'Cloud Pública / IaaS (AWS, Azure, GCP)',
      'PaaS / Contenedores & Kubernetes',
      'CDN / Edge Computing & DNS Gestionado',
      'Data Center / Colocation & Hosting',
      'Virtualización & Hiperconvergencia',
      'Almacenamiento, Backup & DRaaS',
    ],
  },
  {
    group: 'Ciberseguridad & Identidad',
    options: [
      'Ciberseguridad & Identidad',
      'IAM / SSO / Identidades (Okta, Entra ID)',
      'SOC Gestionado / MDR / SIEM & SOAR',
      'EDR / XDR & Seguridad de Endpoints',
      'WAF / Protección DDoS & Firewall de Red',
      'Zero Trust / SASE / VPN Corporativa',
      'PAM / Accesos Privilegiados & KMS',
      'Seguridad de Correo & Anti-Phishing',
      'Gestión de Vulnerabilidades / Pentesting',
      'DLP / Seguridad de Datos & Privacidad',
      'PKI / Certificados & Firma Electrónica',
    ],
  },
  {
    group: 'Software Empresarial & SaaS',
    options: [
      'Software Empresarial & SaaS',
      'Tecnología / SaaS',
      'ERP & Finanzas (SAP, Oracle, NetSuite)',
      'CRM & Ventas (Salesforce, HubSpot)',
      'RRHH, Nómina & Talento (Workday, SAP)',
      'Colaboración & Correo (M365, Workspace)',
      'ITSM & Ticketing (ServiceNow, Jira)',
      'Gestión Documental / ECM & Portales Web',
      'E-Commerce / Marketplace & Retail Digital',
      'Marketing Digital / AdTech & Mensajería',
    ],
  },
  {
    group: 'Datos, Analítica & IA',
    options: [
      'Datos, Analítica & IA',
      'Bases de Datos Gestionadas (DBaaS)',
      'Data Warehouse / BI (Snowflake, Databricks)',
      'Inteligencia Artificial / LLMs & ML',
      'Integración de Datos / API Gateway & iPaaS',
      'Observabilidad / APM & Monitoreo',
    ],
  },
  {
    group: 'Desarrollo & DevOps',
    options: [
      'Desarrollo & DevOps',
      'DevOps / CI-CD & Repositorios de Código',
      'Desarrollo a Medida / Fábrica de Software',
      'Testing / QA & Automatización',
      'Low-Code / No-Code & RPA',
    ],
  },
  {
    group: 'FinTech, Pagos & Banca',
    options: [
      'FinTech, Pagos & Banca',
      'Pasarela de Pagos & Procesamiento (PCI)',
      'Core Bancario & Servicios Financieros',
      'Prevención de Fraude / KYC & Biometría',
      'Facturación Electrónica & Fiscal',
    ],
  },
  {
    group: 'Redes, Telecomunicaciones & IoT',
    options: [
      'Redes, Telecomunicaciones & IoT',
      'Telecomunicaciones / ISP & Enlaces',
      'SD-WAN & Conectividad Corporativa',
      'Telefonía IP / Contact Center (CCaaS)',
      'IoT / OT / Industria 4.0 & Telemetría',
    ],
  },
  {
    group: 'Servicios TI & Cadena de Suministro',
    options: [
      'Servicios TI & Cadena de Suministro',
      'MSP / Soporte TI Gestionado',
      'Consultoría TI / Auditoría & GRC',
      'Logística, Transporte & Supply Chain',
      'BPO / Tercerización & Call Center',
      'Salud Digital / HealthTech',
      'Legal / Cumplimiento Regulatorio',
    ],
  },
];

const PREDEFINED_VENDOR_CATEGORIES = new Set(
  VENDOR_CATEGORY_GROUPS.flatMap((g) => g.options)
);

function residualColorClass(level: VendorRecord['residualRiskLevel']): string {
  switch (level) {
    case 'Crítico':
      return 'text-rose-600 dark:text-rose-400 font-bold';
    case 'Alto':
      return 'text-orange-600 dark:text-orange-400 font-semibold';
    case 'Medio':
      return 'text-amber-600 dark:text-amber-400 font-semibold';
    default:
      return 'text-emerald-600 dark:text-emerald-400 font-semibold';
  }
}

export const TprmPortfolioView: React.FC<TprmPortfolioViewProps> = ({ assets, onOpenAsset }) => {
  const [subTab, setSubTab] = useState<PortfolioTab>('vendors');
  const [vendors, setVendors] = useState<VendorRecord[]>([]);
  const [tasks, setTasks] = useState<RemediationTask[]>([]);
  const [fullAssets, setFullAssets] = useState<ReconAssetRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [exportingExcel, setExportingExcel] = useState(false);

  // Vendor Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingVendorId, setEditingVendorId] = useState<string | null>(null);
  const [vName, setVName] = useState('');
  const [vTier, setVTier] = useState<VendorTier>('Tier 1');
  const [vCategory, setVCategory] = useState('Tecnología / SaaS');
  const [vCustomCategory, setVCustomCategory] = useState('');
  const [vDataClass, setVDataClass] = useState<DataClassification>('Confidencial');
  const [vContactName, setVContactName] = useState('');
  const [vContactEmail, setVContactEmail] = useState('');
  const [vCountryCode, setVCountryCode] = useState('');
  const [vCountryName, setVCountryName] = useState('');
  const [vNotes, setVNotes] = useState('');
  const [vLinkedIds, setVLinkedIds] = useState<string[]>([]);
  const [vQuestionnaire, setVQuestionnaire] = useState<VendorQuestionnaireItem[]>(
    DEFAULT_QUESTIONS.map((q) => ({ ...q }))
  );
  const [savingVendor, setSavingVendor] = useState(false);
  const [confirmDeleteVendorId, setConfirmDeleteVendorId] = useState<string | null>(null);

  // Global Remediation state
  const [taskFilter, setTaskFilter] = useState<'all' | 'open' | 'overdue' | 'closed'>('all');
  const [newTaskTitle, setNewTaskTitle] = useState('');
  const [newTaskSeverity, setNewTaskSeverity] = useState<RemediationSeverity>('Alto');
  const [newTaskVendorId, setNewTaskVendorId] = useState('');
  const [newTaskAssetId, setNewTaskAssetId] = useState('');
  const [newTaskDue, setNewTaskDue] = useState(
    new Date(Date.now() + 14 * 86_400_000).toISOString().slice(0, 10)
  );
  const [newTaskRef, setNewTaskRef] = useState('ISO A.5.19 / NIST GV.SC-06');

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [vRes, tRes, aRes] = await Promise.all([
        api.listVendors(),
        api.listRemediationTasks(),
        api.listAssets(true),
      ]);
      setVendors(vRes.vendors);
      setTasks(tRes.tasks);
      setFullAssets(aRes.assets);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error cargando portafolio TPRM.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, [assets.length]);

  const openCreateModal = () => {
    setEditingVendorId(null);
    setVName('');
    setVTier('Tier 1');
    setVCategory('Tecnología / SaaS');
    setVCustomCategory('');
    setVDataClass('Confidencial');
    setVContactName('');
    setVContactEmail('');
    setVCountryCode('');
    setVCountryName('');
    setVNotes('');
    setVLinkedIds([]);
    setVQuestionnaire(DEFAULT_QUESTIONS.map((q) => ({ ...q })));
    setModalOpen(true);
  };

  const openEditModal = (v: VendorRecord) => {
    setEditingVendorId(v.id);
    setVName(v.name);
    setVTier(v.tier);
    if (PREDEFINED_VENDOR_CATEGORIES.has(v.category)) {
      setVCategory(v.category);
      setVCustomCategory('');
    } else {
      setVCategory(CUSTOM_CATEGORY_VALUE);
      setVCustomCategory(v.category || '');
    }
    setVDataClass(v.dataClassification);
    setVContactName(v.contactName);
    setVContactEmail(v.contactEmail);
    setVCountryCode(v.countryCode);
    setVCountryName(v.countryName === 'Desconocido' ? '' : v.countryName);
    setVNotes(v.notes);
    setVLinkedIds(v.linkedAssetIds);
    setVQuestionnaire(
      v.questionnaire.length > 0
        ? v.questionnaire.map((q) => ({ ...q }))
        : DEFAULT_QUESTIONS.map((q) => ({ ...q }))
    );
    setModalOpen(true);
  };

  const handleSaveVendor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vName.trim()) return;
    setSavingVendor(true);
    setError(null);
    try {
      const resolvedCategory =
        vCategory === CUSTOM_CATEGORY_VALUE
          ? vCustomCategory.trim() || 'Tecnología / SaaS'
          : vCategory.trim() || 'Tecnología / SaaS';
      const payload = {
        name: vName.trim(),
        tier: vTier,
        category: resolvedCategory,
        dataClassification: vDataClass,
        contactName: vContactName.trim(),
        contactEmail: vContactEmail.trim(),
        countryCode: vCountryCode.trim().toUpperCase(),
        countryName: vCountryName.trim() || 'Desconocido',
        notes: vNotes.trim(),
        linkedAssetIds: vLinkedIds,
        questionnaire: vQuestionnaire,
      };
      if (editingVendorId) {
        await api.updateVendor(editingVendorId, payload);
      } else {
        await api.createVendor(payload);
      }
      setModalOpen(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo guardar el proveedor.');
    } finally {
      setSavingVendor(false);
    }
  };

  const handleDeleteVendor = async (id: string) => {
    await api.deleteVendor(id);
    setConfirmDeleteVendorId(null);
    setVendors((prev) => prev.filter((v) => v.id !== id));
  };

  const handleCreateGlobalTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTaskTitle.trim()) return;
    const linkedAsset = assets.find((a) => a.id === newTaskAssetId);
    const res = await api.createRemediationTask({
      assetId: newTaskAssetId || null,
      vendorId: newTaskVendorId || null,
      target: linkedAsset?.target || '',
      title: newTaskTitle.trim(),
      severity: newTaskSeverity,
      frameworkRef: newTaskRef,
      dueDate: newTaskDue,
    });
    if (res.task) setTasks((prev) => [res.task, ...prev]);
    setNewTaskTitle('');
  };

  const handleUpdateTaskStatus = async (id: string, status: RemediationStatus) => {
    const res = await api.updateRemediationTask(id, { status });
    if (res.task) setTasks((prev) => prev.map((t) => (t.id === id ? res.task : t)));
  };

  const handleDeleteTask = async (id: string) => {
    await api.deleteRemediationTask(id);
    setTasks((prev) => prev.filter((t) => t.id !== id));
  };

  // Portfolio KPIs
  const criticalOrHighVendors = vendors.filter(
    (v) => v.residualRiskLevel === 'Crítico' || v.residualRiskLevel === 'Alto'
  ).length;
  const overdueTasks = tasks.filter((t) => t.isOverdue).length;
  const avgPortfolioTechScore = useMemo(() => {
    const scored = vendors.filter((v) => v.technicalScore !== null);
    if (!scored.length) return null;
    return Math.round(scored.reduce((acc, v) => acc + (v.technicalScore || 0), 0) / scored.length);
  }, [vendors]);

  // Risk Heatmap Buckets (3x3 Inherent Impact vs Control Posture)
  const heatmapBuckets = useMemo(() => {
    const grid: Record<string, VendorRecord[]> = {};
    for (const v of vendors) {
      const row = v.inherentRiskScore >= 70 ? 'high' : v.inherentRiskScore >= 45 ? 'med' : 'low';
      const effScore =
        v.technicalScore !== null
          ? Math.round(v.technicalScore * 0.65 + v.questionnaireScore * 0.35)
          : v.questionnaireScore;
      const col = effScore < 60 ? 'weak' : effScore < 80 ? 'mid' : 'strong';
      const key = `${row}-${col}`;
      grid[key] = [...(grid[key] || []), v];
    }
    return grid;
  }, [vendors]);

  const filteredTasks = useMemo(() => {
    return tasks.filter((t) => {
      if (taskFilter === 'overdue') return t.isOverdue;
      if (taskFilter === 'open') return t.status === 'Abierto' || t.status === 'En remediación';
      if (taskFilter === 'closed') return t.status === 'Mitigado' || t.status === 'Riesgo aceptado';
      return true;
    });
  }, [tasks, taskFilter]);

  // Aggregate Compliance across all full assets
  const complianceSummary = useMemo(() => {
    const frameworks: ComplianceFramework[] = [
      'ISO 27001:2022',
      'NIST CSF 2.0',
      'SOC 2',
      'PCI-DSS 4.0',
    ];
    const assetsWithComp = fullAssets.filter((a) => (a.payload?.compliance?.length ?? 0) > 0);
    return {
      evaluatedCount: assetsWithComp.length,
      frameworks: frameworks.map((fw) => {
        const scores: number[] = [];
        let passCount = 0;
        let totalControls = 0;
        for (const a of assetsWithComp) {
          for (const c of a.payload!.compliance || []) {
            if (c.framework === fw) {
              scores.push(c.score);
              totalControls += 1;
              if (c.status === 'Cumple') passCount += 1;
            }
          }
        }
        const avg = scores.length ? Math.round(scores.reduce((x, y) => x + y, 0) / scores.length) : 0;
        return { fw, avg, passCount, totalControls };
      }),
      assetsWithComp,
    };
  }, [fullAssets]);

  const handleExportPdf = async () => {
    setExportingPdf(true);
    try {
      await exportTprmPortfolioPdf({ vendors, tasks, assets: fullAssets });
    } finally {
      setExportingPdf(false);
    }
  };

  const handleExportExcel = async () => {
    setExportingExcel(true);
    try {
      await exportTprmPortfolioExcel({ vendors, tasks, assets: fullAssets });
    } finally {
      setExportingExcel(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100">
            Portafolio TPRM, SLA &amp; Cumplimiento
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Perfiles de proveedores con riesgo inherente vs. residual, matriz de calor, cuestionario TPRM, planes de remediación con SLA y cumplimiento ISO 27001 / NIST / SOC 2 / PCI-DSS.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={loading || exportingPdf}
            onClick={handleExportPdf}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
          >
            <FileText className="h-3.5 w-3.5 text-rose-500" />
            {exportingPdf ? 'Generando PDF...' : 'Exportar PDF'}
          </button>

          <button
            type="button"
            disabled={loading || exportingExcel}
            onClick={handleExportExcel}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
          >
            <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-500" />
            {exportingExcel ? 'Generando...' : 'Exportar Excel (5 hojas)'}
          </button>

          <div className="flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1">
            {(
              [
                { id: 'vendors', label: 'Proveedores & Heatmap' },
                { id: 'remediation', label: `Plan SLA (${tasks.length})` },
                { id: 'compliance', label: 'Cumplimiento' },
              ] as const
            ).map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setSubTab(t.id)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  subTab === t.id
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 p-4 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {loading ? (
        <div className="flex justify-center py-16">
          <Loader2 className="h-7 w-7 animate-spin text-sky-500" />
        </div>
      ) : (
        <>
          {/* SUBTAB 1: VENDORS & RISK HEATMAP */}
          {subTab === 'vendors' && (
            <div className="space-y-6">
              {/* Executive KPIs */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>Proveedores Registrados</span>
                    <Building2 className="h-4 w-4 text-sky-500" />
                  </div>
                  <p className="mt-2 font-display text-3xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
                    {vendors.length}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>Riesgo Residual Alto/Crítico</span>
                    <Flame className="h-4 w-4 text-rose-500" />
                  </div>
                  <p className="mt-2 font-display text-3xl font-bold text-rose-600 dark:text-rose-400 tabular-nums">
                    {criticalOrHighVendors}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>Tareas SLA Vencidas</span>
                    <Clock className="h-4 w-4 text-amber-500" />
                  </div>
                  <p className="mt-2 font-display text-3xl font-bold text-amber-600 dark:text-amber-400 tabular-nums">
                    {overdueTasks}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>Puntaje Técnico Portafolio</span>
                    <ShieldCheck className="h-4 w-4 text-emerald-500" />
                  </div>
                  <p className="mt-2 font-display text-3xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
                    {avgPortfolioTechScore !== null ? `${avgPortfolioTechScore}%` : '—'}
                  </p>
                </div>
              </div>

              {/* Risk Heatmap */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                      Matriz de Calor de Riesgo Residual (Impacto Inherente vs. Postura de Controles)
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Combina el Tier y clasificación de datos (riesgo inherente) con el escaneo OSINT externo (65%) y el cuestionario TPRM (35%).
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={openCreateModal}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700 transition-colors cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Nuevo Proveedor TPRM
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <div className="min-w-[540px] grid grid-cols-4 gap-2 text-xs">
                    <div className="p-2 text-[11px] font-semibold text-slate-500 dark:text-slate-400 flex items-end">
                      Impacto Inherente ↓ / Controles →
                    </div>
                    <div className="p-2 text-center font-semibold text-rose-600 dark:text-rose-400">
                      Controles Débiles (&lt;60%)
                    </div>
                    <div className="p-2 text-center font-semibold text-amber-600 dark:text-amber-400">
                      Controles Moderados (60–79%)
                    </div>
                    <div className="p-2 text-center font-semibold text-emerald-600 dark:text-emerald-400">
                      Controles Sólidos (≥80%)
                    </div>

                    {(
                      [
                        { row: 'high', label: 'Alto (Tier 1 / Regulado)' },
                        { row: 'med', label: 'Medio (Tier 2 / Confidencial)' },
                        { row: 'low', label: 'Bajo (Tier 3 / Público)' },
                      ] as const
                    ).map(({ row, label }) => (
                      <React.Fragment key={row}>
                        <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/60 font-medium text-slate-700 dark:text-slate-300 flex items-center">
                          {label}
                        </div>
                        {(['weak', 'mid', 'strong'] as const).map((col) => {
                          const cellVendors = heatmapBuckets[`${row}-${col}`] || [];
                          const cellTone =
                            (row === 'high' && col === 'weak') || (row === 'high' && col === 'mid')
                              ? 'border-rose-300/70 dark:border-rose-900/60 bg-rose-50/70 dark:bg-rose-950/25'
                              : (row === 'med' && col === 'weak') || (row === 'high' && col === 'strong')
                                ? 'border-amber-300/70 dark:border-amber-900/60 bg-amber-50/60 dark:bg-amber-950/20'
                                : 'border-emerald-300/60 dark:border-emerald-900/50 bg-emerald-50/50 dark:bg-emerald-950/15';
                          return (
                            <div
                              key={`${row}-${col}`}
                              className={`min-h-20 rounded-lg border p-2.5 space-y-1.5 ${cellTone}`}
                            >
                              {cellVendors.length === 0 ? (
                                <span className="text-[11px] text-slate-400 dark:text-slate-500">—</span>
                              ) : (
                                cellVendors.map((v) => (
                                  <button
                                    key={v.id}
                                    type="button"
                                    onClick={() => openEditModal(v)}
                                    className="w-full text-left rounded bg-white/90 dark:bg-slate-900/90 px-2 py-1 text-[11px] font-medium text-slate-900 dark:text-slate-100 hover:text-sky-600 dark:hover:text-sky-400 flex items-center justify-between gap-2 cursor-pointer"
                                  >
                                    <span className="truncate">{v.name}</span>
                                    <span className="font-mono font-bold shrink-0 tabular-nums">
                                      R:{v.residualRiskScore}
                                    </span>
                                  </button>
                                ))
                              )}
                            </div>
                          );
                        })}
                      </React.Fragment>
                    ))}
                  </div>
                </div>
              </div>

              {/* Vendors Table */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Directorio de Proveedores y Terceros ({vendors.length})
                  </h2>
                </div>

                {vendors.length === 0 ? (
                  <div className="p-10 text-center space-y-3">
                    <Building2 className="mx-auto h-8 w-8 text-slate-400" />
                    <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Aún no has registrado perfiles de proveedores
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                      Crea un proveedor (Tier 1/2/3), vincula sus dominios o IPs de la Bóveda y completa el cuestionario TPRM para calcular automáticamente su riesgo inherente y residual.
                    </p>
                    <button
                      type="button"
                      onClick={openCreateModal}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700 cursor-pointer"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Registrar primer proveedor
                    </button>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                          <th className="px-4 py-3">Proveedor &amp; País</th>
                          <th className="px-4 py-3">Tier / Datos</th>
                          <th className="px-4 py-3 text-center">Grado Técnico</th>
                          <th className="px-4 py-3 text-right">Cuestionario</th>
                          <th className="px-4 py-3 text-right">Inherente / Residual</th>
                          <th className="px-4 py-3">Activos Vinculados</th>
                          <th className="px-4 py-3 text-right">Acciones</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                        {vendors.map((v) => (
                          <tr key={v.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                            <td className="px-4 py-3.5">
                              <p className="font-semibold text-slate-900 dark:text-slate-100 text-sm">{v.name}</p>
                              <div className="mt-1 text-slate-600 dark:text-slate-400">
                                <CountryFlag code={v.countryCode} countryName={v.countryName} size="sm" showText />
                              </div>
                              {v.contactEmail && (
                                <p className="mt-0.5 text-[11px] text-slate-500">{v.contactName ? `${v.contactName} · ` : ''}{v.contactEmail}</p>
                              )}
                            </td>
                            <td className="px-4 py-3.5 whitespace-nowrap">
                              <p className="font-semibold text-slate-900 dark:text-slate-100">{v.tier}</p>
                              <p className="text-slate-500 dark:text-slate-400">{v.dataClassification}</p>
                              <p className="text-[11px] text-slate-400">{v.category}</p>
                            </td>
                            <td className="px-4 py-2.5 text-center">
                              {v.technicalScore !== null && v.technicalGrade ? (
                                <ScoreGauge score={v.technicalScore} grade={v.technicalGrade} size={48} />
                              ) : (
                                <span className="text-slate-400">Sin activos</span>
                              )}
                            </td>
                            <td className="px-4 py-3.5 text-right font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                              {v.questionnaireScore}%
                            </td>
                            <td className="px-4 py-3.5 text-right whitespace-nowrap">
                              <p className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                                Inh: {v.inherentRiskScore} / Res: <strong className="text-slate-900 dark:text-slate-100">{v.residualRiskScore}</strong>
                              </p>
                              <p className={residualColorClass(v.residualRiskLevel)}>
                                {v.residualRiskLevel}
                                {v.kevCount > 0 ? ` · ${v.kevCount} KEV` : ''}
                              </p>
                            </td>
                            <td className="px-4 py-3.5">
                              {v.linkedAssets.length === 0 ? (
                                <span className="text-slate-400">Ninguno</span>
                              ) : (
                                <div className="flex flex-col gap-1">
                                  {v.linkedAssets.slice(0, 3).map((a) => (
                                    <button
                                      key={a.id}
                                      type="button"
                                      onClick={() => onOpenAsset(a.id)}
                                      className="text-left font-mono text-sky-600 dark:text-sky-400 hover:underline truncate max-w-44 cursor-pointer"
                                    >
                                      {a.target} ({a.riskGrade})
                                    </button>
                                  ))}
                                  {v.linkedAssets.length > 3 && (
                                    <span className="text-[11px] text-slate-500">
                                      +{v.linkedAssets.length - 3} más
                                    </span>
                                  )}
                                </div>
                              )}
                            </td>
                            <td className="px-4 py-3.5 text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-2">
                                <button
                                  type="button"
                                  onClick={() => openEditModal(v)}
                                  className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400 hover:underline font-medium cursor-pointer"
                                >
                                  <Edit3 className="h-3.5 w-3.5" />
                                  Evaluar
                                </button>
                                {confirmDeleteVendorId === v.id ? (
                                  <span className="inline-flex items-center gap-1.5">
                                    <button
                                      type="button"
                                      onClick={() => handleDeleteVendor(v.id)}
                                      className="font-semibold text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                                    >
                                      Borrar
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => setConfirmDeleteVendorId(null)}
                                      className="text-slate-500 hover:underline cursor-pointer"
                                    >
                                      No
                                    </button>
                                  </span>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteVendorId(v.id)}
                                    className="rounded p-1 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                                    aria-label={`Eliminar proveedor ${v.name}`}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* SUBTAB 2: GLOBAL REMEDIATION & SLA ACTION PLAN */}
          {subTab === 'remediation' && (
            <div className="space-y-6">
              <form
                onSubmit={handleCreateGlobalTask}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-3"
              >
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <CalendarClock className="h-4 w-4 text-sky-500" />
                  Registrar Nueva Acción de Remediación / SLA
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                  <input
                    type="text"
                    required
                    value={newTaskTitle}
                    onChange={(e) => setNewTaskTitle(e.target.value)}
                    placeholder="Hallazgo o acción de remediación requerida..."
                    className="md:col-span-4 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                  />
                  <select
                    value={newTaskVendorId}
                    onChange={(e) => setNewTaskVendorId(e.target.value)}
                    className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
                  >
                    <option value="">Proveedor (opcional)</option>
                    {vendors.map((v) => (
                      <option key={v.id} value={v.id}>{v.name}</option>
                    ))}
                  </select>
                  <select
                    value={newTaskAssetId}
                    onChange={(e) => setNewTaskAssetId(e.target.value)}
                    className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
                  >
                    <option value="">Activo (opcional)</option>
                    {assets.map((a) => (
                      <option key={a.id} value={a.id}>{a.target}</option>
                    ))}
                  </select>
                  <select
                    value={newTaskSeverity}
                    onChange={(e) => setNewTaskSeverity(e.target.value as RemediationSeverity)}
                    className="md:col-span-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2 py-2 text-xs text-slate-900 dark:text-slate-100"
                  >
                    <option value="Crítico">Crítico</option>
                    <option value="Alto">Alto</option>
                    <option value="Medio">Medio</option>
                    <option value="Bajo">Bajo</option>
                  </select>
                  <input
                    type="date"
                    value={newTaskDue}
                    onChange={(e) => setNewTaskDue(e.target.value)}
                    className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2.5 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                  />
                  <button
                    type="submit"
                    className="md:col-span-1 rounded-lg bg-sky-600 px-3 py-2 text-xs font-semibold text-white hover:bg-sky-700 cursor-pointer"
                  >
                    Añadir
                  </button>
                </div>
                <input
                  type="text"
                  value={newTaskRef}
                  onChange={(e) => setNewTaskRef(e.target.value)}
                  placeholder="Referencia de marco (ej. ISO A.8.8 / PCI Req 6.3)"
                  className="w-full md:w-80 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                />
              </form>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-3">
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Tablero Global de Remediación &amp; SLA ({filteredTasks.length})
                  </h2>
                  <div className="flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-900 p-1">
                    {(
                      [
                        { id: 'all', label: 'Todas' },
                        { id: 'open', label: 'Abiertas' },
                        { id: 'overdue', label: `Vencidas (${overdueTasks})` },
                        { id: 'closed', label: 'Cerradas' },
                      ] as const
                    ).map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setTaskFilter(f.id)}
                        className={`rounded-md px-2.5 py-1.5 text-xs font-medium cursor-pointer ${
                          taskFilter === f.id
                            ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>
                </div>

                {filteredTasks.length === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                    No hay tareas de remediación en esta vista. También puedes auto-generar tareas SLA desde la pestaña "Drift &amp; SLA" de cualquier activo.
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                          <th className="px-4 py-2.5">Hallazgo / Acción</th>
                          <th className="px-4 py-2.5">Activo / Proveedor</th>
                          <th className="px-4 py-2.5">Severidad</th>
                          <th className="px-4 py-2.5">SLA</th>
                          <th className="px-4 py-2.5">Estado</th>
                          <th className="px-4 py-2.5 text-right">Acción</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                        {filteredTasks.map((t) => (
                          <tr key={t.id}>
                            <td className="px-4 py-3">
                              <p className="font-semibold text-slate-900 dark:text-slate-100">{t.title}</p>
                              <p className="text-[11px] text-slate-500 font-mono">{t.frameworkRef}</p>
                            </td>
                            <td className="px-4 py-3 whitespace-nowrap">
                              {t.assetId && t.target ? (
                                <button
                                  type="button"
                                  onClick={() => onOpenAsset(t.assetId!)}
                                  className="font-mono text-sky-600 dark:text-sky-400 hover:underline cursor-pointer block"
                                >
                                  {t.target}
                                </button>
                              ) : (
                                <span className="font-mono text-slate-600 dark:text-slate-400">{t.target || '—'}</span>
                              )}
                              {t.vendorName && (
                                <span className="text-[11px] text-slate-500">{t.vendorName}</span>
                              )}
                            </td>
                            <td className={`px-4 py-3 whitespace-nowrap ${severityTextClass(t.severity)}`}>
                              {t.severity}
                            </td>
                            <td className="px-4 py-3 whitespace-nowrap font-mono tabular-nums">
                              <span
                                className={
                                  t.isOverdue
                                    ? 'font-bold text-rose-600 dark:text-rose-400'
                                    : 'text-slate-600 dark:text-slate-300'
                                }
                              >
                                {t.dueDate}
                                {t.isOverdue ? ' (Vencido)' : ''}
                              </span>
                            </td>
                            <td className="px-4 py-3 whitespace-nowrap">
                              <select
                                value={t.status}
                                onChange={(e) => handleUpdateTaskStatus(t.id, e.target.value as RemediationStatus)}
                                className="rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2 py-1 text-xs text-slate-900 dark:text-slate-100"
                              >
                                <option value="Abierto">Abierto</option>
                                <option value="En remediación">En remediación</option>
                                <option value="Mitigado">Mitigado</option>
                                <option value="Riesgo aceptado">Riesgo aceptado</option>
                              </select>
                            </td>
                            <td className="px-4 py-3 text-right">
                              <button
                                type="button"
                                onClick={() => handleDeleteTask(t.id)}
                                className="rounded p-1 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                                aria-label="Eliminar tarea"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* SUBTAB 3: PORTFOLIO COMPLIANCE OVERVIEW */}
          {subTab === 'compliance' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                {complianceSummary.frameworks.map((f) => (
                  <div
                    key={f.fw}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5"
                  >
                    <p className="text-xs font-semibold text-slate-600 dark:text-slate-300 flex items-center gap-1.5">
                      <ClipboardCheck className="h-3.5 w-3.5 text-sky-500" />
                      {f.fw}
                    </p>
                    <p className="mt-2 font-display text-3xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
                      {complianceSummary.evaluatedCount > 0 ? `${f.avg}%` : '—'}
                    </p>
                    <div className="mt-3 h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div className={`h-full rounded-full ${scoreBarBg(f.avg)}`} style={{ width: `${f.avg}%` }} />
                    </div>
                    <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                      {f.passCount} de {f.totalControls} controles en cumplimiento
                    </p>
                  </div>
                ))}
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Cumplimiento Consolidado por Activo ({complianceSummary.evaluatedCount})
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Haz clic en cualquier activo para ver el desglose completo de controles ISO 27001, NIST CSF 2.0, SOC 2 y PCI-DSS 4.0.
                  </p>
                </div>

                {complianceSummary.evaluatedCount === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                    Escanea o re-escanea tus activos desde el Panel o Bóveda para poblar el mapa de cumplimiento regulatorio.
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                          <th className="px-4 py-2.5">Activo</th>
                          <th className="px-4 py-2.5">ISO 27001:2022</th>
                          <th className="px-4 py-2.5">NIST CSF 2.0</th>
                          <th className="px-4 py-2.5">SOC 2</th>
                          <th className="px-4 py-2.5">PCI-DSS 4.0</th>
                          <th className="px-4 py-2.5 text-right">Brechas Críticas</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                        {complianceSummary.assetsWithComp.map((a) => {
                          const comp = a.payload!.compliance || [];
                          const fwScore = (fw: ComplianceFramework) => {
                            const list = comp.filter((c) => c.framework === fw);
                            if (!list.length) return 0;
                            return Math.round(list.reduce((x, y) => x + y.score, 0) / list.length);
                          };
                          const fails = comp.filter((c) => c.status === 'No Cumple').length;
                          return (
                            <tr key={a.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                              <td className="px-4 py-3">
                                <button
                                  type="button"
                                  onClick={() => onOpenAsset(a.id)}
                                  className="font-mono font-semibold text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                                >
                                  {a.target}
                                </button>
                              </td>
                              {(['ISO 27001:2022', 'NIST CSF 2.0', 'SOC 2', 'PCI-DSS 4.0'] as ComplianceFramework[]).map(
                                (fw) => {
                                  const sc = fwScore(fw);
                                  return (
                                    <td key={fw} className="px-4 py-3 font-mono font-semibold tabular-nums">
                                      <span
                                        className={
                                          sc >= 80
                                            ? 'text-emerald-600 dark:text-emerald-400'
                                            : sc >= 55
                                              ? 'text-amber-600 dark:text-amber-400'
                                              : 'text-rose-600 dark:text-rose-400'
                                        }
                                      >
                                        {sc}%
                                      </span>
                                    </td>
                                  );
                                }
                              )}
                              <td className="px-4 py-3 text-right font-mono tabular-nums">
                                {fails > 0 ? (
                                  <span className="inline-flex items-center gap-1 font-semibold text-rose-600 dark:text-rose-400">
                                    <AlertTriangle className="h-3.5 w-3.5" />
                                    {fails} No Cumple
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                                    <CheckCircle2 className="h-3.5 w-3.5" />
                                    Sin brechas críticas
                                  </span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}

      {/* VENDOR CREATE / EDIT + QUESTIONNAIRE MODAL */}
      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 backdrop-blur-xs p-4 overflow-y-auto"
          onClick={() => setModalOpen(false)}
        >
          <div
            className="w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E1525] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="sticky top-0 z-10 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E1525] px-6 py-4">
              <div>
                <h2 className="font-display text-lg font-bold text-slate-900 dark:text-slate-100">
                  {editingVendorId ? 'Evaluar / Editar Proveedor TPRM' : 'Nuevo Perfil de Proveedor TPRM'}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Agrupa activos OSINT y completa el cuestionario de seguridad para calcular el riesgo inherente y residual.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleSaveVendor} className="p-6 space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Nombre del Proveedor / Tercero *
                  </label>
                  <input
                    type="text"
                    required
                    value={vName}
                    onChange={(e) => setVName(e.target.value)}
                    placeholder="Ej: CloudPay Services S.A."
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Categoría
                  </label>
                  <select
                    value={vCategory}
                    onChange={(e) => setVCategory(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                  >
                    {VENDOR_CATEGORY_GROUPS.map((grp) => (
                      <optgroup key={grp.group} label={grp.group}>
                        {grp.options.map((opt) => (
                          <option key={opt} value={opt}>
                            {opt}
                          </option>
                        ))}
                      </optgroup>
                    ))}
                    <optgroup label="Personalizada">
                      <option value={CUSTOM_CATEGORY_VALUE}>Otra tecnología / especificar...</option>
                    </optgroup>
                  </select>
                  {vCategory === CUSTOM_CATEGORY_VALUE && (
                    <input
                      type="text"
                      maxLength={80}
                      required
                      value={vCustomCategory}
                      onChange={(e) => setVCustomCategory(e.target.value)}
                      placeholder="Especifica la tecnología o categoría del proveedor..."
                      className="mt-2 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                    />
                  )}
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Nivel de Criticidad (Tier)
                  </label>
                  <select
                    value={vTier}
                    onChange={(e) => setVTier(e.target.value as VendorTier)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                  >
                    <option value="Tier 1">Tier 1 — Crítico para el negocio</option>
                    <option value="Tier 2">Tier 2 — Importante / Operativo</option>
                    <option value="Tier 3">Tier 3 — Estándar / Bajo impacto</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Clasificación de Datos que Maneja
                  </label>
                  <select
                    value={vDataClass}
                    onChange={(e) => setVDataClass(e.target.value as DataClassification)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                  >
                    <option value="Regulada (PII/PCI)">Regulada (PII / PCI / Salud)</option>
                    <option value="Confidencial">Confidencial</option>
                    <option value="Interna">Interna</option>
                    <option value="Pública">Pública</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Contacto Responsable
                  </label>
                  <input
                    type="text"
                    value={vContactName}
                    onChange={(e) => setVContactName(e.target.value)}
                    placeholder="Nombre del CISO o contacto técnico"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Correo de Contacto
                  </label>
                  <input
                    type="email"
                    value={vContactEmail}
                    onChange={(e) => setVContactEmail(e.target.value)}
                    placeholder="security@proveedor.com"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Código ISO País (opcional, ej. DO, US, ES)
                  </label>
                  <input
                    type="text"
                    maxLength={2}
                    value={vCountryCode}
                    onChange={(e) => setVCountryCode(e.target.value.toUpperCase())}
                    placeholder="Se hereda del activo si se deja vacío"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm font-mono uppercase text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Nombre del País (opcional)
                  </label>
                  <input
                    type="text"
                    value={vCountryName}
                    onChange={(e) => setVCountryName(e.target.value)}
                    placeholder="República Dominicana, Estados Unidos..."
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>

              {/* Link Vault Assets */}
              <div className="space-y-2">
                <label className="block text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Activos OSINT Vinculados ({vLinkedIds.length} seleccionados)
                </label>
                {assets.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    Analiza dominios o IPs en el Panel para poder vincularlos a este proveedor.
                  </p>
                ) : (
                  <div className="max-h-36 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800/80">
                    {assets.map((a) => {
                      const checked = vLinkedIds.includes(a.id);
                      return (
                        <label
                          key={a.id}
                          className="flex items-center justify-between gap-3 px-3 py-2 text-xs hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                        >
                          <span className="flex items-center gap-2 min-w-0">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) => {
                                if (e.target.checked) setVLinkedIds((prev) => [...prev, a.id]);
                                else setVLinkedIds((prev) => prev.filter((id) => id !== a.id));
                              }}
                              className="rounded border-slate-300 dark:border-slate-700"
                            />
                            <span className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                              {a.target}
                            </span>
                          </span>
                          <span className="font-mono text-slate-500 shrink-0 tabular-nums">
                            {a.riskGrade} ({a.riskScore}%)
                          </span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* TPRM Security Questionnaire */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Cuestionario de Evaluación TPRM (8 Controles Clave)
                </h3>
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800/80">
                  {vQuestionnaire.map((q, idx) => (
                    <div key={q.id} className="p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                      <div className="min-w-0">
                        <p className="text-[11px] font-medium text-sky-600 dark:text-sky-400">{q.category}</p>
                        <p className="text-slate-800 dark:text-slate-200">{q.question}</p>
                      </div>
                      <select
                        value={q.answer}
                        onChange={(e) => {
                          const nextVal = e.target.value as QuestionnaireAnswer;
                          setVQuestionnaire((prev) =>
                            prev.map((item, i) => (i === idx ? { ...item, answer: nextVal } : item))
                          );
                        }}
                        className="rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-900 dark:text-slate-100 shrink-0"
                      >
                        <option value="Sí">Sí (Cumple)</option>
                        <option value="Parcial">Parcial</option>
                        <option value="No">No cumple</option>
                        <option value="Pendiente">Pendiente</option>
                      </select>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Notas de Due Diligence / Contrato
                </label>
                <textarea
                  rows={3}
                  value={vNotes}
                  onChange={(e) => setVNotes(e.target.value)}
                  placeholder="Observaciones del comité de riesgo, fecha de próxima revisión anual, cláusulas DPA..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                />
              </div>

              <div className="flex items-center justify-end gap-3 border-t border-slate-200 dark:border-slate-800 pt-4">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={savingVendor}
                  className="rounded-lg bg-sky-600 px-5 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50 cursor-pointer"
                >
                  {savingVendor ? 'Guardando...' : editingVendorId ? 'Guardar Evaluación' : 'Crear Proveedor'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
