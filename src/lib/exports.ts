import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import writeXlsxFile from 'write-excel-file/browser';
import type {
  ComplianceFramework,
  ReconAssetRecord,
  ReconPayload,
  RemediationTask,
  RiskGrade,
  SeverityLevel,
  VendorRecord,
} from '../../shared/types';

function safeCell(value: unknown): string {
  const s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    return `'${s}`;
  }
  return s;
}

function safeFilename(target: string, ext: string): string {
  const slug = target.replace(/[^a-zA-Z0-9.-]/g, '_');
  const date = new Date().toISOString().slice(0, 10);
  return `AetherRecon_${slug}_${date}.${ext}`;
}

/**
 * Normalizes text for jsPDF built-in Helvetica (WinAnsiEncoding), preserving Spanish
 * accents (áéíóúñÁÉÍÓÚÑüÜ¿¡) and standard typographic dashes/bullets while stripping
 * emoji or unsupported Unicode symbols that would otherwise render as garbled glyphs.
 */
function cleanPdfText(value: unknown): string {
  return String(value ?? '')
    .replace(/→/g, '->')
    .replace(/←/g, '<-')
    .replace(/≥/g, '>=')
    .replace(/≤/g, '<=')
    .replace(/×/g, 'x')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, '')
    .replace(/[^\x20-\x7E\xA0-\xFF\n\r\t]/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

type RGB = [number, number, number];

const PALETTE = {
  obsidian: [11, 18, 33] as RGB,
  navyMid: [22, 34, 58] as RGB,
  slateInk: [15, 23, 42] as RGB,
  graphite: [51, 65, 85] as RGB,
  muted: [100, 116, 139] as RGB,
  lightMuted: [148, 163, 184] as RGB,
  sapphire: [2, 132, 199] as RGB,
  sapphireLight: [56, 189, 248] as RGB,
  iceSurface: [248, 250, 252] as RGB,
  surfaceAlt: [241, 245, 249] as RGB,
  hairline: [226, 232, 240] as RGB,
  borderMid: [203, 213, 225] as RGB,
  white: [255, 255, 255] as RGB,
  emerald: [5, 150, 105] as RGB,
  emeraldBg: [236, 253, 245] as RGB,
  sky: [2, 132, 199] as RGB,
  skyBg: [240, 249, 255] as RGB,
  amber: [217, 119, 6] as RGB,
  amberBg: [255, 251, 235] as RGB,
  orange: [234, 88, 12] as RGB,
  orangeBg: [255, 247, 237] as RGB,
  crimson: [220, 38, 38] as RGB,
  crimsonBg: [254, 242, 242] as RGB,
};

function scoreColorRgb(score: number): RGB {
  if (score >= 90) return PALETTE.emerald;
  if (score >= 80) return PALETTE.sky;
  if (score >= 70) return PALETTE.amber;
  if (score >= 60) return PALETTE.orange;
  return PALETTE.crimson;
}

function scoreTintRgb(score: number): RGB {
  if (score >= 90) return PALETTE.emeraldBg;
  if (score >= 80) return PALETTE.skyBg;
  if (score >= 70) return PALETTE.amberBg;
  if (score >= 60) return PALETTE.orangeBg;
  return PALETTE.crimsonBg;
}

function postureLabel(score: number): string {
  if (score >= 90) return 'Postura Óptima';
  if (score >= 80) return 'Postura Sólida';
  if (score >= 70) return 'Riesgo Moderado';
  if (score >= 60) return 'Riesgo Elevado';
  return 'Riesgo Crítico';
}

function severityColorRgb(sev: string): RGB {
  const s = sev.toLowerCase();
  if (s.includes('crít') || s.includes('crit') || s.includes('urgente') || s.includes('comprometido') || s.includes('no cumple') || s.includes('ausente')) {
    return PALETTE.crimson;
  }
  if (s.includes('alto') || s.includes('alta')) return PALETTE.orange;
  if (s.includes('medio') || s.includes('media') || s.includes('moderad') || s.includes('parcial') || s.includes('sospechoso') || s.includes('advertencia')) {
    return PALETTE.amber;
  }
  if (s.includes('óptim') || s.includes('optim') || s.includes('limpio') || s.includes('cumple') || s.includes('presente') || s.includes('bajo') || s.includes('baja')) {
    return PALETTE.emerald;
  }
  return PALETTE.graphite;
}

function getLastTableY(doc: jsPDF, fallback: number): number {
  return (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? fallback;
}

async function renderFlagToPngDataUrl(countryCode?: string): Promise<string | null> {
  const code = (countryCode || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code) || typeof document === 'undefined') return null;
  try {
    const flags = (await import('country-flag-icons/string/3x2')) as Record<string, string>;
    const svg = flags[code];
    if (!svg) return null;
    return await new Promise<string | null>((resolve) => {
      const img = new Image();
      const blob = new Blob([svg], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      img.onload = () => {
        try {
          const canvas = document.createElement('canvas');
          canvas.width = 180;
          canvas.height = 120;
          const ctx = canvas.getContext('2d');
          if (!ctx) {
            URL.revokeObjectURL(url);
            resolve(null);
            return;
          }
          ctx.drawImage(img, 0, 0, 180, 120);
          URL.revokeObjectURL(url);
          resolve(canvas.toDataURL('image/png'));
        } catch {
          URL.revokeObjectURL(url);
          resolve(null);
        }
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        resolve(null);
      };
      img.src = url;
    });
  } catch {
    return null;
  }
}

/**
 * Draws a crisp vector geometric shield + radar emblem (no raster blur).
 */
function drawBrandEmblem(doc: jsPDF, x: number, y: number, size: number, lightOnDark: boolean): void {
  const cx = x + size / 2;
  const topY = y;
  const midY = y + size * 0.56;
  const botY = y + size;

  doc.setDrawColor(...(lightOnDark ? PALETTE.sapphireLight : PALETTE.sapphire));
  doc.setFillColor(...(lightOnDark ? PALETTE.navyMid : PALETTE.obsidian));
  doc.setLineWidth(size >= 8 ? 0.55 : 0.35);

  // Shield polygon
  doc.lines(
    [
      [size * 0.46, size * 0.14],
      [0, midY - (topY + size * 0.14)],
      [-size * 0.46, botY - midY],
      [-size * 0.46, -(botY - midY)],
      [0, -(midY - (topY + size * 0.14))],
      [size * 0.46, -size * 0.14],
    ],
    cx,
    topY,
    [1, 1],
    'FD',
    true
  );

  // Inner radar ring & center node
  doc.setDrawColor(...(lightOnDark ? PALETTE.white : PALETTE.sapphireLight));
  doc.setLineWidth(size >= 8 ? 0.4 : 0.25);
  doc.circle(cx, y + size * 0.48, size * 0.2, 'S');
  doc.setFillColor(...PALETTE.sapphireLight);
  doc.circle(cx, y + size * 0.48, size * 0.08, 'F');
  doc.setLineWidth(0.2);
}

function drawExecutiveScoreGauge(
  doc: jsPDF,
  cx: number,
  cy: number,
  radius: number,
  score: number,
  grade: string
): void {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const [sr, sg, sb] = scoreColorRgb(clamped);
  const [tr, tg, tb] = scoreTintRgb(clamped);

  // Subtle tinted inner disc
  doc.setFillColor(tr, tg, tb);
  doc.circle(cx, cy, radius - 2.6, 'F');

  // Crisp track circle
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(2.8);
  doc.circle(cx, cy, radius, 'S');

  // High-resolution progress arc clockwise from 12 o'clock
  if (clamped > 0) {
    const totalAngle = (clamped / 100) * Math.PI * 2;
    const steps = Math.max(24, Math.round(clamped * 1.1));
    doc.setDrawColor(sr, sg, sb);
    doc.setLineWidth(2.8);
    let prevX = cx;
    let prevY = cy - radius;
    for (let i = 1; i <= steps; i++) {
      const theta = -Math.PI / 2 + (totalAngle * i) / steps;
      const nextX = cx + radius * Math.cos(theta);
      const nextY = cy + radius * Math.sin(theta);
      doc.line(prevX, prevY, nextX, nextY);
      prevX = nextX;
      prevY = nextY;
    }
  }

  // Grade letter centered
  doc.setTextColor(sr, sg, sb);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text(grade, cx, cy + 1.2, { align: 'center' });

  // Numeric score beneath
  doc.setTextColor(...PALETTE.slateInk);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.text(`${clamped} / 100`, cx, cy + 7.2, { align: 'center' });

  doc.setLineWidth(0.2);
}

interface PriorityAction {
  priority: 'Crítica' | 'Alta' | 'Media' | 'Preventiva';
  sla: string;
  domain: string;
  finding: string;
  action: string;
}

function buildPriorityRoadmap(asset: ReconAssetRecord, p?: ReconPayload): PriorityAction[] {
  const actions: PriorityAction[] = [];

  const kevList = (p?.cveIntel || []).filter((c) => c.inCisaKev);
  if (kevList.length > 0) {
    actions.push({
      priority: 'Crítica',
      sla: '24 - 72 horas',
      domain: 'Vulnerabilidades (KEV)',
      finding: `${kevList.length} CVE(s) con explotación activa confirmada en catálogo CISA KEV (${kevList.slice(0, 3).map((k) => k.cveId).join(', ')}).`,
      action: 'Aplicar parches de emergencia, aislar servicios vulnerables detrás de WAF/VPN y verificar indicadores de compromiso.',
    });
  }

  if (asset.threatVerdict === 'Comprometido' || (p?.compromisedIps?.length ?? 0) > 0) {
    actions.push({
      priority: 'Crítica',
      sla: 'Inmediato (< 24h)',
      domain: 'Threat Intelligence',
      finding: `IP/activo correlacionado en feeds de amenazas activas (${p?.compromisedIps?.length || asset.iocCount} indicador(es)).`,
      action: 'Activar protocolo de respuesta a incidentes (IR), auditar tráfico saliente/C2, rotar credenciales y solicitar deslistado tras remediación.',
    });
  }

  if (asset.takeoverRiskCount > 0) {
    const takeoverNames = (p?.subdomains || [])
      .filter((s) => s.takeoverRisk)
      .slice(0, 2)
      .map((s) => s.hostname)
      .join(', ');
    actions.push({
      priority: 'Crítica',
      sla: '24 - 48 horas',
      domain: 'Subdominios / DNS',
      finding: `${asset.takeoverRiskCount} subdominio(s) con CNAME colgante susceptibles a Subdomain Takeover (${takeoverNames || 'ver apéndice'}).`,
      action: 'Eliminar los registros DNS huérfanos inmediatamente o reclamar el recurso en el proveedor cloud correspondiente.',
    });
  }

  if (p?.darkWebIntel?.available && p.darkWebIntel.employeesCompromised > 0) {
    actions.push({
      priority: 'Crítica',
      sla: '24 - 48 horas',
      domain: 'Dark Web / Infostealers',
      finding: `Hudson Rock Cavalier reporta ${p.darkWebIntel.employeesCompromised} empleado(s) y ${p.darkWebIntel.usersCompromised} usuario(s) comprometidos por malware infostealer${p.darkWebIntel.topStealers.length ? ` (${p.darkWebIntel.topStealers.slice(0, 3).join(', ')})` : ''}.`,
      action: 'Revocar sesiones y tokens activos de inmediato, forzar cambio de credenciales corporativas y exigir MFA resistente a phishing (FIDO2/Passkeys).',
    });
  }

  if (p?.advancedSignals?.rpkiStatus === 'invalid') {
    actions.push({
      priority: 'Alta',
      sla: '7 días',
      domain: 'Enrutamiento BGP / RPKI',
      finding: `El prefijo BGP ${p.advancedSignals.rpkiPrefix || p.bgp?.prefix || 'anunciado'} presenta validación RPKI/ROA inválida, exponiendo el tráfico a secuestro BGP.`,
      action: 'Corregir el registro ROA en el RIR correspondiente (ARIN, RIPE, LACNIC) y coordinar validación ROV con el proveedor upstream.',
    });
  }

  const critPorts = (p?.shodan?.ports || []).filter(
    (pt) => (!pt.state || pt.state === 'Abierto') && (pt.risk === 'Crítico' || pt.risk === 'Alto')
  );
  if (critPorts.length > 0) {
    actions.push({
      priority: 'Alta',
      sla: '7 días',
      domain: 'Exposición de Red',
      finding: `${critPorts.length} puerto(s) administrativo(s) o sensible(s) abiertos confirmados (${critPorts.slice(0, 5).map((pt) => `${pt.port}/${pt.service}`).join(', ')}).`,
      action: 'Restringir el acceso mediante firewall/Zero Trust/VPN y deshabilitar servicios innecesarios en el perímetro público.',
    });
  }

  const highEpss = (p?.cveIntel || []).filter((c) => !c.inCisaKev && (c.epssScore ?? 0) >= 0.25);
  if (highEpss.length > 0) {
    actions.push({
      priority: 'Alta',
      sla: '7 - 14 días',
      domain: 'Gestión de Parches',
      finding: `${highEpss.length} CVE(s) con probabilidad EPSS elevada (>=25% en 30 días): ${highEpss.slice(0, 3).map((c) => c.cveId).join(', ')}.`,
      action: 'Priorizar actualización de componentes afectados en el ciclo inmediato de mantenimiento.',
    });
  }

  if (p?.dns && (p.dns.emailSecurity.dmarc.policy === 'missing' || p.dns.emailSecurity.dmarc.policy === 'none')) {
    actions.push({
      priority: 'Media',
      sla: '14 - 30 días',
      domain: 'Seguridad de Correo',
      finding: `Política DMARC en estado "${p.dns.emailSecurity.dmarc.policy}" (SPF: ${p.dns.emailSecurity.spf.policy}), exponiendo la marca a suplantación/phishing.`,
      action: 'Implementar DMARC con monitoreo RUA y migrar progresivamente a p=quarantine y p=reject junto con SPF -all y DKIM.',
    });
  }

  if (p?.httpSecurity?.reachable && p.httpSecurity.score < 75) {
    const missingHeaders = p.httpSecurity.headers.filter((h) => h.status === 'missing').map((h) => h.name);
    actions.push({
      priority: 'Media',
      sla: '14 - 30 días',
      domain: 'Seguridad Web (HTTP)',
      finding: `Puntaje de cabeceras HTTP de ${p.httpSecurity.score}/100. Ausentes: ${missingHeaders.slice(0, 4).join(', ') || 'endurecimiento pendiente'}.`,
      action: 'Configurar HSTS (max-age>=31536000), Content-Security-Policy, X-Frame-Options, X-Content-Type-Options y Referrer-Policy en el proxy/WAF.',
    });
  }

  if (p?.rdap && (!p.rdap.dnssecSigned || !p.rdap.transferLock || (p.rdap.daysUntilExpiry !== null && p.rdap.daysUntilExpiry < 60))) {
    const issues: string[] = [];
    if (!p.rdap.dnssecSigned) issues.push('DNSSEC no firmado');
    if (!p.rdap.transferLock) issues.push('sin Transfer Lock');
    if (p.rdap.daysUntilExpiry !== null && p.rdap.daysUntilExpiry < 60) {
      issues.push(`expira en ${p.rdap.daysUntilExpiry} días`);
    }
    actions.push({
      priority: 'Preventiva',
      sla: '30 - 60 días',
      domain: 'Gobernanza DNS / RDAP',
      finding: `Controles de registro de dominio incompletos: ${issues.join(', ')}.`,
      action: 'Activar bloqueo de transferencia (clientTransferProhibited), habilitar DNSSEC y programar renovación automática del dominio.',
    });
  }

  if (actions.length === 0) {
    actions.push({
      priority: 'Preventiva',
      sla: 'Continuo (30 días)',
      domain: 'Monitoreo EASM',
      finding: 'No se detectaron hallazgos críticos inmediatos en el perímetro evaluado.',
      action: 'Mantener escaneos periódicos para detectar cambios de superficie (Drift), expiración SSL/RDAP y nuevas vulnerabilidades KEV.',
    });
  }

  return actions.slice(0, 8);
}

function buildExecutiveNarrative(asset: ReconAssetRecord, p?: ReconPayload): [string, string] {
  const kevCount = (p?.cveIntel || []).filter((c) => c.inCisaKev).length;
  const critPortsCount = (p?.shodan?.ports || []).filter(
    (pt) => (!pt.state || pt.state === 'Abierto') && (pt.risk === 'Crítico' || pt.risk === 'Alto')
  ).length;
  const filteredPortsCount = (p?.shodan?.ports || []).filter(
    (pt) => pt.state === 'Filtrado' || pt.state === 'Cerrado'
  ).length;
  const countryFull = cleanPdfText(
    `${asset.countryName}${asset.countryCode ? ` (${asset.countryCode})` : ''}`
  );

  const para1 = cleanPdfText(
    `La evaluación de superficie de ataque externa (EASM) y riesgo de terceros (TPRM) ejecutada sobre el activo "${asset.target}" (${asset.assetType.toUpperCase()}, clasificación ${asset.ownershipTag}, ubicado en ${countryFull}) arrojó una calificación consolidada de ${asset.riskScore}/100 (Grado ${asset.riskGrade} - ${postureLabel(asset.riskScore)}) y un veredicto de amenazas "${asset.threatVerdict}". Se identificaron ${asset.openPortsCount} puerto(s) abierto(s) confirmado(s) (${critPortsCount} de riesgo alto/crítico${filteredPortsCount > 0 ? `; ${filteredPortsCount} filtrado(s)/cerrado(s) por firewall sin penalización` : ''}), ${asset.cveCount} vulnerabilidad(es) conocida(s)${kevCount > 0 ? ` — incluyendo ${kevCount} en el catálogo CISA KEV de explotación activa` : ''}, ${asset.subdomainCount} subdominio(s)/hostname(s) y ${asset.iocCount} indicador(es) correlacionado(s) en fuentes de inteligencia.`
  );

  let recommendation =
    'El activo demuestra una postura de seguridad sólida y apta para operación continua bajo monitoreo periódico de cambios de superficie (Drift).';
  if (asset.riskScore < 60 || kevCount > 0 || asset.threatVerdict === 'Comprometido') {
    recommendation =
      'Se recomienda intervención inmediata del equipo de seguridad y condicionamiento TPRM antes de ampliar integraciones o intercambio de datos sensibles, priorizando la mitigación de vulnerabilidades KEV, exposiciones críticas y cualquier indicador de compromiso en un plazo máximo de 24 a 72 horas.';
  } else if (asset.riskScore < 80 || asset.takeoverRiskCount > 0 || critPortsCount > 0) {
    recommendation =
      'Se recomienda establecer un plan formal de remediación con SLAs de 7 a 30 días enfocado en reducir servicios administrativos expuestos, endurecer cabeceras HTTP/autenticación de correo (SPF/DKIM/DMARC) y validar el cumplimiento frente a ISO 27001 y NIST CSF 2.0.';
  }

  const httpSnippet = p?.httpSecurity?.reachable
    ? ` En capa aplicativa, la postura HTTP obtuvo ${p.httpSecurity.score}/100${p.httpSecurity.wafDetected ? ` con protección ${p.httpSecurity.wafDetected}` : ' sin WAF/CDN identificable'}.`
    : '';

  const para2 = cleanPdfText(`${recommendation}${httpSnippet}`);
  return [para1, para2];
}

function drawSectionHeading(doc: jsPDF, indexLabel: string, title: string, subtitle: string | null, y: number, marginL: number, contentW: number): number {
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(...PALETTE.sapphire);
  doc.text(indexLabel, marginL, y);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.setTextColor(...PALETTE.slateInk);
  doc.text(cleanPdfText(title), marginL + 8.5, y);

  let lineY = y + 2.5;
  if (subtitle) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.2);
    doc.setTextColor(...PALETTE.muted);
    doc.text(cleanPdfText(subtitle), marginL + 8.5, y + 4.8);
    lineY = y + 7;
  }

  doc.setDrawColor(...PALETTE.sapphire);
  doc.setLineWidth(0.55);
  doc.line(marginL, lineY, marginL + 22, lineY);
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(0.25);
  doc.line(marginL + 22, lineY, marginL + contentW, lineY);

  return lineY + 5;
}

function drawSubHeading(doc: jsPDF, title: string, y: number, marginL: number): number {
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.8);
  doc.setTextColor(...PALETTE.slateInk);
  doc.text(cleanPdfText(title), marginL, y);
  return y + 4;
}

function ensurePageSpace(doc: jsPDF, currentY: number, neededHeight: number): number {
  const pageH = doc.internal.pageSize.getHeight();
  if (currentY + neededHeight > pageH - 22) {
    doc.addPage();
    return 25;
  }
  return currentY;
}

function applyRunningChrome(
  doc: jsPDF,
  target: string,
  reportId: string,
  shortDate: string,
  marginL: number,
  contentW: number
): void {
  const totalPages = doc.getNumberOfPages();
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();

  for (let i = 2; i <= totalPages; i++) {
    doc.setPage(i);

    // Top running header
    drawBrandEmblem(doc, marginL, 8.2, 5.2, false);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text('AetherRecon', marginL + 6.8, 11.4);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.4);
    doc.setTextColor(...PALETTE.muted);
    const headerTarget = cleanPdfText(`|  Informe EASM & TPRM  ·  ${target}`).slice(0, 50);
    doc.text(headerTarget, marginL + 28, 11.4);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7);
    doc.setTextColor(...PALETTE.amber);
    doc.text('TLP:AMBER  |  CONFIDENCIAL', pageW - marginL, 11.4, { align: 'right' });

    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.line(marginL, 15.2, marginL + contentW, 15.2);

    // Bottom running footer
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.line(marginL, pageH - 15.5, marginL + contentW, pageH - 15.5);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.2);
    doc.setTextColor(...PALETTE.muted);
    doc.text('AetherRecon  |  Creado por Dionicio Hilario', marginL, pageH - 10.8);
    doc.text(`ID: ${reportId}  |  ${shortDate}`, pageW / 2, pageH - 10.8, { align: 'center' });

    doc.setFont('helvetica', 'bold');
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(`Página ${i} de ${totalPages}`, pageW - marginL, pageH - 10.8, { align: 'right' });
  }
}

export async function exportAssetPdf(asset: ReconAssetRecord): Promise<void> {
  const p = asset.payload;
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const marginL = 16;
  const contentW = pageW - marginL * 2;
  const tableMargin = { top: 21, bottom: 21, left: marginL, right: marginL };

  const now = new Date();
  const shortDate = now.toLocaleDateString('es-ES', { year: 'numeric', month: 'short', day: '2-digit' });
  const fullDate = now.toLocaleString('es-ES', { dateStyle: 'medium', timeStyle: 'short' });
  const scanDate = asset.analyzedAt
    ? new Date(asset.analyzedAt).toLocaleString('es-ES', { dateStyle: 'medium', timeStyle: 'short' })
    : fullDate;
  const reportId = `AR-${now.toISOString().slice(0, 10).replace(/-/g, '')}-${(asset.id || '000000').slice(0, 6).toUpperCase()}`;
  const flagPng = await renderFlagToPngDataUrl(asset.countryCode);

  const countryLabel = cleanPdfText(
    `${asset.countryName}${asset.countryCode ? ` (${asset.countryCode})` : ''}${
      p?.geo?.city && p.geo.city !== 'N/D' ? ` · ${p.geo.city}` : ''
    }`
  );
  const kevCount = (p?.cveIntel || []).filter((c) => c.inCisaKev).length;

  // =========================================================================
  // PAGE 1 — CORPORATE EXECUTIVE COVER PAGE
  // =========================================================================
  const heroH = 104;
  doc.setFillColor(...PALETTE.obsidian);
  doc.rect(0, 0, pageW, heroH, 'F');

  // Subtle architectural geometric lines on dark header (top-right corner)
  doc.setDrawColor(...PALETTE.navyMid);
  doc.setLineWidth(0.35);
  for (let i = 0; i < 6; i++) {
    doc.line(pageW - 72 + i * 14, 0, pageW, 72 - i * 14);
  }
  doc.circle(pageW - 22, 26, 36, 'S');
  doc.circle(pageW - 22, 26, 22, 'S');

  // Sapphire precision baseline under cover hero
  doc.setFillColor(...PALETTE.sapphire);
  doc.rect(0, heroH, pageW, 1.3, 'F');

  // Brand lockup top-left
  drawBrandEmblem(doc, marginL, 14, 11, true);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(...PALETTE.white);
  doc.text('AetherRecon', marginL + 14, 20.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...PALETTE.lightMuted);
  doc.text('Creado por Dionicio Hilario', marginL + 14, 25.2);

  // Formal TLP classification box top-right
  doc.setDrawColor(217, 119, 6);
  doc.setLineWidth(0.35);
  doc.roundedRect(pageW - marginL - 48, 14.5, 48, 7.5, 1, 1, 'S');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(251, 191, 36);
  doc.text('TLP:AMBER  ·  CONFIDENCIAL', pageW - marginL - 24, 19.3, { align: 'center' });

  // Cover Eyebrow & Display Title
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(...PALETTE.sapphireLight);
  doc.text('EVALUACIÓN DE SUPERFICIE DE ATAQUE (EASM)  &  RIESGO DE TERCEROS (TPRM)', marginL, 46);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(23);
  doc.setTextColor(...PALETTE.white);
  doc.text('Informe Ejecutivo y Técnico', marginL, 58);
  doc.text('de Postura de Ciberseguridad', marginL, 67.5);

  // Target Highlight Strip inside Cover Hero
  doc.setFillColor(...PALETTE.navyMid);
  doc.roundedRect(marginL, 76, contentW, 17, 1.5, 1.5, 'F');
  doc.setDrawColor(56, 189, 248);
  doc.setLineWidth(0.3);
  doc.roundedRect(marginL, 76, contentW, 17, 1.5, 1.5, 'S');

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(...PALETTE.lightMuted);
  doc.text('ACTIVO OBJETIVO EVALUADO', marginL + 5, 81.5);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13.5);
  doc.setTextColor(...PALETTE.white);
  doc.text(cleanPdfText(asset.target).slice(0, 56), marginL + 5, 88.8);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.2);
  doc.setTextColor(...PALETTE.sapphireLight);
  doc.text(`${asset.assetType.toUpperCase()}  ·  ${cleanPdfText(asset.ownershipTag)}`, marginL + contentW - 5, 88.5, { align: 'right' });

  // Executive Profile + Rating Card
  const cardY = 114;
  const cardH = 54;
  doc.setFillColor(...PALETTE.white);
  doc.setDrawColor(...PALETTE.borderMid);
  doc.setLineWidth(0.35);
  doc.roundedRect(marginL, cardY, contentW, cardH, 2, 2, 'FD');

  // Vertical divider separating profile metadata from score gauge
  const splitX = marginL + contentW * 0.65;
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(0.3);
  doc.line(splitX, cardY + 6, splitX, cardY + cardH - 6);

  // Left: Asset Profile Details with Real Country Flag
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(...PALETTE.sapphire);
  doc.text('PERFIL DEL ACTIVO Y CONTEXTO GEOGRÁFICO', marginL + 6, cardY + 8.5);

  let rowY = cardY + 15.5;
  if (flagPng) {
    doc.addImage(flagPng, 'PNG', marginL + 6, rowY - 4.3, 9.6, 6.4);
    doc.setDrawColor(...PALETTE.borderMid);
    doc.setLineWidth(0.2);
    doc.rect(marginL + 6, rowY - 4.3, 9.6, 6.4, 'S');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(countryLabel.slice(0, 40), marginL + 18, rowY);
  } else {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(countryLabel.slice(0, 46), marginL + 6, rowY);
  }

  rowY += 8.5;
  const profileRows: Array<[string, string]> = [
    ['IP Primaria:', cleanPdfText(asset.primaryIp || 'N/D')],
    ['ASN / Titular:', cleanPdfText(`${p?.geo?.asn || 'N/D'} ${p?.geo?.org ? '· ' + p.geo.org : ''}`).slice(0, 44)],
    ['Prefijo BGP:', cleanPdfText(p?.bgp?.prefix || 'N/D')],
    ['Veredicto:', cleanPdfText(asset.threatVerdict)],
  ];
  for (const [lbl, val] of profileRows) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.2);
    doc.setTextColor(...PALETTE.muted);
    doc.text(lbl, marginL + 6, rowY);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.4);
    if (lbl === 'Veredicto:') {
      doc.setTextColor(...severityColorRgb(val));
    } else {
      doc.setTextColor(...PALETTE.slateInk);
    }
    doc.text(val, marginL + 30, rowY);
    rowY += 6.6;
  }

  // Right: Large Executive Circular Score Gauge
  const gaugeCx = splitX + (marginL + contentW - splitX) / 2;
  const gaugeCy = cardY + 25.5;
  drawExecutiveScoreGauge(doc, gaugeCx, gaugeCy, 16, asset.riskScore, asset.riskGrade);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(...scoreColorRgb(asset.riskScore));
  doc.text(postureLabel(asset.riskScore), gaugeCx, cardY + 48.2, { align: 'center' });

  // 6 Executive KPI Architectural Cards
  const kpiY = 176;
  const kpiGap = 3.2;
  const kpiW = (contentW - kpiGap * 5) / 6;
  const kpiH = 23;
  const kpiItems: Array<{ label: string; value: string; sub: string; accent: RGB }> = [
    {
      label: 'Puertos Abiertos',
      value: String(asset.openPortsCount),
      sub: 'Shodan InternetDB',
      accent: asset.openPortsCount > 5 ? PALETTE.amber : PALETTE.sapphire,
    },
    {
      label: 'CVEs Detectados',
      value: String(asset.cveCount),
      sub: kevCount > 0 ? `${kevCount} en CISA KEV` : 'Sin KEV activo',
      accent: kevCount > 0 ? PALETTE.crimson : asset.cveCount > 0 ? PALETTE.orange : PALETTE.emerald,
    },
    {
      label: 'Subdominios',
      value: String(asset.subdomainCount),
      sub: 'CT + Pasivo',
      accent: PALETTE.sapphire,
    },
    {
      label: 'Takeover Risk',
      value: String(asset.takeoverRiskCount),
      sub: 'CNAME Colgante',
      accent: asset.takeoverRiskCount > 0 ? PALETTE.crimson : PALETTE.emerald,
    },
    {
      label: 'IOCs / Amenazas',
      value: String(asset.iocCount),
      sub: '7 Feeds + URLhaus',
      accent: asset.iocCount > 0 ? PALETTE.crimson : PALETTE.emerald,
    },
    {
      label: 'Breaches',
      value: String(p?.breaches?.breachCount ?? 0),
      sub: cleanPdfText(p?.breaches?.source || 'OSINT'),
      accent: (p?.breaches?.breachCount ?? 0) > 0 ? PALETTE.orange : PALETTE.emerald,
    },
  ];

  kpiItems.forEach((item, idx) => {
    const x = marginL + idx * (kpiW + kpiGap);
    doc.setFillColor(...PALETTE.iceSurface);
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.roundedRect(x, kpiY, kpiW, kpiH, 1.5, 1.5, 'FD');

    // Top semantic accent rule
    doc.setFillColor(...item.accent);
    doc.rect(x + 0.4, kpiY, kpiW - 0.8, 1.1, 'F');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(item.value, x + kpiW / 2, kpiY + 11.2, { align: 'center' });

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.6);
    doc.setTextColor(...PALETTE.graphite);
    doc.text(item.label, x + kpiW / 2, kpiY + 16.4, { align: 'center' });

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(5.9);
    doc.setTextColor(...(item.accent === PALETTE.crimson ? PALETTE.crimson : PALETTE.muted));
    doc.text(item.sub.slice(0, 18), x + kpiW / 2, kpiY + 20.4, { align: 'center' });
  });

  // Document Control & Methodology Panel
  const metaY = 208;
  doc.setFillColor(...PALETTE.iceSurface);
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(0.25);
  doc.roundedRect(marginL, metaY, contentW, 52, 1.8, 1.8, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(...PALETTE.sapphire);
  doc.text('CONTROL DOCUMENTAL Y ALCANCE METODOLÓGICO', marginL + 6, metaY + 8);

  const metaLeft: Array<[string, string]> = [
    ['ID de Reporte:', reportId],
    ['Fecha de Emisión:', fullDate],
    ['Último Análisis:', scanDate],
    ['Clasificación:', 'TLP:AMBER · Uso Restringido'],
  ];
  const metaRight: Array<[string, string]> = [
    ['Modelo Scoring:', '10 Factores Ponderados (0-100 / A-F)'],
    ['Marcos Mapeados:', 'ISO 27001 · NIST CSF 2.0 · SOC 2 · PCI-DSS 4.0'],
    ['Inteligencia CVE:', 'Shodan InternetDB · CISA KEV · FIRST EPSS'],
    ['Fuentes OSINT:', 'DoH · crt.sh · RDAP · 7 Threat Feeds · RIPEstat'],
  ];

  let mY = metaY + 15.5;
  for (let i = 0; i < metaLeft.length; i++) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.4);
    doc.setTextColor(...PALETTE.muted);
    doc.text(metaLeft[i][0], marginL + 6, mY);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(cleanPdfText(metaLeft[i][1]), marginL + 31, mY);

    doc.setFont('helvetica', 'normal');
    doc.setTextColor(...PALETTE.muted);
    doc.text(metaRight[i][0], marginL + contentW * 0.45, mY);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(cleanPdfText(metaRight[i][1]), marginL + contentW * 0.45 + 25, mY);

    mY += 8;
  }

  // Cover Footer
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(0.3);
  doc.line(marginL, pageH - 22, marginL + contentW, pageH - 22);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.2);
  doc.setTextColor(...PALETTE.slateInk);
  doc.text('AetherRecon Enterprise Platform', marginL, pageH - 16);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(...PALETTE.muted);
  doc.text('Creado por Dionicio Hilario', marginL, pageH - 11.5);
  doc.text(
    'Documento confidencial basado en telemetría pasiva OSINT. Distribución exclusiva para Dirección y Seguridad.',
    pageW - marginL,
    pageH - 13.5,
    { align: 'right' }
  );

  // =========================================================================
  // PAGE 2 — 01. EXECUTIVE SUMMARY, 10-FACTOR VISUAL PROFILE & 02. SLA ROADMAP
  // =========================================================================
  doc.addPage();
  let y = 24;

  y = drawSectionHeading(
    doc,
    '01',
    'Resumen Ejecutivo y Perfil de Riesgo',
    'Síntesis para Dirección, CISO y Comité de Riesgo de Terceros (TPRM)',
    y,
    marginL,
    contentW
  );

  const [execP1, execP2] = buildExecutiveNarrative(asset, p);
  const p1Lines = doc.splitTextToSize(execP1, contentW - 12);
  const p2Lines = doc.splitTextToSize(execP2, contentW - 12);
  const narrativeH = (p1Lines.length + p2Lines.length) * 4.3 + 12;

  doc.setFillColor(...PALETTE.iceSurface);
  doc.setDrawColor(...PALETTE.borderMid);
  doc.setLineWidth(0.25);
  doc.roundedRect(marginL, y, contentW, narrativeH, 1.8, 1.8, 'FD');

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  doc.setTextColor(...PALETTE.graphite);
  doc.text(p1Lines, marginL + 6, y + 6.5);
  doc.text(p2Lines, marginL + 6, y + 6.5 + p1Lines.length * 4.3 + 3);
  y += narrativeH + 8;

  // 10-Factor Executive Horizontal Bar Chart
  const factors = p?.factors || [];
  if (factors.length > 0) {
    y = drawSubHeading(doc, 'Perfil Visual de los 10 Factores de Seguridad (0 - 100)', y, marginL);
    const chartH = factors.length * 7.6 + 11;
    doc.setFillColor(...PALETTE.white);
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.roundedRect(marginL, y, contentW, chartH, 1.5, 1.5, 'FD');

    const labelColW = 62;
    const barStartX = marginL + labelColW + 4;
    const barMaxW = contentW - labelColW - 42;
    const scoreColX = barStartX + barMaxW + 4;

    // Benchmark vertical reference lines at 60% and 80%
    const guide60X = barStartX + barMaxW * 0.6;
    const guide80X = barStartX + barMaxW * 0.8;
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.2);
    doc.line(guide60X, y + 5, guide60X, y + chartH - 6);
    doc.line(guide80X, y + 5, guide80X, y + chartH - 6);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.3);
    doc.setTextColor(...PALETTE.muted);
    doc.text('60% Umbral', guide60X, y + 4, { align: 'center' });
    doc.text('80% Objetivo', guide80X, y + 4, { align: 'center' });

    let rowPos = y + 9.2;
    for (const f of factors) {
      const [fr, fg, fb] = scoreColorRgb(f.score);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.6);
      doc.setTextColor(...PALETTE.slateInk);
      const shortName = cleanPdfText(`${f.id}. ${f.name}`).slice(0, 38);
      doc.text(shortName, marginL + 4, rowPos);

      // Bar track
      doc.setFillColor(...PALETTE.surfaceAlt);
      doc.roundedRect(barStartX, rowPos - 3.1, barMaxW, 3.6, 0.9, 0.9, 'F');

      // Filled progress bar
      const fillW = Math.max(1.8, (barMaxW * Math.max(0, Math.min(100, f.score))) / 100);
      doc.setFillColor(fr, fg, fb);
      doc.roundedRect(barStartX, rowPos - 3.1, fillW, 3.6, 0.9, 0.9, 'F');

      // Numeric score + weight
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.6);
      doc.setTextColor(fr, fg, fb);
      doc.text(`${f.score}%`, scoreColX, rowPos);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(6.8);
      doc.setTextColor(...PALETTE.muted);
      doc.text(cleanPdfText(f.status), marginL + contentW - 4, rowPos, { align: 'right' });

      rowPos += 7.6;
    }

    y += chartH + 9;
  }

  // 02. Prioritized Remediation Roadmap
  y = ensurePageSpace(doc, y, 52);
  y = drawSectionHeading(
    doc,
    '02',
    'Hoja de Ruta de Remediación Priorizada (SLA)',
    'Acciones ordenadas por severidad operativa, explotación activa (KEV/EPSS) e impacto TPRM',
    y,
    marginL,
    contentW
  );

  const roadmap = buildPriorityRoadmap(asset, p);
  autoTable(doc, {
    startY: y,
    head: [['Prioridad', 'SLA Sugerido', 'Dominio', 'Hallazgo Clave', 'Acción Recomendada']],
    body: roadmap.map((r) => [
      r.priority,
      r.sla,
      cleanPdfText(r.domain),
      cleanPdfText(r.finding),
      cleanPdfText(r.action),
    ]),
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.obsidian,
      textColor: PALETTE.white,
      fontSize: 7.8,
      fontStyle: 'bold',
      cellPadding: { top: 2.8, bottom: 2.8, left: 2.5, right: 2.5 },
    },
    bodyStyles: {
      fontSize: 7.5,
      textColor: PALETTE.graphite,
      cellPadding: { top: 2.6, bottom: 2.6, left: 2.5, right: 2.5 },
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 18, fontStyle: 'bold', halign: 'center' },
      1: { cellWidth: 23, fontStyle: 'bold' },
      2: { cellWidth: 28, fontStyle: 'bold', textColor: PALETTE.slateInk },
      3: { cellWidth: 52 },
      4: { cellWidth: 'auto' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 0) {
        data.cell.styles.textColor = severityColorRgb(String(data.cell.raw));
      }
    },
    margin: tableMargin,
  });

  // =========================================================================
  // SECTION 03 — DETAILED 10-FACTOR SCORING MATRIX
  // =========================================================================
  y = getLastTableY(doc, y) + 10;
  y = ensurePageSpace(doc, y, 65);
  y = drawSectionHeading(
    doc,
    '03',
    'Desglose Técnico de los 10 Factores de Seguridad',
    'Ponderación, evidencia observada y recomendaciones específicas por categoría',
    y,
    marginL,
    contentW
  );

  autoTable(doc, {
    startY: y,
    head: [['#', 'Factor de Seguridad', 'Peso', 'Puntaje', 'Nivel', 'Hallazgo Principal y Recomendación']],
    body: factors.map((f) => [
      String(f.id),
      cleanPdfText(f.name),
      `${f.weight}%`,
      `${f.score}/100`,
      cleanPdfText(f.status),
      cleanPdfText(
        `${f.findings[0] || 'Sin hallazgos adversos.'}${
          f.recommendations[0] ? `  |  Rec: ${f.recommendations[0]}` : ''
        }`
      ),
    ]),
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.obsidian,
      textColor: PALETTE.white,
      fontSize: 7.8,
      fontStyle: 'bold',
      cellPadding: { top: 2.8, bottom: 2.8, left: 2.4, right: 2.4 },
    },
    bodyStyles: {
      fontSize: 7.4,
      textColor: PALETTE.graphite,
      valign: 'middle',
      cellPadding: { top: 2.6, bottom: 2.6, left: 2.4, right: 2.4 },
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 7, halign: 'center', fontStyle: 'bold', textColor: PALETTE.muted },
      1: { cellWidth: 39, fontStyle: 'bold', textColor: PALETTE.slateInk },
      2: { cellWidth: 11, halign: 'center' },
      3: { cellWidth: 16, halign: 'center', fontStyle: 'bold' },
      4: { cellWidth: 20, halign: 'center', fontStyle: 'bold' },
      5: { cellWidth: 'auto' },
    },
    didParseCell: (data) => {
      if (data.section === 'body') {
        const f = factors[data.row.index];
        if (!f) return;
        if (data.column.index === 3 || data.column.index === 4) {
          data.cell.styles.textColor = scoreColorRgb(f.score);
        }
      }
    },
    margin: tableMargin,
  });

  // =========================================================================
  // SECTION 04 — NETWORK EXPOSURE, HTTP/WAF, DNS, RDAP & BGP
  // =========================================================================
  y = getLastTableY(doc, y) + 10;
  y = ensurePageSpace(doc, y, 55);
  y = drawSectionHeading(
    doc,
    '04',
    'Superficie de Red, Postura Web (HTTP/WAF), DNS, RDAP y BGP',
    'Servicios expuestos en Shodan InternetDB, cabeceras de seguridad, correo y enrutamiento',
    y,
    marginL,
    contentW
  );

  // 4.1 Open & Filtered Ports (Shodan + Active TCP/Nmap Verification)
  y = drawSubHeading(doc, '4.1 Puertos y Servicios (Shodan InternetDB + Verificación Activa TCP/Nmap)', y, marginL);
  autoTable(doc, {
    startY: y,
    head: [['Puerto', 'Servicio', 'Estado', 'Riesgo', 'Verificación y Observación Técnica']],
    body: p?.shodan?.ports?.length
      ? p.shodan.ports.map((port) => [
          String(port.port),
          cleanPdfText(port.service),
          cleanPdfText(port.state || 'Abierto'),
          cleanPdfText(port.risk),
          cleanPdfText(
            `${port.note}${port.verificationSource ? ` [${port.verificationSource}${port.latencyMs ? ` · ${port.latencyMs}ms` : ''}]` : ''}`
          ),
        ])
      : [['-', 'Sin puertos expuestos reportados', '-', 'Info', 'Sin exposición activa detectada en verificación TCP/Nmap ni Shodan']],
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.slateInk,
      textColor: PALETTE.white,
      fontSize: 7.8,
      fontStyle: 'bold',
      cellPadding: 2.5,
    },
    bodyStyles: {
      fontSize: 7.4,
      textColor: PALETTE.graphite,
      cellPadding: 2.3,
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 16, fontStyle: 'bold', halign: 'center', textColor: PALETTE.slateInk },
      1: { cellWidth: 26, fontStyle: 'bold', textColor: PALETTE.slateInk },
      2: { cellWidth: 22, fontStyle: 'bold', halign: 'center' },
      3: { cellWidth: 18, fontStyle: 'bold', halign: 'center' },
      4: { cellWidth: 'auto' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 2) {
        const st = String(data.cell.raw);
        if (st === 'Abierto') data.cell.styles.textColor = PALETTE.crimson;
        else if (st === 'Filtrado') data.cell.styles.textColor = PALETTE.sapphire;
        else if (st === 'Cerrado') data.cell.styles.textColor = PALETTE.emerald;
        else data.cell.styles.textColor = PALETTE.amber;
      }
      if (data.section === 'body' && data.column.index === 3) {
        data.cell.styles.textColor = severityColorRgb(String(data.cell.raw));
      }
    },
    margin: tableMargin,
  });

  // 4.2 HTTP Security Headers & WAF (when available)
  if (p?.httpSecurity) {
    y = getLastTableY(doc, y) + 8;
    y = ensurePageSpace(doc, y, 58);
    y = drawSubHeading(doc, '4.2 Auditoría de Cabeceras HTTP, WAF/CDN y security.txt (RFC 9116)', y, marginL);

    // Compact 4-metric strip
    const httpStats = [
      ['Puntaje HTTP', p.httpSecurity.reachable ? `${p.httpSecurity.score}/100` : 'No accesible'],
      ['WAF / CDN', cleanPdfText(p.httpSecurity.wafDetected || 'No detectado')],
      ['Cabecera Server', cleanPdfText(p.httpSecurity.serverHeader || 'Oculta / N/D')],
      ['security.txt', p.httpSecurity.securityTxt.present ? 'Presente (RFC 9116)' : 'Ausente'],
    ];
    const hsW = (contentW - 9) / 4;
    httpStats.forEach(([k, v], idx) => {
      const bx = marginL + idx * (hsW + 3);
      doc.setFillColor(...PALETTE.iceSurface);
      doc.setDrawColor(...PALETTE.hairline);
      doc.setLineWidth(0.25);
      doc.roundedRect(bx, y, hsW, 13.5, 1.2, 1.2, 'FD');
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(6.6);
      doc.setTextColor(...PALETTE.muted);
      doc.text(k, bx + 3, y + 4.8);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8);
      doc.setTextColor(...PALETTE.slateInk);
      doc.text(v.slice(0, 24), bx + 3, y + 10.4);
    });
    y += 17;

    if (p.httpSecurity.headers.length > 0) {
      autoTable(doc, {
        startY: y,
        head: [['Cabecera HTTP', 'Estado', 'Valor Detectado / Recomendación']],
        body: p.httpSecurity.headers.map((h) => [
          cleanPdfText(h.name),
          h.status === 'ok' ? 'Presente' : h.status === 'warn' ? 'Advertencia' : 'Ausente',
          cleanPdfText(h.present && h.value ? h.value.slice(0, 95) : h.recommendation),
        ]),
        theme: 'plain',
        headStyles: {
          fillColor: PALETTE.slateInk,
          textColor: PALETTE.white,
          fontSize: 7.6,
          fontStyle: 'bold',
          cellPadding: 2.4,
        },
        bodyStyles: {
          fontSize: 7.4,
          textColor: PALETTE.graphite,
          cellPadding: 2.3,
          lineColor: PALETTE.hairline,
          lineWidth: { bottom: 0.2 },
        },
        alternateRowStyles: { fillColor: PALETTE.iceSurface },
        columnStyles: {
          0: { cellWidth: 46, fontStyle: 'bold', textColor: PALETTE.slateInk },
          1: { cellWidth: 24, fontStyle: 'bold', halign: 'center' },
          2: { cellWidth: 'auto' },
        },
        didParseCell: (data) => {
          if (data.section === 'body' && data.column.index === 1) {
            data.cell.styles.textColor = severityColorRgb(String(data.cell.raw));
          }
        },
        margin: tableMargin,
      });
    }
  }

  // 4.3 Infrastructure Technical Matrix (Email, SSL, RDAP/DNSSEC, BGP)
  y = getLastTableY(doc, y) + 8;
  y = ensurePageSpace(doc, y, 56);
  y = drawSubHeading(doc, '4.3 Seguridad de Correo (SPF/DKIM/DMARC), SSL/TLS, RDAP/DNSSEC y BGP', y, marginL);

  autoTable(doc, {
    startY: y,
    head: [['Dimensión de Infraestructura', 'Configuración y Evidencia Técnica']],
    body: [
      [
        'Autenticación de Correo',
        p?.dns
          ? cleanPdfText(
              `SPF: ${p.dns.emailSecurity.spf.policy}  |  DKIM: ${
                p.dns.emailSecurity.dkim.selectorsFound.join(', ') || 'No detectado'
              }  |  DMARC: ${p.dns.emailSecurity.dmarc.policy}${
                p.dns.emailSecurity.dmarc.rua ? ` (${p.dns.emailSecurity.dmarc.rua})` : ''
              }`
            )
          : 'No aplica a objetivo tipo IP',
      ],
      [
        'Certificados SSL/TLS y CT',
        p?.ssl
          ? cleanPdfText(
              `Estado: ${p.ssl.status}  |  Certificados históricos CT: ${p.ssl.ctCertCount}  |  Emisor: ${
                p.ssl.latestIssuer || 'N/D'
              }${p.ssl.daysUntilExpiry !== null ? `  |  Expira en: ${p.ssl.daysUntilExpiry} días` : ''}`
            )
          : 'N/D',
      ],
      [
        'RDAP / WHOIS y DNSSEC',
        p?.rdap && p.rdap.available
          ? cleanPdfText(
              `Registrador: ${p.rdap.registrar || 'N/D'}  |  Expira: ${
                p.rdap.expiryDate?.slice(0, 10) || 'N/D'
              }${p.rdap.daysUntilExpiry !== null ? ` (${p.rdap.daysUntilExpiry}d)` : ''}  |  Transfer Lock: ${
                p.rdap.transferLock ? 'Activo' : 'Inactivo'
              }  |  DNSSEC: ${p.rdap.dnssecSigned ? 'Firmado' : 'No firmado'}`
            )
          : 'No aplica o sin datos RDAP públicos',
      ],
      [
        'Enrutamiento BGP (RIPEstat)',
        p?.bgp
          ? cleanPdfText(
              `Prefijo: ${p.bgp.prefix || 'N/D'}  |  ASNs: ${
                p.bgp.asns.join(', ') || 'N/D'
              }  |  Upstream: ${p.bgp.upstreamNeighbors.slice(0, 5).join(', ') || 'N/D'}  |  Nodo Tor: ${
                p.bgp.isTorExit ? 'SÍ' : 'NO'
              }`
            )
          : 'N/D',
      ],
      [
        'Listas Negras (DNSBL)',
        p?.dnsbl?.length
          ? cleanPdfText(
              p.dnsbl.some((d) => d.listed)
                ? `Listado en: ${p.dnsbl.filter((d) => d.listed).map((d) => d.provider).join(', ')}`
                : `Limpio en los ${p.dnsbl.length} proveedores consultados (Spamhaus, SpamCop, Barracuda)`
            )
          : 'Sin registros DNSBL evaluados',
      ],
      [
        'CPEs / Huella Tecnológica',
        p?.shodan?.cpes?.length
          ? cleanPdfText(p.shodan.cpes.slice(0, 6).join('  |  '))
          : 'Sin CPEs reportados en Shodan InternetDB',
      ],
      [
        'Dark Web / Infostealers (Hudson Rock)',
        p?.darkWebIntel?.available
          ? cleanPdfText(
              `Empleados: ${p.darkWebIntel.employeesCompromised}  |  Usuarios: ${p.darkWebIntel.usersCompromised}  |  Terceros: ${p.darkWebIntel.thirdPartyDomains}  |  URLs/Servicios: ${p.darkWebIntel.totalUrls || p.darkWebIntel.totalCorporateServices}${
                p.darkWebIntel.exposedAccounts?.length
                  ? `  |  Correos (sin credencial): ${p.darkWebIntel.exposedAccounts.slice(0, 6).map((a) => a.email).join(', ')}${
                      (p.darkWebIntel.exposedAccountsTotal || p.darkWebIntel.exposedAccounts.length) > 6
                        ? ` (+${(p.darkWebIntel.exposedAccountsTotal || p.darkWebIntel.exposedAccounts.length) - 6} más)`
                        : ''
                    }`
                  : ''
              }${
                p.darkWebIntel.topStealers.length ? `  |  Stealers: ${p.darkWebIntel.topStealers.slice(0, 4).join(', ')}` : ''
              }${
                p.darkWebIntel.thirdPartyList?.length
                  ? `  |  Top terceros: ${p.darkWebIntel.thirdPartyList.slice(0, 4).map((t) => `${t.domain} (${t.occurrence})`).join(', ')}`
                  : ''
              }${
                p.darkWebIntel.employeeUrls?.length
                  ? `  |  Portales corp.: ${p.darkWebIntel.employeeUrls.slice(0, 3).map((u) => u.url).join(', ')}`
                  : ''
              }`
            )
          : cleanPdfText(p?.darkWebIntel?.summary || 'Sin registros de infostealers consultados'),
      ],
      [
        'Mozilla HTTP Observatory & HSTS Preload',
        p?.webObservatory
          ? cleanPdfText(
              `Observatory v2: ${
                p.webObservatory.observatoryAvailable && p.webObservatory.grade
                  ? `Grado ${p.webObservatory.grade} (${p.webObservatory.score ?? 0}/100, ${p.webObservatory.testsPassed}/${p.webObservatory.testsQuantity} pruebas)`
                  : 'No disponible'
              }  |  HSTS Preload: ${
                p.webObservatory.hstsPreloadStatus === 'preloaded'
                  ? 'Preloaded'
                  : p.webObservatory.hstsPreloadStatus === 'pending'
                    ? 'Pendiente'
                    : p.webObservatory.hstsPreloadStatus === 'unknown'
                      ? 'No listado'
                      : 'No verificado'
              }`
            )
          : 'No evaluado',
      ],
      [
        'Validación BGP RPKI/ROA & MTA-STS / BIMI',
        p?.advancedSignals
          ? cleanPdfText(
              `RPKI/ROA: ${
                p.advancedSignals.rpkiStatus === 'valid'
                  ? 'Válido'
                  : p.advancedSignals.rpkiStatus === 'invalid'
                    ? 'Inválido (Riesgo BGP Hijacking)'
                    : p.advancedSignals.rpkiStatus === 'unknown'
                      ? 'Sin ROA'
                      : 'No verificado'
              }  |  MTA-STS: ${
                asset.assetType === 'domain' ? (p.advancedSignals.mtaStsPresent ? 'Activo' : 'No detectado') : 'N/A'
              }  |  BIMI: ${
                asset.assetType === 'domain' ? (p.advancedSignals.bimiPresent ? 'Activo' : 'No detectado') : 'N/A'
              }`
            )
          : 'No evaluado',
      ],
    ],
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.slateInk,
      textColor: PALETTE.white,
      fontSize: 7.8,
      fontStyle: 'bold',
      cellPadding: 2.5,
    },
    bodyStyles: {
      fontSize: 7.6,
      textColor: PALETTE.graphite,
      cellPadding: 2.5,
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 48, fontStyle: 'bold', textColor: PALETTE.slateInk },
      1: { cellWidth: 'auto' },
    },
    margin: tableMargin,
  });

  // =========================================================================
  // SECTION 05 — VULNERABILITIES (CISA KEV + FIRST EPSS) & THREAT INTEL (IOCs)
  // =========================================================================
  y = getLastTableY(doc, y) + 10;
  y = ensurePageSpace(doc, y, 56);
  y = drawSectionHeading(
    doc,
    '05',
    'Inteligencia de Vulnerabilidades (KEV/EPSS) y Amenazas (IOCs)',
    'Priorización real de explotación (CISA KEV + FIRST EPSS) y correlación en 8 feeds de amenazas (incl. OpenPhish)',
    y,
    marginL,
    contentW
  );

  // 5.1 CVEs enriched with KEV & EPSS
  const cveList = p?.shodan?.vulns || [];
  const cveIntelMap = new Map((p?.cveIntel || []).map((c) => [c.cveId.toUpperCase(), c]));
  if (cveList.length > 0) {
    y = drawSubHeading(doc, `5.1 Vulnerabilidades Detectadas (${cveList.length} CVE${cveList.length === 1 ? '' : 's'})`, y, marginL);

    // Sort by KEV first, then EPSS desc
    const sortedCves = [...cveList].sort((a, b) => {
      const ia = cveIntelMap.get(a.toUpperCase());
      const ib = cveIntelMap.get(b.toUpperCase());
      if (ia?.inCisaKev && !ib?.inCisaKev) return -1;
      if (!ia?.inCisaKev && ib?.inCisaKev) return 1;
      return (ib?.epssScore ?? -1) - (ia?.epssScore ?? -1);
    });

    autoTable(doc, {
      startY: y,
      head: [['CVE ID', 'Prioridad', 'CISA KEV', 'EPSS (30d)', 'Percentil', 'Contexto / Fecha Límite KEV']],
      body: sortedCves.slice(0, 35).map((cve) => {
        const intel = cveIntelMap.get(cve.toUpperCase());
        const epssStr =
          intel?.epssScore !== null && intel?.epssScore !== undefined
            ? `${(intel.epssScore * 100).toFixed(2)}%`
            : 'N/D';
        const pctStr =
          intel?.epssPercentile !== null && intel?.epssPercentile !== undefined
            ? `P${Math.round(intel.epssPercentile * 100)}`
            : 'N/D';
        const detail = intel?.inCisaKev
          ? `${intel.kevName || 'Explotación activa confirmada'}${intel.kevDueDate ? ` (Límite CISA: ${intel.kevDueDate})` : ''}`
          : 'Correlacionado vía CPE/Shodan InternetDB';
        return [
          cleanPdfText(cve),
          cleanPdfText(intel?.priority || 'Moderado'),
          intel?.inCisaKev ? 'SÍ (ACTIVO)' : 'No',
          epssStr,
          pctStr,
          cleanPdfText(detail),
        ];
      }),
      theme: 'plain',
      headStyles: {
        fillColor: PALETTE.obsidian,
        textColor: PALETTE.white,
        fontSize: 7.6,
        fontStyle: 'bold',
        cellPadding: 2.4,
      },
      bodyStyles: {
        fontSize: 7.4,
        textColor: PALETTE.graphite,
        cellPadding: 2.3,
        lineColor: PALETTE.hairline,
        lineWidth: { bottom: 0.2 },
      },
      alternateRowStyles: { fillColor: PALETTE.iceSurface },
      columnStyles: {
        0: { cellWidth: 28, fontStyle: 'bold', textColor: PALETTE.slateInk },
        1: { cellWidth: 26, fontStyle: 'bold', halign: 'center' },
        2: { cellWidth: 22, fontStyle: 'bold', halign: 'center' },
        3: { cellWidth: 19, halign: 'right', fontStyle: 'bold' },
        4: { cellWidth: 16, halign: 'center' },
        5: { cellWidth: 'auto' },
      },
      didParseCell: (data) => {
        if (data.section === 'body') {
          if (data.column.index === 1) {
            data.cell.styles.textColor = severityColorRgb(String(data.cell.raw));
          }
          if (data.column.index === 2 && String(data.cell.raw).startsWith('SÍ')) {
            data.cell.styles.textColor = PALETTE.crimson;
          }
        }
      },
      margin: tableMargin,
    });
    y = getLastTableY(doc, y) + 8;
  }

  // 5.2 Threat Intel IOCs
  y = ensurePageSpace(doc, y, 42);
  y = drawSubHeading(
    doc,
    `${cveList.length > 0 ? '5.2' : '5.1'} Indicadores de Compromiso (IOCs) y Feeds de Amenazas`,
    y,
    marginL
  );

  autoTable(doc, {
    startY: y,
    head: [['Indicador', 'Tipo', 'Severidad', 'País', 'Fuentes', 'Descripción']],
    body: p?.iocs?.length
      ? p.iocs.slice(0, 35).map((ioc) => [
          cleanPdfText(ioc.indicator),
          ioc.isCompromisedIp ? 'IP Comprometida' : ioc.type.toUpperCase(),
          cleanPdfText(ioc.severity),
          cleanPdfText(`${ioc.countryName}${ioc.countryCode ? ` (${ioc.countryCode})` : ''}`),
          cleanPdfText(ioc.sources.join(', ')),
          cleanPdfText(ioc.description),
        ])
      : [
          [
            '-',
            'Limpio',
            'Info',
            countryLabel,
            '7 Threat Feeds + URLhaus',
            'Sin indicadores maliciosos ni IPs comprometidas correlacionadas.',
          ],
        ],
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.slateInk,
      textColor: PALETTE.white,
      fontSize: 7.6,
      fontStyle: 'bold',
      cellPadding: 2.4,
    },
    bodyStyles: {
      fontSize: 7.3,
      textColor: PALETTE.graphite,
      cellPadding: 2.3,
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 32, fontStyle: 'bold', textColor: PALETTE.slateInk },
      1: { cellWidth: 23 },
      2: { cellWidth: 18, fontStyle: 'bold', halign: 'center' },
      3: { cellWidth: 25 },
      4: { cellWidth: 28 },
      5: { cellWidth: 'auto' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 2) {
        data.cell.styles.textColor = severityColorRgb(String(data.cell.raw));
      }
    },
    margin: tableMargin,
  });

  // =========================================================================
  // SECTION 06 — COMPLIANCE CONTROL MAPPING
  // =========================================================================
  let nextSectionIdx = 6;
  if (p?.compliance?.length) {
    y = getLastTableY(doc, y) + 10;
    y = ensurePageSpace(doc, y, 68);
    y = drawSectionHeading(
      doc,
      '06',
      'Mapeo de Cumplimiento Normativo y Marcos de Control',
      'Traducción automática de evidencia técnica a ISO 27001:2022, NIST CSF 2.0, SOC 2 y PCI-DSS 4.0',
      y,
      marginL,
      contentW
    );

    // 4 Executive Framework Readiness Cards
    const frameworks: ComplianceFramework[] = ['ISO 27001:2022', 'NIST CSF 2.0', 'SOC 2', 'PCI-DSS 4.0'];
    const fwGap = 3.5;
    const fwW = (contentW - fwGap * 3) / 4;
    const fwH = 22;

    frameworks.forEach((fw, idx) => {
      const items = p.compliance!.filter((c) => c.framework === fw);
      const avg = items.length ? Math.round(items.reduce((acc, c) => acc + c.score, 0) / items.length) : 0;
      const passing = items.filter((c) => c.status === 'Cumple').length;
      const [fr, fg, fb] = scoreColorRgb(avg);
      const bx = marginL + idx * (fwW + fwGap);

      doc.setFillColor(...PALETTE.iceSurface);
      doc.setDrawColor(...PALETTE.hairline);
      doc.setLineWidth(0.25);
      doc.roundedRect(bx, y, fwW, fwH, 1.5, 1.5, 'FD');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.4);
      doc.setTextColor(...PALETTE.slateInk);
      doc.text(fw, bx + 3.5, y + 6);

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(12);
      doc.setTextColor(fr, fg, fb);
      doc.text(`${avg}%`, bx + 3.5, y + 13.2);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(6.6);
      doc.setTextColor(...PALETTE.muted);
      doc.text(`${passing}/${items.length} cumple`, bx + fwW - 3.5, y + 13, { align: 'right' });

      // Mini progress bar
      const barW = fwW - 7;
      doc.setFillColor(...PALETTE.hairline);
      doc.roundedRect(bx + 3.5, y + 16.5, barW, 2.3, 0.7, 0.7, 'F');
      doc.setFillColor(fr, fg, fb);
      doc.roundedRect(bx + 3.5, y + 16.5, Math.max(1.5, (barW * avg) / 100), 2.3, 0.7, 0.7, 'F');
    });

    y += fwH + 6;

    autoTable(doc, {
      startY: y,
      head: [['Marco', 'Control', 'Alineación', 'Estado', 'Evidencia Técnica / Brecha']],
      body: p.compliance.map((c) => [
        cleanPdfText(c.framework),
        cleanPdfText(`${c.controlId} - ${c.controlName}`),
        `${c.score}%`,
        cleanPdfText(c.status),
        cleanPdfText(c.gapSummary),
      ]),
      theme: 'plain',
      headStyles: {
        fillColor: PALETTE.obsidian,
        textColor: PALETTE.white,
        fontSize: 7.6,
        fontStyle: 'bold',
        cellPadding: 2.4,
      },
      bodyStyles: {
        fontSize: 7.3,
        textColor: PALETTE.graphite,
        cellPadding: 2.3,
        lineColor: PALETTE.hairline,
        lineWidth: { bottom: 0.2 },
      },
      alternateRowStyles: { fillColor: PALETTE.iceSurface },
      columnStyles: {
        0: { cellWidth: 26, fontStyle: 'bold', textColor: PALETTE.slateInk },
        1: { cellWidth: 44, fontStyle: 'bold', textColor: PALETTE.slateInk },
        2: { cellWidth: 16, halign: 'center', fontStyle: 'bold' },
        3: { cellWidth: 20, halign: 'center', fontStyle: 'bold' },
        4: { cellWidth: 'auto' },
      },
      didParseCell: (data) => {
        if (data.section === 'body') {
          const c = p.compliance![data.row.index];
          if (!c) return;
          if (data.column.index === 2 || data.column.index === 3) {
            data.cell.styles.textColor = scoreColorRgb(c.score);
          }
        }
      },
      margin: tableMargin,
    });
    nextSectionIdx = 7;
  }

  // =========================================================================
  // FINAL SECTION — TECHNICAL APPENDIX: ANALYST NOTES & SUBDOMAINS
  // =========================================================================
  const hasNotes = Boolean(asset.analystNotes?.trim());
  const hasSubdomains = Boolean(p?.subdomains?.length);

  if (hasNotes || hasSubdomains) {
    y = getLastTableY(doc, y) + 10;
    y = ensurePageSpace(doc, y, 52);
    y = drawSectionHeading(
      doc,
      `0${nextSectionIdx}`,
      'Apéndice Técnico — Observaciones y Superficie de Subdominios',
      'Notas registradas por el analista y hostnames enumerados de forma pasiva',
      y,
      marginL,
      contentW
    );

    if (hasNotes) {
      y = drawSubHeading(doc, 'Observaciones del Analista de Seguridad', y, marginL);
      const noteText = cleanPdfText(asset.analystNotes);
      const noteLines = doc.splitTextToSize(noteText, contentW - 12);
      const boxH = noteLines.length * 4.2 + 9;
      y = ensurePageSpace(doc, y, boxH + 6);

      doc.setFillColor(...PALETTE.iceSurface);
      doc.setDrawColor(...PALETTE.borderMid);
      doc.setLineWidth(0.25);
      doc.roundedRect(marginL, y, contentW, boxH, 1.5, 1.5, 'FD');
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.4);
      doc.setTextColor(...PALETTE.graphite);
      doc.text(noteLines, marginL + 6, y + 6);
      y += boxH + 8;
    }

    if (hasSubdomains && p?.subdomains) {
      y = ensurePageSpace(doc, y, 42);
      const shownCount = Math.min(80, p.subdomains.length);
      y = drawSubHeading(
        doc,
        `Subdominios y Hostnames Enumerados (${p.subdomains.length} descubiertos${
          p.subdomains.length > 80 ? ` · mostrando los primeros ${shownCount}` : ''
        })`,
        y,
        marginL
      );

      autoTable(doc, {
        startY: y,
        head: [['Subdominio / Hostname', 'Fuente', 'IP Resuelta', 'CNAME', 'Takeover']],
        body: p.subdomains.slice(0, 80).map((s) => [
          cleanPdfText(s.hostname),
          cleanPdfText(s.source),
          cleanPdfText(s.resolvedIp || '-'),
          cleanPdfText(s.cname || '-'),
          s.takeoverRisk ? cleanPdfText(`SÍ (${s.takeoverProvider || 'Cloud'})`) : 'No',
        ]),
        theme: 'plain',
        headStyles: {
          fillColor: PALETTE.slateInk,
          textColor: PALETTE.white,
          fontSize: 7.5,
          fontStyle: 'bold',
          cellPadding: 2.3,
        },
        bodyStyles: {
          fontSize: 7.2,
          textColor: PALETTE.graphite,
          cellPadding: 2.1,
          lineColor: PALETTE.hairline,
          lineWidth: { bottom: 0.2 },
        },
        alternateRowStyles: { fillColor: PALETTE.iceSurface },
        columnStyles: {
          0: { cellWidth: 56, fontStyle: 'bold', textColor: PALETTE.slateInk },
          1: { cellWidth: 28 },
          2: { cellWidth: 26 },
          3: { cellWidth: 44 },
          4: { cellWidth: 24, halign: 'center', fontStyle: 'bold' },
        },
        didParseCell: (data) => {
          if (data.section === 'body' && data.column.index === 4) {
            const raw = String(data.cell.raw);
            data.cell.styles.textColor = raw.startsWith('SÍ') ? PALETTE.crimson : PALETTE.emerald;
          }
        },
        margin: tableMargin,
      });
    }
  }

  // Stamp institutional running headers & footers across pages 2..N
  applyRunningChrome(doc, asset.target, reportId, shortDate, marginL, contentW);

  doc.save(safeFilename(asset.target, 'pdf'));
}

type ExcelCell = { value: string | number; fontWeight?: 'bold' };
type ExcelRow = ExcelCell[];

function headerRow(cols: string[]): ExcelRow {
  return cols.map((c) => ({ value: c, fontWeight: 'bold' }));
}

export async function exportAssetExcel(asset: ReconAssetRecord): Promise<void> {
  const p = asset.payload;
  const countryDisplay = `${asset.flag} ${asset.countryName}${asset.countryCode ? ` (${asset.countryCode})` : ''}`;

  // Sheet 1: Resumen
  const resumenSheet: ExcelRow[] = [
    headerRow(['Campo', 'Valor']),
    [{ value: 'Plataforma' }, { value: 'AetherRecon — Creado por Dionicio Hilario' }],
    [{ value: 'Objetivo' }, { value: safeCell(asset.target) }],
    [{ value: 'Tipo de Activo' }, { value: asset.assetType.toUpperCase() }],
    [{ value: 'Etiqueta TPRM' }, { value: safeCell(asset.ownershipTag) }],
    [{ value: 'Puntaje de Riesgo (0-100)' }, { value: asset.riskScore }],
    [{ value: 'Grado' }, { value: asset.riskGrade }],
    [{ value: 'Veredicto de Amenaza' }, { value: asset.threatVerdict }],
    [{ value: 'Pais (con bandera)' }, { value: safeCell(countryDisplay) }],
    [{ value: 'Ciudad' }, { value: safeCell(p?.geo?.city || asset.city || 'N/D') }],
    [{ value: 'IP Primaria' }, { value: safeCell(asset.primaryIp || 'N/D') }],
    [{ value: 'ASN' }, { value: safeCell(p?.geo?.asn || 'N/D') }],
    [{ value: 'Organizacion / ISP' }, { value: safeCell(p?.geo?.org || asset.org || 'N/D') }],
    [{ value: 'Puertos Abiertos' }, { value: asset.openPortsCount }],
    [{ value: 'CVEs Detectados' }, { value: asset.cveCount }],
    [{ value: 'Subdominios' }, { value: asset.subdomainCount }],
    [{ value: 'Riesgos Subdomain Takeover' }, { value: asset.takeoverRiskCount }],
    [{ value: 'IOCs Correlacionados' }, { value: asset.iocCount }],
    [{ value: 'Estado SSL/TLS' }, { value: safeCell(p?.ssl?.status || 'N/D') }],
    [{ value: 'Certificados Historicos CT' }, { value: p?.ssl?.ctCertCount ?? 0 }],
    [{ value: 'SPF' }, { value: safeCell(p?.dns?.emailSecurity.spf.policy || 'N/A') }],
    [{ value: 'DKIM Selectores' }, { value: safeCell(p?.dns?.emailSecurity.dkim.selectorsFound.join(', ') || 'No detectado') }],
    [{ value: 'DMARC' }, { value: safeCell(p?.dns?.emailSecurity.dmarc.policy || 'N/A') }],
    [
      { value: 'Dark Web Infostealers (Hudson Rock)' },
      {
        value: safeCell(
          p?.darkWebIntel?.available
            ? `Empleados: ${p.darkWebIntel.employeesCompromised} | Usuarios: ${p.darkWebIntel.usersCompromised} | Terceros: ${p.darkWebIntel.thirdPartyDomains} | URLs/Servicios: ${p.darkWebIntel.totalUrls || p.darkWebIntel.totalCorporateServices}`
            : p?.darkWebIntel?.summary || 'Sin datos'
        ),
      },
    ],
    [
      { value: 'Dark Web - Correos Expuestos (Sin Credenciales)' },
      {
        value: safeCell(
          p?.darkWebIntel?.exposedAccounts?.length
            ? `${p.darkWebIntel.exposedAccountsTotal || p.darkWebIntel.exposedAccounts.length} total: ${p.darkWebIntel.exposedAccounts
                .slice(0, 15)
                .map((a) => a.email)
                .join(', ')}`
            : 'Sin correos públicos identificados en COMB'
        ),
      },
    ],
    [
      { value: 'Dark Web - Portales Corporativos' },
      {
        value: safeCell(
          p?.darkWebIntel?.employeeUrls?.length
            ? p.darkWebIntel.employeeUrls.slice(0, 6).map((u) => `${u.url} (${u.occurrence})`).join(' | ')
            : 'Sin portales corporativos reportados'
        ),
      },
    ],
    [
      { value: 'Dark Web - Dominios de Terceros' },
      {
        value: safeCell(
          p?.darkWebIntel?.thirdPartyList?.length
            ? p.darkWebIntel.thirdPartyList.slice(0, 8).map((t) => `${t.domain} (${t.occurrence})`).join(' | ')
            : 'Sin dominios de terceros listados'
        ),
      },
    ],
    [
      { value: 'Dark Web - Familias Infostealer' },
      {
        value: safeCell(
          p?.darkWebIntel?.stealerFamilies?.length
            ? p.darkWebIntel.stealerFamilies.slice(0, 6).map((s) => `${s.name} (${s.count})`).join(', ')
            : p?.darkWebIntel?.topStealers?.length
              ? p.darkWebIntel.topStealers.join(', ')
              : 'Sin familias reportadas'
        ),
      },
    ],
    [
      { value: 'Mozilla HTTP Observatory v2' },
      {
        value: safeCell(
          p?.webObservatory?.observatoryAvailable && p.webObservatory.grade
            ? `Grado ${p.webObservatory.grade} (${p.webObservatory.score ?? 0}/100, ${p.webObservatory.testsPassed}/${p.webObservatory.testsQuantity} pruebas)`
            : 'No disponible'
        ),
      },
    ],
    [
      { value: 'HSTS Preload' },
      {
        value: safeCell(
          p?.webObservatory?.hstsPreloadStatus === 'preloaded'
            ? 'Preloaded'
            : p?.webObservatory?.hstsPreloadStatus === 'pending'
              ? 'Pendiente'
              : p?.webObservatory?.hstsPreloadStatus === 'unknown'
                ? 'No listado'
                : 'No verificado'
        ),
      },
    ],
    [
      { value: 'Validacion BGP RPKI/ROA' },
      {
        value: safeCell(
          p?.advancedSignals?.rpkiStatus === 'valid'
            ? 'Valido'
            : p?.advancedSignals?.rpkiStatus === 'invalid'
              ? 'Invalido (Riesgo Hijacking)'
              : p?.advancedSignals?.rpkiStatus === 'unknown'
                ? 'Sin ROA'
                : 'No verificado'
        ),
      },
    ],
    [
      { value: 'Correo Avanzado (MTA-STS / BIMI)' },
      {
        value: safeCell(
          asset.assetType === 'domain' && p?.advancedSignals
            ? `MTA-STS: ${p.advancedSignals.mtaStsPresent ? 'Activo' : 'No detectado'} | BIMI: ${p.advancedSignals.bimiPresent ? 'Activo' : 'No detectado'}`
            : 'N/A'
        ),
      },
    ],
    [{ value: 'Fecha de Analisis' }, { value: safeCell(asset.analyzedAt) }],
    [{ value: 'Notas del Analista' }, { value: safeCell(asset.analystNotes || '') }],
  ];

  // Sheet 2: Puertos
  const puertosSheet: ExcelRow[] = [
    headerRow(['Puerto', 'Servicio', 'Estado', 'Nivel de Riesgo', 'Fuente Verificacion', 'Latencia (ms)', 'Nota', 'IP']),
    ...(p?.shodan?.ports?.length
      ? p.shodan.ports.map((pt) => [
          { value: pt.port },
          { value: safeCell(pt.service) },
          { value: safeCell(pt.state || 'Abierto') },
          { value: safeCell(pt.risk) },
          { value: safeCell(pt.verificationSource || 'Shodan InternetDB') },
          { value: pt.latencyMs ?? '' },
          { value: safeCell(pt.note) },
          { value: safeCell(asset.primaryIp) },
        ])
      : [[{ value: 'Sin puertos detectados' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: safeCell(asset.primaryIp) }]]),
  ];

  // Sheet 3: Subdominios
  const subdominiosSheet: ExcelRow[] = [
    headerRow(['Subdominio', 'Fuente', 'IP Resuelta', 'CNAME', 'Riesgo Takeover', 'Proveedor Cloud']),
    ...(p?.subdomains?.length
      ? p.subdomains.map((s) => [
          { value: safeCell(s.hostname) },
          { value: safeCell(s.source) },
          { value: safeCell(s.resolvedIp || '') },
          { value: safeCell(s.cname || '') },
          { value: s.takeoverRisk ? 'SI' : 'NO' },
          { value: safeCell(s.takeoverProvider || '') },
        ])
      : [[{ value: 'Sin subdominios enumerados' }, { value: '' }, { value: '' }, { value: '' }, { value: 'NO' }, { value: '' }]]),
  ];

  // Sheet 4: Vulnerabilidades (with CISA KEV + EPSS)
  const cveIntelMap = new Map((p?.cveIntel || []).map((c) => [c.cveId, c]));
  const vulnsSheet: ExcelRow[] = [
    headerRow(['CVE ID', 'Prioridad', 'CISA KEV', 'EPSS (30d %)', 'Percentil EPSS', 'CPEs Asociados', 'Enlace CVEdetails']),
    ...(p?.shodan?.vulns?.length
      ? p.shodan.vulns.map((cve) => {
          const intel = cveIntelMap.get(cve.toUpperCase());
          return [
            { value: safeCell(cve) },
            { value: safeCell(intel?.priority || 'Moderado') },
            { value: intel?.inCisaKev ? 'SI' : 'NO' },
            { value: intel?.epssScore !== null && intel?.epssScore !== undefined ? Number((intel.epssScore * 100).toFixed(2)) : 'N/D' },
            { value: intel?.epssPercentile !== null && intel?.epssPercentile !== undefined ? `P${Math.round(intel.epssPercentile * 100)}` : 'N/D' },
            { value: safeCell((p.shodan.cpes || []).join('; ')) },
            { value: safeCell(`https://www.cvedetails.com/cve/${cve}/`) },
          ];
        })
      : [[{ value: 'Sin CVEs detectados' }, { value: 'N/A' }, { value: 'NO' }, { value: 'N/D' }, { value: 'N/D' }, { value: '' }, { value: '' }]]),
  ];

  // Sheet 5: Threat_Intel
  const threatSheet: ExcelRow[] = [
    headerRow(['Indicador', 'Tipo', 'IP Comprometida', 'Severidad', 'Pais', 'Fuentes', 'Malware', 'Descripcion']),
    ...(p?.iocs?.length
      ? p.iocs.map((ioc) => [
          { value: safeCell(ioc.indicator) },
          { value: safeCell(ioc.type.toUpperCase()) },
          { value: ioc.isCompromisedIp ? 'SI' : 'NO' },
          { value: safeCell(ioc.severity) },
          { value: safeCell(`${ioc.flag} ${ioc.countryName}`) },
          { value: safeCell(ioc.sources.join(', ')) },
          { value: safeCell(ioc.malwareFamily || '') },
          { value: safeCell(ioc.description) },
        ])
      : [[{ value: 'Limpio' }, { value: 'N/A' }, { value: 'NO' }, { value: 'Info' }, { value: safeCell(countryDisplay) }, { value: 'Threat Feeds + URLhaus' }, { value: '' }, { value: 'Sin IOCs maliciosos detectados' }]]),
  ];

  // Sheet 6: NetFlow_BGP
  const bgpSheet: ExcelRow[] = [
    headerRow(['Parametro BGP / Red', 'Valor']),
    [{ value: 'IP Primaria' }, { value: safeCell(asset.primaryIp || 'N/D') }],
    [{ value: 'Prefijo Anunciado' }, { value: safeCell(p?.bgp?.prefix || 'N/D') }],
    [{ value: 'ASNs' }, { value: safeCell(p?.bgp?.asns?.join(', ') || 'N/D') }],
    [{ value: 'Titular ASN' }, { value: safeCell(p?.bgp?.holder || p?.geo?.org || 'N/D') }],
    [{ value: 'Vecinos Upstream' }, { value: safeCell(p?.bgp?.upstreamNeighbors?.join(', ') || 'Ninguno') }],
    [{ value: 'Vecinos Downstream' }, { value: safeCell(p?.bgp?.downstreamNeighbors?.join(', ') || 'Ninguno') }],
    [{ value: 'Nodo de Salida Tor' }, { value: p?.bgp?.isTorExit ? 'SI' : 'NO' }],
    [{ value: 'Estado de Enrutamiento' }, { value: safeCell(p?.bgp?.observedFlowsSummary?.routedStatus || 'N/D') }],
    [{ value: 'Coincidencias en Feeds' }, { value: p?.bgp?.observedFlowsSummary?.threatFeedMatches ?? 0 }],
  ];

  // Sheet 7: Scoring
  const scoringSheet: ExcelRow[] = [
    headerRow(['#', 'Factor', 'Puntaje (0-100)', 'Peso (%)', 'Estado', 'Hallazgos', 'Recomendaciones']),
    ...(p?.factors || []).map((f) => [
      { value: f.id },
      { value: safeCell(f.name) },
      { value: f.score },
      { value: f.weight },
      { value: safeCell(f.status) },
      { value: safeCell(f.findings.join(' | ')) },
      { value: safeCell(f.recommendations.join(' | ')) },
    ]),
  ];

  // Sheet 8: Cumplimiento
  const complianceSheet: ExcelRow[] = [
    headerRow(['Marco', 'Control ID', 'Nombre del Control', 'Puntaje (%)', 'Estado', 'Evidencia / Brecha']),
    ...(p?.compliance?.length
      ? p.compliance.map((c) => [
          { value: safeCell(c.framework) },
          { value: safeCell(c.controlId) },
          { value: safeCell(c.controlName) },
          { value: c.score },
          { value: safeCell(c.status) },
          { value: safeCell(c.gapSummary) },
        ])
      : [[{ value: 'Re-escanea el activo para generar el mapeo de cumplimiento' }, { value: '' }, { value: '' }, { value: 0 }, { value: 'N/D' }, { value: '' }]]),
  ];

  await writeXlsxFile([
    { sheet: 'Resumen', data: resumenSheet },
    { sheet: 'Puertos', data: puertosSheet },
    { sheet: 'Subdominios', data: subdominiosSheet },
    { sheet: 'Vulnerabilidades', data: vulnsSheet },
    { sheet: 'Threat_Intel', data: threatSheet },
    { sheet: 'NetFlow_BGP', data: bgpSheet },
    { sheet: 'Scoring', data: scoringSheet },
    { sheet: 'Cumplimiento', data: complianceSheet },
  ]).toFile(safeFilename(asset.target, 'xlsx'));
}

export interface TprmPortfolioExportInput {
  vendors: VendorRecord[];
  tasks: RemediationTask[];
  assets: ReconAssetRecord[];
}

function gradeFromPortfolioScore(score: number): RiskGrade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function computePortfolioCompliance(assets: ReconAssetRecord[]) {
  const frameworks: ComplianceFramework[] = [
    'ISO 27001:2022',
    'NIST CSF 2.0',
    'SOC 2',
    'PCI-DSS 4.0',
  ];
  const assetsWithComp = assets.filter((a) => (a.payload?.compliance?.length ?? 0) > 0);
  const byFramework = frameworks.map((fw) => {
    const scores: number[] = [];
    let passCount = 0;
    let totalControls = 0;
    for (const a of assetsWithComp) {
      for (const c of a.payload?.compliance || []) {
        if (c.framework === fw) {
          scores.push(c.score);
          totalControls += 1;
          if (c.status === 'Cumple') passCount += 1;
        }
      }
    }
    const avg = scores.length ? Math.round(scores.reduce((x, y) => x + y, 0) / scores.length) : 0;
    return { fw, avg, passCount, totalControls };
  });
  const globalComplianceAvg = byFramework.some((f) => f.totalControls > 0)
    ? Math.round(
        byFramework.filter((f) => f.totalControls > 0).reduce((s, f) => s + f.avg, 0) /
          byFramework.filter((f) => f.totalControls > 0).length
      )
    : 0;
  return { frameworks, assetsWithComp, byFramework, globalComplianceAvg };
}

export async function exportTprmPortfolioPdf({
  vendors,
  tasks,
  assets,
}: TprmPortfolioExportInput): Promise<void> {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const marginL = 16;
  const contentW = pageW - marginL * 2;
  const tableMargin = { top: 21, bottom: 21, left: marginL, right: marginL };

  const now = new Date();
  const shortDate = now.toLocaleDateString('es-ES', { year: 'numeric', month: 'short', day: '2-digit' });
  const fullDate = now.toLocaleString('es-ES', { dateStyle: 'medium', timeStyle: 'short' });
  const reportId = `AR-TPRM-${now.toISOString().slice(0, 10).replace(/-/g, '')}`;

  const criticalOrHighVendors = vendors.filter(
    (v) => v.residualRiskLevel === 'Crítico' || v.residualRiskLevel === 'Alto'
  ).length;
  const openTasks = tasks.filter((t) => t.status === 'Abierto' || t.status === 'En remediación').length;
  const overdueTasks = tasks.filter((t) => t.isOverdue).length;
  const closedTasks = tasks.filter((t) => t.status === 'Mitigado' || t.status === 'Riesgo aceptado').length;
  const totalKev = assets.reduce(
    (acc, a) => acc + (a.payload?.cveIntel || []).filter((c) => c.inCisaKev).length,
    0
  );

  const scoredVendors = vendors.filter((v) => v.technicalScore !== null);
  const avgScore =
    scoredVendors.length > 0
      ? Math.round(scoredVendors.reduce((acc, v) => acc + (v.technicalScore || 0), 0) / scoredVendors.length)
      : assets.length > 0
        ? Math.round(assets.reduce((acc, a) => acc + a.riskScore, 0) / assets.length)
        : 0;
  const portfolioGrade = gradeFromPortfolioScore(avgScore);
  const comp = computePortfolioCompliance(assets);

  // =========================================================================
  // PAGE 1 — PORTADA EJECUTIVA PORTAFOLIO TPRM, SLA & CUMPLIMIENTO
  // =========================================================================
  const heroH = 104;
  doc.setFillColor(...PALETTE.obsidian);
  doc.rect(0, 0, pageW, heroH, 'F');

  doc.setDrawColor(...PALETTE.navyMid);
  doc.setLineWidth(0.35);
  for (let i = 0; i < 6; i++) {
    doc.line(pageW - 72 + i * 14, 0, pageW, 72 - i * 14);
  }
  doc.circle(pageW - 22, 26, 36, 'S');
  doc.circle(pageW - 22, 26, 22, 'S');

  doc.setFillColor(...PALETTE.sapphire);
  doc.rect(0, heroH, pageW, 1.3, 'F');

  drawBrandEmblem(doc, marginL, 14, 11, true);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(...PALETTE.white);
  doc.text('AetherRecon', marginL + 14, 20.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...PALETTE.lightMuted);
  doc.text('Creado por Dionicio Hilario', marginL + 14, 25.2);

  doc.setDrawColor(217, 119, 6);
  doc.setLineWidth(0.35);
  doc.roundedRect(pageW - marginL - 48, 14.5, 48, 7.5, 1, 1, 'S');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(251, 191, 36);
  doc.text('TLP:AMBER  ·  CONFIDENCIAL', pageW - marginL - 24, 19.3, { align: 'center' });

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(...PALETTE.sapphireLight);
  doc.text('GOBIERNO DE RIESGO DE TERCEROS (TPRM)  ·  PLAN SLA  ·  CUMPLIMIENTO', marginL, 46);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.setTextColor(...PALETTE.white);
  doc.text('Informe Ejecutivo de Portafolio', marginL, 58);
  doc.text('TPRM, Remediación y Cumplimiento', marginL, 67.5);

  doc.setFillColor(...PALETTE.navyMid);
  doc.roundedRect(marginL, 76, contentW, 17, 1.5, 1.5, 'F');
  doc.setDrawColor(56, 189, 248);
  doc.setLineWidth(0.3);
  doc.roundedRect(marginL, 76, contentW, 17, 1.5, 1.5, 'S');

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(...PALETTE.lightMuted);
  doc.text('ALCANCE CONSOLIDADO DEL PORTAFOLIO', marginL + 5, 81.5);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(...PALETTE.white);
  doc.text(
    cleanPdfText(`${vendors.length} Proveedor(es)  ·  ${assets.length} Activo(s)  ·  ${tasks.length} Tarea(s) SLA`),
    marginL + 5,
    88.8
  );

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(...PALETTE.sapphireLight);
  doc.text(shortDate, marginL + contentW - 5, 88.5, { align: 'right' });

  // Executive Portfolio Rating Hero Card
  const cardY = 114;
  const cardH = 54;
  doc.setFillColor(...PALETTE.white);
  doc.setDrawColor(...PALETTE.borderMid);
  doc.setLineWidth(0.35);
  doc.roundedRect(marginL, cardY, contentW, cardH, 2, 2, 'FD');

  const splitX = marginL + contentW * 0.65;
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(0.3);
  doc.line(splitX, cardY + 6, splitX, cardY + cardH - 6);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(...PALETTE.sapphire);
  doc.text('RESUMEN DE EXPOSICIÓN DEL PORTAFOLIO', marginL + 6, cardY + 8.5);

  const summaryRows: Array<[string, string, RGB]> = [
    ['Proveedores Registrados:', `${vendors.length} (${criticalOrHighVendors} en riesgo residual Alto/Crítico)`, criticalOrHighVendors > 0 ? PALETTE.crimson : PALETTE.emerald],
    ['Plan de Remediación SLA:', `${openTasks} abierta(s) · ${overdueTasks} vencida(s) · ${closedTasks} cerrada(s)`, overdueTasks > 0 ? PALETTE.crimson : PALETTE.slateInk],
    ['Cumplimiento Consolidado:', `${comp.globalComplianceAvg}% promedio en 4 marcos (${comp.assetsWithComp.length} activos)`, scoreColorRgb(comp.globalComplianceAvg)],
    ['Vulnerabilidades CISA KEV:', totalKev > 0 ? `${totalKev} CVE(s) con explotación activa` : '0 CVEs KEV detectados', totalKev > 0 ? PALETTE.crimson : PALETTE.emerald],
    ['Estado Ejecutivo:', avgScore >= 80 && overdueTasks === 0 ? 'Bajo control operativo' : 'Requiere seguimiento de remediación SLA', scoreColorRgb(avgScore)],
  ];

  let sRowY = cardY + 16.5;
  for (const [lbl, val, col] of summaryRows) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(...PALETTE.muted);
    doc.text(lbl, marginL + 6, sRowY);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.1);
    doc.setTextColor(...col);
    doc.text(cleanPdfText(val).slice(0, 48), marginL + 44, sRowY);
    sRowY += 7.2;
  }

  const gaugeCx = splitX + (marginL + contentW - splitX) / 2;
  drawExecutiveScoreGauge(doc, gaugeCx, cardY + 25.5, 16, avgScore, portfolioGrade);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.4);
  doc.setTextColor(...scoreColorRgb(avgScore));
  doc.text(postureLabel(avgScore), gaugeCx, cardY + 48.2, { align: 'center' });

  // 6 KPI Cards
  const kpiY = 176;
  const kpiGap = 3.2;
  const kpiW = (contentW - kpiGap * 5) / 6;
  const kpiH = 23;
  const kpiItems: Array<{ label: string; value: string; sub: string; accent: RGB }> = [
    { label: 'Proveedores', value: String(vendors.length), sub: 'Perfilados TPRM', accent: PALETTE.sapphire },
    { label: 'Alto / Crítico', value: String(criticalOrHighVendors), sub: 'Riesgo Residual', accent: criticalOrHighVendors > 0 ? PALETTE.crimson : PALETTE.emerald },
    { label: 'SLA Vencidas', value: String(overdueTasks), sub: `de ${tasks.length} tareas`, accent: overdueTasks > 0 ? PALETTE.crimson : PALETTE.emerald },
    { label: 'Activos', value: String(assets.length), sub: 'En Inventario', accent: PALETTE.sapphire },
    { label: 'CVEs KEV', value: String(totalKev), sub: 'Explotación Activa', accent: totalKev > 0 ? PALETTE.crimson : PALETTE.emerald },
    { label: 'Cumplimiento', value: `${comp.globalComplianceAvg}%`, sub: '4 Marcos GRC', accent: scoreColorRgb(comp.globalComplianceAvg) },
  ];

  kpiItems.forEach((item, idx) => {
    const x = marginL + idx * (kpiW + kpiGap);
    doc.setFillColor(...PALETTE.iceSurface);
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.roundedRect(x, kpiY, kpiW, kpiH, 1.5, 1.5, 'FD');
    doc.setFillColor(...item.accent);
    doc.rect(x + 0.4, kpiY, kpiW - 0.8, 1.1, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13.5);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(item.value, x + kpiW / 2, kpiY + 11.2, { align: 'center' });
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.5);
    doc.setTextColor(...PALETTE.graphite);
    doc.text(item.label, x + kpiW / 2, kpiY + 16.4, { align: 'center' });
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(5.9);
    doc.setTextColor(...(item.accent === PALETTE.crimson ? PALETTE.crimson : PALETTE.muted));
    doc.text(item.sub.slice(0, 18), x + kpiW / 2, kpiY + 20.4, { align: 'center' });
  });

  // Document Control Panel
  const metaY = 208;
  doc.setFillColor(...PALETTE.iceSurface);
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(0.25);
  doc.roundedRect(marginL, metaY, contentW, 46, 1.8, 1.8, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(...PALETTE.sapphire);
  doc.text('CONTROL DOCUMENTAL Y METODOLOGÍA TPRM', marginL + 6, metaY + 8);

  const metaRows: Array<[string, string, string, string]> = [
    ['ID de Reporte:', reportId, 'Modelo TPRM:', 'Riesgo Inherente (Tier+Datos) vs. Residual'],
    ['Fecha de Emisión:', fullDate, 'Marcos GRC:', 'ISO 27001 · NIST CSF 2.0 · SOC 2 · PCI-DSS 4.0'],
    ['Clasificación:', 'TLP:AMBER · Uso Restringido', 'Cuestionario:', '8 controles críticos de ciberseguridad'],
  ];
  let mY = metaY + 16.5;
  for (const [l1, v1, l2, v2] of metaRows) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.4);
    doc.setTextColor(...PALETTE.muted);
    doc.text(l1, marginL + 6, mY);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(cleanPdfText(v1), marginL + 31, mY);

    doc.setFont('helvetica', 'normal');
    doc.setTextColor(...PALETTE.muted);
    doc.text(l2, marginL + contentW * 0.46, mY);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(cleanPdfText(v2), marginL + contentW * 0.46 + 24, mY);
    mY += 9;
  }

  // Cover footer
  doc.setDrawColor(...PALETTE.hairline);
  doc.setLineWidth(0.3);
  doc.line(marginL, pageH - 22, marginL + contentW, pageH - 22);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.2);
  doc.setTextColor(...PALETTE.slateInk);
  doc.text('AetherRecon Enterprise Platform', marginL, pageH - 16);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(...PALETTE.muted);
  doc.text('Creado por Dionicio Hilario', marginL, pageH - 11.5);
  doc.text(
    'Informe ejecutivo consolidado para Comité de Riesgos, Auditoría Interna y Dirección de Seguridad.',
    pageW - marginL,
    pageH - 13.5,
    { align: 'right' }
  );

  // =========================================================================
  // PAGE 2 — 01. MATRIZ DE CALOR 3x3 & 02. INVENTARIO DE PROVEEDORES TPRM
  // =========================================================================
  doc.addPage();
  let y = 24;
  y = drawSectionHeading(
    doc,
    '01',
    'Matriz de Calor de Riesgo TPRM (3x3 Heatmap)',
    'Distribución de proveedores por criticidad de negocio (Tier) y fortaleza de controles técnicos/cuestionario',
    y,
    marginL,
    contentW
  );

  // Build 3x3 Heatmap grid
  const tiers: Array<{ key: VendorRecord['tier']; label: string }> = [
    { key: 'Tier 1', label: 'Tier 1 (Crítico)' },
    { key: 'Tier 2', label: 'Tier 2 (Importante)' },
    { key: 'Tier 3', label: 'Tier 3 (Operativo)' },
  ];
  const colHeaders = ['Controles Sólidos (>=80%)', 'Controles Moderados (60-79%)', 'Controles Débiles (<60%)'];
  const cellTints: RGB[][] = [
    [PALETTE.amberBg, PALETTE.orangeBg, PALETTE.crimsonBg],
    [PALETTE.emeraldBg, PALETTE.amberBg, PALETTE.orangeBg],
    [PALETTE.emeraldBg, PALETTE.emeraldBg, PALETTE.amberBg],
  ];
  const cellTextColors: RGB[][] = [
    [PALETTE.amber, PALETTE.orange, PALETTE.crimson],
    [PALETTE.emerald, PALETTE.amber, PALETTE.orange],
    [PALETTE.emerald, PALETTE.emerald, PALETTE.amber],
  ];

  const rowLabelW = 36;
  const colW = (contentW - rowLabelW) / 3;
  const cellH = 17;

  // Column Headers
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.3);
  doc.setTextColor(...PALETTE.muted);
  colHeaders.forEach((h, cIdx) => {
    doc.text(h, marginL + rowLabelW + cIdx * colW + colW / 2, y + 3.5, { align: 'center' });
  });
  y += 6;

  tiers.forEach((tier, rIdx) => {
    const rowY = y + rIdx * (cellH + 2);
    doc.setFillColor(...PALETTE.iceSurface);
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.roundedRect(marginL, rowY, rowLabelW - 2, cellH, 1.2, 1.2, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.6);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(tier.label, marginL + (rowLabelW - 2) / 2, rowY + cellH / 2 + 1, { align: 'center' });

    for (let cIdx = 0; cIdx < 3; cIdx++) {
      const matched = vendors.filter((v) => {
        if (v.tier !== tier.key) return false;
        const effectiveScore = v.technicalScore !== null ? Math.round((v.technicalScore + v.questionnaireScore) / 2) : v.questionnaireScore;
        if (cIdx === 0) return effectiveScore >= 80;
        if (cIdx === 1) return effectiveScore >= 60 && effectiveScore < 80;
        return effectiveScore < 60;
      });
      const cx = marginL + rowLabelW + cIdx * colW;
      doc.setFillColor(...cellTints[rIdx][cIdx]);
      doc.setDrawColor(...PALETTE.hairline);
      doc.roundedRect(cx, rowY, colW - 2, cellH, 1.2, 1.2, 'FD');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(12);
      doc.setTextColor(...cellTextColors[rIdx][cIdx]);
      doc.text(String(matched.length), cx + 4, rowY + 7.5);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(6.6);
      doc.setTextColor(...PALETTE.graphite);
      const names = matched.length
        ? cleanPdfText(matched.slice(0, 2).map((m) => m.name).join(', ') + (matched.length > 2 ? ` +${matched.length - 2}` : ''))
        : 'Sin proveedores';
      doc.text(names.slice(0, 32), cx + 4, rowY + 13.5);
    }
  });

  y += tiers.length * (cellH + 2) + 8;

  // 02. Vendors Table
  y = ensurePageSpace(doc, y, 54);
  y = drawSectionHeading(
    doc,
    '02',
    `Inventario de Proveedores TPRM (${vendors.length})`,
    'Evaluación técnica consolidada, cuestionario de seguridad y cálculo de riesgo inherente vs. residual',
    y,
    marginL,
    contentW
  );

  autoTable(doc, {
    startY: y,
    head: [['Proveedor', 'Tier', 'País', 'Datos', 'Técnico', 'Cuest.', 'Inherente', 'Residual', 'Nivel']],
    body: vendors.length
      ? vendors.map((v) => [
          cleanPdfText(v.name),
          v.tier,
          cleanPdfText(v.countryName || v.countryCode || 'N/D'),
          cleanPdfText(v.dataClassification),
          v.technicalScore !== null ? `${v.technicalScore}% (${v.technicalGrade})` : 'Sin activos',
          `${v.questionnaireScore}%`,
          `${v.inherentRiskScore}/100`,
          `${v.residualRiskScore}/100`,
          cleanPdfText(v.residualRiskLevel),
        ])
      : [['Sin proveedores registrados en el portafolio', '-', '-', '-', '-', '-', '-', '-', '-']],
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.obsidian,
      textColor: PALETTE.white,
      fontSize: 7.4,
      fontStyle: 'bold',
      cellPadding: 2.4,
    },
    bodyStyles: {
      fontSize: 7.2,
      textColor: PALETTE.graphite,
      cellPadding: 2.3,
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 36, fontStyle: 'bold', textColor: PALETTE.slateInk },
      1: { cellWidth: 14, halign: 'center', fontStyle: 'bold' },
      2: { cellWidth: 24 },
      3: { cellWidth: 20 },
      4: { cellWidth: 21, halign: 'center', fontStyle: 'bold' },
      5: { cellWidth: 14, halign: 'center' },
      6: { cellWidth: 16, halign: 'center' },
      7: { cellWidth: 16, halign: 'center', fontStyle: 'bold' },
      8: { cellWidth: 17, halign: 'center', fontStyle: 'bold' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 8) {
        data.cell.styles.textColor = severityColorRgb(String(data.cell.raw));
      }
    },
    margin: tableMargin,
  });

  // =========================================================================
  // SECTION 03 — PLAN DE REMEDIACIÓN & SLA
  // =========================================================================
  y = getLastTableY(doc, y) + 10;
  y = ensurePageSpace(doc, y, 56);
  y = drawSectionHeading(
    doc,
    '03',
    `Plan de Remediación y Cumplimiento de SLAs (${tasks.length})`,
    'Seguimiento operativo de brechas técnicas, responsables, fechas límite y evidencia de cierre',
    y,
    marginL,
    contentW
  );

  autoTable(doc, {
    startY: y,
    head: [['Severidad', 'Acción / Hallazgo', 'Proveedor / Activo', 'Marco', 'Estado', 'Vence SLA', 'Responsable / Evidencia']],
    body: tasks.length
      ? tasks.map((t) => [
          cleanPdfText(t.severity),
          cleanPdfText(t.title),
          cleanPdfText(t.vendorName || t.target || 'General'),
          cleanPdfText(t.frameworkRef || '-'),
          cleanPdfText(t.status),
          `${t.dueDate}${t.isOverdue ? ' (VENCIDA)' : ''}`,
          cleanPdfText(t.evidenceNotes || t.assignee || 'Sin asignar'),
        ])
      : [['Info', 'No hay tareas de remediación registradas', '-', '-', '-', '-', '-']],
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.obsidian,
      textColor: PALETTE.white,
      fontSize: 7.3,
      fontStyle: 'bold',
      cellPadding: 2.3,
    },
    bodyStyles: {
      fontSize: 7.1,
      textColor: PALETTE.graphite,
      cellPadding: 2.2,
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 16, halign: 'center', fontStyle: 'bold' },
      1: { cellWidth: 42, fontStyle: 'bold', textColor: PALETTE.slateInk },
      2: { cellWidth: 26 },
      3: { cellWidth: 22 },
      4: { cellWidth: 20, halign: 'center', fontStyle: 'bold' },
      5: { cellWidth: 22, halign: 'center', fontStyle: 'bold' },
      6: { cellWidth: 'auto' },
    },
    didParseCell: (data) => {
      if (data.section === 'body') {
        if (data.column.index === 0) {
          data.cell.styles.textColor = severityColorRgb(String(data.cell.raw));
        }
        if (data.column.index === 5 && String(data.cell.raw).includes('VENCIDA')) {
          data.cell.styles.textColor = PALETTE.crimson;
        }
      }
    },
    margin: tableMargin,
  });

  // =========================================================================
  // SECTION 04 — CUMPLIMIENTO NORMATIVO CONSOLIDADO
  // =========================================================================
  y = getLastTableY(doc, y) + 10;
  y = ensurePageSpace(doc, y, 72);
  y = drawSectionHeading(
    doc,
    '04',
    'Mapa de Cumplimiento Normativo Consolidado',
    'Alineación del portafolio frente a ISO 27001:2022, NIST CSF 2.0, SOC 2 y PCI-DSS 4.0',
    y,
    marginL,
    contentW
  );

  // 4 Executive Framework Cards
  const fwGap = 3.5;
  const fwW = (contentW - fwGap * 3) / 4;
  const fwH = 22;
  comp.byFramework.forEach((fwItem, idx) => {
    const [fr, fg, fb] = scoreColorRgb(fwItem.avg);
    const bx = marginL + idx * (fwW + fwGap);
    doc.setFillColor(...PALETTE.iceSurface);
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.roundedRect(bx, y, fwW, fwH, 1.5, 1.5, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.4);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(fwItem.fw, bx + 3.5, y + 6);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(fr, fg, fb);
    doc.text(fwItem.totalControls > 0 ? `${fwItem.avg}%` : 'N/D', bx + 3.5, y + 13.2);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.5);
    doc.setTextColor(...PALETTE.muted);
    doc.text(`${fwItem.passCount}/${fwItem.totalControls} cumple`, bx + fwW - 3.5, y + 13, { align: 'right' });

    const barW = fwW - 7;
    doc.setFillColor(...PALETTE.hairline);
    doc.roundedRect(bx + 3.5, y + 16.5, barW, 2.3, 0.7, 0.7, 'F');
    if (fwItem.totalControls > 0) {
      doc.setFillColor(fr, fg, fb);
      doc.roundedRect(bx + 3.5, y + 16.5, Math.max(1.5, (barW * fwItem.avg) / 100), 2.3, 0.7, 0.7, 'F');
    }
  });

  y += fwH + 6;

  // Per-Asset Compliance Matrix Table
  autoTable(doc, {
    startY: y,
    head: [['Activo Evaluado', 'País', 'Grado', 'ISO 27001', 'NIST CSF 2.0', 'SOC 2', 'PCI-DSS 4.0']],
    body: comp.assetsWithComp.length
      ? comp.assetsWithComp.map((a) => {
          const fwAvg = (fw: ComplianceFramework) => {
            const list = (a.payload?.compliance || []).filter((c) => c.framework === fw);
            if (!list.length) return 'N/D';
            const avg = Math.round(list.reduce((acc, c) => acc + c.score, 0) / list.length);
            return `${avg}%`;
          };
          return [
            cleanPdfText(a.target),
            cleanPdfText(a.countryName || a.countryCode || 'N/D'),
            `${a.riskGrade} (${a.riskScore}%)`,
            fwAvg('ISO 27001:2022'),
            fwAvg('NIST CSF 2.0'),
            fwAvg('SOC 2'),
            fwAvg('PCI-DSS 4.0'),
          ];
        })
      : [['Re-escanea los activos para generar el mapa de cumplimiento normativo', '-', '-', '-', '-', '-', '-']],
    theme: 'plain',
    headStyles: {
      fillColor: PALETTE.slateInk,
      textColor: PALETTE.white,
      fontSize: 7.5,
      fontStyle: 'bold',
      cellPadding: 2.4,
    },
    bodyStyles: {
      fontSize: 7.3,
      textColor: PALETTE.graphite,
      cellPadding: 2.3,
      lineColor: PALETTE.hairline,
      lineWidth: { bottom: 0.2 },
    },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 48, fontStyle: 'bold', textColor: PALETTE.slateInk },
      1: { cellWidth: 32 },
      2: { cellWidth: 22, halign: 'center', fontStyle: 'bold' },
      3: { cellWidth: 19, halign: 'center', fontStyle: 'bold' },
      4: { cellWidth: 19, halign: 'center', fontStyle: 'bold' },
      5: { cellWidth: 19, halign: 'center', fontStyle: 'bold' },
      6: { cellWidth: 19, halign: 'center', fontStyle: 'bold' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index >= 3) {
        const raw = String(data.cell.raw);
        if (raw.endsWith('%')) {
          const num = Number.parseInt(raw, 10);
          if (!Number.isNaN(num)) data.cell.styles.textColor = scoreColorRgb(num);
        }
      }
    },
    margin: tableMargin,
  });

  applyRunningChrome(doc, 'Portafolio TPRM, SLA & Cumplimiento', reportId, shortDate, marginL, contentW);
  doc.save(safeFilename('Portafolio_TPRM_SLA_Cumplimiento', 'pdf'));
}

export async function exportTprmPortfolioExcel({
  vendors,
  tasks,
  assets,
}: TprmPortfolioExportInput): Promise<void> {
  const comp = computePortfolioCompliance(assets);
  const criticalOrHighVendors = vendors.filter(
    (v) => v.residualRiskLevel === 'Crítico' || v.residualRiskLevel === 'Alto'
  ).length;
  const overdueTasks = tasks.filter((t) => t.isOverdue).length;
  const openTasks = tasks.filter((t) => t.status === 'Abierto' || t.status === 'En remediación').length;
  const scoredVendors = vendors.filter((v) => v.technicalScore !== null);
  const avgTech = scoredVendors.length
    ? Math.round(scoredVendors.reduce((s, v) => s + (v.technicalScore || 0), 0) / scoredVendors.length)
    : assets.length
      ? Math.round(assets.reduce((s, a) => s + a.riskScore, 0) / assets.length)
      : 0;

  // Sheet 1: Resumen_Ejecutivo
  const resumenSheet: ExcelRow[] = [
    headerRow(['Indicador de Portafolio TPRM / GRC', 'Valor']),
    [{ value: 'Plataforma' }, { value: 'AetherRecon — Creado por Dionicio Hilario' }],
    [{ value: 'Fecha de Generación' }, { value: new Date().toISOString() }],
    [{ value: 'Proveedores Registrados' }, { value: vendors.length }],
    [{ value: 'Proveedores Riesgo Residual Alto/Crítico' }, { value: criticalOrHighVendors }],
    [{ value: 'Puntaje Técnico Promedio Portafolio (%)' }, { value: avgTech }],
    [{ value: 'Grado Consolidado Portafolio' }, { value: gradeFromPortfolioScore(avgTech) }],
    [{ value: 'Activos en Inventario' }, { value: assets.length }],
    [{ value: 'Total Tareas SLA' }, { value: tasks.length }],
    [{ value: 'Tareas SLA Abiertas / En Remediación' }, { value: openTasks }],
    [{ value: 'Tareas SLA Vencidas' }, { value: overdueTasks }],
    ...comp.byFramework.map((f) => [
      { value: `Cumplimiento ${f.fw} (%)` },
      { value: f.totalControls > 0 ? f.avg : 'N/D' },
    ]),
  ];

  // Sheet 2: Proveedores_TPRM
  const proveedoresSheet: ExcelRow[] = [
    headerRow([
      'Proveedor',
      'Tier',
      'Categoría',
      'Clasificación Datos',
      'País',
      'Contacto',
      'Correo Contacto',
      'Puntaje Técnico (%)',
      'Grado Técnico',
      'Cuestionario (%)',
      'Riesgo Inherente',
      'Riesgo Residual',
      'Nivel Residual',
      'Activos Vinculados',
      'Tareas Abiertas',
      'CVEs KEV',
      'Notas',
    ]),
    ...(vendors.length
      ? vendors.map((v) => [
          { value: safeCell(v.name) },
          { value: safeCell(v.tier) },
          { value: safeCell(v.category) },
          { value: safeCell(v.dataClassification) },
          { value: safeCell(`${v.countryName}${v.countryCode ? ` (${v.countryCode})` : ''}`) },
          { value: safeCell(v.contactName || '') },
          { value: safeCell(v.contactEmail || '') },
          { value: v.technicalScore !== null ? v.technicalScore : 'N/D' },
          { value: safeCell(v.technicalGrade || 'N/D') },
          { value: v.questionnaireScore },
          { value: v.inherentRiskScore },
          { value: v.residualRiskScore },
          { value: safeCell(v.residualRiskLevel) },
          { value: safeCell(v.linkedAssets.map((a) => a.target).join('; ')) },
          { value: v.openTasksCount },
          { value: v.kevCount },
          { value: safeCell(v.notes || '') },
        ])
      : [[{ value: 'Sin proveedores registrados' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }]]),
  ];

  // Sheet 3: Plan_SLA
  const slaSheet: ExcelRow[] = [
    headerRow([
      'Severidad',
      'Título / Acción',
      'Estado',
      'SLA Vencida',
      'Fecha Límite SLA',
      'Marco Normativo',
      'Proveedor',
      'Activo / Objetivo',
      'Responsable',
      'Descripción',
      'Evidencia de Cierre',
    ]),
    ...(tasks.length
      ? tasks.map((t) => [
          { value: safeCell(t.severity) },
          { value: safeCell(t.title) },
          { value: safeCell(t.status) },
          { value: t.isOverdue ? 'SI' : 'NO' },
          { value: safeCell(t.dueDate) },
          { value: safeCell(t.frameworkRef || '') },
          { value: safeCell(t.vendorName || '') },
          { value: safeCell(t.target || '') },
          { value: safeCell(t.assignee || '') },
          { value: safeCell(t.description || '') },
          { value: safeCell(t.evidenceNotes || '') },
        ])
      : [[{ value: 'Sin tareas SLA' }, { value: '' }, { value: '' }, { value: 'NO' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }]]),
  ];

  // Sheet 4: Cumplimiento
  const complianceRows: ExcelRow[] = [
    headerRow(['Activo', 'País', 'Marco', 'Control ID', 'Nombre Control', 'Puntaje (%)', 'Estado', 'Evidencia / Brecha']),
  ];
  for (const a of comp.assetsWithComp) {
    for (const c of a.payload?.compliance || []) {
      complianceRows.push([
        { value: safeCell(a.target) },
        { value: safeCell(a.countryName || a.countryCode || 'N/D') },
        { value: safeCell(c.framework) },
        { value: safeCell(c.controlId) },
        { value: safeCell(c.controlName) },
        { value: c.score },
        { value: safeCell(c.status) },
        { value: safeCell(c.gapSummary) },
      ]);
    }
  }
  if (complianceRows.length === 1) {
    complianceRows.push([
      { value: 'Re-escanea activos para generar controles de cumplimiento' },
      { value: '' },
      { value: '' },
      { value: '' },
      { value: '' },
      { value: 0 },
      { value: 'N/D' },
      { value: '' },
    ]);
  }

  // Sheet 5: Activos_Portafolio
  const assetsSheet: ExcelRow[] = [
    headerRow(['Activo', 'Tipo', 'Etiqueta TPRM', 'País', 'IP Primaria', 'Puntaje', 'Grado', 'Veredicto', 'Puertos', 'CVEs', 'Takeovers', 'IOCs']),
    ...(assets.length
      ? assets.map((a) => [
          { value: safeCell(a.target) },
          { value: a.assetType.toUpperCase() },
          { value: safeCell(a.ownershipTag) },
          { value: safeCell(`${a.countryName}${a.countryCode ? ` (${a.countryCode})` : ''}`) },
          { value: safeCell(a.primaryIp || 'N/D') },
          { value: a.riskScore },
          { value: safeCell(a.riskGrade) },
          { value: safeCell(a.threatVerdict) },
          { value: a.openPortsCount },
          { value: a.cveCount },
          { value: a.takeoverRiskCount },
          { value: a.iocCount },
        ])
      : [[{ value: 'Sin activos' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: 0 }, { value: '' }, { value: '' }, { value: 0 }, { value: 0 }, { value: 0 }, { value: 0 }]]),
  ];

  await writeXlsxFile([
    { sheet: 'Resumen_Ejecutivo', data: resumenSheet },
    { sheet: 'Proveedores_TPRM', data: proveedoresSheet },
    { sheet: 'Plan_SLA', data: slaSheet },
    { sheet: 'Cumplimiento', data: complianceRows },
    { sheet: 'Activos_Portafolio', data: assetsSheet },
  ]).toFile(safeFilename('Portafolio_TPRM_SLA_Cumplimiento', 'xlsx'));
}

// Re-export unused type guard helper for strict TS cleanliness if needed
export type { SeverityLevel };
