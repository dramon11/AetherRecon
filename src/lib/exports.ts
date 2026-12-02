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
    doc.text('AetherRecon  |  EASM & TPRM', marginL, pageH - 10.8);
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
  doc.text('EASM · TPRM · Threat Intelligence', marginL + 14, 25.2);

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
  doc.text('EASM · TPRM · Threat Intelligence', marginL, pageH - 11.5);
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
    [{ value: 'Plataforma' }, { value: 'AetherRecon — EASM & TPRM' }],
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
  doc.text('EASM · TPRM · Threat Intelligence', marginL + 14, 25.2);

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
  doc.text('EASM · TPRM · Threat Intelligence', marginL, pageH - 11.5);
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
    [{ value: 'Plataforma' }, { value: 'AetherRecon — EASM & TPRM' }],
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

// ============================================================================
// CONSOLIDATED ASSET VAULT EXECUTIVE REPORT (PDF + MULTI-SHEET EXCEL)
// ============================================================================

interface VaultPrevalentIssue {
  key: string;
  label: string;
  severity: 'Crítico' | 'Alto' | 'Medio';
  count: number;
  pct: number;
  examples: string[];
}

interface VaultAggregatedCve {
  cveId: string;
  inCisaKev: boolean;
  kevName: string | null;
  kevRansomware: string | null;
  kevDueDate: string | null;
  maxEpss: number | null;
  affectedAssets: string[];
  impactSummary: string;
}

function buildVaultAnalytics(assets: ReconAssetRecord[]) {
  const total = assets.length;
  const domainCount = assets.filter((a) => a.assetType === 'domain').length;
  const ipCount = assets.filter((a) => a.assetType === 'ip').length;
  const avgScore = total ? Math.round(assets.reduce((s, a) => s + a.riskScore, 0) / total) : 0;
  const consolidatedGrade = gradeFromPortfolioScore(avgScore);

  const grades: RiskGrade[] = ['A', 'B', 'C', 'D', 'F'];
  const gradeDist = grades.map((g) => {
    const count = assets.filter((a) => a.riskGrade === g).length;
    return { grade: g, count, pct: total ? Math.round((count / total) * 100) : 0 };
  });

  const lowGradeAssets = assets.filter((a) => a.riskGrade === 'D' || a.riskGrade === 'F');
  const lowGradePct = total ? Math.round((lowGradeAssets.length / total) * 100) : 0;
  const compromisedAssets = assets.filter((a) => a.threatVerdict === 'Comprometido');
  const suspiciousAssets = assets.filter((a) => a.threatVerdict === 'Sospechoso');
  const cleanAssets = assets.filter((a) => a.threatVerdict === 'Limpio');

  let totalOpenPorts = 0;
  let totalFilteredPorts = 0;
  let totalClosedPorts = 0;
  let totalCriticalOpenPorts = 0;
  let totalSubdomains = 0;
  let totalTakeovers = 0;
  let totalIocs = 0;
  let totalDarkWebEmployees = 0;
  let totalDarkWebUsers = 0;
  let totalBreaches = 0;
  let assetsWithDarkWeb = 0;

  const cveMap = new Map<string, VaultAggregatedCve>();
  const assetCveBreakdown: Array<{
    target: string;
    grade: RiskGrade;
    score: number;
    kevCount: number;
    otherCveCount: number;
    totalCves: number;
  }> = [];

  const openCriticalPortsRows: Array<{
    target: string;
    ip: string;
    port: number;
    service: string;
    state: string;
    risk: string;
    banner: string;
    source: string;
  }> = [];

  const issueTrackers: Array<{
    key: string;
    label: string;
    severity: 'Crítico' | 'Alto' | 'Medio';
    targets: Set<string>;
  }> = [
    { key: 'kev', label: 'Vulnerabilidades activamente explotadas (CISA KEV)', severity: 'Crítico', targets: new Set() },
    { key: 'crit_ports', label: 'Servicios/puertos sensibles abiertos confirmados', severity: 'Crítico', targets: new Set() },
    { key: 'darkweb', label: 'Exposición corporativa en Dark Web / Infostealers', severity: 'Alto', targets: new Set() },
    { key: 'takeover', label: 'Riesgo de Subdomain Takeover (CNAME colgante)', severity: 'Alto', targets: new Set() },
    { key: 'ssl', label: 'Certificado SSL/TLS expirado o próximo a vencer', severity: 'Alto', targets: new Set() },
    { key: 'dmarc', label: 'DMARC ausente o política permisiva (p=none)', severity: 'Alto', targets: new Set() },
    { key: 'csp', label: 'Cabecera Content-Security-Policy (CSP) ausente', severity: 'Medio', targets: new Set() },
    { key: 'hsts', label: 'Cabecera HSTS ausente o no endurecida', severity: 'Medio', targets: new Set() },
    { key: 'xcto', label: 'Cabecera X-Content-Type-Options ausente', severity: 'Medio', targets: new Set() },
    { key: 'xfo', label: 'Cabecera X-Frame-Options ausente', severity: 'Medio', targets: new Set() },
    { key: 'cookies', label: 'Cookies de sesión sin atributos Secure/HttpOnly', severity: 'Medio', targets: new Set() },
    { key: 'dnssec', label: 'DNSSEC no firmado en el dominio', severity: 'Medio', targets: new Set() },
    { key: 'tlock', label: 'Dominio sin bloqueo de transferencia (Transfer Lock)', severity: 'Medio', targets: new Set() },
    { key: 'rpki', label: 'RPKI/ROA inválido o ausente en prefijo BGP', severity: 'Medio', targets: new Set() },
    { key: 'nowaf', label: 'Aplicación web expuesta sin WAF/CDN identificable', severity: 'Medio', targets: new Set() },
  ];
  const issueByKey = new Map(issueTrackers.map((t) => [t.key, t]));

  const countryMap = new Map<
    string,
    { code: string; name: string; count: number; scoreSum: number; lowGrade: number }
  >();

  for (const asset of assets) {
    const p = asset.payload;
    totalSubdomains += asset.subdomainCount;
    totalTakeovers += asset.takeoverRiskCount;
    totalIocs += asset.iocCount;

    // Country footprint
    const cc = (asset.countryCode || 'N/D').toUpperCase();
    const cname = asset.countryName || 'Desconocido';
    const cEntry = countryMap.get(cc) || { code: cc, name: cname, count: 0, scoreSum: 0, lowGrade: 0 };
    cEntry.count += 1;
    cEntry.scoreSum += asset.riskScore;
    if (asset.riskGrade === 'D' || asset.riskGrade === 'F') cEntry.lowGrade += 1;
    countryMap.set(cc, cEntry);

    // Ports
    const ports = p?.shodan?.ports || [];
    if (ports.length > 0) {
      let hasCritOpen = false;
      for (const pt of ports) {
        const st = pt.state || 'Abierto';
        if (st === 'Abierto') {
          totalOpenPorts += 1;
          if (pt.risk === 'Crítico' || pt.risk === 'Alto') {
            totalCriticalOpenPorts += 1;
            hasCritOpen = true;
            openCriticalPortsRows.push({
              target: asset.target,
              ip: asset.primaryIp || 'N/D',
              port: pt.port,
              service: pt.service,
              state: st,
              risk: pt.risk,
              banner: pt.banner || '',
              source: pt.verificationSource || 'Sonda TCP/HTTP',
            });
          }
        } else if (st === 'Filtrado') {
          totalFilteredPorts += 1;
        } else if (st === 'Cerrado') {
          totalClosedPorts += 1;
        }
      }
      if (hasCritOpen) issueByKey.get('crit_ports')!.targets.add(asset.target);
    } else {
      totalOpenPorts += asset.openPortsCount;
    }

    // CVEs & KEV / EPSS
    const cveIntelList = p?.cveIntel || [];
    const rawVulns = p?.shodan?.vulns || [];
    const seenCvesOnAsset = new Set<string>();
    let assetKev = 0;

    for (const c of cveIntelList) {
      seenCvesOnAsset.add(c.cveId);
      if (c.inCisaKev) assetKev += 1;
      const existing = cveMap.get(c.cveId) || {
        cveId: c.cveId,
        inCisaKev: false,
        kevName: null,
        kevRansomware: null,
        kevDueDate: null,
        maxEpss: null,
        affectedAssets: [],
        impactSummary: '',
      };
      if (c.inCisaKev) existing.inCisaKev = true;
      if (c.kevName && !existing.kevName) existing.kevName = c.kevName;
      if (c.kevRansomware && !existing.kevRansomware) existing.kevRansomware = c.kevRansomware;
      if (c.kevDueDate && !existing.kevDueDate) existing.kevDueDate = c.kevDueDate;
      if (c.epssScore !== null && (existing.maxEpss === null || c.epssScore > existing.maxEpss)) {
        existing.maxEpss = c.epssScore;
      }
      if (!existing.affectedAssets.includes(asset.target)) {
        existing.affectedAssets.push(asset.target);
      }
      cveMap.set(c.cveId, existing);
    }
    for (const v of rawVulns) {
      if (seenCvesOnAsset.has(v)) continue;
      seenCvesOnAsset.add(v);
      const existing = cveMap.get(v) || {
        cveId: v,
        inCisaKev: false,
        kevName: null,
        kevRansomware: null,
        kevDueDate: null,
        maxEpss: null,
        affectedAssets: [],
        impactSummary: '',
      };
      if (!existing.affectedAssets.includes(asset.target)) {
        existing.affectedAssets.push(asset.target);
      }
      cveMap.set(v, existing);
    }

    const totalAssetCves = Math.max(seenCvesOnAsset.size, asset.cveCount);
    if (totalAssetCves > 0) {
      assetCveBreakdown.push({
        target: asset.target,
        grade: asset.riskGrade,
        score: asset.riskScore,
        kevCount: assetKev,
        otherCveCount: Math.max(0, totalAssetCves - assetKev),
        totalCves: totalAssetCves,
      });
    }
    if (assetKev > 0) issueByKey.get('kev')!.targets.add(asset.target);

    // Dark Web & Breaches
    const emp = p?.darkWebIntel?.employeesCompromised || 0;
    const usr = p?.darkWebIntel?.usersCompromised || 0;
    const brCount = p?.breaches?.breachCount || 0;
    totalDarkWebEmployees += emp;
    totalDarkWebUsers += usr;
    totalBreaches += brCount;
    if (emp > 0 || usr > 0 || brCount > 0) {
      assetsWithDarkWeb += 1;
      if (emp > 0 || brCount > 0) issueByKey.get('darkweb')!.targets.add(asset.target);
    }

    // Subdomain Takeover
    if (asset.takeoverRiskCount > 0) issueByKey.get('takeover')!.targets.add(asset.target);

    // SSL/TLS
    if (p?.ssl && (p.ssl.status === 'Expirado' || p.ssl.status === 'Por vencer')) {
      issueByKey.get('ssl')!.targets.add(asset.target);
    }

    // Email Security (Domains)
    if (p?.dns?.emailSecurity) {
      const dm = p.dns.emailSecurity.dmarc;
      if (!dm.present || dm.policy === 'none' || dm.policy === 'missing') {
        issueByKey.get('dmarc')!.targets.add(asset.target);
      }
    }

    // HTTP Headers, Cookies & WAF
    if (p?.httpSecurity?.reachable) {
      const headers = p.httpSecurity.headers || [];
      const findMissing = (needle: string) =>
        headers.some((h) => h.name.toLowerCase().includes(needle) && h.status !== 'ok');
      if (findMissing('content-security-policy')) issueByKey.get('csp')!.targets.add(asset.target);
      if (findMissing('strict-transport-security')) issueByKey.get('hsts')!.targets.add(asset.target);
      if (findMissing('x-content-type-options')) issueByKey.get('xcto')!.targets.add(asset.target);
      if (findMissing('x-frame-options')) issueByKey.get('xfo')!.targets.add(asset.target);
      if ((p.httpSecurity.cookieIssues || []).length > 0) {
        issueByKey.get('cookies')!.targets.add(asset.target);
      }
      if (!p.httpSecurity.wafDetected) {
        issueByKey.get('nowaf')!.targets.add(asset.target);
      }
    }

    // RDAP / DNSSEC / RPKI
    if (p?.rdap?.available) {
      if (!p.rdap.dnssecSigned) issueByKey.get('dnssec')!.targets.add(asset.target);
      if (!p.rdap.transferLock) issueByKey.get('tlock')!.targets.add(asset.target);
    }
    if (p?.advancedSignals?.rpkiStatus === 'invalid' || p?.advancedSignals?.rpkiStatus === 'unknown') {
      issueByKey.get('rpki')!.targets.add(asset.target);
    }
  }

  // Finalize CVE impact summaries & sort
  const aggregatedCves = Array.from(cveMap.values()).map((c) => {
    const parts: string[] = [];
    if (c.kevName) parts.push(c.kevName);
    if (c.inCisaKev) {
      parts.push(
        c.kevRansomware && c.kevRansomware.toLowerCase() === 'known'
          ? 'Explotación activa confirmada en campañas de ransomware (CISA KEV)'
          : 'Explotación activa confirmada en catálogo CISA KEV'
      );
    } else if (c.maxEpss !== null && c.maxEpss >= 0.4) {
      parts.push(`Alta probabilidad de explotación en 30 días (EPSS ${(c.maxEpss * 100).toFixed(1)}%)`);
    } else {
      parts.push('Vulnerabilidad pública correlacionada en servicios expuestos; requiere parcheo preventivo');
    }
    return { ...c, impactSummary: parts.join(' — ') };
  });

  aggregatedCves.sort(
    (a, b) =>
      Number(b.inCisaKev) - Number(a.inCisaKev) ||
      b.affectedAssets.length - a.affectedAssets.length ||
      (b.maxEpss ?? -1) - (a.maxEpss ?? -1) ||
      a.cveId.localeCompare(b.cveId)
  );

  assetCveBreakdown.sort(
    (a, b) => b.kevCount - a.kevCount || b.totalCves - a.totalCves || a.score - b.score
  );

  const prevalentIssues: VaultPrevalentIssue[] = issueTrackers
    .filter((t) => t.targets.size > 0)
    .map((t) => ({
      key: t.key,
      label: t.label,
      severity: t.severity,
      count: t.targets.size,
      pct: total ? Math.round((t.targets.size / total) * 100) : 0,
      examples: Array.from(t.targets).slice(0, 5),
    }))
    .sort((a, b) => b.count - a.count || (a.severity === 'Crítico' ? -1 : 1));

  const countryBreakdown = Array.from(countryMap.values())
    .map((c) => ({
      ...c,
      pct: total ? Math.round((c.count / total) * 100) : 0,
      avgScore: c.count ? Math.round(c.scoreSum / c.count) : 0,
    }))
    .sort((a, b) => b.count - a.count || a.avgScore - b.avgScore);

  const totalKevInstances = assetCveBreakdown.reduce((s, x) => s + x.kevCount, 0);
  const uniqueKevCount = aggregatedCves.filter((c) => c.inCisaKev).length;
  const highEpssCount = aggregatedCves.filter((c) => !c.inCisaKev && (c.maxEpss ?? 0) >= 0.4).length;
  const assetsWithKevCount = assetCveBreakdown.filter((x) => x.kevCount > 0).length;
  const sharedCvesCount = aggregatedCves.filter((c) => c.affectedAssets.length >= 2).length;

  const rankedBestToWorst = [...assets].sort(
    (a, b) => b.riskScore - a.riskScore || a.target.localeCompare(b.target)
  );
  const rankedWorstFirst = [...assets].sort(
    (a, b) => a.riskScore - b.riskScore || b.cveCount - a.cveCount || a.target.localeCompare(b.target)
  );

  const compliance = computePortfolioCompliance(assets);

  return {
    total,
    domainCount,
    ipCount,
    avgScore,
    consolidatedGrade,
    gradeDist,
    lowGradeAssets,
    lowGradePct,
    compromisedAssets,
    suspiciousAssets,
    cleanAssets,
    totalOpenPorts,
    totalFilteredPorts,
    totalClosedPorts,
    totalCriticalOpenPorts,
    totalSubdomains,
    totalTakeovers,
    totalIocs,
    totalDarkWebEmployees,
    totalDarkWebUsers,
    totalBreaches,
    assetsWithDarkWeb,
    aggregatedCves,
    assetCveBreakdown,
    totalKevInstances,
    uniqueKevCount,
    highEpssCount,
    assetsWithKevCount,
    sharedCvesCount,
    openCriticalPortsRows,
    prevalentIssues,
    countryBreakdown,
    rankedBestToWorst,
    rankedWorstFirst,
    compliance,
  };
}

function gradeFillRgb(grade: RiskGrade): RGB {
  if (grade === 'A') return PALETTE.emerald;
  if (grade === 'B') return [22, 163, 74] as RGB;
  if (grade === 'C') return PALETTE.amber;
  if (grade === 'D') return PALETTE.orange;
  return PALETTE.crimson;
}

export async function exportVaultPortfolioPdf(
  assets: ReconAssetRecord[],
  scopeLabel?: string
): Promise<void> {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const marginL = 16;
  const contentW = pageW - marginL * 2;
  const tableMargin = { top: 21, bottom: 21, left: marginL, right: marginL };

  const now = new Date();
  const shortDate = now.toLocaleDateString('es-ES', { year: 'numeric', month: 'short', day: '2-digit' });
  const fullDate = now.toLocaleString('es-ES', { dateStyle: 'medium', timeStyle: 'short' });
  const reportId = `AR-VAULT-${now.toISOString().slice(0, 10).replace(/-/g, '')}`;
  const stats = buildVaultAnalytics(assets);

  // =========================================================================
  // PAGE 1 — EXECUTIVE COVER & ECOSYSTEM RISK SUMMARY
  // =========================================================================
  const heroH = 98;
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
  doc.text('EASM · TPRM · Threat Intelligence', marginL + 14, 25.2);

  doc.setDrawColor(217, 119, 6);
  doc.setLineWidth(0.35);
  doc.roundedRect(pageW - marginL - 48, 14.5, 48, 7.5, 1, 1, 'S');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(251, 191, 36);
  doc.text('TLP:AMBER  ·  CONFIDENCIAL', pageW - marginL - 24, 19.3, { align: 'center' });

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.4);
  doc.setTextColor(...PALETTE.sapphireLight);
  doc.text('INFORME CONSOLIDADO DE EXPOSICIÓN CIBERNÉTICA — BÓVEDA DE ACTIVOS', marginL, 43);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(21);
  doc.setTextColor(...PALETTE.white);
  doc.text('Exposición Cibernética en el', marginL, 54);
  doc.text('Ecosistema de Activos y Terceros', marginL, 63);

  doc.setFillColor(...PALETTE.navyMid);
  doc.roundedRect(marginL, 71, contentW, 17, 1.5, 1.5, 'F');
  doc.setDrawColor(56, 189, 248);
  doc.setLineWidth(0.3);
  doc.roundedRect(marginL, 71, contentW, 17, 1.5, 1.5, 'S');

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.4);
  doc.setTextColor(...PALETTE.lightMuted);
  doc.text(
    cleanPdfText(`ALCANCE DEL ANÁLISIS${scopeLabel ? ` (${scopeLabel})` : ' (BÓVEDA COMPLETA)'}`),
    marginL + 5,
    76.5
  );
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(...PALETTE.white);
  doc.text(
    cleanPdfText(
      `${stats.total} Activo(s)  ·  ${stats.domainCount} Dominio(s)  ·  ${stats.ipCount} IP(s)  ·  ${stats.countryBreakdown.length} País(es)`
    ),
    marginL + 5,
    83.8
  );
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(...PALETTE.sapphireLight);
  doc.text(shortDate, marginL + contentW - 5, 83.5, { align: 'right' });

  // Executive Posture Hero Card + Grade Distribution
  const cardY = 107;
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
  doc.text('DISTRIBUCIÓN DE CALIFICACIONES (A - F)', marginL + 6, cardY + 8.5);

  // Native A-F vertical bar chart inside hero card
  const chartBaseY = cardY + 41;
  const maxBarH = 22;
  const maxGradeCount = Math.max(1, ...stats.gradeDist.map((g) => g.count));
  const barSlotW = (splitX - marginL - 14) / 5;

  stats.gradeDist.forEach((gd, idx) => {
    const bx = marginL + 8 + idx * barSlotW;
    const bw = Math.min(13, barSlotW - 5);
    const bh = gd.count > 0 ? Math.max(2.2, (gd.count / maxGradeCount) * maxBarH) : 1;
    const fill = gradeFillRgb(gd.grade);

    doc.setFillColor(...fill);
    doc.roundedRect(bx, chartBaseY - bh, bw, bh, 0.8, 0.8, 'F');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.2);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(`${gd.pct}% (${gd.count})`, bx + bw / 2, chartBaseY - bh - 1.8, { align: 'center' });

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.2);
    doc.setTextColor(...fill);
    doc.text(gd.grade, bx + bw / 2, chartBaseY + 4.8, { align: 'center' });
  });

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.2);
  doc.setTextColor(...PALETTE.muted);
  doc.text(
    cleanPdfText(
      `Veredictos: ${stats.cleanAssets.length} Limpio(s) · ${stats.suspiciousAssets.length} Sospechoso(s) · ${stats.compromisedAssets.length} Comprometido(s)`
    ),
    marginL + 6,
    cardY + 50.5
  );

  // Right gauge inside hero card
  const gaugeCx = splitX + (marginL + contentW - splitX) / 2;
  drawExecutiveScoreGauge(doc, gaugeCx, cardY + 25, 16, stats.avgScore, stats.consolidatedGrade);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.3);
  doc.setTextColor(...scoreColorRgb(stats.avgScore));
  doc.text(postureLabel(stats.avgScore), gaugeCx, cardY + 47.8, { align: 'center' });

  // 6 Real KPI Cards
  const kpiY = 167;
  const kpiGap = 3;
  const kpiW = (contentW - kpiGap * 5) / 6;
  const kpiH = 23;
  const kpiItems: Array<{ label: string; value: string; sub: string; accent: RGB }> = [
    { label: 'Activos', value: String(stats.total), sub: `${stats.domainCount} dom · ${stats.ipCount} IP`, accent: PALETTE.sapphire },
    { label: 'Grado D o F', value: String(stats.lowGradeAssets.length), sub: `${stats.lowGradePct}% del total`, accent: stats.lowGradeAssets.length > 0 ? PALETTE.crimson : PALETTE.emerald },
    { label: 'CVEs / KEV', value: `${stats.aggregatedCves.length}`, sub: `${stats.uniqueKevCount} KEV activas`, accent: stats.uniqueKevCount > 0 ? PALETTE.crimson : stats.aggregatedCves.length > 0 ? PALETTE.amber : PALETTE.emerald },
    { label: 'Puertos Ab.', value: String(stats.totalOpenPorts), sub: `${stats.totalCriticalOpenPorts} alto/crít.`, accent: stats.totalCriticalOpenPorts > 0 ? PALETTE.crimson : PALETTE.sky },
    { label: 'Dark Web', value: String(stats.totalDarkWebEmployees), sub: `${stats.totalBreaches} brechas`, accent: stats.totalDarkWebEmployees > 0 || stats.totalBreaches > 0 ? PALETTE.orange : PALETTE.emerald },
    { label: 'IOCs / Comp.', value: String(stats.totalIocs), sub: `${stats.compromisedAssets.length} compromet.`, accent: stats.compromisedAssets.length > 0 ? PALETTE.crimson : stats.totalIocs > 0 ? PALETTE.amber : PALETTE.emerald },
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
    doc.setFontSize(13);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(item.value, x + kpiW / 2, kpiY + 11, { align: 'center' });
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.4);
    doc.setTextColor(...PALETTE.graphite);
    doc.text(item.label, x + kpiW / 2, kpiY + 16.2, { align: 'center' });
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(5.8);
    doc.setTextColor(...(item.accent === PALETTE.crimson ? PALETTE.crimson : PALETTE.muted));
    doc.text(cleanPdfText(item.sub).slice(0, 18), x + kpiW / 2, kpiY + 20.2, { align: 'center' });
  });

  // Executive Conclusion Banner (like Slide 7)
  const concY = 196;
  const concText = cleanPdfText(
    stats.lowGradeAssets.length > 0 || stats.uniqueKevCount > 0 || stats.compromisedAssets.length > 0
      ? `Conclusión Ejecutiva: ${stats.lowGradeAssets.length} de ${stats.total} activo(s) (${stats.lowGradePct}%) presentan calificación D o F. Se identificaron ${stats.uniqueKevCount} vulnerabilidad(es) CISA KEV activamente explotada(s) en ${stats.assetsWithKevCount} activo(s), ${stats.totalCriticalOpenPorts} puerto(s) abierto(s) confirmado(s) de alto riesgo y ${stats.compromisedAssets.length} activo(s) con veredicto Comprometido. Se recomienda priorizar remediación inmediata sobre los eslabones críticos del ecosistema.`
      : `Conclusión Ejecutiva: El ecosistema monitoreado (${stats.total} activo(s)) mantiene una postura promedio de ${stats.avgScore}/100 (Grado ${stats.consolidatedGrade}) sin vulnerabilidades CISA KEV activas ni activos comprometidos. Continuar monitoreo continuo de superficie (Drift), expiración TLS/RDAP y endurecimiento preventivo de cabeceras HTTP y autenticación de correo.`
  );
  const concLines = doc.splitTextToSize(concText, contentW - 10);
  const concH = Math.max(18, concLines.length * 4.1 + 7);
  doc.setFillColor(...PALETTE.obsidian);
  doc.roundedRect(marginL, concY, contentW, concH, 1.8, 1.8, 'F');
  doc.setFillColor(...(stats.uniqueKevCount > 0 || stats.compromisedAssets.length > 0 ? PALETTE.crimson : PALETTE.sapphire));
  doc.rect(marginL, concY, 2.2, concH, 'F');
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(...PALETTE.white);
  doc.text(concLines, marginL + 6, concY + 6.2);

  // 4 Impact Dimensions Strip (Operativo, Financiero, Regulatorio, Reputacional — Slide 3 best practice)
  const impY = concY + concH + 6;
  const impGap = 3.2;
  const impW = (contentW - impGap * 3) / 4;
  const impH = 26;
  const impacts = [
    {
      title: 'Impacto Operativo',
      desc: 'Interrupción de servicios críticos, portales digitales y continuidad operativa.',
      accent: PALETTE.sapphire,
    },
    {
      title: 'Impacto Financiero',
      desc: 'Fraude, respuesta a incidentes, recuperación forense y pérdida de ingresos.',
      accent: PALETTE.amber,
    },
    {
      title: 'Impacto Regulatorio',
      desc: 'Observaciones de auditoría e incumplimiento en ISO 27001, NIST CSF y PCI-DSS.',
      accent: PALETTE.orange,
    },
    {
      title: 'Impacto Reputacional',
      desc: 'Pérdida de confianza de clientes y exposición por filtraciones en terceros.',
      accent: PALETTE.crimson,
    },
  ];
  impacts.forEach((imp, idx) => {
    const x = marginL + idx * (impW + impGap);
    doc.setFillColor(...PALETTE.iceSurface);
    doc.setDrawColor(...PALETTE.hairline);
    doc.setLineWidth(0.25);
    doc.roundedRect(x, impY, impW, impH, 1.5, 1.5, 'FD');
    doc.setFillColor(...imp.accent);
    doc.rect(x + 0.5, impY, impW - 1, 1, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.6);
    doc.setTextColor(...PALETTE.slateInk);
    doc.text(imp.title, x + 3.2, impY + 6.5);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.6);
    doc.setTextColor(...PALETTE.muted);
    const lines = doc.splitTextToSize(imp.desc, impW - 6.4);
    doc.text(lines, x + 3.2, impY + 11.2);
  });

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
  doc.text('EASM · TPRM · Threat Intelligence', marginL, pageH - 11.5);
  doc.text(
    cleanPdfText(`Emitido: ${fullDate} · Basado en telemetría OSINT real y verificación activa.`),
    pageW - marginL,
    pageH - 13.5,
    { align: 'right' }
  );

  // =========================================================================
  // PAGE 2 — 01. SCORE + HUELLA DIGITAL DEL PORTAFOLIO COMPLETO (Slides 8-9)
  // =========================================================================
  doc.addPage();
  let y = 24;
  y = drawSectionHeading(
    doc,
    '01',
    'Score y Huella Digital del Portafolio de Activos',
    'Clasificación completa A-F basada en evaluación de 10 factores, verificación activa de puertos e inteligencia OSINT',
    y,
    marginL,
    contentW
  );

  autoTable(doc, {
    startY: y,
    margin: tableMargin,
    head: [['#', 'Activo / Objetivo', 'Etiqueta', 'País / IP', 'Calif.', 'Veredicto', 'Subdom.', 'Puertos', 'CVEs (KEV)', 'IOCs']],
    body: stats.rankedBestToWorst.map((a, idx) => {
      const kev = (a.payload?.cveIntel || []).filter((c) => c.inCisaKev).length;
      return [
        String(idx + 1),
        cleanPdfText(a.target),
        cleanPdfText(a.ownershipTag),
        cleanPdfText(`${a.countryCode || 'N/D'} · ${a.primaryIp || 'N/D'}`),
        `${a.riskGrade} · ${a.riskScore}`,
        cleanPdfText(a.threatVerdict),
        String(a.subdomainCount),
        String(a.openPortsCount),
        kev > 0 ? `${a.cveCount} (${kev} KEV)` : String(a.cveCount),
        String(a.iocCount),
      ];
    }),
    theme: 'grid',
    styles: { fontSize: 7.1, cellPadding: 2.1, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
    headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold', fontSize: 7.2 },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 7, halign: 'center' },
      1: { cellWidth: 37, fontStyle: 'bold' },
      2: { cellWidth: 16 },
      3: { cellWidth: 28 },
      4: { cellWidth: 17, halign: 'center', fontStyle: 'bold' },
      5: { cellWidth: 20, fontStyle: 'bold' },
      6: { cellWidth: 13, halign: 'right' },
      7: { cellWidth: 13, halign: 'right' },
      8: { cellWidth: 17, halign: 'right' },
      9: { cellWidth: 10, halign: 'right' },
    },
    didParseCell: (data) => {
      if (data.section === 'body') {
        const asset = stats.rankedBestToWorst[data.row.index];
        if (data.column.index === 4 && asset) {
          data.cell.styles.fillColor = gradeFillRgb(asset.riskGrade);
          data.cell.styles.textColor = PALETTE.white;
        }
        if (data.column.index === 5) {
          data.cell.styles.textColor = severityColorRgb(String(data.cell.raw || ''));
        }
        if (data.column.index === 8 && String(data.cell.raw || '').includes('KEV')) {
          data.cell.styles.textColor = PALETTE.crimson;
          data.cell.styles.fontStyle = 'bold';
        }
      }
    },
  });

  // =========================================================================
  // SECTION 02 — COMPARATIVA DE FACTORES EN ACTIVOS DE MENOR SCORE (Slide 10)
  // =========================================================================
  const worstWithFactors = stats.rankedWorstFirst
    .filter((a) => (a.payload?.factors?.length ?? 0) > 0)
    .slice(0, 6);

  if (worstWithFactors.length > 0) {
    doc.addPage();
    y = 24;
    y = drawSectionHeading(
      doc,
      '02',
      'Matriz Comparativa de 10 Factores (Activos de Mayor Riesgo)',
      'Desglose paralelo de los activos con calificación más baja para identificar brechas estructurales prioritarias',
      y,
      marginL,
      contentW
    );

    const refFactors = worstWithFactors[0].payload!.factors;
    const matrixHead = [
      'Factor de Seguridad (Peso)',
      ...worstWithFactors.map((a) => cleanPdfText(`${a.target.slice(0, 16)}\n${a.riskGrade} · ${a.riskScore}`)),
    ];

    const matrixBody: string[][] = refFactors.map((rf) => [
      cleanPdfText(`${rf.name} (${rf.weight}%)`),
      ...worstWithFactors.map((a) => {
        const f = a.payload?.factors.find((x) => x.key === rf.key || x.id === rf.id);
        if (!f) return 'N/D';
        return `${gradeFromPortfolioScore(f.score)} · ${f.score}`;
      }),
    ]);

    matrixBody.push(
      [
        'Puertos Abiertos Confirmados',
        ...worstWithFactors.map((a) => String(a.openPortsCount)),
      ],
      [
        'CVEs Detectadas / CISA KEV',
        ...worstWithFactors.map((a) => {
          const kev = (a.payload?.cveIntel || []).filter((c) => c.inCisaKev).length;
          return kev > 0 ? `${a.cveCount} (${kev} KEV)` : String(a.cveCount);
        }),
      ],
      [
        'Dark Web (Empleados / Brechas)',
        ...worstWithFactors.map((a) => {
          const emp = a.payload?.darkWebIntel?.employeesCompromised || 0;
          const br = a.payload?.breaches?.breachCount || 0;
          return `${emp} / ${br}`;
        }),
      ],
      [
        'IOCs Correlacionados',
        ...worstWithFactors.map((a) => String(a.iocCount)),
      ]
    );

    autoTable(doc, {
      startY: y,
      margin: tableMargin,
      head: [matrixHead],
      body: matrixBody,
      theme: 'grid',
      styles: { fontSize: 7.2, cellPadding: 2.3, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
      headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold', fontSize: 7, halign: 'center' },
      alternateRowStyles: { fillColor: PALETTE.iceSurface },
      columnStyles: {
        0: { cellWidth: 48, fontStyle: 'bold', halign: 'left' },
      },
      didParseCell: (data) => {
        if (data.section === 'body' && data.column.index > 0) {
          data.cell.styles.halign = 'center';
          const raw = String(data.cell.raw || '');
          const m = /^([ABCDF])\s·\s(\d+)$/.exec(raw);
          if (m) {
            const scoreVal = Number(m[2]);
            data.cell.styles.textColor = scoreColorRgb(scoreVal);
            data.cell.styles.fillColor = scoreTintRgb(scoreVal);
            data.cell.styles.fontStyle = 'bold';
          } else if (raw.includes('KEV')) {
            data.cell.styles.textColor = PALETTE.crimson;
            data.cell.styles.fontStyle = 'bold';
          }
        }
      },
    });
    y = getLastTableY(doc, y + 60) + 8;
  }

  // =========================================================================
  // SECTION 03 — VULNERABILIDADES EXPLOTABLES EN EL ECOSISTEMA (Slides 12-13)
  // =========================================================================
  y = ensurePageSpace(doc, y, 85);
  y = drawSectionHeading(
    doc,
    '03',
    'Vulnerabilidades Explotables en el Ecosistema (CISA KEV & EPSS)',
    'Exposición real a CVEs en servicios externos, priorizando vulnerabilidades bajo explotación activa confirmada',
    y,
    marginL,
    contentW
  );

  // 4 Real Vulnerability KPI boxes
  const vKpiGap = 3.2;
  const vKpiW = (contentW - vKpiGap * 3) / 4;
  const vKpiH = 18;
  const vKpis: Array<{ val: string; lbl: string; color: RGB }> = [
    { val: String(stats.uniqueKevCount), lbl: 'CVEs CISA KEV activas', color: stats.uniqueKevCount > 0 ? PALETTE.crimson : PALETTE.emerald },
    { val: `${stats.assetCveBreakdown.length}/${stats.total}`, lbl: 'Activos con CVEs', color: stats.assetCveBreakdown.length > 0 ? PALETTE.sapphire : PALETTE.emerald },
    { val: String(stats.aggregatedCves.length), lbl: 'CVEs únicas detectadas', color: PALETTE.slateInk },
    { val: String(stats.highEpssCount), lbl: 'EPSS alto (>=40%)', color: stats.highEpssCount > 0 ? PALETTE.amber : PALETTE.emerald },
  ];
  vKpis.forEach((item, idx) => {
    const x = marginL + idx * (vKpiW + vKpiGap);
    doc.setFillColor(...PALETTE.iceSurface);
    doc.setDrawColor(...PALETTE.hairline);
    doc.roundedRect(x, y, vKpiW, vKpiH, 1.4, 1.4, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13);
    doc.setTextColor(...item.color);
    doc.text(item.val, x + vKpiW / 2, y + 8.5, { align: 'center' });
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.6);
    doc.setTextColor(...PALETTE.muted);
    doc.text(item.lbl, x + vKpiW / 2, y + 14.5, { align: 'center' });
  });
  y += vKpiH + 6;

  // Stacked horizontal bar chart of top affected assets (Slide 12 visual)
  const topCveAssets = stats.assetCveBreakdown.slice(0, 8);
  if (topCveAssets.length > 0) {
    y = ensurePageSpace(doc, y, topCveAssets.length * 7.5 + 18);
    y = drawSubHeading(doc, '3.1 Distribución de CVEs por Activo (KEV Activas vs. Otras CVEs)', y, marginL);

    // Legend
    doc.setFillColor(...PALETTE.crimson);
    doc.rect(marginL, y, 3, 3, 'F');
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.2);
    doc.setTextColor(...PALETTE.graphite);
    doc.text('CISA KEV (Explotación Activa)', marginL + 4.5, y + 2.5);
    doc.setFillColor(...PALETTE.amber);
    doc.rect(marginL + 52, y, 3, 3, 'F');
    doc.text('Otras CVEs Detectadas', marginL + 56.5, y + 2.5);
    y += 6;

    const maxCves = Math.max(1, ...topCveAssets.map((a) => a.totalCves));
    const labelW = 46;
    const trackW = contentW - labelW - 14;

    for (const item of topCveAssets) {
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.4);
      doc.setTextColor(...PALETTE.slateInk);
      doc.text(cleanPdfText(`${item.target.slice(0, 22)} (${item.grade})`), marginL, y + 4);

      const barX = marginL + labelW;
      const totalBarW = Math.max(4, (item.totalCves / maxCves) * trackW);
      const kevW = item.kevCount > 0 ? Math.max(3, (item.kevCount / item.totalCves) * totalBarW) : 0;
      const otherW = Math.max(0, totalBarW - kevW);

      doc.setFillColor(...PALETTE.surfaceAlt);
      doc.rect(barX, y + 0.5, trackW, 4.6, 'F');

      if (kevW > 0) {
        doc.setFillColor(...PALETTE.crimson);
        doc.rect(barX, y + 0.5, kevW, 4.6, 'F');
      }
      if (otherW > 0) {
        doc.setFillColor(...PALETTE.amber);
        doc.rect(barX + kevW, y + 0.5, otherW, 4.6, 'F');
      }

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7);
      doc.setTextColor(...PALETTE.graphite);
      doc.text(
        item.kevCount > 0 ? `${item.kevCount} KEV / ${item.totalCves}` : String(item.totalCves),
        barX + trackW + 2,
        y + 4
      );
      y += 7;
    }
    y += 4;
  }

  // Top Ecosystem CVEs table (Slide 13)
  y = ensurePageSpace(doc, y, 36);
  y = drawSubHeading(doc, '3.2 Vulnerabilidades Más Relevantes y Compartidas en el Ecosistema', y, marginL);
  autoTable(doc, {
    startY: y,
    margin: tableMargin,
    head: [['CVE', 'CISA KEV', 'EPSS', 'Activos', 'Descripción e Impacto Potencial']],
    body: stats.aggregatedCves.length
      ? stats.aggregatedCves.slice(0, 15).map((c) => [
          c.cveId,
          c.inCisaKev ? 'SI (Activa)' : 'No',
          c.maxEpss !== null ? `${(c.maxEpss * 100).toFixed(1)}%` : 'N/D',
          `${c.affectedAssets.length} (${cleanPdfText(c.affectedAssets.slice(0, 2).join(', '))}${c.affectedAssets.length > 2 ? '...' : ''})`,
          cleanPdfText(c.impactSummary),
        ])
      : [['Sin CVEs', '-', '-', '0', 'No se detectaron vulnerabilidades CVE conocidas en los activos de la bóveda.']],
    theme: 'grid',
    styles: { fontSize: 7.2, cellPadding: 2.2, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
    headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold', fontSize: 7.3 },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 27, fontStyle: 'bold' },
      1: { cellWidth: 19, halign: 'center' },
      2: { cellWidth: 14, halign: 'right' },
      3: { cellWidth: 38 },
      4: { cellWidth: 80 },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 1 && String(data.cell.raw || '').startsWith('SI')) {
        data.cell.styles.textColor = PALETTE.crimson;
        data.cell.styles.fontStyle = 'bold';
      }
    },
  });
  y = getLastTableY(doc, y + 30) + 6;

  if (stats.sharedCvesCount > 0) {
    y = ensurePageSpace(doc, y, 16);
    doc.setFillColor(...PALETTE.obsidian);
    doc.roundedRect(marginL, y, contentW, 13, 1.5, 1.5, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.6);
    doc.setTextColor(...PALETTE.sapphireLight);
    doc.text('RIESGO SISTÉMICO COMPARTIDO:', marginL + 4.5, y + 5.2);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(...PALETTE.white);
    doc.text(
      cleanPdfText(
        `Se detectaron ${stats.sharedCvesCount} CVE(s) repetidas en múltiples activos del portafolio: un mismo exploit puede impactar varios activos o proveedores simultáneamente.`
      ),
      marginL + 4.5,
      y + 10
    );
    y += 18;
  }

  // =========================================================================
  // SECTION 04 — CONCENTRACIÓN DE RIESGO, HALLAZGOS PREVALENTES & GEOGRAFÍA (Slides 14-17)
  // =========================================================================
  y = ensurePageSpace(doc, y, 65);
  y = drawSectionHeading(
    doc,
    '04',
    'Concentración de Riesgo, Hallazgos Prevalentes y Huella Geográfica',
    'Priorización de activos con mayor exposición, patrones sistémicos repetidos y distribución por país',
    y,
    marginL,
    contentW
  );

  // 4.1 Dónde se concentra el riesgo (Slide 14)
  const riskFocusAssets = stats.rankedWorstFirst
    .filter(
      (a) =>
        a.riskGrade === 'D' ||
        a.riskGrade === 'F' ||
        a.threatVerdict !== 'Limpio' ||
        (a.payload?.cveIntel || []).some((c) => c.inCisaKev)
    )
    .slice(0, 12);

  y = drawSubHeading(doc, '4.1 Dónde se Concentra el Riesgo en la Bóveda', y, marginL);
  autoTable(doc, {
    startY: y,
    margin: tableMargin,
    head: [['Activo', 'Etiqueta', 'Calif.', 'País / Organización', 'Puertos Crít.', 'KEV / CVEs', 'Dark Web / IOCs', 'Impacto']],
    body: riskFocusAssets.length
      ? riskFocusAssets.map((a) => {
          const kev = (a.payload?.cveIntel || []).filter((c) => c.inCisaKev).length;
          const critP = (a.payload?.shodan?.ports || []).filter(
            (pt) => (!pt.state || pt.state === 'Abierto') && (pt.risk === 'Crítico' || pt.risk === 'Alto')
          ).length;
          const dwEmp = a.payload?.darkWebIntel?.employeesCompromised || 0;
          const impact =
            a.riskGrade === 'F' || a.threatVerdict === 'Comprometido' || kev > 0
              ? 'Crítico'
              : a.riskGrade === 'D' || critP > 0
                ? 'Alto'
                : 'Medio';
          return [
            cleanPdfText(a.target),
            cleanPdfText(a.ownershipTag),
            `${a.riskGrade} · ${a.riskScore}`,
            cleanPdfText(`${a.countryCode || 'N/D'} · ${(a.org || a.countryName || 'N/D').slice(0, 22)}`),
            String(critP),
            kev > 0 ? `${kev} KEV / ${a.cveCount}` : String(a.cveCount),
            `${dwEmp} emp / ${a.iocCount} IOC`,
            impact,
          ];
        })
      : [['Sin concentración crítica', '-', '-', 'Todos los activos se encuentran en grado A, B o C sin alertas críticas.', '0', '0', '0', 'Bajo']],
    theme: 'grid',
    styles: { fontSize: 7.2, cellPadding: 2.2, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
    headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold', fontSize: 7.3 },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 7) {
        data.cell.styles.textColor = severityColorRgb(String(data.cell.raw || ''));
        data.cell.styles.fontStyle = 'bold';
      }
      if (data.section === 'body' && data.column.index === 2 && riskFocusAssets[data.row.index]) {
        data.cell.styles.textColor = scoreColorRgb(riskFocusAssets[data.row.index].riskScore);
        data.cell.styles.fontStyle = 'bold';
      }
    },
  });
  y = getLastTableY(doc, y + 32) + 8;

  // 4.2 Hallazgos Más Prevalentes (Slide 15-16 horizontal bar chart)
  const topIssues = stats.prevalentIssues.slice(0, 10);
  if (topIssues.length > 0) {
    y = ensurePageSpace(doc, y, topIssues.length * 7.8 + 16);
    y = drawSubHeading(doc, '4.2 Hallazgos Más Prevalentes en el Portafolio (% de Activos Afectados)', y, marginL);

    const lblW = 86;
    const barW = contentW - lblW - 22;
    for (const iss of topIssues) {
      const col = iss.severity === 'Crítico' ? PALETTE.crimson : iss.severity === 'Alto' ? PALETTE.orange : PALETTE.sapphire;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.2);
      doc.setTextColor(...PALETTE.slateInk);
      doc.text(cleanPdfText(iss.label).slice(0, 52), marginL, y + 3.8);

      const bx = marginL + lblW;
      doc.setFillColor(...PALETTE.surfaceAlt);
      doc.roundedRect(bx, y + 0.6, barW, 4.2, 0.8, 0.8, 'F');
      const fillW = Math.max(2.5, (iss.pct / 100) * barW);
      doc.setFillColor(...col);
      doc.roundedRect(bx, y + 0.6, fillW, 4.2, 0.8, 0.8, 'F');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.1);
      doc.setTextColor(...col);
      doc.text(`${iss.pct}% (${iss.count})`, bx + barW + 2.5, y + 3.8);
      y += 6.8;
    }
    y += 5;
  }

  // 4.3 Huella Geográfica por País
  y = ensurePageSpace(doc, y, 36);
  y = drawSubHeading(doc, '4.3 Distribución Geográfica de la Superficie Monitoreada', y, marginL);
  autoTable(doc, {
    startY: y,
    margin: tableMargin,
    head: [['País', 'ISO', 'Activos', '% Portafolio', 'Puntaje Promedio', 'Activos Grado D/F']],
    body: stats.countryBreakdown.map((c) => [
      cleanPdfText(c.name),
      c.code,
      String(c.count),
      `${c.pct}%`,
      `${c.avgScore}/100 (${gradeFromPortfolioScore(c.avgScore)})`,
      String(c.lowGrade),
    ]),
    theme: 'grid',
    styles: { fontSize: 7.4, cellPadding: 2.2, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
    headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold' },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
  });
  y = getLastTableY(doc, y + 28) + 8;

  // =========================================================================
  // SECTION 05 — PUERTOS CRÍTICOS VERIFICADOS, DARK WEB Y CUMPLIMIENTO GRC
  // =========================================================================
  y = ensurePageSpace(doc, y, 60);
  y = drawSectionHeading(
    doc,
    '05',
    'Puertos Abiertos Críticos, Dark Web y Cumplimiento GRC Consolidado',
    'Servicios expuestos confirmados en vivo (excluyendo filtrados/cerrados), fugas Dark Web y postura normativa',
    y,
    marginL,
    contentW
  );

  y = drawSubHeading(doc, '5.1 Puertos de Riesgo Alto/Crítico Confirmados Abiertos', y, marginL);
  autoTable(doc, {
    startY: y,
    margin: tableMargin,
    head: [['Activo', 'IP', 'Puerto', 'Servicio', 'Estado', 'Riesgo', 'Banner / Verificación']],
    body: stats.openCriticalPortsRows.length
      ? stats.openCriticalPortsRows.slice(0, 20).map((r) => [
          cleanPdfText(r.target),
          r.ip,
          String(r.port),
          cleanPdfText(r.service),
          r.state,
          r.risk,
          cleanPdfText(r.banner ? `${r.banner} (${r.source})` : r.source),
        ])
      : [['Sin hallazgos', '-', '-', '-', 'OK', 'Info', 'No se confirmaron puertos abiertos de riesgo alto o crítico en los activos evaluados.']],
    theme: 'grid',
    styles: { fontSize: 7.2, cellPadding: 2.1, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
    headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold' },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 5) {
        data.cell.styles.textColor = severityColorRgb(String(data.cell.raw || ''));
        data.cell.styles.fontStyle = 'bold';
      }
    },
  });
  y = getLastTableY(doc, y + 26) + 8;

  // 5.2 Cumplimiento consolidado 4 marcos
  y = ensurePageSpace(doc, y, 36);
  y = drawSubHeading(doc, '5.2 Cumplimiento Consolidado por Marco Normativo (ISO 27001, NIST CSF, SOC 2, PCI-DSS)', y, marginL);
  autoTable(doc, {
    startY: y,
    margin: tableMargin,
    head: [['Marco Normativo', 'Promedio Portafolio', 'Controles en Cumplimiento', 'Estado Consolidado']],
    body: stats.compliance.byFramework.map((f) => [
      f.fw,
      f.totalControls > 0 ? `${f.avg}%` : 'N/D',
      f.totalControls > 0 ? `${f.passCount} / ${f.totalControls}` : 'Sin evaluación',
      f.totalControls === 0 ? 'Pendiente' : f.avg >= 80 ? 'Cumple' : f.avg >= 60 ? 'Parcial' : 'No Cumple',
    ]),
    theme: 'grid',
    styles: { fontSize: 7.6, cellPadding: 2.4, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
    headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold' },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 3) {
        data.cell.styles.textColor = severityColorRgb(String(data.cell.raw || ''));
        data.cell.styles.fontStyle = 'bold';
      }
    },
  });
  y = getLastTableY(doc, y + 26) + 8;

  // =========================================================================
  // SECTION 06 — CADENA DE ATAQUE Y HOJA DE RUTA DE REMEDIACIÓN SLA (Slides 19-20)
  // =========================================================================
  y = ensurePageSpace(doc, y, 78);
  y = drawSectionHeading(
    doc,
    '06',
    'Cadena de Exposición y Hoja de Ruta Estratégica de Remediación',
    'Ruptura temprana de la cadena de ataque en terceros y plan priorizado por SLA',
    y,
    marginL,
    contentW
  );

  // 4-step Kill-Chain diagram (like Slide 19)
  const stepGap = 4;
  const stepW = (contentW - stepGap * 3) / 4;
  const stepH = 24;
  const chainSteps = [
    { num: '1. Reconocimiento', desc: 'Atacantes detectan puertos críticos o CVEs KEV sin parchar.', dark: false },
    { num: '2. Explotación', desc: 'Compromiso inicial del servidor, VPN o aplicación expuesta.', dark: false },
    { num: '3. Movimiento', desc: 'Abuso de integraciones, credenciales filtradas o accesos de confianza.', dark: false },
    { num: '4. Impacto', desc: 'Robo de datos, fraude o ransomware sobre la operación central.', dark: true },
  ];
  chainSteps.forEach((st, idx) => {
    const x = marginL + idx * (stepW + stepGap);
    doc.setFillColor(...(st.dark ? PALETTE.obsidian : PALETTE.iceSurface));
    doc.setDrawColor(...(st.dark ? PALETTE.crimson : PALETTE.borderMid));
    doc.setLineWidth(0.3);
    doc.roundedRect(x, y, stepW, stepH, 1.5, 1.5, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.6);
    doc.setTextColor(...(st.dark ? PALETTE.white : PALETTE.sapphire));
    doc.text(st.num, x + 3, y + 6.5);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.6);
    doc.setTextColor(...(st.dark ? PALETTE.lightMuted : PALETTE.graphite));
    doc.text(doc.splitTextToSize(st.desc, stepW - 6), x + 3, y + 11.2);
    if (idx < 3) {
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9);
      doc.setTextColor(...PALETTE.sapphire);
      doc.text('->', x + stepW + 0.6, y + stepH / 2 + 1);
    }
  });
  y += stepH + 7;

  // Consolidated Roadmap derived from REAL portfolio findings
  const roadmapRows: string[][] = [];
  if (stats.uniqueKevCount > 0 || stats.compromisedAssets.length > 0) {
    roadmapRows.push([
      'Inmediata',
      '24 - 72 horas',
      'Contención KEV y Activos Comprometidos',
      cleanPdfText(
        `${stats.uniqueKevCount} CVE(s) CISA KEV en ${stats.assetsWithKevCount} activo(s) y ${stats.compromisedAssets.length} activo(s) con veredicto Comprometido.`
      ),
      'Aplicar parches de emergencia / virtual patching en WAF, aislar indicadores comprometidos y solicitar evidencia de cierre al responsable/tercero.',
    ]);
  }
  if (stats.totalCriticalOpenPorts > 0 || stats.totalTakeovers > 0) {
    roadmapRows.push([
      'Alta',
      '7 días',
      'Superficie de Red y Subdominios',
      cleanPdfText(
        `${stats.totalCriticalOpenPorts} puerto(s) abierto(s) confirmado(s) de riesgo alto/crítico y ${stats.totalTakeovers} riesgo(s) de Subdomain Takeover.`
      ),
      'Restringir servicios administrativos/BD detrás de VPN/Zero-Trust con ACLs estrictas y eliminar registros CNAME colgantes.',
    ]);
  }
  if (stats.totalDarkWebEmployees > 0 || stats.totalBreaches > 0) {
    roadmapRows.push([
      'Alta',
      '7 - 14 días',
      'Identidad y Dark Web',
      cleanPdfText(
        `${stats.totalDarkWebEmployees} empleado(s) expuesto(s) en infostealers y ${stats.totalBreaches} brecha(s) históricas en ${stats.assetsWithDarkWeb} activo(s).`
      ),
      'Forzar rotación de credenciales, revocar tokens de sesión activos y exigir MFA resistente a phishing (FIDO2/WebAuthn).',
    ]);
  }
  const dmarcIssue = stats.prevalentIssues.find((i) => i.key === 'dmarc');
  const cspIssue = stats.prevalentIssues.find((i) => i.key === 'csp');
  if (dmarcIssue || cspIssue) {
    roadmapRows.push([
      'Media',
      '14 - 30 días',
      'Endurecimiento Web y Correo',
      cleanPdfText(
        `${dmarcIssue ? `DMARC débil/ausente en ${dmarcIssue.count} activo(s) (${dmarcIssue.pct}%)` : ''}${dmarcIssue && cspIssue ? '; ' : ''}${cspIssue ? `CSP ausente en ${cspIssue.count} activo(s) (${cspIssue.pct}%)` : ''}.`
      ),
      'Migrar DMARC hacia p=quarantine/reject con SPF -all y DKIM; desplegar HSTS, CSP y X-Content-Type-Options desde proxy/WAF.',
    ]);
  }
  roadmapRows.push([
    'Preventiva',
    'Continuo (30-60d)',
    'Gobierno EASM & TPRM',
    cleanPdfText(`Monitoreo continuo sobre ${stats.total} activo(s) y seguimiento de ${stats.lowGradeAssets.length} activo(s) en calificación D/F.`),
    'Programar re-escaneos periódicos para detección de Drift, validar DNSSEC/Transfer Lock/RPKI y formalizar acuerdos SLA con terceros.',
  ]);

  autoTable(doc, {
    startY: y,
    margin: tableMargin,
    head: [['Prioridad', 'SLA', 'Frente de Acción', 'Evidencia Real del Portafolio', 'Acción Recomendada']],
    body: roadmapRows,
    theme: 'grid',
    styles: { fontSize: 7.2, cellPadding: 2.3, textColor: PALETTE.slateInk, lineColor: PALETTE.hairline, lineWidth: 0.2 },
    headStyles: { fillColor: PALETTE.obsidian, textColor: PALETTE.white, fontStyle: 'bold' },
    alternateRowStyles: { fillColor: PALETTE.iceSurface },
    columnStyles: {
      0: { cellWidth: 18, fontStyle: 'bold' },
      1: { cellWidth: 21 },
      2: { cellWidth: 32, fontStyle: 'bold' },
      3: { cellWidth: 50 },
      4: { cellWidth: 57 },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 0) {
        const val = String(data.cell.raw || '');
        data.cell.styles.textColor =
          val === 'Inmediata'
            ? PALETTE.crimson
            : val === 'Alta'
              ? PALETTE.orange
              : val === 'Media'
                ? PALETTE.amber
                : PALETTE.sapphire;
      }
    },
  });

  applyRunningChrome(doc, `Bóveda de Activos (${stats.total})`, reportId, shortDate, marginL, contentW);
  doc.save(safeFilename('Boveda_Activos_Ejecutivo', 'pdf'));
}

export async function exportVaultPortfolioExcel(
  assets: ReconAssetRecord[],
  scopeLabel?: string
): Promise<void> {
  const stats = buildVaultAnalytics(assets);

  // Sheet 1: Resumen_Ejecutivo
  const resumenSheet: ExcelRow[] = [
    headerRow(['Indicador Consolidado de Bóveda EASM / TPRM', 'Valor']),
    [{ value: 'Plataforma' }, { value: 'AetherRecon — EASM & TPRM' }],
    [{ value: 'Alcance del Reporte' }, { value: safeCell(scopeLabel || 'Bóveda completa') }],
    [{ value: 'Fecha de Generación' }, { value: new Date().toISOString() }],
    [{ value: 'Total Activos Monitoreados' }, { value: stats.total }],
    [{ value: 'Dominios / IPs' }, { value: `${stats.domainCount} dominios / ${stats.ipCount} IPs` }],
    [{ value: 'Puntaje Promedio del Ecosistema (0-100)' }, { value: stats.avgScore }],
    [{ value: 'Grado Consolidado' }, { value: stats.consolidatedGrade }],
    ...stats.gradeDist.map((g) => [
      { value: `Activos Grado ${g.grade}` },
      { value: `${g.count} (${g.pct}%)` },
    ]),
    [{ value: 'Activos Grado D o F' }, { value: `${stats.lowGradeAssets.length} (${stats.lowGradePct}%)` }],
    [{ value: 'Veredicto: Limpio / Sospechoso / Comprometido' }, { value: `${stats.cleanAssets.length} / ${stats.suspiciousAssets.length} / ${stats.compromisedAssets.length}` }],
    [{ value: 'Puertos Abiertos Confirmados (Alto/Crítico)' }, { value: `${stats.totalOpenPorts} (${stats.totalCriticalOpenPorts} alto/crítico)` }],
    [{ value: 'Puertos Filtrados / Cerrados (sin penalización)' }, { value: `${stats.totalFilteredPorts} filtrados / ${stats.totalClosedPorts} cerrados` }],
    [{ value: 'CVEs Únicas Detectadas' }, { value: stats.aggregatedCves.length }],
    [{ value: 'CVEs CISA KEV (Explotación Activa)' }, { value: stats.uniqueKevCount }],
    [{ value: 'Activos con CISA KEV' }, { value: stats.assetsWithKevCount }],
    [{ value: 'CVEs Compartidas (>=2 activos)' }, { value: stats.sharedCvesCount }],
    [{ value: 'Subdominios / Riesgos de Takeover' }, { value: `${stats.totalSubdomains} / ${stats.totalTakeovers}` }],
    [{ value: 'Empleados Expuestos en Dark Web / Brechas' }, { value: `${stats.totalDarkWebEmployees} / ${stats.totalBreaches}` }],
    [{ value: 'IOCs Correlacionados Totales' }, { value: stats.totalIocs }],
    ...stats.compliance.byFramework.map((f) => [
      { value: `Cumplimiento ${f.fw} (%)` },
      { value: f.totalControls > 0 ? f.avg : 'N/D' },
    ]),
  ];

  // Sheet 2: Inventario_Activos
  const inventarioSheet: ExcelRow[] = [
    headerRow([
      '#',
      'Activo / Objetivo',
      'Tipo',
      'Etiqueta TPRM',
      'IP Primaria',
      'País',
      'ISO',
      'Ciudad',
      'ASN',
      'Organización / ISP',
      'Puntaje',
      'Grado',
      'Veredicto',
      'Puertos Abiertos',
      'Puertos Filtrados',
      'CVEs',
      'CISA KEV',
      'Subdominios',
      'Takeovers',
      'IOCs',
      'HTTP Score',
      'Observatory',
      'DMARC',
      'SPF',
      'RPKI',
      'DNSSEC',
      'Dark Web Empleados',
      'Brechas',
      'Notas Analista',
      'Último Análisis',
    ]),
    ...stats.rankedBestToWorst.map((a, idx) => {
      const p = a.payload;
      const filteredPorts = (p?.shodan?.ports || []).filter((pt) => pt.state === 'Filtrado').length;
      const kevCount = (p?.cveIntel || []).filter((c) => c.inCisaKev).length;
      return [
        { value: idx + 1 },
        { value: safeCell(a.target) },
        { value: a.assetType.toUpperCase() },
        { value: safeCell(a.ownershipTag) },
        { value: safeCell(a.primaryIp || 'N/D') },
        { value: safeCell(a.countryName || 'Desconocido') },
        { value: safeCell(a.countryCode || 'N/D') },
        { value: safeCell(p?.geo?.city || a.city || 'N/D') },
        { value: safeCell(p?.geo?.asn || 'N/D') },
        { value: safeCell(p?.geo?.org || a.org || 'N/D') },
        { value: a.riskScore },
        { value: safeCell(a.riskGrade) },
        { value: safeCell(a.threatVerdict) },
        { value: a.openPortsCount },
        { value: filteredPorts },
        { value: a.cveCount },
        { value: kevCount },
        { value: a.subdomainCount },
        { value: a.takeoverRiskCount },
        { value: a.iocCount },
        { value: p?.httpSecurity?.reachable ? p.httpSecurity.score : 'N/D' },
        { value: safeCell(p?.webObservatory?.grade || 'N/D') },
        { value: safeCell(p?.dns?.emailSecurity?.dmarc?.policy || 'N/D') },
        { value: safeCell(p?.dns?.emailSecurity?.spf?.policy || 'N/D') },
        { value: safeCell(p?.advancedSignals?.rpkiStatus || 'N/D') },
        { value: p?.rdap?.available ? (p.rdap.dnssecSigned ? 'SI' : 'NO') : 'N/D' },
        { value: p?.darkWebIntel?.employeesCompromised || 0 },
        { value: p?.breaches?.breachCount || 0 },
        { value: safeCell(a.analystNotes || '') },
        { value: safeCell(a.analyzedAt) },
      ];
    }),
  ];

  // Sheet 3: Matriz_10_Factores
  const sampleFactors = assets.find((a) => (a.payload?.factors?.length ?? 0) > 0)?.payload?.factors || [];
  const factorsSheet: ExcelRow[] = [
    headerRow([
      'Activo',
      'Puntaje Global',
      'Grado',
      ...sampleFactors.map((f) => `${f.name} (${f.weight}%)`),
    ]),
    ...stats.rankedWorstFirst.map((a) => [
      { value: safeCell(a.target) },
      { value: a.riskScore },
      { value: safeCell(a.riskGrade) },
      ...sampleFactors.map((rf) => {
        const found = a.payload?.factors?.find((x) => x.key === rf.key || x.id === rf.id);
        return { value: found ? found.score : 'N/D' };
      }),
    ]),
  ];

  // Sheet 4: Vulnerabilidades_CVE
  const cveRows: ExcelRow[] = [
    headerRow(['CVE', 'CISA KEV', 'EPSS (%)', 'Ransomware', 'Fecha Límite KEV', 'Activos Afectados (#)', 'Listado de Activos', 'Descripción / Impacto']),
    ...(stats.aggregatedCves.length
      ? stats.aggregatedCves.map((c) => [
          { value: safeCell(c.cveId) },
          { value: c.inCisaKev ? 'SI' : 'NO' },
          { value: c.maxEpss !== null ? Number((c.maxEpss * 100).toFixed(2)) : 'N/D' },
          { value: safeCell(c.kevRansomware || 'N/D') },
          { value: safeCell(c.kevDueDate || 'N/D') },
          { value: c.affectedAssets.length },
          { value: safeCell(c.affectedAssets.join(', ')) },
          { value: safeCell(c.impactSummary) },
        ])
      : [[{ value: 'Sin CVEs detectadas' }, { value: 'NO' }, { value: 'N/D' }, { value: '' }, { value: '' }, { value: 0 }, { value: '' }, { value: '' }]]),
  ];

  // Sheet 5: Puertos_Verificados
  const portsRows: ExcelRow[] = [
    headerRow(['Activo', 'IP', 'Puerto', 'Servicio', 'Estado Verificado', 'Latencia (ms)', 'Riesgo', 'Banner', 'Fuente Verificación', 'Fecha Verificación']),
  ];
  for (const a of stats.rankedWorstFirst) {
    for (const pt of a.payload?.shodan?.ports || []) {
      portsRows.push([
        { value: safeCell(a.target) },
        { value: safeCell(a.primaryIp || 'N/D') },
        { value: pt.port },
        { value: safeCell(pt.service) },
        { value: safeCell(pt.state || 'Abierto') },
        { value: pt.latencyMs != null ? pt.latencyMs : 'N/D' },
        { value: safeCell(pt.risk) },
        { value: safeCell(pt.banner || '') },
        { value: safeCell(pt.verificationSource || 'Shodan InternetDB') },
        { value: safeCell(pt.verifiedAt || '') },
      ]);
    }
  }
  if (portsRows.length === 1) {
    portsRows.push([{ value: 'Sin puertos detectados' }, { value: '' }, { value: 0 }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }]);
  }

  // Sheet 6: Hallazgos_Prevalentes
  const issuesRows: ExcelRow[] = [
    headerRow(['Hallazgo Sistémico', 'Severidad', 'Activos Afectados', '% del Portafolio', 'Ejemplos de Activos']),
    ...(stats.prevalentIssues.length
      ? stats.prevalentIssues.map((i) => [
          { value: safeCell(i.label) },
          { value: safeCell(i.severity) },
          { value: i.count },
          { value: `${i.pct}%` },
          { value: safeCell(i.examples.join(', ')) },
        ])
      : [[{ value: 'Sin hallazgos sistémicos críticos' }, { value: 'Bajo' }, { value: 0 }, { value: '0%' }, { value: '' }]]),
  ];

  // Sheet 7: DarkWeb_y_IOCs
  const iocRows: ExcelRow[] = [
    headerRow(['Activo', 'Indicador / Tipo', 'Categoría', 'Severidad', 'País', 'Fuentes', 'Descripción']),
  ];
  for (const a of stats.rankedWorstFirst) {
    const dw = a.payload?.darkWebIntel;
    if (dw && (dw.employeesCompromised > 0 || dw.usersCompromised > 0)) {
      iocRows.push([
        { value: safeCell(a.target) },
        { value: 'Dark Web / Infostealers' },
        { value: 'Exposición Corporativa' },
        { value: dw.employeesCompromised >= 10 ? 'Crítico' : 'Alto' },
        { value: safeCell(a.countryCode || 'N/D') },
        { value: 'Hudson Rock Cavalier' },
        { value: safeCell(`${dw.employeesCompromised} empleado(s) y ${dw.usersCompromised} usuario(s) expuestos; ${dw.thirdPartyDomains} dominios de terceros (sin credenciales).`) },
      ]);
    }
    for (const ioc of a.payload?.iocs || []) {
      iocRows.push([
        { value: safeCell(a.target) },
        { value: safeCell(ioc.indicator) },
        { value: safeCell(ioc.category) },
        { value: safeCell(ioc.severity) },
        { value: safeCell(ioc.countryCode || a.countryCode || 'N/D') },
        { value: safeCell((ioc.sources || []).join(', ')) },
        { value: safeCell(ioc.description) },
      ]);
    }
  }
  if (iocRows.length === 1) {
    iocRows.push([{ value: 'Sin IOCs ni alertas Dark Web' }, { value: '' }, { value: '' }, { value: 'Info' }, { value: '' }, { value: '' }, { value: '' }]);
  }

  // Sheet 8: Cumplimiento_GRC
  const compRows: ExcelRow[] = [
    headerRow(['Activo', 'País', 'Marco Normativo', 'Control ID', 'Nombre del Control', 'Puntaje (%)', 'Estado', 'Brecha / Evidencia']),
  ];
  for (const a of stats.compliance.assetsWithComp) {
    for (const c of a.payload?.compliance || []) {
      compRows.push([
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
  if (compRows.length === 1) {
    compRows.push([{ value: 'Sin controles de cumplimiento cargados' }, { value: '' }, { value: '' }, { value: '' }, { value: '' }, { value: 0 }, { value: 'N/D' }, { value: '' }]);
  }

  await writeXlsxFile([
    { sheet: 'Resumen_Ejecutivo', data: resumenSheet },
    { sheet: 'Inventario_Activos', data: inventarioSheet },
    { sheet: 'Matriz_10_Factores', data: factorsSheet },
    { sheet: 'Vulnerabilidades_CVE', data: cveRows },
    { sheet: 'Puertos_Verificados', data: portsRows },
    { sheet: 'Hallazgos_Prevalentes', data: issuesRows },
    { sheet: 'DarkWeb_y_IOCs', data: iocRows },
    { sheet: 'Cumplimiento_GRC', data: compRows },
  ]).toFile(safeFilename('Boveda_Activos_Ejecutivo', 'xlsx'));
}

// Re-export unused type guard helper for strict TS cleanliness if needed
export type { SeverityLevel };
