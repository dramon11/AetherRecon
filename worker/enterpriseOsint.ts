import type {
  AdvancedNetworkSignals,
  AssetType,
  ComplianceControlMapping,
  CveRiskEnrichment,
  DarkWebIdentityCheckResult,
  DarkWebInfostealerInfo,
  DataClassification,
  HttpHeaderCheck,
  HttpSecurityAudit,
  RdapDomainInfo,
  ReconPayload,
  RiskFactorBreakdown,
  RiskGrade,
  VendorQuestionnaireItem,
  VendorTier,
  WebObservatoryInfo,
} from '../shared/types.ts';
import type { WorkerEnv } from './types.ts';
import { buildProviderUrl, getProviderById } from './providerConfig.ts';
import { isPrivateOrReservedIpv4, isValidIpv4 } from './validation.ts';

async function fetchTimed(url: string, init: RequestInit = {}, timeoutMs = 5500): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        'User-Agent': 'AetherRecon-EASM/1.0 (+https://aetherrecon.workers.dev)',
        ...(init.headers || {}),
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

// ====================================================
// 1. HTTP SECURITY HEADERS, WAF/TECH & security.txt
// ====================================================
function detectWafOrCdn(headers: Headers): string | null {
  const server = (headers.get('server') || '').toLowerCase();
  const via = (headers.get('via') || '').toLowerCase();
  if (headers.get('cf-ray') || server.includes('cloudflare')) return 'Cloudflare WAF/CDN';
  if (headers.get('x-amz-cf-id') || headers.get('x-amzn-requestid') || via.includes('cloudfront')) {
    return 'AWS CloudFront / WAF';
  }
  if (headers.get('x-akamai-transformed') || server.includes('akamai') || server.includes('ghost')) {
    return 'Akamai Edge / Kona';
  }
  if (headers.get('x-served-by')?.toLowerCase().includes('cache-') || headers.get('fastly-io-info') || via.includes('varnish')) {
    return 'Fastly CDN';
  }
  if (headers.get('x-iinfo') || headers.get('x-cdn')?.toLowerCase().includes('imperva') || server.includes('incapsula')) {
    return 'Imperva / Incapsula WAF';
  }
  if (headers.get('x-sucuri-id') || server.includes('sucuri')) return 'Sucuri WAF';
  if (headers.get('x-vercel-id') || server.includes('vercel')) return 'Vercel Edge Network';
  if (headers.get('x-nf-request-id') || server.includes('netlify')) return 'Netlify Edge';
  if (headers.get('x-azure-ref') || headers.get('x-msedge-ref')) return 'Azure Front Door';
  if (headers.get('x-wa-info') || server.includes('bigip')) return 'F5 BIG-IP WAF';
  return null;
}

function parseSetCookieHeaders(headers: Headers): string[] {
  const issues: string[] = [];
  const rawCookies: string[] = [];
  const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === 'function') {
    rawCookies.push(...getSetCookie.call(headers));
  } else {
    const single = headers.get('set-cookie');
    if (single) rawCookies.push(single);
  }

  for (const raw of rawCookies.slice(0, 6)) {
    const cookieName = raw.split('=')[0]?.trim() || 'cookie';
    const lower = raw.toLowerCase();
    const missingFlags: string[] = [];
    if (!lower.includes('; secure') && !lower.includes(';secure')) missingFlags.push('Secure');
    if (!lower.includes('; httponly') && !lower.includes(';httponly')) missingFlags.push('HttpOnly');
    if (!lower.includes('samesite=')) missingFlags.push('SameSite');
    if (missingFlags.length > 0) {
      issues.push(`Cookie "${cookieName}" sin bandera(s): ${missingFlags.join(', ')}`);
    }
  }
  return issues;
}

export async function fetchHttpSecurityAudit(
  target: string,
  assetType: AssetType
): Promise<HttpSecurityAudit> {
  const emptyHeaders: HttpHeaderCheck[] = [
    { name: 'Strict-Transport-Security', present: false, value: null, status: 'missing', recommendation: 'Habilitar HSTS (max-age>=31536000; includeSubDomains).' },
    { name: 'Content-Security-Policy', present: false, value: null, status: 'missing', recommendation: 'Definir política CSP restrictiva contra XSS e inyección.' },
    { name: 'X-Frame-Options', present: false, value: null, status: 'missing', recommendation: 'Configurar DENY o SAMEORIGIN (o frame-ancestors en CSP) contra Clickjacking.' },
    { name: 'X-Content-Type-Options', present: false, value: null, status: 'missing', recommendation: 'Establecer X-Content-Type-Options: nosniff.' },
    { name: 'Referrer-Policy', present: false, value: null, status: 'missing', recommendation: 'Configurar strict-origin-when-cross-origin o no-referrer.' },
    { name: 'Permissions-Policy', present: false, value: null, status: 'missing', recommendation: 'Restringir APIs del navegador (geolocation, camera, microphone).' },
  ];

  const fallback: HttpSecurityAudit = {
    url: `https://${target}`,
    reachable: false,
    statusCode: null,
    serverHeader: null,
    poweredBy: null,
    wafDetected: null,
    headers: emptyHeaders,
    cookieIssues: [],
    securityTxt: { present: false, url: null, contact: null, expires: null },
    score: 0,
  };

  // Defense-in-depth SSRF check
  if (assetType === 'ip' && (!isValidIpv4(target) || isPrivateOrReservedIpv4(target))) {
    return fallback;
  }

  let response: Response | null = null;
  let probedUrl = `https://${target}`;

  try {
    // Always use redirect: 'manual' to prevent SSRF via 30x redirects to internal networks
    response = await fetchTimed(probedUrl, { method: 'GET', redirect: 'manual' }, 5000);
  } catch {
    try {
      probedUrl = `http://${target}`;
      response = await fetchTimed(probedUrl, { method: 'GET', redirect: 'manual' }, 4000);
    } catch {
      return fallback;
    }
  }

  if (!response) return fallback;

  const h = response.headers;
  const hsts = h.get('strict-transport-security');
  const csp = h.get('content-security-policy');
  const xfo = h.get('x-frame-options');
  const xcto = h.get('x-content-type-options');
  const refPol = h.get('referrer-policy');
  const permPol = h.get('permissions-policy') || h.get('feature-policy');
  const serverHeader = h.get('server');
  const poweredBy = h.get('x-powered-by');
  const wafDetected = detectWafOrCdn(h);
  const cookieIssues = parseSetCookieHeaders(h);

  const cspHasFrameAncestors = Boolean(csp && csp.toLowerCase().includes('frame-ancestors'));

  const headers: HttpHeaderCheck[] = [
    {
      name: 'Strict-Transport-Security',
      present: Boolean(hsts),
      value: hsts,
      status: hsts ? (hsts.toLowerCase().includes('max-age=0') ? 'warn' : 'ok') : 'missing',
      recommendation: hsts
        ? 'HSTS activo.'
        : 'Habilitar HSTS (max-age=31536000; includeSubDomains; preload).',
    },
    {
      name: 'Content-Security-Policy',
      present: Boolean(csp),
      value: csp ? csp.slice(0, 180) : null,
      status: csp
        ? csp.includes("'unsafe-inline'") && csp.includes("'unsafe-eval'")
          ? 'warn'
          : 'ok'
        : 'missing',
      recommendation: csp
        ? csp.includes("'unsafe-eval'")
          ? 'Eliminar unsafe-eval / unsafe-inline de la política CSP.'
          : 'Política CSP presente.'
        : 'Implementar Content-Security-Policy para mitigar XSS y carga de scripts no autorizados.',
    },
    {
      name: 'X-Frame-Options',
      present: Boolean(xfo) || cspHasFrameAncestors,
      value: xfo || (cspHasFrameAncestors ? 'Protegido vía CSP frame-ancestors' : null),
      status: xfo || cspHasFrameAncestors ? 'ok' : 'missing',
      recommendation: xfo || cspHasFrameAncestors
        ? 'Protección contra Clickjacking activa.'
        : 'Configurar X-Frame-Options: DENY o SAMEORIGIN.',
    },
    {
      name: 'X-Content-Type-Options',
      present: Boolean(xcto),
      value: xcto,
      status: xcto?.toLowerCase().includes('nosniff') ? 'ok' : xcto ? 'warn' : 'missing',
      recommendation: xcto?.toLowerCase().includes('nosniff')
        ? 'Protección MIME nosniff activa.'
        : 'Agregar X-Content-Type-Options: nosniff.',
    },
    {
      name: 'Referrer-Policy',
      present: Boolean(refPol),
      value: refPol,
      status: refPol ? 'ok' : 'missing',
      recommendation: refPol
        ? 'Política Referrer configurada.'
        : 'Agregar Referrer-Policy: strict-origin-when-cross-origin.',
    },
    {
      name: 'Permissions-Policy',
      present: Boolean(permPol),
      value: permPol ? permPol.slice(0, 140) : null,
      status: permPol ? 'ok' : 'missing',
      recommendation: permPol
        ? 'Política de permisos de navegador activa.'
        : 'Configurar Permissions-Policy para limitar cámara, micrófono y geolocalización.',
    },
  ];

  // Check /.well-known/security.txt (RFC 9116)
  let securityTxt: HttpSecurityAudit['securityTxt'] = {
    present: false,
    url: null,
    contact: null,
    expires: null,
  };
  if (assetType === 'domain') {
    try {
      const secUrl = `https://${target}/.well-known/security.txt`;
      const secRes = await fetchTimed(secUrl, { method: 'GET', redirect: 'manual' }, 3500);
      if (secRes.ok) {
        const ct = (secRes.headers.get('content-type') || '').toLowerCase();
        const text = await secRes.text();
        if (!ct.includes('text/html') && /contact:/i.test(text)) {
          const contactMatch = /^contact:\s*(.+)$/im.exec(text);
          const expiresMatch = /^expires:\s*(.+)$/im.exec(text);
          securityTxt = {
            present: true,
            url: secUrl,
            contact: contactMatch ? contactMatch[1].trim().slice(0, 120) : null,
            expires: expiresMatch ? expiresMatch[1].trim().slice(0, 60) : null,
          };
        }
      }
    } catch {
      // Ignore missing security.txt
    }
  }

  // Compute HTTP Security Score (0-100)
  let score = 0;
  for (const chk of headers) {
    if (chk.status === 'ok') score += 15;
    else if (chk.status === 'warn') score += 8;
  }
  if (securityTxt.present) score += 10;
  if (poweredBy) score -= 6;
  if (cookieIssues.length > 0) score -= Math.min(cookieIssues.length * 6, 18);
  score = Math.max(0, Math.min(100, Math.round(score)));

  return {
    url: probedUrl,
    reachable: true,
    statusCode: response.status,
    serverHeader: serverHeader ? serverHeader.slice(0, 100) : null,
    poweredBy: poweredBy ? poweredBy.slice(0, 100) : null,
    wafDetected,
    headers,
    cookieIssues,
    securityTxt,
    score,
  };
}

// ====================================================
// 2. RDAP / WHOIS + REAL DNSSEC VALIDATION
// ====================================================
export async function fetchRdapAndDnssec(domain: string, env?: WorkerEnv): Promise<RdapDomainInfo> {
  const fallback: RdapDomainInfo = {
    available: false,
    registrar: null,
    createdDate: null,
    updatedDate: null,
    expiryDate: null,
    daysUntilExpiry: null,
    transferLock: false,
    dnssecSigned: false,
    statuses: [],
  };

  const rdapCfg = env ? await getProviderById(env, 'rdap_org') : null;
  const rdapEnabled = rdapCfg ? rdapCfg.enabled : true;
  const rdapUrl = rdapCfg
    ? buildProviderUrl(rdapCfg.endpointTemplate, { domain })
    : `https://rdap.org/domain/${encodeURIComponent(domain)}`;

  const [rdapData, dsSigned] = await Promise.all([
    (async () => {
      if (!rdapEnabled) return null;
      try {
        const res = await fetchTimed(
          rdapUrl,
          { headers: { Accept: 'application/rdap+json, application/json' } },
          rdapCfg?.timeoutMs || 5500
        );
        if (!res.ok) return null;
        return (await res.json()) as {
          status?: string[];
          events?: Array<{ eventAction?: string; eventDate?: string }>;
          secureDNS?: { delegationSigned?: boolean };
          entities?: Array<{
            roles?: string[];
            vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
            publicIds?: Array<{ identifier?: string }>;
          }>;
        };
      } catch {
        return null;
      }
    })(),
    (async () => {
      try {
        const res = await fetchTimed(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=DS`,
          { headers: { Accept: 'application/dns-json' } },
          4000
        );
        if (!res.ok) return false;
        const data = (await res.json()) as { Answer?: Array<{ data: string }> };
        return Array.isArray(data.Answer) && data.Answer.length > 0;
      } catch {
        return false;
      }
    })(),
  ]);

  if (!rdapData) {
    return { ...fallback, dnssecSigned: dsSigned };
  }

  let registrar: string | null = null;
  for (const ent of rdapData.entities || []) {
    if (ent.roles?.includes('registrar') && Array.isArray(ent.vcardArray?.[1])) {
      const fnEntry = ent.vcardArray[1].find((item) => item[0] === 'fn');
      if (fnEntry && typeof fnEntry[3] === 'string') {
        registrar = fnEntry[3].trim();
        break;
      }
    }
  }

  const events = rdapData.events || [];
  const createdDate =
    events.find((e) => e.eventAction === 'registration')?.eventDate || null;
  const updatedDate =
    events.find((e) => e.eventAction === 'last changed')?.eventDate || null;
  const expiryDate =
    events.find((e) => e.eventAction === 'expiration')?.eventDate || null;

  let daysUntilExpiry: number | null = null;
  if (expiryDate) {
    const t = new Date(expiryDate).getTime();
    if (!Number.isNaN(t)) {
      daysUntilExpiry = Math.round((t - Date.now()) / (1000 * 60 * 60 * 24));
    }
  }

  const statuses = (rdapData.status || []).map((s) => String(s));
  const transferLock = statuses.some((s) => {
    const low = s.toLowerCase().replace(/\s+/g, '');
    return low.includes('clienttransferprohibited') || low.includes('servertransferprohibited');
  });

  const dnssecSigned = Boolean(rdapData.secureDNS?.delegationSigned) || dsSigned;

  return {
    available: true,
    registrar,
    createdDate,
    updatedDate,
    expiryDate,
    daysUntilExpiry,
    transferLock,
    dnssecSigned,
    statuses,
  };
}

// ====================================================
// 3. CISA KEV + FIRST EPSS REAL CVE PRIORITIZATION
// ====================================================
interface KevCompactEntry {
  d: string; // dateAdded
  u: string; // dueDate
  r: string; // knownRansomwareCampaignUse
  n: string; // vulnerabilityName
}

let memoryKevMap: Record<string, KevCompactEntry> | null = null;
let memoryKevLoadedAt = 0;
const KEV_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours

async function loadCisaKevCatalog(env: WorkerEnv): Promise<Record<string, KevCompactEntry>> {
  const now = Date.now();
  if (memoryKevMap && now - memoryKevLoadedAt < KEV_TTL_MS) {
    return memoryKevMap;
  }

  // Try D1 cache first
  try {
    const cached = await env.DB.prepare(
      'SELECT payload_json, synced_at FROM threat_feed_cache WHERE feed_id = ?'
    )
      .bind('cisa_kev')
      .first<{ payload_json: string; synced_at: string }>();
    if (cached && now - new Date(cached.synced_at).getTime() < KEV_TTL_MS) {
      const parsed = JSON.parse(cached.payload_json) as Record<string, KevCompactEntry>;
      memoryKevMap = parsed;
      memoryKevLoadedAt = now;
      return parsed;
    }
  } catch {
    // Continue to live fetch
  }

  // Fetch official CISA KEV JSON feed (respecting admin provider override)
  const kevCfg = await getProviderById(env, 'cisa_kev');
  if (kevCfg && !kevCfg.enabled) {
    return memoryKevMap || {};
  }
  try {
    const res = await fetchTimed(
      kevCfg?.endpointTemplate || 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      {},
      kevCfg?.timeoutMs || 8000
    );
    if (res.ok) {
      const json = (await res.json()) as {
        vulnerabilities?: Array<{
          cveID?: string;
          dateAdded?: string;
          dueDate?: string;
          knownRansomwareCampaignUse?: string;
          vulnerabilityName?: string;
        }>;
      };
      const map: Record<string, KevCompactEntry> = {};
      for (const v of json.vulnerabilities || []) {
        if (v.cveID) {
          map[v.cveID.toUpperCase()] = {
            d: v.dateAdded || '',
            u: v.dueDate || '',
            r: v.knownRansomwareCampaignUse || 'Unknown',
            n: (v.vulnerabilityName || '').slice(0, 120),
          };
        }
      }
      memoryKevMap = map;
      memoryKevLoadedAt = now;

      // Persist compact map into D1 cache
      const count = Object.keys(map).length;
      await env.DB.prepare(
        `INSERT INTO threat_feed_cache (feed_id, feed_name, category, status, indicator_count, payload_json, synced_at, error_message)
         VALUES ('cisa_kev', 'CISA KEV Catalog', 'Exploited CVEs', 'ok', ?, ?, ?, NULL)
         ON CONFLICT(feed_id) DO UPDATE SET
           status = 'ok',
           indicator_count = excluded.indicator_count,
           payload_json = excluded.payload_json,
           synced_at = excluded.synced_at,
           error_message = NULL`
      )
        .bind(count, JSON.stringify(map), new Date().toISOString())
        .run()
        .catch(() => {});

      return map;
    }
  } catch {
    // Fall back to empty or stale memory cache
  }

  return memoryKevMap || {};
}

export async function enrichCvesWithKevAndEpss(
  cves: string[],
  env: WorkerEnv
): Promise<CveRiskEnrichment[]> {
  if (!cves.length) return [];
  const uniqueCves = Array.from(new Set(cves.map((c) => c.toUpperCase()))).slice(0, 40);

  const [kevMap, epssMap] = await Promise.all([
    loadCisaKevCatalog(env),
    (async (): Promise<Map<string, { epss: number; percentile: number }>> => {
      const result = new Map<string, { epss: number; percentile: number }>();
      const epssCfg = await getProviderById(env, 'first_epss');
      if (epssCfg && !epssCfg.enabled) return result;
      try {
        const query = uniqueCves.slice(0, 30).join(',');
        const epssUrl = epssCfg
          ? buildProviderUrl(epssCfg.endpointTemplate, { cve: query })
          : `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(query)}`;
        const res = await fetchTimed(epssUrl, {}, epssCfg?.timeoutMs || 5500);
        if (!res.ok) return result;
        const json = (await res.json()) as {
          data?: Array<{ cve?: string; epss?: string; percentile?: string }>;
        };
        for (const item of json.data || []) {
          if (item.cve) {
            const epss = Number.parseFloat(item.epss || '');
            const pct = Number.parseFloat(item.percentile || '');
            if (!Number.isNaN(epss)) {
              result.set(item.cve.toUpperCase(), {
                epss,
                percentile: Number.isNaN(pct) ? 0 : pct,
              });
            }
          }
        }
      } catch {
        // Ignore EPSS timeout
      }
      return result;
    })(),
  ]);

  const enriched: CveRiskEnrichment[] = uniqueCves.map((cveId) => {
    const kev = kevMap[cveId];
    const epssObj = epssMap.get(cveId);
    const epssScore = epssObj ? Number(epssObj.epss.toFixed(4)) : null;
    const epssPercentile = epssObj ? Number(epssObj.percentile.toFixed(4)) : null;

    let priority: CveRiskEnrichment['priority'] = 'Moderado';
    if (kev) priority = 'Urgente (KEV)';
    else if (epssScore !== null && epssScore >= 0.4) priority = 'Crítico (EPSS)';
    else if (epssScore !== null && epssScore >= 0.1) priority = 'Alto';

    return {
      cveId,
      inCisaKev: Boolean(kev),
      kevDateAdded: kev?.d || null,
      kevDueDate: kev?.u || null,
      kevRansomware: kev?.r || null,
      kevName: kev?.n || null,
      epssScore,
      epssPercentile,
      priority,
    };
  });

  // Sort most urgent first: KEV -> highest EPSS -> CVE ID desc
  return enriched.sort((a, b) => {
    if (a.inCisaKev !== b.inCisaKev) return a.inCisaKev ? -1 : 1;
    const ea = a.epssScore ?? -1;
    const eb = b.epssScore ?? -1;
    if (ea !== eb) return eb - ea;
    return b.cveId.localeCompare(a.cveId);
  });
}

// ====================================================
// 4. AUTOMATIC COMPLIANCE CONTROL MAPPING
// ====================================================
export function buildComplianceMapping(
  factors: RiskFactorBreakdown[],
  httpSecurity?: HttpSecurityAudit,
  rdap?: RdapDomainInfo | null,
  cveIntel?: CveRiskEnrichment[]
): ComplianceControlMapping[] {
  const byId = new Map<number, RiskFactorBreakdown>(factors.map((f) => [f.id, f]));
  const avg = (ids: number[], extraScore?: number): number => {
    const scores = ids.map((id) => byId.get(id)?.score ?? 80);
    if (typeof extraScore === 'number') scores.push(extraScore);
    return Math.round(scores.reduce((a, b) => a + b, 0) / Math.max(1, scores.length));
  };
  const statusOf = (score: number): ComplianceControlMapping['status'] =>
    score >= 80 ? 'Cumple' : score >= 55 ? 'Parcial' : 'No Cumple';
  const firstFinding = (id: number) => byId.get(id)?.findings[0] || 'Evaluado mediante telemetría OSINT.';
  const kevCount = (cveIntel || []).filter((c) => c.inCisaKev).length;

  const defs: Array<{
    framework: ComplianceControlMapping['framework'];
    controlId: string;
    controlName: string;
    factorIds: number[];
    score: number;
    gapSummary: string;
  }> = [
    // ISO 27001:2022
    {
      framework: 'ISO 27001:2022',
      controlId: 'A.8.20',
      controlName: 'Seguridad de Redes y Servicios Expuestos',
      factorIds: [1, 10],
      score: avg([1, 10]),
      gapSummary: firstFinding(1),
    },
    {
      framework: 'ISO 27001:2022',
      controlId: 'A.8.8',
      controlName: 'Gestión de Vulnerabilidades Técnicas',
      factorIds: [2],
      score: kevCount > 0 ? Math.min(avg([2]), 35) : avg([2]),
      gapSummary:
        kevCount > 0
          ? `${kevCount} CVE(s) confirmados en catálogo CISA KEV requieren parcheo inmediato.`
          : firstFinding(2),
    },
    {
      framework: 'ISO 27001:2022',
      controlId: 'A.8.24',
      controlName: 'Uso de Criptografía y Certificados TLS',
      factorIds: [3],
      score: httpSecurity?.reachable ? avg([3], httpSecurity.score) : avg([3]),
      gapSummary: `${firstFinding(3)}${httpSecurity?.reachable ? ` Cabeceras HTTP: ${httpSecurity.score}/100.` : ''}`,
    },
    {
      framework: 'ISO 27001:2022',
      controlId: 'A.5.19',
      controlName: 'Seguridad en Relaciones con Proveedores (TPRM)',
      factorIds: [5, 7, 9],
      score: avg([5, 7, 9]),
      gapSummary: firstFinding(7),
    },

    // NIST CSF 2.0
    {
      framework: 'NIST CSF 2.0',
      controlId: 'ID.AM-01',
      controlName: 'Inventario de Activos y Superficie Externa',
      factorIds: [4, 8],
      score: avg([4, 8]),
      gapSummary: `${firstFinding(8)}${rdap?.available ? ` DNSSEC: ${rdap.dnssecSigned ? 'Activo' : 'Inactivo'}.` : ''}`,
    },
    {
      framework: 'NIST CSF 2.0',
      controlId: 'PR.DS-02',
      controlName: 'Protección de Datos en Tránsito y Correo',
      factorIds: [3, 5],
      score: avg([3, 5]),
      gapSummary: firstFinding(5),
    },
    {
      framework: 'NIST CSF 2.0',
      controlId: 'DE.CM-01',
      controlName: 'Monitoreo Continuo de Redes y Amenazas',
      factorIds: [6, 7],
      score: avg([6, 7]),
      gapSummary: firstFinding(6),
    },
    {
      framework: 'NIST CSF 2.0',
      controlId: 'GV.SC-06',
      controlName: 'Debida Diligencia de Cadena de Suministro',
      factorIds: [2, 7, 9],
      score: avg([2, 7, 9]),
      gapSummary: firstFinding(9),
    },

    // SOC 2
    {
      framework: 'SOC 2',
      controlId: 'CC6.6',
      controlName: 'Protección de Fronteras Lógicas y Perímetro',
      factorIds: [1, 8, 10],
      score: avg([1, 8, 10]),
      gapSummary: firstFinding(10),
    },
    {
      framework: 'SOC 2',
      controlId: 'CC7.1',
      controlName: 'Detección de Configuraciones y Vulnerabilidades',
      factorIds: [2, 4, 6],
      score: avg([2, 4, 6]),
      gapSummary: firstFinding(2),
    },

    // PCI-DSS 4.0
    {
      framework: 'PCI-DSS 4.0',
      controlId: 'Req 6.3',
      controlName: 'Identificación y Parcheo de Vulnerabilidades',
      factorIds: [2, 10],
      score: kevCount > 0 ? Math.min(avg([2, 10]), 30) : avg([2, 10]),
      gapSummary: kevCount > 0 ? `${kevCount} CVE(s) KEV activos en superficie pública.` : firstFinding(2),
    },
    {
      framework: 'PCI-DSS 4.0',
      controlId: 'Req 4.2',
      controlName: 'Cifrado Fuerte en Redes Públicas y Cabeceras Web',
      factorIds: [3],
      score: httpSecurity?.reachable ? avg([3], httpSecurity.score) : avg([3]),
      gapSummary: httpSecurity?.reachable
        ? `TLS: ${firstFinding(3)} | Puntaje cabeceras HTTP: ${httpSecurity.score}/100.`
        : firstFinding(3),
    },
  ];

  return defs.map((d) => ({
    ...d,
    status: statusOf(d.score),
  }));
}

// ====================================================
// 5. ATTACK SURFACE DRIFT DIFF ENGINE
// ====================================================
export interface SnapshotDiffSummary {
  scoreDelta: number;
  newPorts: number[];
  closedPorts: number[];
  newCves: string[];
  resolvedCves: string[];
  subdomainDelta: number;
  takeoverDelta: number;
  iocDelta: number;
  alerts: string[];
}

export function computeSnapshotDiff(
  prev: {
    risk_score: number;
    open_ports_json: string;
    cves_json: string;
    subdomains_count: number;
    takeover_risk_count: number;
    ioc_count: number;
  } | null,
  current: ReconPayload
): SnapshotDiffSummary {
  const curPorts = current.shodan.ports
    .filter((p) => !p.state || p.state === 'Abierto')
    .map((p) => p.port);
  const curCves = current.shodan.vulns;
  const curTakeovers = current.subdomains.filter((s) => s.takeoverRisk).length;
  const alerts: string[] = [];

  if (current.ssl.daysUntilExpiry !== null && current.ssl.daysUntilExpiry <= 30) {
    alerts.push(
      current.ssl.daysUntilExpiry < 0
        ? `Certificado SSL/TLS expirado (${Math.abs(current.ssl.daysUntilExpiry)} días).`
        : `Certificado SSL/TLS vence en ${current.ssl.daysUntilExpiry} días.`
    );
  }
  if (current.rdap?.daysUntilExpiry !== null && current.rdap?.daysUntilExpiry !== undefined && current.rdap.daysUntilExpiry <= 45) {
    alerts.push(`El dominio vence en ${current.rdap.daysUntilExpiry} días según RDAP.`);
  }
  const kevCount = (current.cveIntel || []).filter((c) => c.inCisaKev).length;
  if (kevCount > 0) {
    alerts.push(`${kevCount} vulnerabilidad(es) en catálogo CISA KEV activamente explotadas.`);
  }

  if (!prev) {
    alerts.unshift('Línea base inicial registrada para monitoreo de deriva.');
    return {
      scoreDelta: 0,
      newPorts: [],
      closedPorts: [],
      newCves: [],
      resolvedCves: [],
      subdomainDelta: 0,
      takeoverDelta: 0,
      iocDelta: 0,
      alerts,
    };
  }

  let prevPorts: number[] = [];
  let prevCves: string[] = [];
  try {
    prevPorts = JSON.parse(prev.open_ports_json) as number[];
    prevCves = JSON.parse(prev.cves_json) as string[];
  } catch {
    // ignore
  }

  const prevPortSet = new Set(prevPorts);
  const curPortSet = new Set(curPorts);
  const prevCveSet = new Set(prevCves);
  const curCveSet = new Set(curCves);

  const newPorts = curPorts.filter((p) => !prevPortSet.has(p));
  const closedPorts = prevPorts.filter((p) => !curPortSet.has(p));
  const newCves = curCves.filter((c) => !prevCveSet.has(c));
  const resolvedCves = prevCves.filter((c) => !curCveSet.has(c));
  const scoreDelta = current.riskScore - prev.risk_score;
  const subdomainDelta = current.subdomains.length - prev.subdomains_count;
  const takeoverDelta = curTakeovers - prev.takeover_risk_count;
  const iocDelta = current.iocs.length - prev.ioc_count;

  if (newPorts.length > 0) alerts.push(`Se abrieron ${newPorts.length} puerto(s) nuevo(s): ${newPorts.join(', ')}.`);
  if (closedPorts.length > 0) alerts.push(`Se cerraron ${closedPorts.length} puerto(s): ${closedPorts.join(', ')}.`);
  if (newCves.length > 0) alerts.push(`Se detectaron ${newCves.length} nuevo(s) CVE(s): ${newCves.slice(0, 5).join(', ')}.`);
  if (resolvedCves.length > 0) alerts.push(`Se mitigaron ${resolvedCves.length} CVE(s) previos.`);
  if (subdomainDelta > 0) alerts.push(`Se descubrieron +${subdomainDelta} nuevo(s) subdominio(s)/hostname(s).`);
  if (takeoverDelta > 0) alerts.push(`Aumentaron los riesgos de Subdomain Takeover (+${takeoverDelta}).`);
  if (scoreDelta <= -5) alerts.push(`Degradación del puntaje de seguridad (${scoreDelta} pts).`);
  else if (scoreDelta >= 5) alerts.push(`Mejora en postura de seguridad (+${scoreDelta} pts).`);
  if (alerts.length === 0) alerts.push('Sin cambios críticos detectados respecto al escaneo anterior.');

  return {
    scoreDelta,
    newPorts,
    closedPorts,
    newCves,
    resolvedCves,
    subdomainDelta,
    takeoverDelta,
    iocDelta,
    alerts,
  };
}

// ====================================================
// 6. TPRM DEFAULT QUESTIONNAIRE & RISK ENGINE
// ====================================================
export const DEFAULT_TPRM_QUESTIONNAIRE: VendorQuestionnaireItem[] = [
  { id: 'q1', category: 'Gobierno & Cumplimiento', question: '¿Cuenta con certificación ISO 27001 o informe SOC 2 Tipo II vigente?', answer: 'Pendiente' },
  { id: 'q2', category: 'Control de Acceso', question: '¿Exige MFA resistente a phishing para todos los accesos administrativos y remotos?', answer: 'Pendiente' },
  { id: 'q3', category: 'Criptografía', question: '¿Cifra los datos en tránsito (TLS 1.2+) y en reposo (AES-256)?', answer: 'Pendiente' },
  { id: 'q4', category: 'Vulnerabilidades', question: '¿Realiza pentesting anual y aplica parches críticos/KEV en menos de 15 días?', answer: 'Pendiente' },
  { id: 'q5', category: 'Respuesta a Incidentes', question: '¿Dispone de plan de respuesta a incidentes con notificación de brechas < 72 horas?', answer: 'Pendiente' },
  { id: 'q6', category: 'Continuidad (BCP/DRP)', question: '¿Ejecuta respaldos inmutables y pruebas periódicas de recuperación ante desastres?', answer: 'Pendiente' },
  { id: 'q7', category: 'Cadena de Suministro', question: '¿Evalúa y documenta la seguridad de sus subprocesadores críticos?', answer: 'Pendiente' },
  { id: 'q8', category: 'Seguridad de Correo', question: '¿Aplica políticas SPF estrictas, firma DKIM y DMARC en modo quarantine/reject?', answer: 'Pendiente' },
];

export function calculateQuestionnaireScore(items: VendorQuestionnaireItem[]): number {
  if (!items.length) return 0;
  let points = 0;
  for (const item of items) {
    if (item.answer === 'Sí') points += 100;
    else if (item.answer === 'Parcial') points += 50;
    else if (item.answer === 'Pendiente') points += 25;
  }
  return Math.round(points / items.length);
}

export function gradeFromScore(score: number): RiskGrade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export function computeVendorRiskScores(params: {
  tier: VendorTier;
  dataClassification: DataClassification;
  technicalScore: number | null;
  questionnaireScore: number;
  kevCount: number;
}): {
  inherentRiskScore: number;
  residualRiskScore: number;
  residualRiskLevel: 'Crítico' | 'Alto' | 'Medio' | 'Bajo';
} {
  // Higher inherentRiskScore = higher business impact (0-100)
  const tierImpact = params.tier === 'Tier 1' ? 55 : params.tier === 'Tier 2' ? 35 : 18;
  const dataImpact =
    params.dataClassification === 'Regulada (PII/PCI)'
      ? 45
      : params.dataClassification === 'Confidencial'
        ? 34
        : params.dataClassification === 'Interna'
          ? 20
          : 8;
  const inherentRiskScore = Math.min(100, tierImpact + dataImpact);

  // Control effectiveness combines real OSINT technical posture (65%) + questionnaire (35%)
  const controlScore =
    params.technicalScore !== null
      ? params.technicalScore * 0.65 + params.questionnaireScore * 0.35
      : params.questionnaireScore;
  const controlGap = Math.max(0, 100 - controlScore) / 100;

  // Residual risk rises with inherent risk, control gaps, and active CISA KEVs
  const residualRiskScore = Math.min(
    100,
    Math.max(5, Math.round(inherentRiskScore * (0.25 + 0.75 * controlGap) + params.kevCount * 10))
  );

  const residualRiskLevel: 'Crítico' | 'Alto' | 'Medio' | 'Bajo' =
    residualRiskScore >= 72
      ? 'Crítico'
      : residualRiskScore >= 52
        ? 'Alto'
        : residualRiskScore >= 32
          ? 'Medio'
          : 'Bajo';

  return { inherentRiskScore, residualRiskScore, residualRiskLevel };
}

// ====================================================
// 7. DARK WEB & INFOSTEALERS (HUDSON ROCK CAVALIER)
// ====================================================
interface RawPasswordStatBucket {
  qty?: number;
  perc?: number;
}
interface RawPasswordStats {
  totalPass?: number;
  has_stats?: boolean;
  too_weak?: RawPasswordStatBucket;
  weak?: RawPasswordStatBucket;
  medium?: RawPasswordStatBucket;
  strong?: RawPasswordStatBucket;
}

function parsePasswordStats(raw?: RawPasswordStats): DarkWebInfostealerInfo['employeePasswords'] {
  if (!raw || !raw.has_stats || !Number(raw.totalPass ?? 0)) return null;
  return {
    total: Number(raw.totalPass ?? 0) || 0,
    tooWeakQty: Number(raw.too_weak?.qty ?? 0) || 0,
    tooWeakPct: Number(raw.too_weak?.perc ?? 0) || 0,
    weakQty: Number(raw.weak?.qty ?? 0) || 0,
    weakPct: Number(raw.weak?.perc ?? 0) || 0,
    mediumQty: Number(raw.medium?.qty ?? 0) || 0,
    mediumPct: Number(raw.medium?.perc ?? 0) || 0,
    strongQty: Number(raw.strong?.qty ?? 0) || 0,
    strongPct: Number(raw.strong?.perc ?? 0) || 0,
  };
}

export async function fetchDarkWebInfostealers(
  domain: string | null,
  env?: WorkerEnv
): Promise<DarkWebInfostealerInfo> {
  const empty: DarkWebInfostealerInfo = {
    available: false,
    source: 'Hudson Rock Cavalier',
    stealersCount: 0,
    employeesCompromised: 0,
    usersCompromised: 0,
    thirdPartyDomains: 0,
    totalCorporateServices: 0,
    totalUrls: 0,
    lastStealerDate: null,
    lastEmployeeCompromised: null,
    lastUserCompromised: null,
    topStealers: [],
    stealerFamilies: [],
    employeeUrls: [],
    userUrls: [],
    thirdPartyList: [],
    applications: [],
    employeePasswords: null,
    userPasswords: null,
    antiviruses: null,
    exposedAccountsTotal: 0,
    exposedAccounts: [],
    summary: domain
      ? 'Sin datos de infostealers disponibles en esta consulta.'
      : 'La inteligencia de infostealers por dominio solo aplica a activos tipo dominio.',
  };
  if (!domain) return empty;

  const [cfg, combCfg] = env
    ? await Promise.all([
        getProviderById(env, 'darkweb_hudsonrock'),
        getProviderById(env, 'darkweb_proxynova_comb'),
      ])
    : [null, null];

  const normalizedDomain = domain.trim().toLowerCase();

  // Fetch Hudson Rock Cavalier & ProxyNova COMB (strictly redacting passwords server-side) in parallel
  const [hudsonRes, combRes] = await Promise.all([
    (async () => {
      if (cfg && !cfg.enabled) return null;
      const url = cfg?.endpointTemplate
        ? buildProviderUrl(cfg.endpointTemplate, { domain: normalizedDomain })
        : `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=${encodeURIComponent(normalizedDomain)}`;
      try {
        const res = await fetchTimed(url, { headers: { Accept: 'application/json' } }, cfg?.timeoutMs || 6500);
        if (!res.ok) return null;
        return (await res.json()) as {
          total?: number;
          employees?: number;
          users?: number;
          third_parties?: number;
          totalUrls?: number;
          totalCorporateServices?: number;
          last_employee_compromised?: string | null;
          last_user_compromised?: string | null;
          stealerFamilies?: Record<string, number>;
          stealers?: Array<{ stealer_family?: string; date_compromised?: string }>;
          data?: {
            employees_urls?: Array<{ occurrence?: number; type?: string; url?: string }>;
            clients_urls?: Array<{ occurrence?: number; type?: string; url?: string }>;
          };
          thirdPartyDomains?: Array<{ occurrence?: number; domain?: string }>;
          applications?: Array<{ keyword?: string } | string>;
          employeePasswords?: RawPasswordStats;
          userPasswords?: RawPasswordStats;
          antiviruses?: {
            total?: number;
            found?: number;
            not_found?: number;
            free?: number;
            list?: Array<{ count?: number; name?: string }>;
          };
          message?: string;
        };
      } catch {
        return null;
      }
    })(),

    (async () => {
      if (combCfg && !combCfg.enabled) return { total: 0, accounts: [] as Array<{ email: string; username: string; source: 'ProxyNova COMB' }> };
      const combUrl = combCfg?.endpointTemplate
        ? buildProviderUrl(combCfg.endpointTemplate, { domain: normalizedDomain })
        : `https://api.proxynova.com/comb?query=${encodeURIComponent(`@${normalizedDomain}`)}&start=0&limit=60`;
      try {
        const res = await fetchTimed(combUrl, { headers: { Accept: 'application/json' } }, combCfg?.timeoutMs || 6500);
        if (!res.ok) return { total: 0, accounts: [] as Array<{ email: string; username: string; source: 'ProxyNova COMB' }> };
        const json = (await res.json()) as { count?: number; lines?: unknown[] };
        const lines = Array.isArray(json.lines) ? json.lines : [];
        const seen = new Set<string>();
        const accounts: Array<{ email: string; username: string; source: 'ProxyNova COMB' }> = [];
        const emailRegex = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;

        for (const rawLine of lines) {
          if (typeof rawLine !== 'string') continue;
          // STRICT SECURITY: Immediately strip and discard any password/credential after ':' or ';'
          const colonIdx = rawLine.indexOf(':');
          const semiIdx = rawLine.indexOf(';');
          let cutIdx = -1;
          if (colonIdx >= 0 && semiIdx >= 0) cutIdx = Math.min(colonIdx, semiIdx);
          else cutIdx = Math.max(colonIdx, semiIdx);

          const candidate = (cutIdx >= 0 ? rawLine.slice(0, cutIdx) : rawLine).trim().toLowerCase();
          if (!emailRegex.test(candidate)) continue;
          const atIdx = candidate.indexOf('@');
          const hostPart = candidate.slice(atIdx + 1);
          if (hostPart !== normalizedDomain && !hostPart.endsWith(`.${normalizedDomain}`)) continue;
          if (seen.has(candidate)) continue;
          seen.add(candidate);
          accounts.push({
            email: candidate,
            username: candidate.slice(0, atIdx),
            source: 'ProxyNova COMB',
          });
          if (accounts.length >= 60) break;
        }

        const total = Math.max(accounts.length, Number(json.count ?? 0) || 0);
        return { total, accounts };
      } catch {
        return { total: 0, accounts: [] as Array<{ email: string; username: string; source: 'ProxyNova COMB' }> };
      }
    })(),
  ]);

  if (!hudsonRes && combRes.accounts.length === 0) {
    return empty;
  }

  const data = hudsonRes || {};
  const employeesCompromised = Number(data.employees ?? 0) || 0;
  const usersCompromised = Number(data.users ?? 0) || 0;
  const thirdPartyDomains = Number(data.third_parties ?? 0) || 0;

  const employeeUrls = (Array.isArray(data.data?.employees_urls) ? data.data!.employees_urls! : [])
    .filter((u) => typeof u?.url === 'string' && u.url.trim().length > 0)
    .map((u) => ({
      url: String(u.url).trim().slice(0, 260),
      occurrence: Number(u.occurrence ?? 1) || 1,
      type: String(u.type || 'Employee'),
    }))
    .sort((a, b) => b.occurrence - a.occurrence)
    .slice(0, 30);

  const userUrls = (Array.isArray(data.data?.clients_urls) ? data.data!.clients_urls! : [])
    .filter((u) => typeof u?.url === 'string' && u.url.trim().length > 0)
    .map((u) => ({
      url: String(u.url).trim().slice(0, 260),
      occurrence: Number(u.occurrence ?? 1) || 1,
      type: String(u.type || 'User'),
    }))
    .sort((a, b) => b.occurrence - a.occurrence)
    .slice(0, 30);

  const thirdPartyList = (Array.isArray(data.thirdPartyDomains) ? data.thirdPartyDomains : [])
    .filter((t) => typeof t?.domain === 'string' && t.domain.trim().length > 0)
    .map((t) => ({
      domain: String(t.domain).trim().slice(0, 140),
      occurrence: Number(t.occurrence ?? 1) || 1,
    }))
    .sort((a, b) => b.occurrence - a.occurrence)
    .slice(0, 30);

  const applications = (Array.isArray(data.applications) ? data.applications : [])
    .map((a) => (typeof a === 'string' ? a : a?.keyword || ''))
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 16);

  const stealerFamilies: Array<{ name: string; count: number }> = [];
  if (data.stealerFamilies && typeof data.stealerFamilies === 'object') {
    for (const [name, rawCount] of Object.entries(data.stealerFamilies)) {
      const keyLower = name.toLowerCase();
      const count = Number(rawCount ?? 0) || 0;
      if (keyLower === 'total' || count <= 0) continue;
      stealerFamilies.push({ name: name.trim(), count });
    }
    stealerFamilies.sort((a, b) => b.count - a.count);
  } else if (Array.isArray(data.stealers)) {
    const counts = new Map<string, number>();
    for (const s of data.stealers) {
      if (s?.stealer_family && s.stealer_family !== 'Unknown') {
        counts.set(s.stealer_family, (counts.get(s.stealer_family) || 0) + 1);
      }
    }
    for (const [name, count] of counts.entries()) {
      stealerFamilies.push({ name, count });
    }
    stealerFamilies.sort((a, b) => b.count - a.count);
  }

  const topStealers = stealerFamilies
    .filter((f) => f.name.toUpperCase() !== 'UNKNOWN')
    .slice(0, 6)
    .map((f) => f.name);

  const totalUrls = Number(data.totalUrls ?? 0) || employeeUrls.length + userUrls.length;
  const totalCorporateServices =
    Number(data.totalCorporateServices ?? 0) || employeeUrls.length || totalUrls;

  const stealersCount =
    Number(data.total ?? 0) ||
    employeesCompromised + usersCompromised + thirdPartyDomains;

  const lastEmployeeCompromised = data.last_employee_compromised || null;
  const lastUserCompromised = data.last_user_compromised || null;
  const lastStealerDate =
    lastEmployeeCompromised ||
    lastUserCompromised ||
    (Array.isArray(data.stealers) ? data.stealers[0]?.date_compromised : null) ||
    null;

  const antiviruses =
    data.antiviruses && Number(data.antiviruses.total ?? 0) > 0
      ? {
          total: Number(data.antiviruses.total ?? 0) || 0,
          foundPct: Number(data.antiviruses.found ?? 0) || 0,
          notFoundPct: Number(data.antiviruses.not_found ?? 0) || 0,
          freePct: Number(data.antiviruses.free ?? 0) || 0,
          topList: (Array.isArray(data.antiviruses.list) ? data.antiviruses.list : [])
            .filter((a) => typeof a?.name === 'string' && Number(a?.count ?? 0) > 0)
            .map((a) => ({ name: String(a.name).trim(), count: Number(a.count ?? 0) }))
            .sort((a, b) => b.count - a.count)
            .slice(0, 8),
        }
      : null;

  const summary =
    employeesCompromised > 0 || usersCompromised > 0 || thirdPartyDomains > 0 || combRes.total > 0
      ? `Hudson Rock reporta ${employeesCompromised} empleado(s), ${usersCompromised} usuario(s) y ${thirdPartyDomains} tercero(s) por infostealers${combRes.total > 0 ? `; ${combRes.total} correo(s) corporativo(s) identificados en filtraciones históricas (sin credenciales)` : ''}.`
      : 'Sin infecciones de infostealers ni correos corporativos expuestos detectados.';

  return {
    available: true,
    source: 'Hudson Rock Cavalier',
    stealersCount,
    employeesCompromised,
    usersCompromised,
    thirdPartyDomains,
    totalCorporateServices,
    totalUrls,
    lastStealerDate,
    lastEmployeeCompromised,
    lastUserCompromised,
    topStealers,
    stealerFamilies: stealerFamilies.slice(0, 12),
    employeeUrls,
    userUrls,
    thirdPartyList,
    applications,
    employeePasswords: parsePasswordStats(data.employeePasswords),
    userPasswords: parsePasswordStats(data.userPasswords),
    antiviruses,
    exposedAccountsTotal: combRes.total,
    exposedAccounts: combRes.accounts,
    summary,
  };
}

// ====================================================
// 7B. ON-DEMAND CORPORATE EMAIL / USERNAME VERIFICATION
// (Hudson Rock Cavalier + XposedOrNot + LeakCheck Public)
// Strictly NO passwords or plaintext credentials returned.
// ====================================================
export async function checkDarkWebIdentity(rawQuery: string): Promise<DarkWebIdentityCheckResult> {
  const query = rawQuery.trim().toLowerCase();
  if (query.length < 3 || query.length > 120) {
    throw new Error('Ingresa un correo electrónico o nombre de usuario válido (3 a 120 caracteres).');
  }

  const isEmail = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(query);
  const isUsername = /^[a-z0-9._-]{3,64}$/.test(query);
  if (!isEmail && !isUsername) {
    throw new Error('Formato inválido. Usa un correo (ej. usuario@dominio.com) o un nombre de usuario alfanumérico.');
  }

  const queryType: 'email' | 'username' = isEmail ? 'email' : 'username';
  const checkedAt = new Date().toISOString();

  const [hudsonRock, xposedOrNot, leakCheck] = await Promise.all([
    // 1. Hudson Rock Cavalier search-by-email / search-by-username
    (async () => {
      const endpoint = isEmail
        ? `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=${encodeURIComponent(query)}`
        : `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username=${encodeURIComponent(query)}`;
      try {
        const res = await fetchTimed(endpoint, { headers: { Accept: 'application/json' } }, 6500);
        if (!res.ok) {
          return {
            checked: false,
            compromised: false,
            message: `Hudson Rock respondió HTTP ${res.status}.`,
            totalCorporateServices: 0,
            totalUserServices: 0,
            stealers: [],
          };
        }
        const json = (await res.json()) as {
          message?: string;
          total_corporate_services?: number;
          total_user_services?: number;
          stealers?: Array<{
            date_compromised?: string | null;
            stealer_family?: string | null;
            computer_name?: string | null;
            operating_system?: string | null;
            ip?: string | null;
            antiviruses?: string[] | string;
            top_logins?: string[];
            // Explicitly NEVER read top_passwords
          }>;
        };

        const rawStealers = Array.isArray(json.stealers) ? json.stealers : [];
        const stealers = rawStealers.slice(0, 15).map((s) => ({
          dateCompromised: s?.date_compromised ? String(s.date_compromised) : null,
          stealerFamily: s?.stealer_family ? String(s.stealer_family) : null,
          computerName: s?.computer_name ? String(s.computer_name).slice(0, 80) : null,
          operatingSystem: s?.operating_system ? String(s.operating_system).slice(0, 100) : null,
          ip: s?.ip ? String(s.ip).slice(0, 60) : null,
          antiviruses: Array.isArray(s?.antiviruses)
            ? s.antiviruses.map(String).slice(0, 8)
            : typeof s?.antiviruses === 'string' && s.antiviruses.trim()
              ? [s.antiviruses.trim()]
              : [],
          topLogins: Array.isArray(s?.top_logins)
            ? s.top_logins.map((l) => String(l).slice(0, 120)).slice(0, 10)
            : [],
        }));

        const totalCorp = Number(json.total_corporate_services ?? 0) || 0;
        const totalUser = Number(json.total_user_services ?? 0) || 0;
        const compromised = stealers.length > 0 || totalCorp > 0 || totalUser > 0;

        return {
          checked: true,
          compromised,
          message: compromised
            ? `Se detectaron ${stealers.length || 1} infección(es) por infostealer asociadas a esta identidad en Hudson Rock.`
            : 'Sin infecciones de infostealers registradas en Hudson Rock para esta identidad.',
          totalCorporateServices: totalCorp,
          totalUserServices: totalUser,
          stealers,
        };
      } catch {
        return {
          checked: false,
          compromised: false,
          message: 'No se pudo consultar Hudson Rock en este momento.',
          totalCorporateServices: 0,
          totalUserServices: 0,
          stealers: [],
        };
      }
    })(),

    // 2. XposedOrNot email breach lookup
    (async () => {
      if (!isEmail) return { checked: false, breachCount: 0, breaches: [] as string[] };
      try {
        const res = await fetchTimed(
          `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(query)}`,
          { headers: { Accept: 'application/json' } },
          6000
        );
        if (res.status === 404) {
          return { checked: true, breachCount: 0, breaches: [] as string[] };
        }
        if (!res.ok) return { checked: false, breachCount: 0, breaches: [] as string[] };
        const json = (await res.json()) as { breaches?: unknown; Error?: string };
        if (json.Error) return { checked: true, breachCount: 0, breaches: [] as string[] };
        const flat: string[] = [];
        if (Array.isArray(json.breaches)) {
          for (const item of json.breaches) {
            if (Array.isArray(item)) {
              for (const b of item) if (typeof b === 'string' && b.trim()) flat.push(b.trim());
            } else if (typeof item === 'string' && item.trim()) {
              flat.push(item.trim());
            }
          }
        }
        const unique = Array.from(new Set(flat)).slice(0, 40);
        return { checked: true, breachCount: unique.length, breaches: unique };
      } catch {
        return { checked: false, breachCount: 0, breaches: [] as string[] };
      }
    })(),

    // 3. LeakCheck Public API (metadata only, zero credentials)
    (async () => {
      try {
        const res = await fetchTimed(
          `https://leakcheck.io/api/public?check=${encodeURIComponent(query)}`,
          { headers: { Accept: 'application/json' } },
          6000
        );
        if (!res.ok) {
          return {
            checked: false,
            foundCount: 0,
            exposedFields: [] as string[],
            sources: [] as Array<{ name: string; date: string | null }>,
          };
        }
        const json = (await res.json()) as {
          success?: boolean;
          found?: number;
          fields?: unknown[];
          sources?: Array<{ name?: string; date?: string | null }>;
        };
        const foundCount = Number(json.found ?? 0) || 0;
        const exposedFields = (Array.isArray(json.fields) ? json.fields : [])
          .filter((f): f is string => typeof f === 'string' && f.trim().length > 0)
          .slice(0, 20);
        const sources = (Array.isArray(json.sources) ? json.sources : [])
          .filter((s) => typeof s?.name === 'string' && s.name.trim().length > 0)
          .map((s) => ({
            name: String(s.name).trim().slice(0, 100),
            date: s.date ? String(s.date).slice(0, 20) : null,
          }))
          .slice(0, 25);

        return { checked: true, foundCount, exposedFields, sources };
      } catch {
        return {
          checked: false,
          foundCount: 0,
          exposedFields: [] as string[],
          sources: [] as Array<{ name: string; date: string | null }>,
        };
      }
    })(),
  ]);

  return {
    query,
    queryType,
    checkedAt,
    hudsonRock,
    xposedOrNot,
    leakCheck,
  };
}

// ====================================================
// 8. MOZILLA MDN HTTP OBSERVATORY v2 & HSTS PRELOAD
// ====================================================
export async function fetchWebObservatoryAndPreload(
  domain: string | null,
  env?: WorkerEnv
): Promise<WebObservatoryInfo> {
  const result: WebObservatoryInfo = {
    observatoryAvailable: false,
    grade: null,
    score: null,
    testsPassed: 0,
    testsFailed: 0,
    testsQuantity: 0,
    detailsUrl: null,
    hstsPreloadStatus: 'unavailable',
  };
  if (!domain) return result;

  const [obsCfg, hstsCfg] = env
    ? await Promise.all([getProviderById(env, 'web_observatory'), getProviderById(env, 'hsts_preload')])
    : [null, null];

  await Promise.all([
    // Mozilla MDN HTTP Observatory v2 (POST)
    (async () => {
      if (obsCfg && !obsCfg.enabled) return;
      const url = obsCfg?.endpointTemplate
        ? buildProviderUrl(obsCfg.endpointTemplate, { domain })
        : `https://observatory-api.mdn.mozilla.net/api/v2/scan?host=${encodeURIComponent(domain)}`;
      try {
        const res = await fetchTimed(
          url,
          { method: 'POST', headers: { Accept: 'application/json' } },
          obsCfg?.timeoutMs || 7500
        );
        if (!res.ok) return;
        const json = (await res.json()) as {
          grade?: string;
          score?: number;
          tests_passed?: number;
          tests_failed?: number;
          tests_quantity?: number;
          details_url?: string;
        };
        if (typeof json.score === 'number' && json.grade) {
          result.observatoryAvailable = true;
          result.grade = String(json.grade);
          result.score = Math.max(0, Math.min(100, Math.round(json.score)));
          result.testsPassed = Number(json.tests_passed ?? 0);
          result.testsFailed = Number(json.tests_failed ?? 0);
          result.testsQuantity = Number(json.tests_quantity ?? result.testsPassed + result.testsFailed);
          result.detailsUrl = json.details_url || `https://developer.mozilla.org/en-US/observatory/analyze?host=${encodeURIComponent(domain)}`;
        }
      } catch {
        // Optional signal
      }
    })(),

    // HSTS Preload List API v2
    (async () => {
      if (hstsCfg && !hstsCfg.enabled) return;
      const url = hstsCfg?.endpointTemplate
        ? buildProviderUrl(hstsCfg.endpointTemplate, { domain })
        : `https://hstspreload.org/api/v2/status?domain=${encodeURIComponent(domain)}`;
      try {
        const res = await fetchTimed(url, { headers: { Accept: 'application/json' } }, hstsCfg?.timeoutMs || 5000);
        if (!res.ok) return;
        const json = (await res.json()) as { status?: string };
        const st = (json.status || '').toLowerCase();
        if (st === 'preloaded') result.hstsPreloadStatus = 'preloaded';
        else if (st === 'pending') result.hstsPreloadStatus = 'pending';
        else result.hstsPreloadStatus = 'unknown';
      } catch {
        // Optional signal
      }
    })(),
  ]);

  return result;
}

// ====================================================
// 9. RIPESTAT RPKI VALIDATION & MTA-STS / BIMI SIGNALS
// ====================================================
export async function fetchRpkiAndAdvancedSignals(params: {
  domain: string | null;
  bgpPrefix: string | null;
  bgpAsns: string[];
  env?: WorkerEnv;
  queryDohTxt: (name: string) => Promise<string[]>;
}): Promise<AdvancedNetworkSignals> {
  const { domain, bgpPrefix, bgpAsns, env, queryDohTxt } = params;
  const primaryAsn = bgpAsns[0]?.replace(/^AS/i, '') || null;

  const signals: AdvancedNetworkSignals = {
    rpkiStatus: 'unavailable',
    rpkiPrefix: bgpPrefix,
    rpkiAsn: primaryAsn ? `AS${primaryAsn}` : null,
    mtaStsPresent: false,
    mtaStsRecord: null,
    bimiPresent: false,
    bimiRecord: null,
  };

  await Promise.all([
    // RIPEstat RPKI Validation (BGP Origin Validation / ROA)
    (async () => {
      if (!bgpPrefix || !primaryAsn) return;
      const cfg = env ? await getProviderById(env, 'rpki_ripestat') : null;
      if (cfg && !cfg.enabled) return;
      const url = cfg?.endpointTemplate
        ? buildProviderUrl(cfg.endpointTemplate, { asn: primaryAsn, prefix: bgpPrefix })
        : `https://stat.ripe.net/data/rpki-validation/data.json?resource=${encodeURIComponent(primaryAsn)}&prefix=${encodeURIComponent(bgpPrefix)}`;
      try {
        const res = await fetchTimed(url, { headers: { Accept: 'application/json' } }, cfg?.timeoutMs || 5500);
        if (!res.ok) return;
        const json = (await res.json()) as { data?: { status?: string } };
        const st = (json.data?.status || '').toLowerCase();
        if (st === 'valid') signals.rpkiStatus = 'valid';
        else if (st.startsWith('invalid')) signals.rpkiStatus = 'invalid';
        else if (st === 'unknown') signals.rpkiStatus = 'unknown';
      } catch {
        // Optional signal
      }
    })(),

    // MTA-STS (_mta-sts.<domain> TXT)
    (async () => {
      if (!domain) return;
      try {
        const records = await queryDohTxt(`_mta-sts.${domain}`);
        const found = records.find((r) => r.toLowerCase().includes('v=stsv1')) || null;
        if (found) {
          signals.mtaStsPresent = true;
          signals.mtaStsRecord = found;
        }
      } catch {
        // ignore
      }
    })(),

    // BIMI (default._bimi.<domain> TXT)
    (async () => {
      if (!domain) return;
      try {
        const records = await queryDohTxt(`default._bimi.${domain}`);
        const found = records.find((r) => r.toLowerCase().includes('v=bimi1')) || null;
        if (found) {
          signals.bimiPresent = true;
          signals.bimiRecord = found;
        }
      } catch {
        // ignore
      }
    })(),
  ]);

  return signals;
}
