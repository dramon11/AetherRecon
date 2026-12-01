import type {
  AuthUser,
  OsintProviderCategory,
  OsintProviderConfig,
  OsintProviderTestResult,
  SecretServiceStatus,
} from '../shared/types.ts';
import type { WorkerEnv } from './types.ts';
import { isPrivateOrReservedIpv4, isValidIpv4 } from './validation.ts';

interface DefaultProviderDef {
  id: string;
  category: OsintProviderCategory;
  name: string;
  description: string;
  defaultEndpoint: string;
  placeholders: string[];
  priority: number;
  timeoutMs: number;
  testSample: Record<string, string>;
  acceptHeader?: string;
  method?: 'GET' | 'POST';
}

export const DEFAULT_OSINT_PROVIDERS: DefaultProviderDef[] = [
  // Geolocalización y ASN (orden de cascada)
  {
    id: 'geo_geojs',
    category: 'geo',
    name: 'GeoJS (IP Geo & ASN)',
    description: 'Geolocalización rápida sin límite compartido en Cloudflare Workers (país, ciudad, ASN y organización).',
    defaultEndpoint: 'https://get.geojs.io/v1/ip/geo/{ip}.json',
    placeholders: ['{ip}'],
    priority: 1,
    timeoutMs: 4500,
    testSample: { ip: '8.8.8.8' },
  },
  {
    id: 'geo_ripestat_maxmind',
    category: 'geo',
    name: 'RIPEstat MaxMind GeoLite',
    description: 'Respaldo oficial de RIPE NCC con país, ciudad y coordenadas.',
    defaultEndpoint: 'https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource={ip}',
    placeholders: ['{ip}'],
    priority: 2,
    timeoutMs: 5000,
    testSample: { ip: '8.8.8.8' },
  },
  {
    id: 'geo_ipwho',
    category: 'geo',
    name: 'ipwho.is',
    description: 'Proveedor de geolocalización y ASN (puede limitarse por IP compartida en edge).',
    defaultEndpoint: 'https://ipwho.is/{ip}',
    placeholders: ['{ip}'],
    priority: 3,
    timeoutMs: 4500,
    testSample: { ip: '8.8.8.8' },
  },
  {
    id: 'geo_ipinfo',
    category: 'geo',
    name: 'ipinfo.io',
    description: 'Proveedor alternativo de geolocalización IP/ASN.',
    defaultEndpoint: 'https://ipinfo.io/{ip}/json',
    placeholders: ['{ip}'],
    priority: 4,
    timeoutMs: 4500,
    testSample: { ip: '8.8.8.8' },
  },
  {
    id: 'geo_ripestat_rir',
    category: 'geo',
    name: 'RIPEstat RIR-Geo',
    description: 'Respaldo autoritativo por delegación RIR para país cuando otros proveedores fallan.',
    defaultEndpoint: 'https://stat.ripe.net/data/rir-geo/data.json?resource={ip}',
    placeholders: ['{ip}'],
    priority: 5,
    timeoutMs: 4500,
    testSample: { ip: '8.8.8.8' },
  },

  // DNS-over-HTTPS (DoH)
  {
    id: 'doh_google',
    category: 'doh',
    name: 'Google Public DoH',
    description: 'Resolución DNS sobre HTTPS primaria (A, AAAA, MX, TXT, NS, CNAME, CAA, DS, SPF/DMARC).',
    defaultEndpoint: 'https://dns.google/resolve?name={domain}&type={type}',
    placeholders: ['{domain}', '{type}'],
    priority: 1,
    timeoutMs: 4500,
    testSample: { domain: 'cloudflare.com', type: 'A' },
    acceptHeader: 'application/dns-json',
  },
  {
    id: 'doh_cloudflare',
    category: 'doh',
    name: 'Cloudflare DoH',
    description: 'Resolución DNS sobre HTTPS secundaria (respaldo automático).',
    defaultEndpoint: 'https://cloudflare-dns.com/dns-query?name={domain}&type={type}',
    placeholders: ['{domain}', '{type}'],
    priority: 2,
    timeoutMs: 4500,
    testSample: { domain: 'cloudflare.com', type: 'A' },
    acceptHeader: 'application/dns-json',
  },

  // Puertos, CVEs y Vulnerabilidades
  {
    id: 'shodan_internetdb',
    category: 'vuln',
    name: 'Shodan InternetDB',
    description: 'Puertos abiertos, hostnames, CPEs, etiquetas y CVEs públicos por dirección IP.',
    defaultEndpoint: 'https://internetdb.shodan.io/{ip}',
    placeholders: ['{ip}'],
    priority: 1,
    timeoutMs: 6000,
    testSample: { ip: '1.1.1.1' },
  },
  {
    id: 'cisa_kev',
    category: 'vuln',
    name: 'CISA KEV Catalog',
    description: 'Catálogo oficial CISA de vulnerabilidades activamente explotadas.',
    defaultEndpoint: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    placeholders: [],
    priority: 2,
    timeoutMs: 8000,
    testSample: {},
  },
  {
    id: 'first_epss',
    category: 'vuln',
    name: 'FIRST EPSS API',
    description: 'Probabilidad de explotación de CVEs en los próximos 30 días y percentil global.',
    defaultEndpoint: 'https://api.first.org/data/v1/epss?cve={cve}',
    placeholders: ['{cve}'],
    priority: 3,
    timeoutMs: 5500,
    testSample: { cve: 'CVE-2021-44228' },
  },
  {
    id: 'nmap_hackertarget',
    category: 'vuln',
    name: 'HackerTarget Nmap Scanner',
    description: 'Escáner alternativo de puertos TCP (Nmap) que distingue estado Abierto, Filtrado y Cerrado.',
    defaultEndpoint: 'https://api.hackertarget.com/nmap/?q={ip}',
    placeholders: ['{ip}'],
    priority: 4,
    timeoutMs: 8000,
    testSample: { ip: '1.1.1.1' },
  },
  {
    id: 'darkweb_hudsonrock',
    category: 'vuln',
    name: 'Hudson Rock Cavalier (Dark Web)',
    description: 'Detección de infostealers, empleados/usuarios comprometidos y credenciales filtradas en dark web.',
    defaultEndpoint: 'https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={domain}',
    placeholders: ['{domain}'],
    priority: 5,
    timeoutMs: 6000,
    testSample: { domain: 'example.com' },
  },
  {
    id: 'feed_openphish',
    category: 'vuln',
    name: 'OpenPhish Threat Feed',
    description: 'Feed gratuito en tiempo real de sitios y dominios de phishing activo.',
    defaultEndpoint: 'https://openphish.com/feed.txt',
    placeholders: [],
    priority: 6,
    timeoutMs: 8000,
    testSample: {},
  },
  {
    id: 'darkweb_proxynova_comb',
    category: 'vuln',
    name: 'ProxyNova COMB (Correos Expuestos sin Credenciales)',
    description: 'Identifica correos y usuarios corporativos presentes en filtraciones históricas (las contraseñas se descartan en el servidor).',
    defaultEndpoint: 'https://api.proxynova.com/comb?query=@{domain}&start=0&limit=60',
    placeholders: ['{domain}'],
    priority: 7,
    timeoutMs: 6500,
    testSample: { domain: 'example.com' },
  },

  // Subdominios, Certificados, RDAP, Web Observatory y BGP/RPKI
  {
    id: 'ct_crtsh',
    category: 'recon',
    name: 'crt.sh (Certificate Transparency)',
    description: 'Enumeración pasiva de subdominios e historial SSL/TLS vía logs CT.',
    defaultEndpoint: 'https://crt.sh/?q=%25.{domain}&output=json',
    placeholders: ['{domain}'],
    priority: 1,
    timeoutMs: 6500,
    testSample: { domain: 'example.com' },
  },
  {
    id: 'sub_hackertarget',
    category: 'recon',
    name: 'HackerTarget Hostsearch',
    description: 'Enumeración pasiva de subdominios como respaldo de crt.sh.',
    defaultEndpoint: 'https://api.hackertarget.com/hostsearch/?q={domain}',
    placeholders: ['{domain}'],
    priority: 2,
    timeoutMs: 5500,
    testSample: { domain: 'example.com' },
  },
  {
    id: 'rdap_org',
    category: 'recon',
    name: 'RDAP Bootstrap (rdap.org)',
    description: 'Consulta oficial RDAP de registrador, fechas de expiración, Transfer Lock y DNSSEC.',
    defaultEndpoint: 'https://rdap.org/domain/{domain}',
    placeholders: ['{domain}'],
    priority: 3,
    timeoutMs: 6000,
    testSample: { domain: 'cloudflare.com' },
    acceptHeader: 'application/rdap+json, application/json',
  },
  {
    id: 'bgp_ripestat',
    category: 'recon',
    name: 'RIPEstat BGP Network Info',
    description: 'Prefijos anunciados, ASNs y telemetría de enrutamiento BGP.',
    defaultEndpoint: 'https://stat.ripe.net/data/network-info/data.json?resource={ip}',
    placeholders: ['{ip}'],
    priority: 4,
    timeoutMs: 5500,
    testSample: { ip: '1.1.1.1' },
  },
  {
    id: 'web_observatory',
    category: 'recon',
    name: 'Mozilla MDN HTTP Observatory v2',
    description: 'Calificación oficial web A+ a F evaluando CSP, HSTS, cookies, SRI y redirecciones HTTPS.',
    defaultEndpoint: 'https://observatory-api.mdn.mozilla.net/api/v2/scan?host={domain}',
    placeholders: ['{domain}'],
    priority: 5,
    timeoutMs: 7500,
    testSample: { domain: 'mozilla.org' },
    method: 'POST',
  },
  {
    id: 'hsts_preload',
    category: 'recon',
    name: 'HSTS Preload List API v2',
    description: 'Verifica si el dominio está blindado en la lista HSTS Preload de navegadores modernos.',
    defaultEndpoint: 'https://hstspreload.org/api/v2/status?domain={domain}',
    placeholders: ['{domain}'],
    priority: 6,
    timeoutMs: 5000,
    testSample: { domain: 'google.com' },
  },
  {
    id: 'rpki_ripestat',
    category: 'recon',
    name: 'RIPEstat RPKI Validation',
    description: 'Validación criptográfica RPKI/ROA del prefijo BGP contra secuestro de rutas.',
    defaultEndpoint: 'https://stat.ripe.net/data/rpki-validation/data.json?resource={asn}&prefix={prefix}',
    placeholders: ['{asn}', '{prefix}'],
    priority: 7,
    timeoutMs: 5500,
    testSample: { asn: '13335', prefix: '1.1.1.0/24' },
  },
];

const DEFAULT_MAP = new Map(DEFAULT_OSINT_PROVIDERS.map((p) => [p.id, p]));

interface ProviderDbRow {
  id: string;
  category: string;
  name: string;
  description: string;
  endpoint_template: string;
  default_endpoint: string;
  enabled: number;
  priority: number;
  timeout_ms: number;
  updated_by: string | null;
  updated_at: string;
}

let tableEnsured = false;
let cachedProviders: { expiresAt: number; list: OsintProviderConfig[] } | null = null;

export function invalidateProviderCache(): void {
  cachedProviders = null;
}

export async function ensureOsintProvidersTable(env: WorkerEnv): Promise<void> {
  if (tableEnsured) return;
  try {
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS osint_providers (
        id TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        endpoint_template TEXT NOT NULL,
        default_endpoint TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        priority INTEGER NOT NULL DEFAULT 10,
        timeout_ms INTEGER NOT NULL DEFAULT 5000,
        updated_by TEXT,
        updated_at TEXT NOT NULL
      )`
    ).run();
    tableEnsured = true;
  } catch {
    // Graceful fallback if DB is read-only or unavailable
  }
}

export function buildProviderUrl(template: string, params: Record<string, string>): string {
  let out = template;
  for (const [k, v] of Object.entries(params)) {
    out = out.replaceAll(`{${k}}`, encodeURIComponent(v));
  }
  return out;
}

/**
 * Validates that an admin-configured OSINT API endpoint template uses HTTPS and points
 * exclusively to a public Internet host (blocks loopback, private RFC1918, link-local,
 * cloud metadata IPs, and non-HTTPS schemes).
 */
export function validateOsintEndpointUrl(template: string): { ok: true } | { ok: false; error: string } {
  const trimmed = template.trim();
  if (!trimmed || trimmed.length > 400) {
    return { ok: false, error: 'La URL del proveedor debe tener entre 1 y 400 caracteres.' };
  }
  const sampleUrl = buildProviderUrl(trimmed, {
    ip: '8.8.8.8',
    domain: 'example.com',
    type: 'A',
    cve: 'CVE-2021-44228',
    asn: '13335',
    prefix: '1.1.1.0/24',
  });

  let parsed: URL;
  try {
    parsed = new URL(sampleUrl);
  } catch {
    return { ok: false, error: 'URL inválida. Verifica el formato https://...' };
  }

  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Solo se permiten endpoints externos con protocolo HTTPS.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'No incluyas credenciales embebidas dentro de la URL.' };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal' ||
    host.includes(':') // block raw IPv6 literals including [::1]
  ) {
    return { ok: false, error: 'Host interno o reservado bloqueado por seguridad.' };
  }

  if (isValidIpv4(host) && isPrivateOrReservedIpv4(host)) {
    return { ok: false, error: 'No se permiten direcciones IP privadas, loopback o link-local.' };
  }

  if (!host.includes('.')) {
    return { ok: false, error: 'El endpoint debe apuntar a un dominio público válido.' };
  }

  return { ok: true };
}

export async function getEffectiveProviders(env: WorkerEnv, forceFresh = false): Promise<OsintProviderConfig[]> {
  if (!forceFresh && cachedProviders && Date.now() < cachedProviders.expiresAt) {
    return cachedProviders.list;
  }

  await ensureOsintProvidersTable(env);

  const overrides = new Map<string, ProviderDbRow>();
  try {
    const res = await env.DB.prepare(
      `SELECT id, category, name, description, endpoint_template, default_endpoint, enabled, priority, timeout_ms, updated_by, updated_at
       FROM osint_providers`
    ).all<ProviderDbRow>();
    for (const row of res.results || []) {
      overrides.set(row.id, row);
    }
  } catch {
    // Use defaults if table read fails
  }

  const merged: OsintProviderConfig[] = DEFAULT_OSINT_PROVIDERS.map((def) => {
    const row = overrides.get(def.id);
    if (!row) {
      return {
        id: def.id,
        category: def.category,
        name: def.name,
        description: def.description,
        endpointTemplate: def.defaultEndpoint,
        defaultEndpoint: def.defaultEndpoint,
        placeholders: def.placeholders,
        enabled: true,
        priority: def.priority,
        timeoutMs: def.timeoutMs,
        updatedAt: null,
      };
    }
    return {
      id: def.id,
      category: def.category,
      name: def.name,
      description: def.description,
      endpointTemplate: row.endpoint_template || def.defaultEndpoint,
      defaultEndpoint: def.defaultEndpoint,
      placeholders: def.placeholders,
      enabled: row.enabled === 1,
      priority: Number.isFinite(row.priority) ? row.priority : def.priority,
      timeoutMs: Math.max(1500, Math.min(15000, row.timeout_ms || def.timeoutMs)),
      updatedAt: row.updated_at || null,
    };
  });

  merged.sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));
  cachedProviders = { expiresAt: Date.now() + 15_000, list: merged };
  return merged;
}

export async function getProvidersByCategory(
  env: WorkerEnv,
  category: OsintProviderCategory
): Promise<OsintProviderConfig[]> {
  const all = await getEffectiveProviders(env);
  return all.filter((p) => p.category === category && p.enabled).sort((a, b) => a.priority - b.priority);
}

export async function getProviderById(env: WorkerEnv, id: string): Promise<OsintProviderConfig | null> {
  const all = await getEffectiveProviders(env);
  return all.find((p) => p.id === id) || null;
}

export function buildSecretServicesStatus(env: WorkerEnv): SecretServiceStatus[] {
  return [
    { envKey: 'ABUSEIPDB_API_KEY', name: 'AbuseIPDB', category: 'Reputación IP', configured: Boolean(env.ABUSEIPDB_API_KEY?.trim()) },
    { envKey: 'VIRUSTOTAL_API_KEY', name: 'VirusTotal', category: 'Malware & Dominios', configured: Boolean(env.VIRUSTOTAL_API_KEY?.trim()) },
    { envKey: 'URLHAUS_AUTH_KEY', name: 'abuse.ch URLhaus', category: 'URLs Maliciosas', configured: Boolean(env.URLHAUS_AUTH_KEY?.trim()) },
    { envKey: 'OTX_API_KEY', name: 'AlienVault OTX', category: 'Passive DNS & Pulsos', configured: Boolean(env.OTX_API_KEY?.trim()) },
    { envKey: 'GREYNOISE_API_KEY', name: 'GreyNoise', category: 'Escaneo Masivo', configured: Boolean(env.GREYNOISE_API_KEY?.trim()) },
    { envKey: 'HIBP_API_KEY', name: 'Have I Been Pwned', category: 'Brechas de Datos', configured: Boolean(env.HIBP_API_KEY?.trim()) },
    { envKey: 'URLSCAN_API_KEY', name: 'urlscan.io', category: 'Rastreo Web / Navegador', configured: Boolean(env.URLSCAN_API_KEY?.trim()) },
    { envKey: 'CROWDSEC_API_KEY', name: 'CrowdSec CTI', category: 'Reputación Comunitaria', configured: Boolean(env.CROWDSEC_API_KEY?.trim()) },
  ];
}

function jsonResp(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

export async function handleAdminProviderRoutes(
  request: Request,
  path: string,
  method: string,
  env: WorkerEnv,
  actor: AuthUser,
  logAudit: (env: WorkerEnv, actorUserId: string | null, action: string, detail: string) => Promise<void>
): Promise<Response | null> {
  if (!path.startsWith('/api/admin/providers')) return null;

  await ensureOsintProvidersTable(env);

  // GET /api/admin/providers
  if (path === '/api/admin/providers' && method === 'GET') {
    const providers = await getEffectiveProviders(env, true);
    const secrets = buildSecretServicesStatus(env);
    return jsonResp({ providers, secrets });
  }

  // POST /api/admin/providers/reset
  if (path === '/api/admin/providers/reset' && method === 'POST') {
    await env.DB.prepare('DELETE FROM osint_providers').run();
    invalidateProviderCache();
    await logAudit(env, actor.id, 'RESET_OSINT_PROVIDERS', 'Restauración de endpoints OSINT a valores predeterminados');
    const providers = await getEffectiveProviders(env, true);
    return jsonResp({ providers });
  }

  // POST /api/admin/providers/:id/test
  const testMatch = /^\/api\/admin\/providers\/([a-z0-9_]+)\/test$/.exec(path);
  if (testMatch && method === 'POST') {
    const id = testMatch[1];
    const def = DEFAULT_MAP.get(id);
    if (!def) return jsonResp({ error: 'Proveedor OSINT no encontrado.' }, 404);

    let customTemplate: string | undefined;
    try {
      const body = (await request.json()) as { endpointTemplate?: string };
      if (typeof body?.endpointTemplate === 'string' && body.endpointTemplate.trim()) {
        customTemplate = body.endpointTemplate.trim();
      }
    } catch {
      // Optional body
    }

    const current = await getProviderById(env, id);
    const template = customTemplate || current?.endpointTemplate || def.defaultEndpoint;
    const check = validateOsintEndpointUrl(template);
    if (!check.ok) {
      return jsonResp({ error: check.error }, 400);
    }

    const testedUrl = buildProviderUrl(template, def.testSample);
    const started = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const res = await fetch(testedUrl, {
        method: def.method || 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'AetherRecon-EASM/1.0',
          Accept: def.acceptHeader || 'application/json, text/plain, */*',
        },
      });
      const latencyMs = Date.now() - started;
      const ok = res.status >= 200 && res.status < 300;
      const result: OsintProviderTestResult = {
        id,
        ok,
        statusCode: res.status,
        latencyMs,
        testedUrl,
        message: ok
          ? `Conexión exitosa (HTTP ${res.status}) en ${latencyMs} ms.`
          : `El proveedor respondió HTTP ${res.status} (${latencyMs} ms). Considera desactivarlo o cambiar la URL.`,
      };
      return jsonResp({ result });
    } catch (err) {
      const latencyMs = Date.now() - started;
      const result: OsintProviderTestResult = {
        id,
        ok: false,
        statusCode: null,
        latencyMs,
        testedUrl,
        message: err instanceof Error && err.name === 'AbortError'
          ? 'Tiempo de espera agotado (> 6000 ms).'
          : 'No se pudo conectar con el endpoint configurado.',
      };
      return jsonResp({ result });
    } finally {
      clearTimeout(timer);
    }
  }

  // PUT /api/admin/providers/:id
  const updateMatch = /^\/api\/admin\/providers\/([a-z0-9_]+)$/.exec(path);
  if (updateMatch && method === 'PUT') {
    const id = updateMatch[1];
    const def = DEFAULT_MAP.get(id);
    if (!def) return jsonResp({ error: 'Proveedor OSINT no encontrado.' }, 404);

    let body: {
      endpointTemplate?: string;
      enabled?: boolean;
      priority?: number;
      timeoutMs?: number;
    };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: 'Cuerpo JSON inválido.' }, 400);
    }

    const existing = await getProviderById(env, id);
    const endpointTemplate =
      typeof body.endpointTemplate === 'string' && body.endpointTemplate.trim()
        ? body.endpointTemplate.trim()
        : existing?.endpointTemplate || def.defaultEndpoint;

    const urlCheck = validateOsintEndpointUrl(endpointTemplate);
    if (!urlCheck.ok) {
      return jsonResp({ error: urlCheck.error }, 400);
    }

    const enabled = typeof body.enabled === 'boolean' ? body.enabled : existing?.enabled ?? true;
    const priority =
      typeof body.priority === 'number' && Number.isFinite(body.priority)
        ? Math.max(1, Math.min(99, Math.round(body.priority)))
        : existing?.priority ?? def.priority;
    const timeoutMs =
      typeof body.timeoutMs === 'number' && Number.isFinite(body.timeoutMs)
        ? Math.max(1500, Math.min(15000, Math.round(body.timeoutMs)))
        : existing?.timeoutMs ?? def.timeoutMs;

    const now = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO osint_providers (id, category, name, description, endpoint_template, default_endpoint, enabled, priority, timeout_ms, updated_by, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         endpoint_template = excluded.endpoint_template,
         enabled = excluded.enabled,
         priority = excluded.priority,
         timeout_ms = excluded.timeout_ms,
         updated_by = excluded.updated_by,
         updated_at = excluded.updated_at`
    )
      .bind(
        def.id,
        def.category,
        def.name,
        def.description,
        endpointTemplate,
        def.defaultEndpoint,
        enabled ? 1 : 0,
        priority,
        timeoutMs,
        actor.id,
        now
      )
      .run();

    invalidateProviderCache();
    await logAudit(
      env,
      actor.id,
      'UPDATE_OSINT_PROVIDER',
      `${def.name} (${def.id}): activo=${enabled ? 'sí' : 'no'}, prioridad=${priority}, url=${endpointTemplate}`
    );

    const providers = await getEffectiveProviders(env, true);
    const updated = providers.find((p) => p.id === id);
    return jsonResp({ provider: updated, providers });
  }

  return null;
}
