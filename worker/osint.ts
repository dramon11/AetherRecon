import type {
  AdvancedNetworkSignals,
  AssetType,
  BgpNetflowInfo,
  BreachInfo,
  CorrelatedIOC,
  CveDetailResponse,
  CveRiskEnrichment,
  DarkWebInfostealerInfo,
  DnsblHit,
  DnsInfo,
  GeoAsnInfo,
  HttpSecurityAudit,
  NetFlowAnalysisResponse,
  NetFlowAnomaly,
  PortExposure,
  PortState,
  RdapDomainInfo,
  ReconPayload,
  RiskFactorBreakdown,
  RiskGrade,
  SeverityLevel,
  ShodanInfo,
  SslTlsInfo,
  SubdomainEntry,
  ThreatVerdict,
  WebObservatoryInfo,
} from '../shared/types.ts';
import type { WorkerEnv } from './types.ts';
import {
  countryCodeToFlag,
  CVE_REGEX,
  isoCodeToSpanishName,
  isPrivateOrReservedIp,
  isPrivateOrReservedIpv4,
  isValidIpv4,
} from './validation.ts';
import {
  fetchWithTimeout,
  getThreatFeedIndex,
  queryExternalThreatApis,
} from './threatFeeds.ts';
import {
  buildComplianceMapping,
  enrichCvesWithKevAndEpss,
  fetchDarkWebInfostealers,
  fetchHttpSecurityAudit,
  fetchRdapAndDnssec,
  fetchRpkiAndAdvancedSignals,
  fetchWebObservatoryAndPreload,
} from './enterpriseOsint.ts';
import {
  buildProviderUrl,
  getProviderById,
  getProvidersByCategory,
} from './providerConfig.ts';

// Port risk classification catalog
const PORT_CATALOG: Record<number, { service: string; risk: SeverityLevel; note: string }> = {
  21: { service: 'FTP', risk: 'Alto', note: 'Transferencia en texto plano expuesta' },
  22: { service: 'SSH', risk: 'Medio', note: 'Acceso administrativo remoto; validar endurecimiento y MFA' },
  23: { service: 'Telnet', risk: 'Crítico', note: 'Protocolo inseguro sin cifrado expuesto a Internet' },
  25: { service: 'SMTP', risk: 'Medio', note: 'Servicio de correo saliente/entrante; revisar open relay' },
  53: { service: 'DNS', risk: 'Medio', note: 'Verificar protección contra amplificación y transferencia de zona' },
  80: { service: 'HTTP', risk: 'Bajo', note: 'Tráfico web sin cifrar; asegurar redirección forzosa a HTTPS' },
  110: { service: 'POP3', risk: 'Alto', note: 'Correo en texto plano' },
  135: { service: 'MSRPC', risk: 'Crítico', note: 'RPC de Windows expuesto públicamente' },
  139: { service: 'NetBIOS', risk: 'Crítico', note: 'Compartición de red Windows expuesta' },
  143: { service: 'IMAP', risk: 'Medio', note: 'Verificar uso obligatorio de STARTTLS/IMAPS' },
  161: { service: 'SNMP', risk: 'Alto', note: 'Riesgo de enumeración y amplificación UDP' },
  389: { service: 'LDAP', risk: 'Crítico', note: 'Servicio de directorio expuesto sin TLS' },
  443: { service: 'HTTPS', risk: 'Info', note: 'Tráfico web cifrado TLS' },
  445: { service: 'SMB', risk: 'Crítico', note: 'Vector crítico de ransomware y movimiento lateral (EternalBlue/SMB)' },
  1433: { service: 'MSSQL', risk: 'Crítico', note: 'Base de datos Microsoft SQL expuesta a Internet' },
  1521: { service: 'Oracle DB', risk: 'Crítico', note: 'Base de datos Oracle expuesta directamente' },
  2375: { service: 'Docker API', risk: 'Crítico', note: 'Daemon Docker sin TLS expuesto (ejecución remota total)' },
  3306: { service: 'MySQL', risk: 'Crítico', note: 'Base de datos MySQL expuesta públicamente' },
  3389: { service: 'RDP', risk: 'Crítico', note: 'Escritorio remoto Windows expuesto (alto riesgo de fuerza bruta/ransomware)' },
  5432: { service: 'PostgreSQL', risk: 'Crítico', note: 'Base de datos PostgreSQL expuesta públicamente' },
  5900: { service: 'VNC', risk: 'Crítico', note: 'Control remoto gráfico expuesto' },
  6379: { service: 'Redis', risk: 'Crítico', note: 'Almacén en memoria frecuentemente sin autenticación' },
  8080: { service: 'HTTP-Alt', risk: 'Medio', note: 'Servicio web alternativo o panel de administración' },
  8443: { service: 'HTTPS-Alt', risk: 'Bajo', note: 'Servicio HTTPS alternativo o consola administrativa' },
  9200: { service: 'Elasticsearch', risk: 'Crítico', note: 'Motor de búsqueda/logs expuesto (fuga de datos)' },
  11211: { service: 'Memcached', risk: 'Crítico', note: 'Caché expuesta (fuga de datos y amplificación DDoS)' },
  27017: { service: 'MongoDB', risk: 'Crítico', note: 'Base de datos NoSQL expuesta públicamente' },
};

const SENSITIVE_PORTS = new Set([21, 23, 135, 139, 389, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017]);

const TAKEOVER_FINGERPRINTS: Array<{ provider: string; patterns: string[] }> = [
  { provider: 'GitHub Pages', patterns: ['.github.io'] },
  { provider: 'Heroku', patterns: ['.herokuapp.com', '.herokudns.com'] },
  { provider: 'AWS S3', patterns: ['.s3.amazonaws.com', '.s3-website'] },
  { provider: 'Microsoft Azure', patterns: ['.azurewebsites.net', '.cloudapp.azure.com', '.blob.core.windows.net', '.trafficmanager.net'] },
  { provider: 'Shopify', patterns: ['shops.myshopify.com'] },
  { provider: 'Fastly', patterns: ['.fastly.net'] },
  { provider: 'Netlify', patterns: ['.netlify.app', '.netlify.com'] },
  { provider: 'Vercel', patterns: ['cname.vercel-dns.com', '.vercel.app'] },
  { provider: 'Pantheon', patterns: ['.pantheonsite.io'] },
  { provider: 'Zendesk', patterns: ['.zendesk.com'] },
  { provider: 'Surge.sh', patterns: ['na-west1.surge.sh', '.surge.sh'] },
  { provider: 'Ghost', patterns: ['.ghost.io'] },
  { provider: 'Bitbucket', patterns: ['bitbucket.io'] },
  { provider: 'Unbounce', patterns: ['unbouncepages.com'] },
  { provider: 'WP Engine', patterns: ['.wpengine.com'] },
];

async function queryDoh(
  name: string,
  type: string,
  env?: WorkerEnv
): Promise<{ status: number; answers: Array<{ data: string; type: number }> }> {
  const dynamicProviders = env ? await getProvidersByCategory(env, 'doh') : [];
  const entries =
    dynamicProviders.length > 0
      ? dynamicProviders.map((p) => ({
          url: buildProviderUrl(p.endpointTemplate, { domain: name, type }),
          timeoutMs: p.timeoutMs,
        }))
      : [
          { url: `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, timeoutMs: 4500 },
          { url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, timeoutMs: 4500 },
        ];

  let fallbackResult: { status: number; answers: Array<{ data: string; type: number }> } | null = null;
  for (const entry of entries) {
    try {
      const res = await fetchWithTimeout(entry.url, { headers: { Accept: 'application/dns-json' } }, entry.timeoutMs);
      if (!res.ok) continue;
      const json = (await res.json()) as {
        Status?: number;
        Answer?: Array<{ data?: string; type?: number }>;
      };
      const parsed = {
        status: json.Status ?? 0,
        answers: (json.Answer || [])
          .filter((a) => typeof a.data === 'string')
          .map((a) => ({ data: (a.data || '').replace(/^"|"$/g, '').replace(/\.$/, ''), type: a.type ?? 0 })),
      };
      if (parsed.answers.length > 0) return parsed;
      if (!fallbackResult) fallbackResult = parsed;
    } catch {
      continue;
    }
  }
  return fallbackResult || { status: -1, answers: [] };
}

function parseGeoPayload(
  provId: string,
  ip: string,
  raw: Record<string, unknown>
): GeoAsnInfo | null {
  // Parse RIPEstat MaxMind GeoLite & RIPEstat RIR Geo formats
  if (
    provId === 'geo_ripestat_maxmind' ||
    provId === 'geo_ripestat_rir' ||
    (raw.data && typeof raw.data === 'object' && 'located_resources' in (raw.data as Record<string, unknown>))
  ) {
    const d = raw.data as {
      located_resources?: Array<{
        location?: string;
        locations?: Array<{ country?: string; city?: string; latitude?: number; longitude?: number }>;
      }>;
    };
    const firstRes = d.located_resources?.[0];
    const loc = firstRes?.locations?.[0];
    const cc = (loc?.country || firstRes?.location || '').trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(cc) && cc !== 'XX' && cc !== 'EU') {
      return {
        ip,
        countryCode: cc,
        countryName: isoCodeToSpanishName(cc),
        flag: countryCodeToFlag(cc),
        city: loc?.city || 'N/D',
        region: '',
        isp: 'Desconocido',
        org: 'Desconocida',
        asn: 'N/D',
        latitude: typeof loc?.latitude === 'number' ? loc.latitude : null,
        longitude: typeof loc?.longitude === 'number' ? loc.longitude : null,
        source: 'ripestat',
      };
    }
    return null;
  }

  // Parse RDAP IP fallback payload (country field)
  if (provId === 'geo_rdap_ip' && typeof raw.country === 'string' && /^[A-Za-z]{2}$/.test(raw.country.trim())) {
    const cc = raw.country.trim().toUpperCase();
    if (cc !== 'XX' && cc !== 'EU') {
      return {
        ip,
        countryCode: cc,
        countryName: isoCodeToSpanishName(cc),
        flag: countryCodeToFlag(cc),
        city: 'N/D',
        region: '',
        isp: 'Desconocido',
        org: typeof raw.name === 'string' && raw.name.trim() ? raw.name.trim() : 'Desconocida',
        asn: 'N/D',
        latitude: null,
        longitude: null,
        source: 'ripestat',
      };
    }
    return null;
  }

  // Parse GeoJS / ipwho.is / ipinfo.io / generic JSON geo payloads
  if (raw.success === false) return null;

  const ccRaw =
    (typeof raw.country_code === 'string' && raw.country_code) ||
    (typeof raw.countryCode === 'string' && raw.countryCode) ||
    (typeof raw.country === 'string' && raw.country.length === 2 ? raw.country : '');
  const cc = ccRaw.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc) || cc === 'XX') return null;

  const conn = (raw.connection && typeof raw.connection === 'object' ? raw.connection : null) as
    | { asn?: number | string; org?: string; isp?: string }
    | null;

  let asn = 'N/D';
  let orgName = 'Desconocida';
  if (conn?.asn) {
    asn = `AS${String(conn.asn).replace(/^AS/i, '')}`;
    orgName = conn.org || conn.isp || 'Desconocida';
  } else if (raw.asn) {
    asn = `AS${String(raw.asn).replace(/^AS/i, '')}`;
    orgName =
      (typeof raw.organization_name === 'string' && raw.organization_name) ||
      (typeof raw.organization === 'string' ? raw.organization.replace(/^AS\d+\s+/i, '').trim() : '') ||
      'Desconocida';
  } else if (typeof raw.org === 'string' && raw.org.trim()) {
    const parts = raw.org.trim().split(' ');
    if (parts[0]?.startsWith('AS')) {
      asn = parts[0];
      orgName = parts.slice(1).join(' ') || raw.org;
    } else {
      orgName = raw.org;
    }
  }

  const [locLat, locLon] = typeof raw.loc === 'string' ? raw.loc.split(',') : [];
  const latVal =
    typeof raw.latitude === 'number'
      ? raw.latitude
      : typeof raw.latitude === 'string'
        ? Number(raw.latitude)
        : locLat
          ? Number(locLat)
          : NaN;
  const lonVal =
    typeof raw.longitude === 'number'
      ? raw.longitude
      : typeof raw.longitude === 'string'
        ? Number(raw.longitude)
        : locLon
          ? Number(locLon)
          : NaN;

  const sourceMap: Record<string, GeoAsnInfo['source']> = {
    geo_geojs: 'geojs.io',
    geo_ipwho: 'ipwho.is',
    geo_ipinfo: 'ipinfo.io',
  };

  const countryFallback =
    typeof raw.country === 'string' && raw.country.length > 2
      ? raw.country
      : typeof raw.countryName === 'string'
        ? raw.countryName
        : undefined;

  return {
    ip,
    countryCode: cc,
    countryName: isoCodeToSpanishName(cc, countryFallback),
    flag: countryCodeToFlag(cc),
    city:
      (typeof raw.city === 'string' && raw.city) ||
      (typeof raw.cityName === 'string' && raw.cityName) ||
      (typeof raw.region === 'string' && raw.region) ||
      'N/D',
    region: (typeof raw.region === 'string' && raw.region) || '',
    isp: conn?.isp || orgName || 'Desconocido',
    org: orgName || 'Desconocida',
    asn,
    latitude: Number.isFinite(latVal) ? latVal : null,
    longitude: Number.isFinite(lonVal) ? lonVal : null,
    source: sourceMap[provId] || 'geojs.io',
  };
}

function isRealValue(v: string | null | undefined): boolean {
  if (!v) return false;
  const clean = v.trim().toLowerCase();
  return clean.length > 0 && clean !== 'n/d' && clean !== 'desconocido' && clean !== 'desconocida' && clean !== 'unknown';
}

function mergeGeoCandidates(ip: string, candidates: GeoAsnInfo[]): GeoAsnInfo | null {
  const valid = candidates.filter((c) => /^[A-Z]{2}$/.test(c.countryCode) && c.countryCode !== 'XX');
  if (valid.length === 0) return null;

  // Prefer candidate with full metadata (country + city + org/asn)
  const scoreCandidate = (g: GeoAsnInfo) =>
    (isRealValue(g.city) ? 3 : 0) +
    (isRealValue(g.org) ? 2 : 0) +
    (isRealValue(g.asn) ? 2 : 0) +
    (g.latitude !== null && g.longitude !== null ? 1 : 0);

  const ranked = [...valid].sort((a, b) => scoreCandidate(b) - scoreCandidate(a));
  const best: GeoAsnInfo = { ...ranked[0], ip };

  // Fill any missing metadata fields from secondary providers
  for (const alt of ranked.slice(1)) {
    if (!isRealValue(best.city) && isRealValue(alt.city)) best.city = alt.city;
    if (!isRealValue(best.region) && isRealValue(alt.region)) best.region = alt.region;
    if (!isRealValue(best.org) && isRealValue(alt.org)) best.org = alt.org;
    if (!isRealValue(best.isp) && isRealValue(alt.isp)) best.isp = alt.isp;
    if (!isRealValue(best.asn) && isRealValue(alt.asn)) best.asn = alt.asn;
    if (best.latitude === null && alt.latitude !== null) best.latitude = alt.latitude;
    if (best.longitude === null && alt.longitude !== null) best.longitude = alt.longitude;
  }

  return best;
}

async function fetchGeoAsn(ip: string, env?: WorkerEnv): Promise<GeoAsnInfo> {
  const empty: GeoAsnInfo = {
    ip,
    countryCode: '',
    countryName: 'Desconocido',
    flag: '🌐',
    city: 'Desconocida',
    region: '',
    isp: 'Desconocido',
    org: 'Desconocida',
    asn: 'N/D',
    latitude: null,
    longitude: null,
    source: 'fallback',
  };
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) return empty;

  const configuredGeo = env ? await getProvidersByCategory(env, 'geo') : [];
  const geoPlan =
    configuredGeo.length > 0
      ? configuredGeo.map((p) => ({ id: p.id, template: p.endpointTemplate, timeoutMs: p.timeoutMs }))
      : [
          { id: 'geo_geojs', template: 'https://get.geojs.io/v1/ip/geo/{ip}.json', timeoutMs: 4500 },
          { id: 'geo_ripestat_maxmind', template: 'https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource={ip}', timeoutMs: 5000 },
          { id: 'geo_ipwho', template: 'https://ipwho.is/{ip}', timeoutMs: 4500 },
          { id: 'geo_ipinfo', template: 'https://ipinfo.io/{ip}/json', timeoutMs: 4500 },
          { id: 'geo_ripestat_rir', template: 'https://stat.ripe.net/data/rir-geo/data.json?resource={ip}', timeoutMs: 4500 },
        ];

  // Query all enabled GeoIP providers in parallel so transient rate-limits or timeouts never drop country/flag
  const settled = await Promise.all(
    geoPlan.map(async (prov): Promise<GeoAsnInfo | null> => {
      const url = buildProviderUrl(prov.template, { ip });
      try {
        const res = await fetchWithTimeout(url, { headers: { Accept: 'application/json' } }, prov.timeoutMs);
        if (!res.ok) return null;
        const raw = (await res.json()) as Record<string, unknown>;
        return parseGeoPayload(prov.id, ip, raw);
      } catch {
        return null;
      }
    })
  );

  const merged = mergeGeoCandidates(
    ip,
    settled.filter((g): g is GeoAsnInfo => Boolean(g))
  );
  if (merged) return merged;

  // Last-resort authoritative RDAP IP lookup if all GeoIP APIs were temporarily rate-limited
  try {
    const rdapRes = await fetchWithTimeout(
      `https://rdap.org/ip/${encodeURIComponent(ip)}`,
      { headers: { Accept: 'application/rdap+json, application/json' } },
      5000
    );
    if (rdapRes.ok) {
      const raw = (await rdapRes.json()) as Record<string, unknown>;
      const fromRdap = parseGeoPayload('geo_rdap_ip', ip, raw);
      if (fromRdap) return fromRdap;
    }
  } catch {
    // Fallback to empty (caller may still preserve last-known-good geo on re-scan)
  }

  return empty;
}

const HTTP_PROBE_PORTS: Record<number, 'http' | 'https'> = {
  80: 'http',
  443: 'https',
  2052: 'http',
  2053: 'https',
  2082: 'http',
  2083: 'https',
  2086: 'http',
  2087: 'https',
  2095: 'http',
  2096: 'https',
  3000: 'http',
  3001: 'http',
  5601: 'http',
  8000: 'http',
  8080: 'http',
  8443: 'https',
  8880: 'http',
  8888: 'http',
  9000: 'http',
  9200: 'http',
};

const FALLBACK_ACTIVE_PROBE_PORTS = [21, 22, 80, 443, 445, 3306, 3389, 5432, 8080, 8443];

export function isPortActivelyOpen(p: PortExposure): boolean {
  // Legacy records without `state` default to open; explicit Filtrado/Cerrado are NOT open
  return !p.state || p.state === 'Abierto';
}

export function countActiveOpenPorts(ports: PortExposure[]): number {
  return ports.filter(isPortActivelyOpen).length;
}

interface ProbeOutcome {
  state: PortState;
  source: string;
  latencyMs: number | null;
  banner?: string | null;
}

function sanitizeBanner(raw: string): string | null {
  const cleaned = raw
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return null;
  return cleaned.slice(0, 96);
}

async function runWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  const workerCount = Math.max(1, Math.min(concurrency, items.length));
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIndex < items.length) {
        const current = nextIndex++;
        results[current] = await worker(items[current]);
      }
    })
  );
  return results;
}

async function probeHttpHostPort(
  host: string,
  port: number,
  scheme: 'http' | 'https',
  timeoutMs: number
): Promise<ProbeOutcome | null> {
  const started = Date.now();
  try {
    const portSuffix = (scheme === 'http' && port === 80) || (scheme === 'https' && port === 443) ? '' : `:${port}`;
    const res = await fetchWithTimeout(
      `${scheme}://${host}${portSuffix}/`,
      { method: 'HEAD', redirect: 'manual' },
      timeoutMs
    );
    if (res.status > 0 && res.status < 600) {
      const serverHdr = res.headers.get('server') || res.headers.get('x-powered-by') || '';
      const banner = sanitizeBanner(serverHdr ? `HTTP ${res.status} · ${serverHdr}` : `HTTP ${res.status}`);
      return {
        state: 'Abierto',
        source: 'Sonda HTTP/S en vivo',
        latencyMs: Date.now() - started,
        banner,
      };
    }
    return null;
  } catch (err) {
    const e = err as Error & { cause?: { code?: string; message?: string }; code?: string };
    const code = String(e?.code || e?.cause?.code || '').toUpperCase();
    const msg = `${String(e?.message || '')} ${String(e?.cause?.message || '')}`.toLowerCase();

    if (e?.name === 'AbortError' || code === 'ETIMEDOUT' || msg.includes('timed out') || msg.includes('abort')) {
      return { state: 'Filtrado', source: 'Sonda HTTP/S en vivo', latencyMs: null, banner: null };
    }
    if (code === 'ECONNREFUSED' || code === 'ECONNRESET' || msg.includes('econnrefused') || msg.includes('connection refused')) {
      return { state: 'Cerrado', source: 'Sonda HTTP/S en vivo', latencyMs: Date.now() - started, banner: null };
    }
    // A TLS certificate or handshake mismatch proves the port accepted the TCP/TLS connection (Abierto)
    if (
      scheme === 'https' &&
      (code.startsWith('CERT_') ||
        code.startsWith('ERR_TLS') ||
        code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
        code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
        msg.includes('certificate') ||
        msg.includes('self-signed') ||
        msg.includes('altnames') ||
        msg.includes('ssl'))
    ) {
      return {
        state: 'Abierto',
        source: 'Sonda TLS/HTTPS en vivo',
        latencyMs: Date.now() - started,
        banner: 'Servicio TLS activo (certificado SNI/IP)',
      };
    }
    return null;
  }
}

async function probeHttpPort(
  ip: string,
  port: number,
  hostname?: string,
  timeoutMs = 2600
): Promise<ProbeOutcome | null> {
  const scheme = HTTP_PROBE_PORTS[port];
  if (!scheme) return null;
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) return null;

  // Prefer domain hostname first (SNI + Cloudflare-proxied IPs work cleanly over HTTP/S)
  if (hostname && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(hostname)) {
    const hostOutcome = await probeHttpHostPort(hostname, port, scheme, timeoutMs);
    if (hostOutcome && (hostOutcome.state === 'Abierto' || hostOutcome.state === 'Cerrado')) {
      return hostOutcome;
    }
    const ipOutcome = await probeHttpHostPort(ip, port, scheme, Math.min(timeoutMs, 2200));
    if (ipOutcome) return ipOutcome;
    return hostOutcome;
  }

  return probeHttpHostPort(ip, port, scheme, timeoutMs);
}

async function probeTcpPort(ip: string, port: number, timeoutMs = 2300): Promise<ProbeOutcome> {
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip) || port < 1 || port > 65535) {
    return { state: 'No verificado', source: 'Shodan InternetDB (histórico)', latencyMs: null, banner: null };
  }
  const started = Date.now();
  try {
    const net = await import('node:net');
    if (typeof net.createConnection !== 'function') {
      return { state: 'No verificado', source: 'Shodan InternetDB (histórico)', latencyMs: null, banner: null };
    }
    return await new Promise<ProbeOutcome>((resolve) => {
      let settled = false;
      let bannerTimer: ReturnType<typeof setTimeout> | null = null;
      const done = (outcome: ProbeOutcome) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (bannerTimer) clearTimeout(bannerTimer);
        try {
          socket.destroy();
        } catch {
          // ignore
        }
        resolve(outcome);
      };

      let socket: ReturnType<typeof net.createConnection>;
      try {
        socket = net.createConnection({ host: ip, port });
      } catch {
        resolve({ state: 'No verificado', source: 'Shodan InternetDB (histórico)', latencyMs: null, banner: null });
        return;
      }

      const timer = setTimeout(() => {
        done({ state: 'Filtrado', source: 'Sonda TCP en vivo', latencyMs: null, banner: null });
      }, timeoutMs);

      socket.once('connect', () => {
        const latencyMs = Date.now() - started;
        // Wait briefly (up to 260ms) to capture an optional service greeting banner (SSH/SMTP/FTP/POP3/IMAP)
        let captured = '';
        socket.on('data', (chunk: Buffer | string) => {
          captured += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
          if (captured.includes('\n') || captured.length >= 96) {
            done({
              state: 'Abierto',
              source: 'Sonda TCP en vivo',
              latencyMs,
              banner: sanitizeBanner(captured),
            });
          }
        });
        bannerTimer = setTimeout(() => {
          done({
            state: 'Abierto',
            source: 'Sonda TCP en vivo',
            latencyMs,
            banner: sanitizeBanner(captured),
          });
        }, 260);
      });

      socket.once('error', (err: NodeJS.ErrnoException) => {
        const code = String(err?.code || '').toUpperCase();
        const msg = String(err?.message || '').toLowerCase();
        // Edge / Cloudflare Workers socket policy restrictions (e.g. port 25 or Cloudflare-owned IPs)
        if (
          msg.includes('prohibited') ||
          msg.includes('not permitted') ||
          msg.includes('cloudflare') ||
          msg.includes('proxy') ||
          msg.includes('cannot connect') ||
          code === 'EACCES' ||
          code === 'EPERM'
        ) {
          done({ state: 'No verificado', source: 'Shodan InternetDB (histórico)', latencyMs: null, banner: null });
          return;
        }
        if (code === 'ECONNREFUSED' || code === 'ECONNRESET' || msg.includes('refused')) {
          done({ state: 'Cerrado', source: 'Sonda TCP en vivo', latencyMs: Date.now() - started, banner: null });
          return;
        }
        if (code === 'ETIMEDOUT' || code === 'EHOSTUNREACH' || code === 'ENETUNREACH' || msg.includes('timed out')) {
          done({ state: 'Filtrado', source: 'Sonda TCP en vivo', latencyMs: null, banner: null });
          return;
        }
        done({ state: 'No verificado', source: 'Shodan InternetDB (histórico)', latencyMs: null, banner: null });
      });
    });
  } catch {
    return { state: 'No verificado', source: 'Shodan InternetDB (histórico)', latencyMs: null, banner: null };
  }
}

interface NmapPortEntry {
  port: number;
  state: PortState;
  service: string;
}

async function fetchHackerTargetNmap(ip: string, env?: WorkerEnv): Promise<Map<number, NmapPortEntry>> {
  const result = new Map<number, NmapPortEntry>();
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) return result;

  const cfg = env ? await getProviderById(env, 'nmap_hackertarget') : null;
  if (cfg && !cfg.enabled) return result;
  const url = cfg?.endpointTemplate
    ? buildProviderUrl(cfg.endpointTemplate, { ip })
    : `https://api.hackertarget.com/nmap/?q=${encodeURIComponent(ip)}`;

  try {
    const res = await fetchWithTimeout(url, {}, cfg?.timeoutMs || 7500);
    if (!res.ok) return result;
    const text = await res.text();
    const lower = text.toLowerCase();
    if (
      lower.includes('api count exceeded') ||
      lower.includes('error check your search') ||
      lower.includes('invalid ip')
    ) {
      return result;
    }

    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*(\d{1,5})\/tcp\s+(open\|filtered|open|filtered|closed)\s+(\S+)/i.exec(line);
      if (!m) continue;
      const port = Number(m[1]);
      if (!Number.isFinite(port) || port < 1 || port > 65535) continue;
      const rawState = m[2].toLowerCase();
      const state: PortState =
        rawState === 'open'
          ? 'Abierto'
          : rawState === 'closed'
            ? 'Cerrado'
            : 'Filtrado';
      result.set(port, { port, state, service: m[3] || `Puerto ${port}` });
    }
  } catch {
    // Optional alternative scanner failed or timed out
  }
  return result;
}

function buildPortNote(port: number, state: PortState, catalogNote: string, discoveredByNmapOnly: boolean): string {
  if (state === 'Filtrado') {
    return 'Puerto filtrado por firewall/ACL (sin respuesta a sonda activa; no penaliza el puntaje).';
  }
  if (state === 'Cerrado') {
    return 'Puerto cerrado (rechaza conexiones TCP activas; registro histórico no penaliza el puntaje).';
  }
  if (state === 'No verificado') {
    return `${catalogNote} (registro histórico; puerto restringido para sondeo directo desde Edge).`;
  }
  if (discoveredByNmapOnly) {
    return `${catalogNote} (confirmado abierto mediante verificación activa).`;
  }
  return `${catalogNote} (confirmado abierto en vivo).`;
}

async function probeSinglePortComprehensive(
  ip: string,
  port: number,
  hostname?: string,
  timeoutMs = 2300
): Promise<ProbeOutcome> {
  let outcome = await probeTcpPort(ip, port, timeoutMs);

  // If raw TCP was blocked by Edge/Cloudflare proxy OR timed out on a web port with a hostname, probe HTTP/HTTPS directly
  if (HTTP_PROBE_PORTS[port]) {
    if (outcome.state === 'No verificado') {
      const httpOutcome = await probeHttpPort(ip, port, hostname, Math.max(timeoutMs, 2600));
      if (httpOutcome) outcome = httpOutcome;
    } else if (outcome.state === 'Filtrado' && hostname) {
      const httpOutcome = await probeHttpPort(ip, port, hostname, 2400);
      if (httpOutcome && (httpOutcome.state === 'Abierto' || httpOutcome.state === 'Cerrado')) {
        outcome = httpOutcome;
      }
    } else if (outcome.state === 'Abierto' && !outcome.banner) {
      // Grab quick HTTP server banner for confirmed open web ports without penalizing latency
      const httpOutcome = await probeHttpPort(ip, port, hostname, 1600);
      if (httpOutcome?.banner) {
        outcome = { ...outcome, banner: httpOutcome.banner };
      }
    }
  }

  return outcome;
}

function buildVerifiedPortsList(
  portsToProcess: number[],
  shodanPortSet: Set<number>,
  nmapMap: Map<number, NmapPortEntry>,
  probeMap: Map<number, ProbeOutcome>,
  verifiedAt: string
): PortExposure[] {
  const stateOrder: Record<PortState, number> = {
    Abierto: 0,
    'No verificado': 1,
    Filtrado: 2,
    Cerrado: 3,
  };
  const riskOrder: Record<SeverityLevel, number> = {
    Crítico: 0,
    Alto: 1,
    Medio: 2,
    Bajo: 3,
    Info: 4,
  };

  const ports: PortExposure[] = portsToProcess.map((port) => {
    const nmap = nmapMap.get(port);
    const live = probeMap.get(port);

    // Reconcile live TCP/HTTP probe + external Nmap + Shodan InternetDB
    let finalState: PortState = 'No verificado';
    let verificationSource = 'Shodan InternetDB (histórico)';
    let latencyMs: number | null = null;
    let banner: string | null = null;

    if (live && live.state === 'Abierto') {
      finalState = 'Abierto';
      verificationSource = live.source;
      latencyMs = live.latencyMs;
      banner = live.banner || null;
    } else if (live && live.state === 'Cerrado') {
      finalState = 'Cerrado';
      verificationSource = live.source;
      latencyMs = live.latencyMs;
    } else if (nmap && (nmap.state === 'Abierto' || nmap.state === 'Cerrado')) {
      finalState = nmap.state;
      verificationSource = 'Nmap (HackerTarget)';
    } else if (live && live.state === 'Filtrado') {
      finalState = 'Filtrado';
      verificationSource = live.source;
    } else if (nmap) {
      finalState = nmap.state;
      verificationSource = 'Nmap (HackerTarget)';
    } else if (live) {
      finalState = live.state;
      verificationSource = live.source;
    }

    const catalog = PORT_CATALOG[port];
    const baseService = catalog?.service || (nmap?.service ? nmap.service.toUpperCase() : `Puerto ${port}`);
    const baseRisk: SeverityLevel = catalog?.risk || (port < 1024 ? 'Medio' : 'Bajo');
    const effectiveRisk: SeverityLevel =
      finalState === 'Filtrado' || finalState === 'Cerrado' ? 'Info' : baseRisk;
    const baseNote = catalog?.note || 'Servicio detectado en escaneo externo';

    return {
      port,
      service: baseService,
      risk: effectiveRisk,
      note: buildPortNote(port, finalState, baseNote, !shodanPortSet.has(port)),
      state: finalState,
      verificationSource,
      latencyMs,
      banner,
      verifiedAt: finalState !== 'No verificado' ? verifiedAt : null,
    };
  });

  ports.sort(
    (a, b) =>
      stateOrder[a.state || 'Abierto'] - stateOrder[b.state || 'Abierto'] ||
      riskOrder[a.risk] - riskOrder[b.risk] ||
      a.port - b.port
  );

  return ports;
}

export async function verifyAssetPortsLive(
  ip: string,
  existingPorts: PortExposure[],
  env?: WorkerEnv,
  hostname?: string,
  extraPorts: number[] = [],
  shodanKnownPorts?: number[]
): Promise<{ ports: PortExposure[]; verifiedAt: string }> {
  const verifiedAt = new Date().toISOString();
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) {
    return { ports: existingPorts, verifiedAt };
  }

  const candidatePorts = new Set<number>();
  const shodanPortSet = new Set<number>();

  if (Array.isArray(shodanKnownPorts)) {
    for (const p of shodanKnownPorts) {
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        candidatePorts.add(p);
        shodanPortSet.add(p);
      }
    }
  }

  for (const p of existingPorts) {
    if (Number.isInteger(p.port) && p.port >= 1 && p.port <= 65535) {
      candidatePorts.add(p.port);
      if (!Array.isArray(shodanKnownPorts)) {
        shodanPortSet.add(p.port);
      }
    }
  }
  for (const ep of extraPorts) {
    if (Number.isInteger(ep) && ep >= 1 && ep <= 65535) {
      candidatePorts.add(ep);
    }
  }

  const nmapMap = await fetchHackerTargetNmap(ip, env);
  for (const [port, entry] of nmapMap.entries()) {
    if (entry.state === 'Abierto' || entry.state === 'Filtrado') {
      candidatePorts.add(port);
    }
  }

  // If neither Shodan, existing ports, extra ports, nor Nmap yielded candidates, probe common enterprise ports
  if (candidatePorts.size === 0) {
    for (const p of FALLBACK_ACTIVE_PROBE_PORTS) candidatePorts.add(p);
  }

  const portsToProcess = Array.from(candidatePorts).sort((a, b) => a - b).slice(0, 48);
  const probeMap = new Map<number, ProbeOutcome>();

  // Bounded concurrency (5) guarantees Cloudflare Workers socket limits never starve or falsely timeout probes
  await runWithConcurrency(portsToProcess, 5, async (port) => {
    const outcome = await probeSinglePortComprehensive(ip, port, hostname, 2400);
    probeMap.set(port, outcome);
  });

  const ports = buildVerifiedPortsList(portsToProcess, shodanPortSet, nmapMap, probeMap, verifiedAt);
  return { ports, verifiedAt };
}

interface ShodanPassiveMetadata {
  ip: string;
  rawPorts: number[];
  hostnames: string[];
  tags: string[];
  cpes: string[];
  vulns: string[];
  available: boolean;
}

async function fetchShodanInternetDbPassive(ip: string, env?: WorkerEnv): Promise<ShodanPassiveMetadata> {
  const fallback: ShodanPassiveMetadata = {
    ip,
    rawPorts: [],
    hostnames: [],
    tags: [],
    cpes: [],
    vulns: [],
    available: false,
  };
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) return fallback;

  const cfg = env ? await getProviderById(env, 'shodan_internetdb') : null;
  const shodanEnabled = !cfg || cfg.enabled;
  if (!shodanEnabled) return fallback;

  const url = cfg
    ? buildProviderUrl(cfg.endpointTemplate, { ip })
    : `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;

  try {
    const res = await fetchWithTimeout(url, {}, cfg?.timeoutMs || 6000);
    if (!res.ok) return fallback;
    const shodanData = (await res.json()) as {
      ports?: number[];
      hostnames?: string[];
      tags?: string[];
      cpes?: string[];
      vulns?: string[];
    };
    const rawPorts = (shodanData?.ports || []).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
    return {
      ip,
      rawPorts,
      hostnames: shodanData?.hostnames || [],
      tags: shodanData?.tags || [],
      cpes: shodanData?.cpes || [],
      vulns: (shodanData?.vulns || []).filter((v) => CVE_REGEX.test(v)),
      available: true,
    };
  } catch {
    return fallback;
  }
}

async function fetchDnsAndEmail(domain: string, env?: WorkerEnv): Promise<DnsInfo> {
  const [aRes, aaaaRes, mxRes, txtRes, nsRes, cnameRes, caaRes, dmarcRes] = await Promise.all([
    queryDoh(domain, 'A', env),
    queryDoh(domain, 'AAAA', env),
    queryDoh(domain, 'MX', env),
    queryDoh(domain, 'TXT', env),
    queryDoh(domain, 'NS', env),
    queryDoh(domain, 'CNAME', env),
    queryDoh(domain, 'CAA', env),
    queryDoh(`_dmarc.${domain}`, 'TXT', env),
  ]);

  const a = aRes.answers.map((x) => x.data).filter(isValidIpv4);
  const aaaa = aaaaRes.answers.map((x) => x.data);
  const mx = mxRes.answers.map((x) => x.data);
  const txt = txtRes.answers.map((x) => x.data);
  const ns = nsRes.answers.map((x) => x.data);
  const cname = cnameRes.answers.map((x) => x.data);
  const caa = caaRes.answers.map((x) => x.data);

  // SPF analysis
  const spfRecord = txt.find((t) => t.toLowerCase().includes('v=spf1')) || null;
  let spfPolicy: DnsInfo['emailSecurity']['spf']['policy'] = 'missing';
  let spfScore = 0;
  if (spfRecord) {
    const low = spfRecord.toLowerCase();
    if (low.includes('-all')) {
      spfPolicy = 'strict';
      spfScore = 100;
    } else if (low.includes('~all')) {
      spfPolicy = 'softfail';
      spfScore = 75;
    } else if (low.includes('?all')) {
      spfPolicy = 'neutral';
      spfScore = 40;
    } else if (low.includes('+all')) {
      spfPolicy = 'permissive';
      spfScore = 15;
    } else {
      spfPolicy = 'neutral';
      spfScore = 50;
    }
  }

  // DMARC analysis
  const dmarcRecord = dmarcRes.answers.map((x) => x.data).find((t) => t.toLowerCase().includes('v=dmarc1')) || null;
  let dmarcPolicy: DnsInfo['emailSecurity']['dmarc']['policy'] = 'missing';
  let dmarcScore = 0;
  let dmarcRua: string | null = null;
  if (dmarcRecord) {
    const pMatch = /p=(reject|quarantine|none)/i.exec(dmarcRecord);
    const ruaMatch = /rua=([^;\s]+)/i.exec(dmarcRecord);
    dmarcRua = ruaMatch ? ruaMatch[1] : null;
    const pol = pMatch?.[1]?.toLowerCase();
    if (pol === 'reject') {
      dmarcPolicy = 'reject';
      dmarcScore = 100;
    } else if (pol === 'quarantine') {
      dmarcPolicy = 'quarantine';
      dmarcScore = 80;
    } else {
      dmarcPolicy = 'none';
      dmarcScore = 40;
    }
  }

  // DKIM selector probing (common enterprise selectors)
  const selectors = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 'dkim', 'mail'];
  const dkimChecks = await Promise.all(
    selectors.map(async (sel) => {
      const r = await queryDoh(`${sel}._domainkey.${domain}`, 'TXT', env);
      const hasKey = r.answers.some(
        (ans) => ans.data.toLowerCase().includes('v=dkim1') || ans.data.toLowerCase().includes('p=')
      );
      return hasKey ? sel : null;
    })
  );
  const selectorsFound = dkimChecks.filter((s): s is string => Boolean(s));

  return {
    a,
    aaaa,
    mx,
    txt,
    ns,
    cname,
    caa,
    hasDnssecOrCaa: caa.length > 0,
    emailSecurity: {
      spf: { present: Boolean(spfRecord), record: spfRecord, policy: spfPolicy, score: spfScore },
      dkim: {
        present: selectorsFound.length > 0,
        selectorsFound,
        score: selectorsFound.length > 0 ? 100 : 30,
      },
      dmarc: {
        present: Boolean(dmarcRecord),
        record: dmarcRecord,
        policy: dmarcPolicy,
        rua: dmarcRua,
        score: dmarcScore,
      },
    },
  };
}

const MAX_SUBDOMAINS = 500;
const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
  'com.do', 'org.do', 'gob.do', 'edu.do', 'net.do', 'sld.do',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'com.br', 'org.br', 'gov.br', 'net.br',
  'com.ar', 'org.ar', 'gov.ar',
  'com.co', 'org.co', 'gov.co',
  'com.es', 'org.es', 'gob.es',
  'com.au', 'net.au', 'org.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'go.jp',
  'com.pe', 'com.cl', 'com.ve', 'com.uy', 'com.ec', 'com.gt', 'com.pa', 'com.pr',
  'co.nz', 'co.za', 'co.in', 'com.sg', 'com.hk', 'com.tw',
]);

const GENERIC_INFRA_APEX = new Set([
  'amazonaws.com',
  'googleusercontent.com',
  '1e100.net',
  'cloudfront.net',
  'akamaitechnologies.com',
  'akamaiedge.net',
  'edgekey.net',
  'edgesuite.net',
  'cloudflare.net',
  'fastly.net',
  'cloudapp.net',
  'azurewebsites.net',
  'trafficmanager.net',
  'linodeusercontent.com',
  'vultrusercontent.com',
  'digitalocean.com',
  'your-server.de',
  'ovh.net',
  'in-addr.arpa',
  'ip6.arpa',
]);

function normalizeHostname(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/\.$/, '');
}

function isValidPublicHostname(host: string): boolean {
  if (!host || host.length > 253 || !host.includes('.')) return false;
  if (isValidIpv4(host)) return false;
  if (host.endsWith('.arpa') || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.lan')) {
    return false;
  }
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host);
}

function extractApexDomain(hostname: string): string | null {
  const clean = normalizeHostname(hostname);
  if (!isValidPublicHostname(clean)) return null;
  const parts = clean.split('.');
  if (parts.length < 2) return null;
  const lastTwo = parts.slice(-2).join('.');
  const apex = MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3 ? parts.slice(-3).join('.') : lastTwo;
  if (GENERIC_INFRA_APEX.has(apex) || GENERIC_INFRA_APEX.has(lastTwo)) return null;
  return apex;
}

async function fetchIpReverseHostnames(
  ip: string,
  shodanHostnames: string[],
  env: WorkerEnv
): Promise<Map<string, SubdomainEntry['source']>> {
  const hostMap = new Map<string, SubdomainEntry['source']>();
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) return hostMap;

  const addHost = (raw: string, source: SubdomainEntry['source']) => {
    const h = normalizeHostname(raw);
    if (isValidPublicHostname(h) && !hostMap.has(h) && hostMap.size < MAX_SUBDOMAINS) {
      hostMap.set(h, source);
    }
  };

  // 1. Shodan InternetDB hostnames (already fetched)
  for (const h of shodanHostnames) {
    addHost(h, 'Shodan InternetDB');
  }

  const reversedArpa = `${ip.split('.').reverse().join('.')}.in-addr.arpa`;

  // 2. Parallel passive reverse lookups: PTR (DoH), HackerTarget Reverse IP, OTX Passive DNS, crt.sh IP SANs
  const [ptrRes, reverseIpHosts, otxHosts, crtIpHosts] = await Promise.all([
    queryDoh(reversedArpa, 'PTR', env).catch(() => ({ status: -1, answers: [] })),
    (async (): Promise<string[]> => {
      try {
        const res = await fetchWithTimeout(
          `https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`,
          {},
          6500
        );
        if (!res.ok) return [];
        const txt = await res.text();
        const lower = txt.toLowerCase();
        if (
          lower.includes('api count exceeded') ||
          lower.includes('no dns a records found') ||
          lower.includes('error check your search')
        ) {
          return [];
        }
        return txt.split('\n').map((l) => l.trim()).filter(Boolean);
      } catch {
        return [];
      }
    })(),
    (async (): Promise<string[]> => {
      try {
        const headers: Record<string, string> = {};
        if (env.OTX_API_KEY) headers['X-OTX-API-KEY'] = env.OTX_API_KEY;
        const res = await fetchWithTimeout(
          `https://otx.alienvault.com/api/v1/indicators/IPv4/${encodeURIComponent(ip)}/passive_dns`,
          { headers },
          6000
        );
        if (!res.ok) return [];
        const data = (await res.json()) as {
          passive_dns?: Array<{ hostname?: string; record_type?: string }>;
        };
        return (data.passive_dns || [])
          .map((item) => item.hostname || '')
          .filter(Boolean);
      } catch {
        return [];
      }
    })(),
    (async (): Promise<string[]> => {
      try {
        const res = await fetchWithTimeout(
          `https://crt.sh/?q=${encodeURIComponent(ip)}&output=json`,
          {},
          6500
        );
        if (!res.ok) return [];
        const entries = (await res.json()) as Array<{ name_value?: string }>;
        if (!Array.isArray(entries)) return [];
        const names: string[] = [];
        for (const item of entries) {
          for (const raw of (item.name_value || '').split('\n')) {
            if (raw.trim()) names.push(raw);
          }
        }
        return names;
      } catch {
        return [];
      }
    })(),
  ]);

  for (const ans of ptrRes.answers) {
    addHost(ans.data, 'Reverse DNS (PTR)');
  }
  for (const h of reverseIpHosts) {
    addHost(h, 'Reverse IP');
  }
  for (const h of otxHosts) {
    addHost(h, 'OTX Passive DNS');
  }
  for (const h of crtIpHosts) {
    addHost(h, 'crt.sh');
  }

  return hostMap;
}

async function fetchDomainCrtAndHackerTarget(domain: string, env?: WorkerEnv): Promise<{
  hosts: Array<[string, 'crt.sh' | 'HackerTarget']>;
  ctCertCount: number;
  latestIssuer: string | null;
  notBefore: string | null;
  notAfter: string | null;
}> {
  const subMap = new Map<string, 'crt.sh' | 'HackerTarget'>();
  let ctCertCount = 0;
  let latestIssuer: string | null = null;
  let notBefore: string | null = null;
  let notAfter: string | null = null;

  const [crtCfg, htCfg] = env
    ? await Promise.all([getProviderById(env, 'ct_crtsh'), getProviderById(env, 'sub_hackertarget')])
    : [null, null];

  // Run crt.sh and HackerTarget hostsearch in parallel for maximum subdomain coverage
  const [crtResult, htResult] = await Promise.all([
    (async () => {
      if (crtCfg && !crtCfg.enabled) return null;
      try {
        const crtUrl = crtCfg?.endpointTemplate
          ? buildProviderUrl(crtCfg.endpointTemplate, { domain })
          : `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;
        const res = await fetchWithTimeout(crtUrl, {}, crtCfg?.timeoutMs || 8000);
        if (!res.ok) return null;
        const entries = (await res.json()) as Array<{
          name_value?: string;
          issuer_name?: string;
          not_before?: string;
          not_after?: string;
        }>;
        return Array.isArray(entries) ? entries : null;
      } catch {
        return null;
      }
    })(),
    (async () => {
      if (htCfg && !htCfg.enabled) return [] as string[];
      try {
        const htUrl = htCfg?.endpointTemplate
          ? buildProviderUrl(htCfg.endpointTemplate, { domain })
          : `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`;
        const res = await fetchWithTimeout(htUrl, {}, htCfg?.timeoutMs || 6500);
        if (!res.ok) return [] as string[];
        const txt = await res.text();
        const lower = txt.toLowerCase();
        if (lower.includes('api count exceeded') || lower.includes('error')) return [] as string[];
        return txt
          .split('\n')
          .map((line) => (line.split(',')[0] || '').trim().toLowerCase())
          .filter(Boolean);
      } catch {
        return [] as string[];
      }
    })(),
  ]);

  if (crtResult) {
    ctCertCount = crtResult.length;
    const sorted = [...crtResult].sort((a, b) => (b.not_after || '').localeCompare(a.not_after || ''));
    if (sorted[0]) {
      latestIssuer = sorted[0].issuer_name || null;
      notBefore = sorted[0].not_before || null;
      notAfter = sorted[0].not_after || null;
    }
    for (const item of crtResult) {
      const names = (item.name_value || '').split('\n');
      for (const raw of names) {
        const h = normalizeHostname(raw);
        if (h && h !== domain && h.endsWith(`.${domain}`) && isValidPublicHostname(h)) {
          if (!subMap.has(h) && subMap.size < MAX_SUBDOMAINS) {
            subMap.set(h, 'crt.sh');
          }
        }
      }
    }
  }

  for (const raw of htResult) {
    const h = normalizeHostname(raw);
    if (h && h !== domain && h.endsWith(`.${domain}`) && isValidPublicHostname(h)) {
      if (!subMap.has(h) && subMap.size < MAX_SUBDOMAINS) {
        subMap.set(h, 'HackerTarget');
      }
    }
  }

  return {
    hosts: Array.from(subMap.entries()),
    ctCertCount,
    latestIssuer,
    notBefore,
    notAfter,
  };
}

async function probeSubdomainsList(
  entries: Array<[string, SubdomainEntry['source']]>,
  defaultIpForDirectSources?: string,
  env?: WorkerEnv
): Promise<SubdomainEntry[]> {
  const directIpSources = new Set<SubdomainEntry['source']>([
    'Shodan InternetDB',
    'Reverse DNS (PTR)',
    'Reverse IP',
  ]);
  const toProbe = entries.slice(0, 24);
  const probed = await Promise.all(
    toProbe.map(async ([hostname, source]): Promise<SubdomainEntry> => {
      const [cnameRes, aRes] = await Promise.all([queryDoh(hostname, 'CNAME', env), queryDoh(hostname, 'A', env)]);
      const cname = cnameRes.answers[0]?.data?.toLowerCase() || null;
      const resolvedIp =
        aRes.answers.map((x) => x.data).find(isValidIpv4) ||
        (defaultIpForDirectSources && directIpSources.has(source) ? defaultIpForDirectSources : null);
      let takeoverRisk = false;
      let takeoverProvider: string | null = null;

      if (cname) {
        for (const fp of TAKEOVER_FINGERPRINTS) {
          if (fp.patterns.some((p) => cname.includes(p))) {
            if (aRes.status === 3 || !resolvedIp) {
              takeoverRisk = true;
              takeoverProvider = fp.provider;
            }
            break;
          }
        }
      }

      return { hostname, source, cname, takeoverRisk, takeoverProvider, resolvedIp };
    })
  );

  const rest: SubdomainEntry[] = entries.slice(24).map(([hostname, source]) => ({
    hostname,
    source,
    cname: null,
    takeoverRisk: false,
    takeoverProvider: null,
    resolvedIp: defaultIpForDirectSources && directIpSources.has(source) ? defaultIpForDirectSources : null,
  }));

  return [...probed, ...rest];
}

function buildSslInfo(
  ctCertCount: number,
  latestIssuer: string | null,
  notBefore: string | null,
  notAfter: string | null,
  httpsReachable: boolean
): SslTlsInfo {
  let daysUntilExpiry: number | null = null;
  let sslStatus: SslTlsInfo['status'] = 'Sin datos CT';
  if (notAfter) {
    const expTime = new Date(notAfter).getTime();
    if (!Number.isNaN(expTime)) {
      daysUntilExpiry = Math.round((expTime - Date.now()) / (1000 * 60 * 60 * 24));
      if (daysUntilExpiry < 0) sslStatus = 'Expirado';
      else if (daysUntilExpiry <= 30) sslStatus = 'Por vencer';
      else sslStatus = 'Válido';
    }
  } else if (httpsReachable) {
    sslStatus = 'Válido';
  }
  return {
    ctCertCount,
    latestIssuer,
    notBefore,
    notAfter,
    daysUntilExpiry,
    status: sslStatus,
    httpsReachable,
  };
}

async function fetchSubdomainsAndSslForDomain(
  domain: string,
  ipReverseMap?: Map<string, SubdomainEntry['source']>,
  primaryIp?: string,
  env?: WorkerEnv
): Promise<{
  subdomains: SubdomainEntry[];
  ssl: SslTlsInfo;
}> {
  const [domEnum, httpsReachable] = await Promise.all([
    fetchDomainCrtAndHackerTarget(domain, env),
    (async () => {
      try {
        const head = await fetchWithTimeout(`https://${domain}`, { method: 'HEAD', redirect: 'manual' }, 4500);
        return head.status > 0 && head.status < 600;
      } catch {
        return false;
      }
    })(),
  ]);

  const merged = new Map<string, SubdomainEntry['source']>();
  for (const [host, src] of domEnum.hosts) {
    if (!merged.has(host) && merged.size < MAX_SUBDOMAINS) {
      merged.set(host, src);
    }
  }
  if (ipReverseMap) {
    for (const [host, src] of ipReverseMap.entries()) {
      if (host !== domain && !merged.has(host) && merged.size < MAX_SUBDOMAINS) {
        merged.set(host, src);
      }
    }
  }

  const subdomains = await probeSubdomainsList(Array.from(merged.entries()), primaryIp, env);
  return {
    subdomains,
    ssl: buildSslInfo(
      domEnum.ctCertCount,
      domEnum.latestIssuer,
      domEnum.notBefore,
      domEnum.notAfter,
      httpsReachable
    ),
  };
}

async function fetchSubdomainsAndSslForIp(
  ip: string,
  shodanHostnames: string[],
  env: WorkerEnv
): Promise<{
  subdomains: SubdomainEntry[];
  ssl: SslTlsInfo;
}> {
  const merged = await fetchIpReverseHostnames(ip, shodanHostnames, env);

  // Extract distinct organization/apex domains hosted on this IP (skip generic cloud/ISP rDNS zones)
  const apexDomains: string[] = [];
  for (const host of merged.keys()) {
    const apex = extractApexDomain(host);
    if (apex && !apexDomains.includes(apex)) {
      apexDomains.push(apex);
      if (apexDomains.length >= 2) break;
    }
  }

  let ctCertCount = 0;
  let latestIssuer: string | null = null;
  let notBefore: string | null = null;
  let notAfter: string | null = null;
  let httpsReachable = false;

  // Expand all subdomains for discovered apex domains in parallel + check HTTPS reachability
  const [domainExpansions, httpsCheck] = await Promise.all([
    Promise.all(apexDomains.map((apex) => fetchDomainCrtAndHackerTarget(apex, env))),
    (async () => {
      const targetForHttps = apexDomains[0] || ip;
      try {
        const head = await fetchWithTimeout(`https://${targetForHttps}`, { method: 'HEAD', redirect: 'manual' }, 4000);
        return head.status > 0 && head.status < 600;
      } catch {
        return false;
      }
    })(),
  ]);

  httpsReachable = httpsCheck;

  for (const exp of domainExpansions) {
    ctCertCount += exp.ctCertCount;
    if (!notAfter && exp.notAfter) {
      latestIssuer = exp.latestIssuer;
      notBefore = exp.notBefore;
      notAfter = exp.notAfter;
    }
    for (const [host, src] of exp.hosts) {
      if (!merged.has(host) && merged.size < MAX_SUBDOMAINS) {
        merged.set(host, src);
      }
    }
  }

  const subdomains = await probeSubdomainsList(Array.from(merged.entries()), ip, env);
  return {
    subdomains,
    ssl: buildSslInfo(ctCertCount, latestIssuer, notBefore, notAfter, httpsReachable),
  };
}

async function checkDnsbl(ip: string, env?: WorkerEnv): Promise<DnsblHit[]> {
  const providers = [
    { provider: 'Spamhaus ZEN', zone: 'zen.spamhaus.org' },
    { provider: 'SpamCop', zone: 'bl.spamcop.net' },
    { provider: 'Barracuda BRBL', zone: 'b.barracudacentral.org' },
  ];
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) {
    return providers.map((p) => ({ ...p, listed: false, response: null }));
  }

  const reversed = ip.split('.').reverse().join('.');
  return Promise.all(
    providers.map(async (p) => {
      const res = await queryDoh(`${reversed}.${p.zone}`, 'A', env);
      const answer = res.answers[0]?.data || null;
      // Spamhaus returns 127.255.255.x for query rate-limits/open resolver errors — ignore those false positives
      const isValidListing =
        Boolean(answer) &&
        answer!.startsWith('127.') &&
        !answer!.startsWith('127.255.255.');
      return {
        provider: p.provider,
        zone: p.zone,
        listed: isValidListing,
        response: isValidListing ? answer : null,
      };
    })
  );
}

async function fetchDataBreaches(domain: string | null, env: WorkerEnv): Promise<BreachInfo> {
  if (!domain) {
    return { source: 'Sin datos', breachCount: 0, breaches: [] };
  }

  // Primary: HIBP if API key configured
  if (env.HIBP_API_KEY?.trim()) {
    try {
      const res = await fetchWithTimeout(
        `https://haveibeenpwned.com/api/v3/breaches?domain=${encodeURIComponent(domain)}`,
        {
          headers: {
            'hibp-api-key': env.HIBP_API_KEY.trim(),
            'user-agent': 'AetherRecon-EASM',
          },
        },
        6000
      );
      if (res.ok) {
        const data = (await res.json()) as Array<{
          Name?: string;
          BreachDate?: string;
          PwnCount?: number;
          DataClasses?: string[];
        }>;
        const list = Array.isArray(data) ? data : [];
        return {
          source: 'HIBP',
          breachCount: list.length,
          breaches: list.slice(0, 15).map((b) => ({
            name: b.Name || 'Breach',
            date: b.BreachDate || null,
            records: b.PwnCount ? b.PwnCount.toLocaleString('es-ES') : undefined,
            dataClasses: b.DataClasses || [],
          })),
        };
      }
    } catch {
      // Fallback to XposedOrNot
    }
  }

  // Fallback: XposedOrNot free public breach catalog lookup by domain
  try {
    const res = await fetchWithTimeout(
      `https://api.xposedornot.com/v1/breaches?domain=${encodeURIComponent(domain)}`,
      {},
      6000
    );
    if (res.ok) {
      const data = (await res.json()) as {
        exposedBreaches?: Array<{
          breachID?: string;
          breachedDate?: string;
          exposedRecords?: number;
          exposedData?: string[];
        }>;
      };
      const list = data.exposedBreaches || [];
      return {
        source: 'XposedOrNot',
        breachCount: list.length,
        breaches: list.slice(0, 15).map((b) => ({
          name: b.breachID || 'Filtración registrada',
          date: b.breachedDate || null,
          records: b.exposedRecords ? b.exposedRecords.toLocaleString('es-ES') : undefined,
          dataClasses: b.exposedData || [],
        })),
      };
    }
  } catch {
    // Ignore network error
  }

  return { source: 'XposedOrNot', breachCount: 0, breaches: [] };
}

async function fetchBgpMetadata(
  ip: string,
  isTorExit: boolean,
  threatFeedMatches: number,
  env?: WorkerEnv
): Promise<BgpNetflowInfo> {
  const empty: BgpNetflowInfo = {
    prefix: null,
    asns: [],
    holder: null,
    upstreamNeighbors: [],
    downstreamNeighbors: [],
    isTorExit,
    observedFlowsSummary: {
      totalNeighbors: 0,
      routedStatus: 'Sin datos BGP',
      torDetected: isTorExit,
      threatFeedMatches,
    },
  };
  if (!isValidIpv4(ip) || isPrivateOrReservedIpv4(ip)) return empty;

  try {
    const bgpCfg = env ? await getProviderById(env, 'bgp_ripestat') : null;
    if (bgpCfg && !bgpCfg.enabled) return empty;
    const netUrl = bgpCfg?.endpointTemplate
      ? buildProviderUrl(bgpCfg.endpointTemplate, { ip })
      : `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`;
    const netRes = await fetchWithTimeout(netUrl, {}, bgpCfg?.timeoutMs || 6000);
    if (!netRes.ok) return empty;
    const netJson = (await netRes.json()) as {
      data?: { prefix?: string; asns?: string[] };
    };
    const prefix = netJson.data?.prefix || null;
    const asns = (netJson.data?.asns || []).map((a) => (String(a).startsWith('AS') ? String(a) : `AS${a}`));
    const primaryAsn = asns[0]?.replace(/^AS/i, '');

    let holder: string | null = null;
    const upstreamNeighbors: string[] = [];
    const downstreamNeighbors: string[] = [];

    if (prefix) {
      try {
        const ovRes = await fetchWithTimeout(
          `https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(prefix)}`,
          {},
          5000
        );
        if (ovRes.ok) {
          const ovJson = (await ovRes.json()) as {
            data?: { asns?: Array<{ holder?: string }> };
          };
          holder = ovJson.data?.asns?.[0]?.holder || null;
        }
      } catch {
        // optional
      }
    }

    if (primaryAsn) {
      try {
        const nbRes = await fetchWithTimeout(
          `https://stat.ripe.net/data/asn-neighbours/data.json?resource=${encodeURIComponent(primaryAsn)}`,
          {},
          5500
        );
        if (nbRes.ok) {
          const nbJson = (await nbRes.json()) as {
            data?: { neighbours?: Array<{ asn?: number; type?: string }> };
          };
          for (const nb of nbJson.data?.neighbours || []) {
            if (!nb.asn) continue;
            if (nb.type === 'left' && upstreamNeighbors.length < 12) {
              upstreamNeighbors.push(`AS${nb.asn}`);
            } else if (nb.type === 'right' && downstreamNeighbors.length < 12) {
              downstreamNeighbors.push(`AS${nb.asn}`);
            }
          }
        }
      } catch {
        // optional
      }
    }

    return {
      prefix,
      asns,
      holder,
      upstreamNeighbors,
      downstreamNeighbors,
      isTorExit,
      observedFlowsSummary: {
        totalNeighbors: upstreamNeighbors.length + downstreamNeighbors.length,
        routedStatus: prefix ? 'Anunciado en BGP Global' : 'No enrutado / Sin prefijo',
        torDetected: isTorExit,
        threatFeedMatches,
      },
    };
  } catch {
    return empty;
  }
}

function factorStatus(score: number): RiskFactorBreakdown['status'] {
  if (score >= 85) return 'Óptimo';
  if (score >= 65) return 'Moderado';
  if (score >= 40) return 'Alto Riesgo';
  return 'Crítico';
}

function computeRiskGrade(score: number): RiskGrade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function calculateTenFactorScore(params: {
  assetType: AssetType;
  shodan: ShodanInfo;
  ssl: SslTlsInfo;
  dns: DnsInfo | null;
  dnsbl: DnsblHit[];
  subdomains: SubdomainEntry[];
  breaches: BreachInfo;
  iocs: CorrelatedIOC[];
  compromisedIps: CorrelatedIOC[];
  abuseConfidenceScore: number;
  vtMaliciousCount: number;
  urlhausMaliciousCount?: number;
  extraFlaggedSources?: string[];
  isTorExit: boolean;
  httpSecurity?: HttpSecurityAudit;
  rdap?: RdapDomainInfo | null;
  cveIntel?: CveRiskEnrichment[];
  darkWebIntel?: DarkWebInfostealerInfo;
  webObservatory?: WebObservatoryInfo;
  advancedSignals?: AdvancedNetworkSignals;
}): { factors: RiskFactorBreakdown[]; riskScore: number; riskGrade: RiskGrade; threatVerdict: ThreatVerdict } {
  const {
    assetType,
    shodan,
    ssl,
    dns,
    dnsbl,
    subdomains,
    breaches,
    iocs,
    compromisedIps,
    abuseConfidenceScore,
    vtMaliciousCount,
    urlhausMaliciousCount = 0,
    extraFlaggedSources = [],
    isTorExit,
    httpSecurity,
    rdap,
    cveIntel = [],
    darkWebIntel,
    webObservatory,
    advancedSignals,
  } = params;

  const clamp = (n: number) => Math.max(0, Math.min(100, Math.round(n)));

  // 1. Exposición de puertos y servicios (weight 13%)
  // Solo penalizan puertos confirmados Abiertos (peso completo) y No verificados (peso reducido).
  // Los puertos Filtrados por firewall o Cerrados NO bajan el puntaje.
  const openPorts = shodan.ports.filter((p) => !p.state || p.state === 'Abierto');
  const unverifiedPorts = shodan.ports.filter((p) => p.state === 'No verificado');
  const filteredOrClosedPorts = shodan.ports.filter((p) => p.state === 'Filtrado' || p.state === 'Cerrado');

  const critOpenPorts = openPorts.filter((p) => p.risk === 'Crítico');
  const highOpenPorts = openPorts.filter((p) => p.risk === 'Alto');
  const critUnverifiedPorts = unverifiedPorts.filter((p) => p.risk === 'Crítico');
  const highUnverifiedPorts = unverifiedPorts.filter((p) => p.risk === 'Alto');

  const f1Score = clamp(
    100 -
      critOpenPorts.length * 25 -
      highOpenPorts.length * 12 -
      Math.max(0, openPorts.length - 4) * 4 -
      critUnverifiedPorts.length * 10 -
      highUnverifiedPorts.length * 5
  );

  const f1Findings: string[] = [];
  if (openPorts.length > 0) {
    f1Findings.push(
      `${openPorts.length} puerto(s) abierto(s) confirmado(s) en verificación activa${
        filteredOrClosedPorts.length > 0
          ? ` y ${filteredOrClosedPorts.length} filtrado(s)/cerrado(s) por firewall (sin penalización).`
          : '.'
      }`
    );
    if (critOpenPorts.length > 0) {
      f1Findings.push(
        `Puertos críticos abiertos expuestos: ${critOpenPorts.map((p) => `${p.port}/${p.service}`).join(', ')}.`
      );
    }
  } else if (filteredOrClosedPorts.length > 0) {
    f1Findings.push(
      `Sin puertos abiertos confirmados. ${filteredOrClosedPorts.length} puerto(s) histórico(s) detectado(s) como filtrado(s)/cerrado(s) por firewall (no penalizan el puntaje).`
    );
  } else if (unverifiedPorts.length > 0) {
    f1Findings.push(
      `${unverifiedPorts.length} puerto(s) histórico(s) en Shodan InternetDB pendientes de verificación activa.`
    );
  } else {
    f1Findings.push('Sin puertos expuestos detectados en verificación activa ni en Shodan InternetDB.');
  }

  const f1Recs = critOpenPorts.length
    ? ['Restringir puertos administrativos y bases de datos abiertos mediante firewall/VPN o Zero Trust.']
    : ['Mantener principio de mínima exposición y validar periódicamente las reglas de filtrado perimetral.'];

  // 2. Vulnerabilidades conocidas (CVEs + CISA KEV + EPSS) (weight 14%)
  const cveCount = shodan.vulns.length;
  const kevHits = cveIntel.filter((c) => c.inCisaKev);
  const highEpssHits = cveIntel.filter((c) => !c.inCisaKev && (c.epssScore ?? 0) >= 0.4);
  const medEpssHits = cveIntel.filter((c) => !c.inCisaKev && (c.epssScore ?? 0) >= 0.1 && (c.epssScore ?? 0) < 0.4);
  const f2Score = clamp(
    100 -
      kevHits.length * 38 -
      highEpssHits.length * 16 -
      medEpssHits.length * 6 -
      Math.min(cveCount, 10) * 8 -
      (cveCount > 10 ? 10 : 0)
  );
  const f2Findings = cveCount
    ? [
        `${cveCount} CVEs asociados a los servicios expuestos (${shodan.vulns.slice(0, 5).join(', ')}).`,
        ...(kevHits.length
          ? [`ALERTA CISA KEV: ${kevHits.length} CVE(s) activamente explotados (${kevHits.map((k) => k.cveId).join(', ')}).`]
          : []),
        ...(highEpssHits.length
          ? [`${highEpssHits.length} CVE(s) con probabilidad EPSS >= 40% de explotación a 30 días.`]
          : []),
      ]
    : ['No se detectaron CVEs públicos asociados en InternetDB ni coincidencias CISA KEV.'];
  const f2Recs = kevHits.length
    ? ['Aplicar parcheo de emergencia (< 7 días) para los CVEs listados en CISA KEV y aislar servicios vulnerables.']
    : cveCount
      ? ['Priorizar parcheo según probabilidad EPSS y verificar versiones de software expuestas.']
      : ['Continuar con escaneos autenticados y gestión continua de parches.'];

  // 3. Estado de certificados SSL/TLS, Cabeceras HTTP & Mozilla Observatory (weight 9%)
  let f3Score = 88;
  const f3Findings: string[] = [];
  const f3Recs: string[] = [];
  if (assetType === 'domain') {
    if (ssl.status === 'Expirado') {
      f3Score = 25;
      f3Findings.push('El certificado más reciente en Certificate Transparency figura expirado.');
      f3Recs.push('Renovar e instalar un certificado TLS vigente con automatización ACME.');
    } else if (ssl.status === 'Por vencer') {
      f3Score = 65;
      f3Findings.push(`El certificado vence en ${ssl.daysUntilExpiry} días.`);
      f3Recs.push('Programar renovación inmediata del certificado SSL/TLS antes de su expiración.');
    } else if (ssl.status === 'Válido') {
      f3Score = ssl.httpsReachable ? 96 : 82;
      f3Findings.push(
        `Certificado TLS vigente (${ssl.ctCertCount} registros históricos en CT${ssl.latestIssuer ? `, emisor: ${ssl.latestIssuer.slice(0, 60)}` : ''}).`
      );
      f3Recs.push('Habilitar HSTS y mantener TLS 1.2/1.3 exclusivo.');
    } else {
      f3Score = 50;
      f3Findings.push('No se encontraron certificados válidos en registros CT públicos ni respuesta HTTPS.');
      f3Recs.push('Implementar TLS válido en todos los endpoints HTTP expuestos.');
    }
  } else {
    const activePortsForTls = shodan.ports.filter((p) => p.state !== 'Filtrado' && p.state !== 'Cerrado');
    const has443 = activePortsForTls.some((p) => p.port === 443 || p.port === 8443);
    const has80Only = activePortsForTls.some((p) => p.port === 80) && !has443;
    f3Score = has80Only ? 58 : 90;
    f3Findings.push(
      has80Only
        ? 'La IP expone HTTP (80) sin HTTPS (443) detectado.'
        : 'Sin anomalías críticas de capa TLS reportadas para esta IP.'
    );
    f3Recs.push(has80Only ? 'Habilitar cifrado HTTPS y redirigir tráfico HTTP.' : 'Auditar suites de cifrado TLS periódicamente.');
  }
  if (httpSecurity?.reachable) {
    const missingHeaders = httpSecurity.headers.filter((h) => h.status === 'missing').map((h) => h.name);
    f3Score = clamp(f3Score * 0.7 + httpSecurity.score * 0.3);
    f3Findings.push(
      `Auditoría HTTP: ${httpSecurity.score}/100${httpSecurity.wafDetected ? ` · WAF/CDN: ${httpSecurity.wafDetected}` : ''}${missingHeaders.length ? ` · Faltantes: ${missingHeaders.slice(0, 3).join(', ')}` : ' · Cabeceras de seguridad completas'}.`
    );
    if (missingHeaders.length > 0) {
      f3Recs.push(`Configurar cabeceras de seguridad faltantes (${missingHeaders.slice(0, 3).join(', ')}).`);
    }
  }
  if (webObservatory?.observatoryAvailable && webObservatory.score !== null) {
    f3Score = clamp(f3Score * 0.68 + webObservatory.score * 0.32);
    f3Findings.push(
      `Mozilla HTTP Observatory v2: Grado ${webObservatory.grade} (${webObservatory.score}/100 · ${webObservatory.testsPassed}/${webObservatory.testsQuantity} pruebas aprobadas).`
    );
    if (webObservatory.score < 70) {
      f3Recs.push('Mejorar calificación en Mozilla HTTP Observatory endureciendo CSP, cookies (Secure/HttpOnly/SameSite) y SRI.');
    }
  }
  if (webObservatory?.hstsPreloadStatus === 'preloaded') {
    f3Score = clamp(f3Score + 4);
    f3Findings.push('HSTS Preload activo en la lista global de navegadores (protección estricta contra downgrade).');
  }

  // 4. Higiene DNS, DNSSEC, RDAP y Enrutamiento RPKI (weight 8%)
  let f4Score = 85;
  const f4Findings: string[] = [];
  const f4Recs: string[] = [];
  if (dns) {
    let score = 66;
    if (dns.ns.length >= 2) {
      score += 10;
      f4Findings.push(`${dns.ns.length} servidores NS redundantes detectados.`);
    } else {
      f4Findings.push('Redundancia NS insuficiente (< 2 servidores de nombres).');
      f4Recs.push('Configurar al menos 2 servidores NS geográficamente distribuidos.');
    }
    if (dns.caa.length > 0) {
      score += 10;
      f4Findings.push(`Registros CAA configurados (${dns.caa.length}) restringiendo emisión de certificados.`);
    } else {
      f4Findings.push('Sin registros CAA configurados en DNS.');
      f4Recs.push('Publicar registros CAA para limitar las autoridades certificadoras autorizadas.');
    }
    if (rdap?.dnssecSigned) {
      score += 8;
      f4Findings.push('DNSSEC activo y firmado criptográficamente.');
    } else {
      f4Findings.push('DNSSEC no detectado en zona o registro DS.');
      f4Recs.push('Habilitar firma DNSSEC en el registrador para prevenir suplantación DNS.');
    }
    if (rdap?.available) {
      if (rdap.transferLock) {
        score += 6;
      } else {
        f4Findings.push('Dominio sin bloqueo de transferencia (clientTransferProhibited) en RDAP.');
        f4Recs.push('Activar bloqueo de transferencia del dominio en el registrador.');
      }
      if (rdap.daysUntilExpiry !== null && rdap.daysUntilExpiry <= 30) {
        score -= 18;
        f4Findings.push(`Dominio próximo a expirar en ${rdap.daysUntilExpiry} días (${rdap.registrar || 'RDAP'}).`);
        f4Recs.push('Renovar registro del dominio inmediatamente y habilitar renovación automática.');
      }
    }
    if (dns.aaaa.length > 0) score += 4;
    f4Score = clamp(score);
  } else {
    f4Score = 85;
    f4Findings.push('Objetivo tipo IP; los registros DNS de zona y RDAP aplican principalmente a dominios.');
    f4Recs.push('Verificar registro PTR (rDNS) coherente con el servicio alojado.');
  }
  if (advancedSignals?.rpkiStatus === 'valid') {
    f4Score = clamp(f4Score + 5);
    f4Findings.push(`RPKI/ROA BGP válido para ${advancedSignals.rpkiPrefix || 'el prefijo'} (${advancedSignals.rpkiAsn || 'ASN'}), protegiendo contra secuestro de rutas.`);
  } else if (advancedSignals?.rpkiStatus === 'invalid') {
    f4Score = clamp(f4Score - 20);
    f4Findings.push(`ALERTA RPKI INVÁLIDO para ${advancedSignals.rpkiPrefix || 'el prefijo'} (${advancedSignals.rpkiAsn || 'ASN'}): riesgo de anomalía o secuestro BGP.`);
    f4Recs.push('Corregir registro ROA/RPKI del prefijo BGP con el ISP o RIR (ARIN/LACNIC/RIPE).');
  } else if (advancedSignals?.rpkiStatus === 'unknown') {
    f4Findings.push(`Prefijo BGP ${advancedSignals.rpkiPrefix || ''} sin firma ROA/RPKI publicada.`);
  }

  // 5. Seguridad de correo (SPF/DKIM/DMARC/MTA-STS/BIMI) (weight 8%)
  let f5Score = 85;
  const f5Findings: string[] = [];
  const f5Recs: string[] = [];
  if (dns) {
    const { spf, dkim, dmarc } = dns.emailSecurity;
    let mailScore = spf.score * 0.35 + dkim.score * 0.25 + dmarc.score * 0.4;
    if (advancedSignals?.mtaStsPresent) mailScore += 4;
    if (advancedSignals?.bimiPresent) mailScore += 2;
    f5Score = clamp(mailScore);
    f5Findings.push(
      `SPF: ${spf.present ? spf.policy : 'ausente'} · DKIM: ${dkim.present ? dkim.selectorsFound.join(', ') : 'no detectado en selectores comunes'} · DMARC: ${dmarc.present ? dmarc.policy : 'ausente'}${
        advancedSignals?.mtaStsPresent ? ' · MTA-STS: activo' : ''
      }${advancedSignals?.bimiPresent ? ' · BIMI: activo' : ''}.`
    );
    if (!spf.present || spf.policy === 'permissive') f5Recs.push('Configurar registro SPF con política estricta (-all).');
    if (!dmarc.present || dmarc.policy === 'none') f5Recs.push('Implementar política DMARC en modo quarantine o reject con reporte RUA.');
    if (!dkim.present) f5Recs.push('Habilitar firma criptográfica DKIM en todos los proveedores de correo autorizados.');
    if (!advancedSignals?.mtaStsPresent) f5Recs.push('Publicar política MTA-STS (_mta-sts) para forzar cifrado TLS en correo entrante.');
    if (f5Recs.length === 0) f5Recs.push('Mantener monitoreo continuo de reportes DMARC agregados (RUA).');
  } else {
    f5Findings.push('Auditoría SPF/DKIM/DMARC no aplica directamente a direcciones IP sin dominio asociado.');
    f5Recs.push('Evaluar el dominio corporativo asociado si esta IP envía correo SMTP.');
  }

  // 6. Reputación IP/dominio (DNSBL, AbuseIPDB, GreyNoise & CrowdSec) (weight 10%)
  const listedDnsbl = dnsbl.filter((d) => d.listed);
  const greyNoiseFlagged = extraFlaggedSources.includes('GreyNoise Community');
  const crowdSecFlagged = extraFlaggedSources.includes('CrowdSec CTI');
  const f6Score = clamp(
    100 -
      listedDnsbl.length * 35 -
      Math.round(abuseConfidenceScore * 0.45) -
      (greyNoiseFlagged ? 25 : 0) -
      (crowdSecFlagged ? 25 : 0)
  );
  const f6Findings: string[] = [];
  if (listedDnsbl.length > 0) {
    f6Findings.push(`Listado en ${listedDnsbl.length} listas DNSBL: ${listedDnsbl.map((d) => d.provider).join(', ')}.`);
  } else {
    f6Findings.push('Limpio en Spamhaus ZEN, SpamCop y Barracuda BRBL.');
  }
  if (abuseConfidenceScore > 0) {
    f6Findings.push(`AbuseIPDB reporta un índice de abuso de ${abuseConfidenceScore}%.`);
  }
  if (greyNoiseFlagged) f6Findings.push('GreyNoise Community clasifica esta IP con actividad de escaneo malicioso.');
  if (crowdSecFlagged) f6Findings.push('CrowdSec CTI reporta comportamiento atacante/sospechoso en su red comunitaria.');

  const f6Recs =
    f6Score < 85
      ? ['Investigar tráfico saliente comprometido, remediar causa raíz y solicitar delisting en las listas afectadas.']
      : ['Monitorear continuamente reputación de IP y alertas de abuso.'];

  // 7. Presencia en feeds de amenazas (8 feeds + URLhaus + VT + OTX + URLScan) (weight 14%)
  const threatIocs = iocs.filter((i) => i.type !== 'cve');
  const urlscanFlagged = extraFlaggedSources.includes('URLScan.io');
  const otxFlagged = extraFlaggedSources.includes('AlienVault OTX');
  const f7Score = clamp(
    100 -
      compromisedIps.length * 45 -
      threatIocs.length * 20 -
      vtMaliciousCount * 12 -
      urlhausMaliciousCount * 25 -
      (urlscanFlagged ? 20 : 0) -
      (otxFlagged ? 12 : 0) -
      (isTorExit ? 15 : 0)
  );
  const f7Findings: string[] = [];
  if (compromisedIps.length > 0 || threatIocs.length > 0 || urlhausMaliciousCount > 0 || urlscanFlagged || otxFlagged) {
    f7Findings.push(
      `${compromisedIps.length} coincidencia(s) de IP comprometida y ${threatIocs.length} IOC(s) correlacionados en feeds de amenazas.`
    );
    if (urlhausMaliciousCount > 0) f7Findings.push(`URLhaus detectó ${urlhausMaliciousCount} URL(s) maliciosas asociadas.`);
    if (urlscanFlagged) f7Findings.push('URLScan.io reporta capturas recientes clasificadas como maliciosas.');
    if (otxFlagged) f7Findings.push('AlienVault OTX registra múltiples pulsos de amenazas activos.');
    if (isTorExit) f7Findings.push('La IP coincide con un nodo de salida activo de la red Tor.');
  } else {
    f7Findings.push('Sin coincidencias en los 8 feeds de inteligencia de amenazas (incluyendo OpenPhish y URLhaus).');
  }
  const f7Recs =
    f7Score < 80
      ? ['Aislar el activo de inmediato, auditar conexiones activas y bloquear IOCs en firewall/SIEM.']
      : ['Mantener sincronización periódica de feeds de amenazas y correlación NetFlow.'];

  // 8. Subdominios expuestos y riesgos de takeover (weight 7%)
  const takeoverCount = subdomains.filter((s) => s.takeoverRisk).length;
  const f8Score =
    subdomains.length > 0
      ? clamp(100 - takeoverCount * 35 - Math.min(subdomains.length, 40) * 0.45)
      : 92;
  const f8Findings =
    subdomains.length > 0
      ? [
          assetType === 'domain'
            ? `${subdomains.length} subdominios y hostnames enumerados pasivamente (incluyendo reverse IP); ${takeoverCount} con riesgo potencial de Subdomain Takeover.`
            : `${subdomains.length} subdominios y hostnames descubiertos en esta IP (Shodan InternetDB, PTR, Reverse IP, Passive DNS y crt.sh); ${takeoverCount} con riesgo potencial de Takeover.`,
        ]
      : [
          assetType === 'domain'
            ? 'No se detectaron subdominios adicionales en Certificate Transparency ni fuentes pasivas.'
            : 'No se encontraron subdominios ni hostnames públicos asociados a esta dirección IP.',
        ];
  const f8Recs =
    takeoverCount > 0
      ? ['Eliminar inmediatamente los registros CNAME colgantes o reclamar los recursos cloud correspondientes.']
      : ['Revisar inventario de subdominios/hostnames asociados a la IP y desmantelar activos huérfanos regularmente.'];

  // 9. Historial de filtraciones, Dark Web, Infostealers & Correos Expuestos (weight 8%)
  const empComp = darkWebIntel?.available ? darkWebIntel.employeesCompromised : 0;
  const usrComp = darkWebIntel?.available ? darkWebIntel.usersCompromised : 0;
  const thirdPartyComp = darkWebIntel?.available ? darkWebIntel.thirdPartyDomains : 0;
  const exposedAccCount = darkWebIntel?.available
    ? darkWebIntel.exposedAccountsTotal || darkWebIntel.exposedAccounts?.length || 0
    : 0;
  const infostealerPenalty =
    (empComp > 0 ? Math.min(48, 18 + Math.round(Math.log2(empComp + 1) * 8)) : 0) +
    (usrComp > 0 ? Math.min(20, Math.round(Math.log2(usrComp + 1) * 3)) : 0) +
    (thirdPartyComp > 0 ? Math.min(12, Math.round(Math.log2(thirdPartyComp + 1) * 2.5)) : 0) +
    (exposedAccCount > 0 ? Math.min(18, 6 + Math.round(Math.log2(exposedAccCount + 1) * 2.5)) : 0);
  const f9Score = clamp(100 - Math.min(breaches.breachCount, 5) * 14 - infostealerPenalty);
  const f9Findings: string[] = [];
  if (breaches.breachCount > 0) {
    f9Findings.push(`${breaches.breachCount} incidentes de filtración registrados (${breaches.source}).`);
  } else {
    f9Findings.push(`Sin filtraciones públicas registradas en ${breaches.source}.`);
  }
  if (darkWebIntel?.available) {
    if (empComp > 0 || usrComp > 0 || thirdPartyComp > 0) {
      f9Findings.push(
        `Dark Web / Infostealers (Hudson Rock): ${empComp} empleado(s), ${usrComp} usuario(s) y ${thirdPartyComp} tercero(s) comprometidos${
          darkWebIntel.topStealers.length ? ` (${darkWebIntel.topStealers.slice(0, 3).join(', ')})` : ''
        }.`
      );
    } else {
      f9Findings.push('Hudson Rock Cavalier: sin registros de infostealers ni credenciales corporativas robadas.');
    }
    if (exposedAccCount > 0) {
      f9Findings.push(
        `Filtraciones históricas (ProxyNova COMB): ${exposedAccCount} correo(s) corporativo(s) identificados (sin credenciales almacenadas).`
      );
    }
  }
  const f9Recs =
    empComp > 0
      ? [
          'Forzar restablecimiento inmediato de contraseñas y revocación de sesiones/cookies para empleados afectados por infostealers, además de exigir MFA resistente a phishing (FIDO2) y escaneo EDR.',
        ]
      : breaches.breachCount > 0 || usrComp > 0 || exposedAccCount > 0
        ? ['Forzar rotación de credenciales corporativas expuestas, activar MFA resistente a phishing y monitorear identidades filtradas.']
        : ['Mantener políticas de contraseñas robustas y autenticación multifactor obligatoria.'];

  // 10. Exposición de servicios sensibles o mal configurados (weight 9%)
  // Solo considera puertos sensibles confirmados Abiertos (peso completo) o No verificados (peso reducido); excluye Filtrados/Cerrados.
  const exposedSensitiveOpen = shodan.ports.filter(
    (p) => SENSITIVE_PORTS.has(p.port) && (!p.state || p.state === 'Abierto')
  );
  const exposedSensitiveUnverified = shodan.ports.filter(
    (p) => SENSITIVE_PORTS.has(p.port) && p.state === 'No verificado'
  );
  const filteredSensitive = shodan.ports.filter(
    (p) => SENSITIVE_PORTS.has(p.port) && (p.state === 'Filtrado' || p.state === 'Cerrado')
  );
  const cookiePenalty = (httpSecurity?.cookieIssues?.length ?? 0) >= 3 ? 6 : 0;
  const f10Score = clamp(
    100 -
      exposedSensitiveOpen.length * 28 -
      exposedSensitiveUnverified.length * 10 -
      (shodan.tags.includes('self-signed') ? 10 : 0) -
      cookiePenalty
  );
  const f10Findings =
    exposedSensitiveOpen.length > 0
      ? [
          `Servicios sensibles abiertos directamente a Internet: ${exposedSensitiveOpen.map((p) => `${p.service} (${p.port})`).join(', ')}.`,
        ]
      : filteredSensitive.length > 0
        ? [
            `Servicios sensibles protegidos/filtrados por firewall (${filteredSensitive.map((p) => `${p.service}/${p.port}`).join(', ')}): sin exposición activa.`,
          ]
        : ['No se detectaron bases de datos, RDP, SMB, Telnet ni paneles críticos abiertos públicamente.'];
  const f10Recs =
    exposedSensitiveOpen.length > 0
      ? ['Cerrar exposición directa a Internet de servicios sensibles y encapsular acceso detrás de VPN o túnel privado.']
      : ['Conservar segmentación de red y realizar pruebas periódicas de superficie de ataque externa.'];

  const factors: RiskFactorBreakdown[] = [
    { id: 1, key: 'ports', name: 'Exposición de puertos y servicios', score: f1Score, weight: 13, status: factorStatus(f1Score), findings: f1Findings, recommendations: f1Recs },
    { id: 2, key: 'cves', name: 'Vulnerabilidades conocidas (CVEs)', score: f2Score, weight: 14, status: factorStatus(f2Score), findings: f2Findings, recommendations: f2Recs },
    { id: 3, key: 'ssl', name: 'Estado de certificados SSL/TLS y Web', score: f3Score, weight: 9, status: factorStatus(f3Score), findings: f3Findings, recommendations: f3Recs },
    { id: 4, key: 'dns', name: 'Higiene DNS, RDAP y RPKI', score: f4Score, weight: 8, status: factorStatus(f4Score), findings: f4Findings, recommendations: f4Recs },
    { id: 5, key: 'email', name: 'Seguridad de correo (SPF/DKIM/DMARC/MTA-STS)', score: f5Score, weight: 8, status: factorStatus(f5Score), findings: f5Findings, recommendations: f5Recs },
    { id: 6, key: 'dnsbl', name: 'Reputación IP/dominio (DNSBL & CTI)', score: f6Score, weight: 10, status: factorStatus(f6Score), findings: f6Findings, recommendations: f6Recs },
    { id: 7, key: 'threat_feeds', name: 'Presencia en feeds de amenazas', score: f7Score, weight: 14, status: factorStatus(f7Score), findings: f7Findings, recommendations: f7Recs },
    { id: 8, key: 'subdomains', name: 'Subdominios expuestos y riesgos de takeover', score: f8Score, weight: 7, status: factorStatus(f8Score), findings: f8Findings, recommendations: f8Recs },
    { id: 9, key: 'breaches', name: 'Filtraciones, Dark Web e Infostealers', score: f9Score, weight: 8, status: factorStatus(f9Score), findings: f9Findings, recommendations: f9Recs },
    { id: 10, key: 'sensitive', name: 'Exposición de servicios sensibles o mal configurados', score: f10Score, weight: 9, status: factorStatus(f10Score), findings: f10Findings, recommendations: f10Recs },
  ];

  const totalWeight = factors.reduce((acc, f) => acc + f.weight, 0);
  const rawWeighted = clamp(factors.reduce((acc, f) => acc + f.score * f.weight, 0) / totalWeight);

  // Enterprise severity guardrails so critical findings (active compromise, CISA KEV,
  // open critical ports, employee infostealers, invalid RPKI) realistically cap the global score
  // and govern the threat verdict consistently.
  let riskScore = rawWeighted;
  const applyCap = (cap: number, factorIdx: number, reason: string) => {
    if (riskScore > cap) {
      riskScore = cap;
      factors[factorIdx].findings.push(`Tope de severidad aplicado al puntaje global (máx. ${cap}/100): ${reason}`);
    }
  };

  const isCompromisedSignal =
    compromisedIps.length > 0 ||
    vtMaliciousCount >= 2 ||
    abuseConfidenceScore >= 50 ||
    listedDnsbl.length >= 2 ||
    urlhausMaliciousCount > 0 ||
    kevHits.length >= 2 ||
    (kevHits.length >= 1 && critOpenPorts.length >= 1);

  if (isCompromisedSignal) {
    applyCap(
      49,
      compromisedIps.length > 0 || urlhausMaliciousCount > 0 ? 6 : kevHits.length > 0 ? 1 : 5,
      'evidencia activa de compromiso, explotación CISA KEV o listado crítico en feeds de amenazas.'
    );
  }
  if (kevHits.length >= 1) {
    applyCap(59, 1, `${kevHits.length} vulnerabilidad(es) activamente explotada(s) en catálogo CISA KEV.`);
  }
  if (threatIocs.length > 0 || listedDnsbl.length > 0 || isTorExit || extraFlaggedSources.length > 0) {
    applyCap(69, 6, 'coincidencia en feeds de amenazas, listas negras DNSBL o inteligencia externa.');
  }
  if (critOpenPorts.length > 0) {
    applyCap(
      critOpenPorts.length >= 2 ? 64 : 74,
      0,
      `${critOpenPorts.length} puerto(s) crítico(s) confirmado(s) abiertos a Internet.`
    );
  }
  if (takeoverCount > 0) {
    applyCap(74, 7, `${takeoverCount} subdominio(s) con riesgo activo de Subdomain Takeover.`);
  }
  if (advancedSignals?.rpkiStatus === 'invalid') {
    applyCap(74, 3, 'prefijo BGP con validación RPKI/ROA inválida (riesgo de secuestro de ruta).');
  }
  if (ssl.status === 'Expirado') {
    applyCap(74, 2, 'certificado SSL/TLS expirado.');
  }
  if (empComp > 0) {
    applyCap(
      empComp >= 10 ? 69 : 79,
      8,
      `${empComp} empleado(s) comprometidos por malware infostealer en Dark Web (Hudson Rock).`
    );
  }

  const riskGrade = computeRiskGrade(riskScore);

  let threatVerdict: ThreatVerdict = 'Limpio';
  if (isCompromisedSignal) {
    threatVerdict = 'Comprometido';
  } else if (
    kevHits.length > 0 ||
    threatIocs.length > 0 ||
    listedDnsbl.length > 0 ||
    extraFlaggedSources.length > 0 ||
    critOpenPorts.length > 0 ||
    takeoverCount > 0 ||
    empComp > 0 ||
    advancedSignals?.rpkiStatus === 'invalid' ||
    ssl.status === 'Expirado' ||
    riskScore < 65 ||
    isTorExit
  ) {
    threatVerdict = 'Sospechoso';
  }

  return { factors, riskScore, riskGrade, threatVerdict };
}

export async function runFullReconScan(
  target: string,
  assetType: AssetType,
  env: WorkerEnv,
  previousContext?: { primaryIp?: string; geo?: GeoAsnInfo | null; ports?: PortExposure[] }
): Promise<ReconPayload> {
  const analyzedAt = new Date().toISOString();

  // Resolve primary IP if domain
  let dns: DnsInfo | null = null;
  let primaryIp = assetType === 'ip' ? target : '';

  if (assetType === 'domain') {
    dns = await fetchDnsAndEmail(target, env);
    let publicIp = dns.a.find((ip) => isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip));
    if (dns.a.length > 0 && !publicIp) {
      throw new Error(`El dominio ${target} resuelve únicamente a direcciones IP privadas/reservadas (bloqueado por SSRF).`);
    }
    // Fallback to www.<domain> A record when apex domain has no direct A record
    if (!publicIp && !target.startsWith('www.')) {
      const wwwRes = await queryDoh(`www.${target}`, 'A', env);
      const wwwIp = wwwRes.answers
        .map((x) => x.data)
        .find((ip) => isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip));
      if (wwwIp) {
        publicIp = wwwIp;
        dns.a.push(wwwIp);
      }
    }
    // Preserve last-known-good public IP on re-scan if DoH transiently timed out
    if (
      !publicIp &&
      previousContext?.primaryIp &&
      isValidIpv4(previousContext.primaryIp) &&
      !isPrivateOrReservedIpv4(previousContext.primaryIp)
    ) {
      publicIp = previousContext.primaryIp;
    }
    primaryIp = publicIp || '';
  }

  // Load threat feed cache & run parallel passive OSINT queries (live port probing runs in isolation afterwards)
  const [feedIndex, geo, shodanPassive, dnsbl, breaches, externalApis, httpSecurity, rdap, darkWebIntel, webObservatory] = await Promise.all([
    getThreatFeedIndex(env, true),
    primaryIp ? fetchGeoAsn(primaryIp, env) : Promise.resolve<GeoAsnInfo>({
      ip: '',
      countryCode: '',
      countryName: 'Desconocido',
      flag: '🌐',
      city: 'N/D',
      region: '',
      isp: 'Desconocido',
      org: 'Desconocida',
      asn: 'N/D',
      latitude: null,
      longitude: null,
      source: 'fallback',
    }),
    primaryIp ? fetchShodanInternetDbPassive(primaryIp, env) : Promise.resolve<ShodanPassiveMetadata>({
      ip: '',
      rawPorts: [],
      hostnames: [],
      tags: [],
      cpes: [],
      vulns: [],
      available: false,
    }),
    primaryIp ? checkDnsbl(primaryIp, env) : Promise.resolve<DnsblHit[]>([]),
    fetchDataBreaches(assetType === 'domain' ? target : null, env),
    queryExternalThreatApis(primaryIp, assetType === 'domain' ? target : null, env),
    fetchHttpSecurityAudit(target, assetType),
    assetType === 'domain' ? fetchRdapAndDnssec(target, env) : Promise.resolve<RdapDomainInfo | null>(null),
    fetchDarkWebInfostealers(assetType === 'domain' ? target : null, env),
    fetchWebObservatoryAndPreload(assetType === 'domain' ? target : null, env),
  ]);

  // Enumerate ALL subdomains & hostnames AND enrich CVEs with CISA KEV + FIRST EPSS in parallel
  const [subSsl, cveIntel] = await Promise.all([
    (async () => {
      if (assetType === 'domain') {
        const ipReverseMap = primaryIp
          ? await fetchIpReverseHostnames(primaryIp, shodanPassive.hostnames, env)
          : new Map<string, SubdomainEntry['source']>();
        return fetchSubdomainsAndSslForDomain(target, ipReverseMap, primaryIp || undefined, env);
      }
      return fetchSubdomainsAndSslForIp(primaryIp, shodanPassive.hostnames, env);
    })(),
    enrichCvesWithKevAndEpss(shodanPassive.vulns, env),
  ]);

  // Correlate against Lumu feeds + external APIs
  const iocs: CorrelatedIOC[] = [];
  const compromisedIps: CorrelatedIOC[] = [];

  const ipFeedMatch = primaryIp ? feedIndex.ipMatches.get(primaryIp) : undefined;
  const domFeedMatch = assetType === 'domain' ? feedIndex.domainMatches.get(target) : undefined;
  const isTorExit = Boolean(ipFeedMatch?.isTor);

  const ipFlaggedSources = new Set<string>(ipFeedMatch ? Array.from(ipFeedMatch.sources) : []);
  for (const s of externalApis.extraFlaggedSources) ipFlaggedSources.add(s);

  const isIpCompromised =
    Boolean(ipFeedMatch?.isCompromised) ||
    externalApis.abuseConfidenceScore >= 40 ||
    externalApis.vtMaliciousCount >= 2 ||
    externalApis.urlhausMaliciousCount > 0;

  if (primaryIp && (ipFlaggedSources.size > 0 || isIpCompromised)) {
    const compIoc: CorrelatedIOC = {
      id: `ioc-ip-${primaryIp}`,
      indicator: primaryIp,
      type: 'ip',
      category: isIpCompromised ? 'IP Comprometida' : isTorExit ? 'Nodo de Salida Tor' : 'Reputación IP',
      isCompromisedIp: isIpCompromised,
      severity: isIpCompromised ? 'Crítico' : 'Alto',
      sources: Array.from(ipFlaggedSources),
      countryCode: geo.countryCode,
      countryName: geo.countryName,
      flag: geo.flag,
      malwareFamily: ipFeedMatch && ipFeedMatch.malware.size > 0 ? Array.from(ipFeedMatch.malware).join(', ') : null,
      description: isIpCompromised
        ? `IP primaria marcada como comprometida por ${Array.from(ipFlaggedSources).join(', ')}.`
        : `IP detectada en feeds de inteligencia: ${Array.from(ipFlaggedSources).join(', ')}.`,
      lastSeen: analyzedAt,
    };
    iocs.push(compIoc);
    if (isIpCompromised) compromisedIps.push(compIoc);
  }

  if (assetType === 'domain' && domFeedMatch) {
    iocs.push({
      id: `ioc-dom-${target}`,
      indicator: target,
      type: 'domain',
      category: 'Dominio Malicioso',
      isCompromisedIp: false,
      severity: 'Crítico',
      sources: Array.from(domFeedMatch.sources),
      countryCode: geo.countryCode,
      countryName: geo.countryName,
      flag: geo.flag,
      malwareFamily: domFeedMatch.malware.size > 0 ? Array.from(domFeedMatch.malware).join(', ') : null,
      description: `Dominio correlacionado en feeds de amenazas (${Array.from(domFeedMatch.sources).join(', ')}).`,
      lastSeen: analyzedAt,
    });
  }

  // Also check if any discovered subdomain resolved to a compromised IP!
  for (const sub of subSsl.subdomains) {
    if (sub.resolvedIp && sub.resolvedIp !== primaryIp) {
      const subIpMatch = feedIndex.ipMatches.get(sub.resolvedIp);
      if (subIpMatch && subIpMatch.isCompromised) {
        const subIoc: CorrelatedIOC = {
          id: `ioc-subip-${sub.resolvedIp}`,
          indicator: sub.resolvedIp,
          type: 'ip',
          category: 'IP Comprometida (Subdominio)',
          isCompromisedIp: true,
          severity: 'Crítico',
          sources: Array.from(subIpMatch.sources),
          countryCode: geo.countryCode,
          countryName: geo.countryName,
          flag: geo.flag,
          malwareFamily: subIpMatch.malware.size > 0 ? Array.from(subIpMatch.malware).join(', ') : null,
          description: `Subdominio ${sub.hostname} resuelve a una IP comprometida (${Array.from(subIpMatch.sources).join(', ')}).`,
          lastSeen: analyzedAt,
        };
        iocs.push(subIoc);
        compromisedIps.push(subIoc);
      }
    }
  }

  // Add CVE IOCs from Shodan InternetDB
  for (const cve of shodanPassive.vulns) {
    iocs.push({
      id: `ioc-cve-${cve}`,
      indicator: cve,
      type: 'cve',
      category: 'Vulnerabilidad CVE',
      isCompromisedIp: false,
      severity: 'Alto',
      sources: ['Shodan InternetDB'],
      countryCode: geo.countryCode,
      countryName: geo.countryName,
      flag: geo.flag,
      malwareFamily: null,
      description: `Vulnerabilidad pública ${cve} detectada en servicios expuestos del activo.`,
      lastSeen: analyzedAt,
    });
  }

  const bgp = await fetchBgpMetadata(primaryIp, isTorExit, ipFlaggedSources.size, env);

  // Run RPKI validation (using discovered BGP prefix/ASN) + MTA-STS & BIMI TXT checks
  const advancedSignals = await fetchRpkiAndAdvancedSignals({
    domain: assetType === 'domain' ? target : null,
    bgpPrefix: bgp.prefix,
    bgpAsns: bgp.asns,
    env,
    queryDohTxt: async (name: string) => {
      const r = await queryDoh(name, 'TXT', env);
      return r.answers.map((a) => a.data);
    },
  });

  // Preserve last-known-good GeoIP (country, flag, city, org, ASN) on re-scan if fresh lookup transiently failed or returned partial metadata
  const prevGeo = previousContext?.geo;
  if (prevGeo && /^[A-Z]{2}$/.test(prevGeo.countryCode)) {
    const sameIp = !primaryIp || !prevGeo.ip || prevGeo.ip === primaryIp;
    if (!geo.countryCode || !/^[A-Z]{2}$/.test(geo.countryCode)) {
      geo.countryCode = prevGeo.countryCode;
      geo.countryName = prevGeo.countryName || isoCodeToSpanishName(prevGeo.countryCode);
      geo.flag = prevGeo.flag || countryCodeToFlag(prevGeo.countryCode);
      if (sameIp) {
        if (!isRealValue(geo.city) && isRealValue(prevGeo.city)) geo.city = prevGeo.city;
        if (!isRealValue(geo.region) && isRealValue(prevGeo.region)) geo.region = prevGeo.region;
        if (!isRealValue(geo.org) && isRealValue(prevGeo.org)) geo.org = prevGeo.org;
        if (!isRealValue(geo.isp) && isRealValue(prevGeo.isp)) geo.isp = prevGeo.isp;
        if (!isRealValue(geo.asn) && isRealValue(prevGeo.asn)) geo.asn = prevGeo.asn;
        if (geo.latitude === null && prevGeo.latitude !== null) geo.latitude = prevGeo.latitude;
        if (geo.longitude === null && prevGeo.longitude !== null) geo.longitude = prevGeo.longitude;
      }
    } else if (sameIp) {
      if (!isRealValue(geo.city) && isRealValue(prevGeo.city)) geo.city = prevGeo.city;
      if (!isRealValue(geo.region) && isRealValue(prevGeo.region)) geo.region = prevGeo.region;
      if (!isRealValue(geo.org) && isRealValue(prevGeo.org)) geo.org = prevGeo.org;
      if (!isRealValue(geo.isp) && isRealValue(prevGeo.isp)) geo.isp = prevGeo.isp;
      if (!isRealValue(geo.asn) && isRealValue(prevGeo.asn)) geo.asn = prevGeo.asn;
      if (geo.latitude === null && prevGeo.latitude !== null) geo.latitude = prevGeo.latitude;
      if (geo.longitude === null && prevGeo.longitude !== null) geo.longitude = prevGeo.longitude;
    }
  }

  // Backfill ASN & Organization from authoritative RIPEstat BGP when geo provider lacked ASN metadata
  if (geo.asn === 'N/D' && bgp.asns.length > 0) {
    geo.asn = bgp.asns[0];
  }
  if ((geo.org === 'Desconocida' || !geo.org) && bgp.holder) {
    geo.org = bgp.holder;
    if (geo.isp === 'Desconocido' || !geo.isp) {
      geo.isp = bgp.holder;
    }
  }

  // Keep IOC country metadata in sync after any geo backfill/preservation
  for (const ioc of iocs) {
    if (!ioc.countryCode && geo.countryCode) {
      ioc.countryCode = geo.countryCode;
      ioc.countryName = geo.countryName;
      ioc.flag = geo.flag;
    }
  }

  // Run dedicated live port verification in isolation (exact same verification engine as "Verificar puertos ahora")
  // after all other OSINT HTTP fetches have finished so socket pools are never contended.
  const previousSameIpPorts =
    primaryIp &&
    Array.isArray(previousContext?.ports) &&
    previousContext.ports.length > 0 &&
    (!previousContext.primaryIp || previousContext.primaryIp === primaryIp)
      ? previousContext.ports
      : [];

  let verifiedPorts: PortExposure[] = [];
  if (primaryIp && isValidIpv4(primaryIp) && !isPrivateOrReservedIpv4(primaryIp)) {
    const liveVerification = await verifyAssetPortsLive(
      primaryIp,
      previousSameIpPorts,
      env,
      assetType === 'domain' ? target : undefined,
      [],
      shodanPassive.rawPorts
    );
    verifiedPorts = liveVerification.ports;
  }

  const shodan: ShodanInfo = {
    ip: primaryIp,
    ports: verifiedPorts,
    hostnames: shodanPassive.hostnames,
    tags: shodanPassive.tags,
    cpes: shodanPassive.cpes,
    vulns: shodanPassive.vulns,
    available: shodanPassive.available || verifiedPorts.length > 0,
  };

  const { factors, riskScore, riskGrade, threatVerdict } = calculateTenFactorScore({
    assetType,
    shodan,
    ssl: subSsl.ssl,
    dns,
    dnsbl,
    subdomains: subSsl.subdomains,
    breaches,
    iocs,
    compromisedIps,
    abuseConfidenceScore: externalApis.abuseConfidenceScore,
    vtMaliciousCount: externalApis.vtMaliciousCount,
    urlhausMaliciousCount: externalApis.urlhausMaliciousCount,
    extraFlaggedSources: externalApis.extraFlaggedSources,
    isTorExit,
    httpSecurity,
    rdap,
    cveIntel,
    darkWebIntel,
    webObservatory,
    advancedSignals,
  });

  const compliance = buildComplianceMapping(factors, httpSecurity, rdap, cveIntel);

  return {
    target,
    assetType,
    analyzedAt,
    primaryIp,
    geo,
    shodan,
    dns,
    subdomains: subSsl.subdomains,
    ssl: subSsl.ssl,
    dnsbl,
    breaches,
    bgp,
    externalIntel: externalApis.results,
    iocs,
    compromisedIps,
    factors,
    riskScore,
    riskGrade,
    threatVerdict,
    httpSecurity,
    rdap,
    cveIntel,
    compliance,
    darkWebIntel,
    webObservatory,
    advancedSignals,
  };
}

export function recalculateAssetRiskFromPayload(payload: ReconPayload): ReconPayload {
  const abuseItem = payload.externalIntel?.find((e) => e.provider === 'AbuseIPDB');
  const abuseConfidenceScore =
    abuseItem?.status === 'checked' && typeof abuseItem.scoreOrCount === 'number'
      ? abuseItem.scoreOrCount
      : 0;

  const vtItem = payload.externalIntel?.find((e) => e.provider === 'VirusTotal');
  const vtMaliciousCount =
    vtItem?.status === 'checked' && typeof vtItem.scoreOrCount === 'number'
      ? vtItem.scoreOrCount
      : 0;

  const urlhausItem = payload.externalIntel?.find((e) => e.provider === 'URLhaus (abuse.ch)');
  const urlhausMaliciousCount =
    urlhausItem?.status === 'checked' && typeof urlhausItem.scoreOrCount === 'number'
      ? urlhausItem.scoreOrCount
      : 0;

  const extraFlaggedSources = (payload.externalIntel || [])
    .filter((e) => {
      if (e.status !== 'checked') return false;
      if (
        e.provider === 'AbuseIPDB' ||
        e.provider === 'VirusTotal' ||
        e.provider === 'URLhaus (abuse.ch)'
      ) {
        return false;
      }
      const v = (e.verdict || '').toLowerCase();
      return (
        v.includes('malic') ||
        v.includes('sospech') ||
        v.includes('compromet') ||
        v.includes('alert') ||
        (typeof e.scoreOrCount === 'number' && e.scoreOrCount > 0 && !v.includes('benig') && !v.includes('limp'))
      );
    })
    .map((e) => e.provider);

  const isTorExit =
    Boolean(payload.bgp?.isTorExit) ||
    Boolean(payload.iocs?.some((i) => i.category === 'Tor Exit Node'));

  const { factors, riskScore, riskGrade, threatVerdict } = calculateTenFactorScore({
    assetType: payload.assetType,
    shodan: payload.shodan,
    ssl: payload.ssl,
    dns: payload.dns,
    dnsbl: payload.dnsbl,
    subdomains: payload.subdomains,
    breaches: payload.breaches,
    iocs: payload.iocs,
    compromisedIps: payload.compromisedIps,
    abuseConfidenceScore,
    vtMaliciousCount,
    urlhausMaliciousCount,
    extraFlaggedSources,
    isTorExit,
    httpSecurity: payload.httpSecurity,
    rdap: payload.rdap,
    cveIntel: payload.cveIntel,
    darkWebIntel: payload.darkWebIntel,
    webObservatory: payload.webObservatory,
    advancedSignals: payload.advancedSignals,
  });

  const compliance = buildComplianceMapping(
    factors,
    payload.httpSecurity,
    payload.rdap ?? null,
    payload.cveIntel || []
  );

  return {
    ...payload,
    factors,
    riskScore,
    riskGrade,
    threatVerdict,
    compliance,
  };
}

function stripHtmlToPlainText(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function cvssToSeverity(score: number | null): string {
  if (score === null || Number.isNaN(score)) return 'Desconocida';
  if (score >= 9.0) return 'Crítico';
  if (score >= 7.0) return 'Alto';
  if (score >= 4.0) return 'Medio';
  if (score > 0) return 'Bajo';
  return 'Info';
}

export async function lookupCveDetails(rawCveId: string): Promise<CveDetailResponse> {
  const cveId = rawCveId.trim().toUpperCase();
  if (!CVE_REGEX.test(cveId)) {
    throw new Error('Formato de CVE inválido. Debe cumplir el estándar CVE-YYYY-NNNN.');
  }

  const cvedetailsUrl = `https://www.cvedetails.com/cve/${encodeURIComponent(cveId)}/`;

  // 1. Primary: CVEdetails.com HTML parse (strictly validated CVE ID & plain text extraction)
  try {
    const res = await fetchWithTimeout(
      cvedetailsUrl,
      {
        headers: {
          Accept: 'text/html,application/xhtml+xml',
          'Accept-Language': 'en-US,en;q=0.9',
        },
      },
      5500
    );
    if (res.ok) {
      const html = await res.text();
      const descMatch =
        /<div[^>]*id="cvedetailssummary"[^>]*>([\s\S]*?)<\/div>/i.exec(html) ||
        /<div[^>]*class="[^"]*cvedetailssummary[^"]*"[^>]*>([\s\S]*?)<\/div>/i.exec(html) ||
        /<meta[^>]*name="description"[^>]*content="([^"]+)"/i.exec(html);

      const rawDesc = descMatch?.[1] ? stripHtmlToPlainText(descMatch[1]) : '';
      if (rawDesc && rawDesc.length > 30 && !rawDesc.toLowerCase().includes('cloudflare') && !rawDesc.toLowerCase().includes('attention required')) {
        const scoreMatch = /cvssbox[^>]*>\s*([0-9]+\.[0-9])/i.exec(html) || /Base Score[^0-9]*([0-9]+\.[0-9])/i.exec(html);
        const cweMatch = /(CWE-\d+)/i.exec(html);
        const pubMatch = /Published[^0-9]*(\d{4}-\d{2}-\d{2})/i.exec(html);
        const cvssScore = scoreMatch ? Number(scoreMatch[1]) : null;
        return {
          cveId,
          description: rawDesc.slice(0, 1200),
          cvssScore,
          severity: cvssToSeverity(cvssScore),
          publishedDate: pubMatch?.[1] || null,
          cwe: cweMatch?.[1]?.toUpperCase() || null,
          source: 'CVEdetails.com',
          cvedetailsUrl,
        };
      }
    }
  } catch {
    // Automatic fallback to MITRE CVE Services v5
  }

  // 2. Fallback 1: MITRE CVE Services v5 (official free JSON API)
  try {
    const res = await fetchWithTimeout(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`, {}, 6500);
    if (res.ok) {
      const data = (await res.json()) as {
        cveMetadata?: { datePublished?: string };
        containers?: {
          cna?: {
            descriptions?: Array<{ lang?: string; value?: string }>;
            metrics?: Array<{
              cvssV3_1?: { baseScore?: number; baseSeverity?: string };
              cvssV3_0?: { baseScore?: number; baseSeverity?: string };
              cvssV4_0?: { baseScore?: number; baseSeverity?: string };
            }>;
            problemTypes?: Array<{ descriptions?: Array<{ cweId?: string; description?: string }> }>;
          };
        };
      };
      const cna = data.containers?.cna;
      const desc =
        cna?.descriptions?.find((d) => d.lang?.toLowerCase().startsWith('es'))?.value ||
        cna?.descriptions?.find((d) => d.lang?.toLowerCase().startsWith('en'))?.value ||
        cna?.descriptions?.[0]?.value ||
        '';
      const metric = cna?.metrics?.[0];
      const cvssObj = metric?.cvssV4_0 || metric?.cvssV3_1 || metric?.cvssV3_0;
      const cvssScore = typeof cvssObj?.baseScore === 'number' ? cvssObj.baseScore : null;
      const cweEntry = cna?.problemTypes?.[0]?.descriptions?.[0];
      const cwe = cweEntry?.cweId || cweEntry?.description?.slice(0, 60) || null;
      if (desc) {
        return {
          cveId,
          description: stripHtmlToPlainText(desc).slice(0, 1200),
          cvssScore,
          severity: cvssScore !== null ? cvssToSeverity(cvssScore) : cvssObj?.baseSeverity || 'Desconocida',
          publishedDate: data.cveMetadata?.datePublished?.slice(0, 10) || null,
          cwe,
          source: 'MITRE CVE v5',
          cvedetailsUrl,
        };
      }
    }
  } catch {
    // Automatic fallback to NIST NVD v2
  }

  // 3. Fallback 2: NIST NVD API v2
  try {
    const res = await fetchWithTimeout(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
      {},
      7500
    );
    if (res.ok) {
      const data = (await res.json()) as {
        vulnerabilities?: Array<{
          cve?: {
            published?: string;
            descriptions?: Array<{ lang?: string; value?: string }>;
            metrics?: {
              cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
              cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
              cvssMetricV2?: Array<{ cvssData?: { baseScore?: number } }>;
            };
            weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
          };
        }>;
      };
      const cveObj = data.vulnerabilities?.[0]?.cve;
      if (cveObj) {
        const desc =
          cveObj.descriptions?.find((d) => d.lang === 'es')?.value ||
          cveObj.descriptions?.find((d) => d.lang === 'en')?.value ||
          cveObj.descriptions?.[0]?.value ||
          'Descripción no disponible.';
        const cvssScore =
          cveObj.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
          cveObj.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
          cveObj.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore ??
          null;
        const cwe = cveObj.weaknesses?.[0]?.description?.[0]?.value || null;
        return {
          cveId,
          description: stripHtmlToPlainText(desc).slice(0, 1200),
          cvssScore,
          severity: cvssToSeverity(cvssScore),
          publishedDate: cveObj.published?.slice(0, 10) || null,
          cwe,
          source: 'NIST NVD v2',
          cvedetailsUrl,
        };
      }
    }
  } catch {
    // Fall through
  }

  return {
    cveId,
    description:
      'No se pudo obtener la descripción automáticamente debido a límites de consulta externos. Utiliza el botón inferior para abrir la ficha completa directamente en CVEdetails.com.',
    cvssScore: null,
    severity: 'Desconocida',
    publishedDate: null,
    cwe: null,
    source: 'CVEdetails.com',
    cvedetailsUrl,
  };
}

interface ParsedFlow {
  srcIp: string;
  dstIp: string;
  dstPort: number;
  bytes: number;
  packets: number;
  protocol: string;
  timestamp: number | null;
}

function parseNetFlowInput(rawText: string): ParsedFlow[] {
  const trimmed = rawText.trim();
  if (!trimmed) return [];

  // Try JSON first
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const arr = Array.isArray(parsed)
        ? parsed
        : typeof parsed === 'object' && parsed !== null && Array.isArray((parsed as { flows?: unknown[] }).flows)
          ? (parsed as { flows: unknown[] }).flows
          : [parsed];
      return arr
        .map((item) => {
          const r = item as Record<string, unknown>;
          const srcIp = String(r.src_ip ?? r.srcIp ?? r.source_ip ?? r.source ?? r.src ?? '').trim();
          const dstIp = String(r.dst_ip ?? r.dstIp ?? r.dest_ip ?? r.destination ?? r.dst ?? '').trim();
          const dstPort = Number(r.dst_port ?? r.dstPort ?? r.dest_port ?? r.dport ?? r.port ?? 0);
          const bytes = Number(r.bytes ?? r.octets ?? r.in_bytes ?? r.byte_count ?? 0);
          const packets = Number(r.packets ?? r.pkts ?? r.packet_count ?? 1);
          const protocol = String(r.protocol ?? r.proto ?? 'TCP').toUpperCase();
          const tsRaw = r.timestamp ?? r.ts ?? r.time ?? r.first_switched;
          const ts = tsRaw ? (typeof tsRaw === 'number' ? tsRaw : Date.parse(String(tsRaw))) : null;
          return {
            srcIp,
            dstIp,
            dstPort: Number.isFinite(dstPort) ? dstPort : 0,
            bytes: Number.isFinite(bytes) ? bytes : 0,
            packets: Number.isFinite(packets) ? packets : 1,
            protocol,
            timestamp: ts && !Number.isNaN(ts) ? ts : null,
          };
        })
        .filter((f) => isValidIpv4(f.srcIp) && isValidIpv4(f.dstIp));
    } catch {
      // Fall through to CSV parser
    }
  }

  // CSV parser (supports headers or positional src_ip,dst_ip,dst_port,protocol,bytes,packets,timestamp)
  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  if (lines.length === 0) return [];

  const firstCols = lines[0].split(/[,;\t]+/).map((c) => c.trim().toLowerCase());
  const hasHeader = firstCols.some((c) =>
    ['src_ip', 'srcip', 'source_ip', 'source', 'dst_ip', 'dstip', 'dest_ip', 'bytes'].includes(c)
  );
  const startIdx = hasHeader ? 1 : 0;

  const findCol = (names: string[], fallback: number) => {
    if (!hasHeader) return fallback;
    const i = firstCols.findIndex((c) => names.includes(c));
    return i >= 0 ? i : fallback;
  };

  const iSrc = findCol(['src_ip', 'srcip', 'source_ip', 'source', 'src'], 0);
  const iDst = findCol(['dst_ip', 'dstip', 'dest_ip', 'destination', 'dst'], 1);
  const iPort = findCol(['dst_port', 'dstport', 'dest_port', 'dport', 'port'], 2);
  const iProto = findCol(['protocol', 'proto'], 3);
  const iBytes = findCol(['bytes', 'octets', 'byte_count', 'in_bytes'], 4);
  const iPkts = findCol(['packets', 'pkts', 'packet_count'], 5);
  const iTs = findCol(['timestamp', 'ts', 'time', 'first_switched'], 6);

  const flows: ParsedFlow[] = [];
  for (let i = startIdx; i < lines.length && flows.length < 15000; i++) {
    const cols = lines[i].split(/[,;\t]+/).map((c) => c.trim());
    const srcIp = cols[iSrc] || '';
    const dstIp = cols[iDst] || '';
    if (!isValidIpv4(srcIp) || !isValidIpv4(dstIp)) continue;
    const dstPort = Number(cols[iPort] || 0);
    const bytes = Number(cols[iBytes] || 0);
    const packets = Number(cols[iPkts] || 1);
    const protocol = (cols[iProto] || 'TCP').toUpperCase();
    const tsRaw = cols[iTs];
    const ts = tsRaw ? (/^\d+$/.test(tsRaw) ? Number(tsRaw) : Date.parse(tsRaw)) : null;

    flows.push({
      srcIp,
      dstIp,
      dstPort: Number.isFinite(dstPort) ? dstPort : 0,
      bytes: Number.isFinite(bytes) ? bytes : 0,
      packets: Number.isFinite(packets) ? packets : 1,
      protocol,
      timestamp: ts && !Number.isNaN(ts) ? ts : null,
    });
  }
  return flows;
}

export async function analyzeNetFlowData(
  rawText: string,
  env: WorkerEnv
): Promise<NetFlowAnalysisResponse> {
  const flows = parseNetFlowInput(rawText);
  if (flows.length === 0) {
    throw new Error(
      'No se encontraron registros NetFlow/IPFIX válidos. Usa formato CSV (src_ip,dst_ip,dst_port,protocol,bytes,packets,timestamp) o JSON.'
    );
  }

  const feedIndex = await getThreatFeedIndex(env, true);

  const srcSet = new Set<string>();
  const dstSet = new Set<string>();
  const externalIps = new Set<string>();
  const srcPortsMap = new Map<string, Set<number>>();
  const pairStats = new Map<string, { src: string; dst: string; count: number; bytes: number; timestamps: number[]; ports: Set<number> }>();
  const talkersMap = new Map<string, { flows: number; bytes: number; ports: Set<number> }>();

  let totalBytes = 0;

  for (const f of flows) {
    srcSet.add(f.srcIp);
    dstSet.add(f.dstIp);
    totalBytes += f.bytes;

    if (!isPrivateOrReservedIp(f.srcIp)) externalIps.add(f.srcIp);
    if (!isPrivateOrReservedIp(f.dstIp)) externalIps.add(f.dstIp);

    if (!srcPortsMap.has(f.srcIp)) srcPortsMap.set(f.srcIp, new Set());
    if (f.dstPort > 0) srcPortsMap.get(f.srcIp)!.add(f.dstPort);

    const pairKey = `${f.srcIp}->${f.dstIp}`;
    let pair = pairStats.get(pairKey);
    if (!pair) {
      pair = { src: f.srcIp, dst: f.dstIp, count: 0, bytes: 0, timestamps: [], ports: new Set() };
      pairStats.set(pairKey, pair);
    }
    pair.count++;
    pair.bytes += f.bytes;
    if (f.dstPort > 0) pair.ports.add(f.dstPort);
    if (f.timestamp !== null) pair.timestamps.push(f.timestamp);

    for (const ip of [f.srcIp, f.dstIp]) {
      let tk = talkersMap.get(ip);
      if (!tk) {
        tk = { flows: 0, bytes: 0, ports: new Set() };
        talkersMap.set(ip, tk);
      }
      tk.flows++;
      tk.bytes += f.bytes;
      if (f.dstPort > 0) tk.ports.add(f.dstPort);
    }
  }

  const anomalies: NetFlowAnomaly[] = [];
  const correlatedIocs: CorrelatedIOC[] = [];
  const matchedMaliciousIps = new Set<string>();
  const now = new Date().toISOString();

  // 1. Correlate external IPs against Lumu feeds + URLhaus
  for (const extIp of externalIps) {
    const match = feedIndex.ipMatches.get(extIp);
    if (match && match.sources.size > 0) {
      matchedMaliciousIps.add(extIp);
      const sources = Array.from(match.sources);
      correlatedIocs.push({
        id: `nf-ioc-${extIp}`,
        indicator: extIp,
        type: 'ip',
        category: match.isCompromised ? 'IP Comprometida (NetFlow)' : 'Nodo Tor / Feed',
        isCompromisedIp: match.isCompromised,
        severity: match.isCompromised ? 'Crítico' : 'Alto',
        sources,
        countryCode: '',
        countryName: 'Externo',
        flag: '🌐',
        malwareFamily: match.malware.size > 0 ? Array.from(match.malware).join(', ') : null,
        description: `Comunicación observada en NetFlow con IP listada en ${sources.join(', ')}.`,
        lastSeen: now,
      });
    }
  }

  // Enrich up to 6 matched malicious IPs with geo/flag for visibility
  const geoPromises = correlatedIocs.slice(0, 6).map(async (ioc) => {
    const g = await fetchGeoAsn(ioc.indicator, env);
    ioc.countryCode = g.countryCode;
    ioc.countryName = g.countryName;
    ioc.flag = g.flag;
  });
  await Promise.all(geoPromises);
  const iocGeoMap = new Map(correlatedIocs.map((c) => [c.indicator, c]));

  // 2. Pair-based anomalies (malicious IP traffic, exfiltration, beaconing, critical ports)
  for (const pair of pairStats.values()) {
    const dstMatch = feedIndex.ipMatches.get(pair.dst);
    const srcMatch = feedIndex.ipMatches.get(pair.src);

    if (dstMatch || srcMatch) {
      const badIp = dstMatch ? pair.dst : pair.src;
      const m = dstMatch || srcMatch!;
      const geoInfo = iocGeoMap.get(badIp);
      anomalies.push({
        id: `anom-ioc-${pair.src}-${pair.dst}`,
        type: 'IP Maliciosa / IOC',
        severity: m.isCompromised ? 'Crítico' : 'Alto',
        sourceIp: pair.src,
        destIp: pair.dst,
        destPort: Array.from(pair.ports)[0] ?? null,
        description: `Tráfico detectado (${pair.count} flujos, ${(pair.bytes / 1024).toFixed(1)} KB) involucrando IP marcada en ${Array.from(m.sources).join(', ')}.`,
        matchedFeeds: Array.from(m.sources),
        countryCode: geoInfo?.countryCode,
        countryName: geoInfo?.countryName,
        flag: geoInfo?.flag,
      });
    }

    // Data exfiltration heuristic: >= 25 MB outbound to an external IP
    if (!isPrivateOrReservedIp(pair.dst) && pair.bytes >= 25 * 1024 * 1024) {
      anomalies.push({
        id: `anom-exfil-${pair.src}-${pair.dst}`,
        type: 'Exfiltración',
        severity: 'Crítico',
        sourceIp: pair.src,
        destIp: pair.dst,
        destPort: Array.from(pair.ports)[0] ?? null,
        description: `Volumen saliente anómalo de ${(pair.bytes / (1024 * 1024)).toFixed(2)} MB hacia IP externa en ${pair.count} flujos.`,
        matchedFeeds: dstMatch ? Array.from(dstMatch.sources) : [],
      });
    }

    // Beaconing heuristic: >= 5 periodic connections with low interval variance (CV < 0.25)
    if (pair.timestamps.length >= 5) {
      const sorted = [...pair.timestamps].sort((a, b) => a - b);
      const deltas: number[] = [];
      for (let i = 1; i < sorted.length; i++) {
        const d = sorted[i] - sorted[i - 1];
        if (d > 0) deltas.push(d);
      }
      if (deltas.length >= 4) {
        const mean = deltas.reduce((a, b) => a + b, 0) / deltas.length;
        const variance = deltas.reduce((a, b) => a + (b - mean) ** 2, 0) / deltas.length;
        const stdDev = Math.sqrt(variance);
        const cv = mean > 0 ? stdDev / mean : 1;
        if (cv < 0.25 && mean >= 1000) {
          anomalies.push({
            id: `anom-beacon-${pair.src}-${pair.dst}`,
            type: 'Beaconing',
            severity: dstMatch ? 'Crítico' : 'Alto',
            sourceIp: pair.src,
            destIp: pair.dst,
            destPort: Array.from(pair.ports)[0] ?? null,
            description: `Patrón periódico compatible con C2 beaconing (${pair.count} conexiones cada ~${Math.round(mean / 1000)}s, jitter ${(cv * 100).toFixed(1)}%).`,
            matchedFeeds: dstMatch ? Array.from(dstMatch.sources) : [],
          });
        }
      }
    }

    // Critical port exposure / lateral movement
    for (const p of pair.ports) {
      if (SENSITIVE_PORTS.has(p)) {
        const svc = PORT_CATALOG[p]?.service || `Puerto ${p}`;
        anomalies.push({
          id: `anom-port-${pair.src}-${pair.dst}-${p}`,
          type: 'Puerto Crítico',
          severity: p === 445 || p === 3389 || p === 23 ? 'Alto' : 'Medio',
          sourceIp: pair.src,
          destIp: pair.dst,
          destPort: p,
          description: `Tráfico observado hacia puerto crítico ${p} (${svc}) con ${pair.count} flujos.`,
          matchedFeeds: dstMatch ? Array.from(dstMatch.sources) : [],
        });
        break;
      }
    }
  }

  // 3. Port scan heuristic: single source hitting >= 8 distinct destination ports
  for (const [srcIp, ports] of srcPortsMap.entries()) {
    if (ports.size >= 8) {
      const m = feedIndex.ipMatches.get(srcIp);
      anomalies.push({
        id: `anom-scan-${srcIp}`,
        type: 'Escaneo de Puertos',
        severity: ports.size >= 20 ? 'Crítico' : 'Alto',
        sourceIp: srcIp,
        destIp: 'Múltiples destinos',
        destPort: null,
        description: `El host origen sondeó ${ports.size} puertos distintos (${Array.from(ports).slice(0, 8).join(', ')}...).`,
        matchedFeeds: m ? Array.from(m.sources) : [],
      });
    }
  }

  const sevRank: Record<SeverityLevel, number> = { Crítico: 4, Alto: 3, Medio: 2, Bajo: 1, Info: 0 };
  anomalies.sort((a, b) => sevRank[b.severity] - sevRank[a.severity]);

  const topTalkers = Array.from(talkersMap.entries())
    .map(([ip, stats]) => ({
      ip,
      flows: stats.flows,
      bytes: stats.bytes,
      uniquePorts: stats.ports.size,
      matchedFeeds: Array.from(feedIndex.ipMatches.get(ip)?.sources || []),
    }))
    .sort((a, b) => b.bytes - a.bytes || b.flows - a.flows)
    .slice(0, 12);

  return {
    totalFlows: flows.length,
    uniqueSourceIps: srcSet.size,
    uniqueDestIps: dstSet.size,
    totalBytes,
    externalIpsChecked: externalIps.size,
    maliciousMatches: matchedMaliciousIps.size,
    anomalies: anomalies.slice(0, 100),
    topTalkers,
    correlatedIocs,
  };
}
