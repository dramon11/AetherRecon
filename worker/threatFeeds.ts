import type {
  CompromisedIpEntry,
  CorrelatedIOC,
  ExternalIntelResult,
  SeverityLevel,
  ThreatFeedStatus,
  ThreatsOverviewResponse,
} from '../shared/types.ts';
import type { WorkerEnv } from './types.ts';
import { getProviderById } from './providerConfig.ts';
import { countryCodeToFlag, isValidIpv4, isPrivateOrReservedIpv4 } from './validation.ts';

export interface StoredFeedItem {
  indicator: string;
  type: 'ip' | 'domain' | 'url';
  severity: SeverityLevel;
  malwareFamily?: string | null;
  category: string;
  isCompromisedIp: boolean;
  countryCode?: string;
  countryName?: string;
  lastSeen: string;
  description: string;
}

export interface FeedCachePayload {
  ips: string[];
  domains: string[];
  items: StoredFeedItem[];
}

export interface ThreatFeedIndex {
  feeds: ThreatFeedStatus[];
  ipMatches: Map<string, { sources: Set<string>; severities: SeverityLevel[]; malware: Set<string>; isCompromised: boolean; isTor: boolean }>;
  domainMatches: Map<string, { sources: Set<string>; severities: SeverityLevel[]; malware: Set<string> }>;
  allItems: StoredFeedItem[];
  lastSyncedAt: string | null;
}

interface FeedDefinition {
  id: string;
  name: string;
  category: string;
  severity: SeverityLevel;
  isCompromisedIpFeed: boolean;
}

export const FEED_DEFINITIONS: FeedDefinition[] = [
  { id: 'feodo', name: 'abuse.ch Feodo Tracker', category: 'Botnet C2', severity: 'Crítico', isCompromisedIpFeed: true },
  { id: 'threatfox', name: 'abuse.ch ThreatFox', category: 'Malware IOCs', severity: 'Crítico', isCompromisedIpFeed: true },
  { id: 'urlhaus', name: 'abuse.ch URLhaus', category: 'URLs Maliciosas', severity: 'Alto', isCompromisedIpFeed: true },
  { id: 'sslbl', name: 'abuse.ch SSL Blacklist', category: 'Certificados C2', severity: 'Crítico', isCompromisedIpFeed: true },
  { id: 'cins', name: 'CINS Army (CINSscore)', category: 'IPs Comprometidas', severity: 'Alto', isCompromisedIpFeed: true },
  { id: 'et_compromised', name: 'Proofpoint Emerging Threats', category: 'IPs Comprometidas', severity: 'Crítico', isCompromisedIpFeed: true },
  { id: 'openphish', name: 'OpenPhish Phishing Feed', category: 'Phishing Activo', severity: 'Crítico', isCompromisedIpFeed: false },
  { id: 'tor_exit', name: 'Tor Project Exit List', category: 'Nodos de Salida Tor', severity: 'Medio', isCompromisedIpFeed: false },
];

export async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 7500
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        'User-Agent': 'AetherRecon-EASM/1.0',
        ...(init.headers || {}),
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

function extractHostFromUrl(rawUrl: string): { host: string; isIp: boolean } | null {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.toLowerCase();
    if (isValidIpv4(host) && !isPrivateOrReservedIpv4(host)) {
      return { host, isIp: true };
    }
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) {
      return { host, isIp: false };
    }
    return null;
  } catch {
    return null;
  }
}

async function fetchSingleFeed(def: FeedDefinition, env: WorkerEnv): Promise<{
  status: 'ok' | 'degraded' | 'error';
  payload: FeedCachePayload;
  totalCount: number;
  errorMessage?: string;
}> {
  const now = new Date().toISOString();
  const ipsSet = new Set<string>();
  const domainsSet = new Set<string>();
  const items: StoredFeedItem[] = [];

  try {
    if (def.id === 'feodo') {
      const res = await fetchWithTimeout('https://feodotracker.abuse.ch/downloads/ipblocklist.json', {}, 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as Array<{
        ip_address?: string;
        malware?: string;
        country?: string;
        last_online?: string;
        status?: string;
      }>;
      const list = Array.isArray(data) ? data : [];
      for (const entry of list) {
        const ip = entry.ip_address?.trim();
        if (ip && isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip)) {
          ipsSet.add(ip);
          if (items.length < 150) {
            items.push({
              indicator: ip,
              type: 'ip',
              severity: 'Crítico',
              malwareFamily: entry.malware || 'Botnet C2',
              category: 'Botnet C2',
              isCompromisedIp: true,
              countryCode: entry.country || '',
              countryName: entry.country || 'Desconocido',
              lastSeen: entry.last_online || now,
              description: `Servidor C2 detectado por Feodo Tracker (${entry.malware || 'Botnet'})`,
            });
          }
        }
      }
      return {
        status: 'ok',
        payload: { ips: Array.from(ipsSet).slice(0, 3000), domains: [], items },
        totalCount: ipsSet.size,
      };
    }

    if (def.id === 'threatfox') {
      const res = await fetchWithTimeout('https://threatfox.abuse.ch/export/json/recent/', {}, 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const raw = (await res.json()) as Record<
        string,
        Array<{
          ioc_value?: string;
          ioc_type?: string;
          malware_printable?: string;
          threat_type?: string;
          first_seen_utc?: string;
        }>
      >;
      let total = 0;
      for (const group of Object.values(raw || {})) {
        if (!Array.isArray(group)) continue;
        for (const rec of group) {
          const val = (rec.ioc_value || '').trim();
          const iocType = rec.ioc_type || '';
          const malware = rec.malware_printable || 'Malware';
          if (iocType === 'ip:port' || iocType === 'ip') {
            const ip = val.split(':')[0] || '';
            if (isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip)) {
              ipsSet.add(ip);
              total++;
              if (items.length < 150) {
                items.push({
                  indicator: ip,
                  type: 'ip',
                  severity: 'Crítico',
                  malwareFamily: malware,
                  category: rec.threat_type || 'Malware C2',
                  isCompromisedIp: true,
                  lastSeen: rec.first_seen_utc || now,
                  description: `IOC activo en ThreatFox asociado a ${malware}`,
                });
              }
            }
          } else if (iocType === 'domain') {
            const d = val.toLowerCase();
            if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d)) {
              domainsSet.add(d);
              total++;
              if (items.length < 150) {
                items.push({
                  indicator: d,
                  type: 'domain',
                  severity: 'Crítico',
                  malwareFamily: malware,
                  category: rec.threat_type || 'Malware Domain',
                  isCompromisedIp: false,
                  lastSeen: rec.first_seen_utc || now,
                  description: `Dominio malicioso en ThreatFox (${malware})`,
                });
              }
            }
          }
        }
      }
      return {
        status: 'ok',
        payload: {
          ips: Array.from(ipsSet).slice(0, 3000),
          domains: Array.from(domainsSet).slice(0, 2000),
          items,
        },
        totalCount: total || ipsSet.size + domainsSet.size,
      };
    }

    if (def.id === 'urlhaus') {
      // Try official API v1 with Auth-Key if configured
      if (env.URLHAUS_AUTH_KEY && env.URLHAUS_AUTH_KEY.trim()) {
        try {
          const apiRes = await fetchWithTimeout(
            'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/150/',
            {
              method: 'GET',
              headers: { 'Auth-Key': env.URLHAUS_AUTH_KEY.trim() },
            },
            7500
          );
          if (apiRes.ok) {
            const json = (await apiRes.json()) as {
              urls?: Array<{
                url?: string;
                host?: string;
                threat?: string;
                tags?: string[];
                date_added?: string;
                url_status?: string;
              }>;
            };
            for (const row of json.urls || []) {
              const host = (row.host || '').toLowerCase();
              const parsed = host
                ? { host, isIp: isValidIpv4(host) && !isPrivateOrReservedIpv4(host) }
                : row.url
                  ? extractHostFromUrl(row.url)
                  : null;
              if (!parsed) continue;
              if (parsed.isIp) ipsSet.add(parsed.host);
              else domainsSet.add(parsed.host);
              if (items.length < 150) {
                items.push({
                  indicator: parsed.host,
                  type: parsed.isIp ? 'ip' : 'domain',
                  severity: 'Alto',
                  malwareFamily: (row.tags && row.tags[0]) || row.threat || 'Malware Distribution',
                  category: 'URLhaus API v1',
                  isCompromisedIp: parsed.isIp,
                  lastSeen: row.date_added || now,
                  description: `Distribución de malware activa reportada en URLhaus (${row.threat || 'malware_download'})`,
                });
              }
            }
            if (ipsSet.size + domainsSet.size > 0) {
              return {
                status: 'ok',
                payload: {
                  ips: Array.from(ipsSet).slice(0, 3000),
                  domains: Array.from(domainsSet).slice(0, 3000),
                  items,
                },
                totalCount: ipsSet.size + domainsSet.size,
              };
            }
          }
        } catch {
          // Fallback to public feed below
        }
      }

      // Public feed fallback
      const res = await fetchWithTimeout('https://urlhaus.abuse.ch/downloads/text_online/', {}, 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      const lines = text.split('\n');
      let total = 0;
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        total++;
        const parsed = extractHostFromUrl(line);
        if (!parsed) continue;
        if (parsed.isIp) {
          if (ipsSet.size < 3000) ipsSet.add(parsed.host);
        } else {
          if (domainsSet.size < 3000) domainsSet.add(parsed.host);
        }
        if (items.length < 120) {
          items.push({
            indicator: parsed.host,
            type: parsed.isIp ? 'ip' : 'domain',
            severity: 'Alto',
            malwareFamily: 'Malware URL',
            category: 'URLhaus Público',
            isCompromisedIp: parsed.isIp,
            lastSeen: now,
            description: `Host activo sirviendo URL maliciosa en URLhaus`,
          });
        }
      }
      return {
        status: 'ok',
        payload: {
          ips: Array.from(ipsSet),
          domains: Array.from(domainsSet),
          items,
        },
        totalCount: total,
      };
    }

    if (def.id === 'sslbl') {
      const res = await fetchWithTimeout('https://sslbl.abuse.ch/blacklist/sslipblacklist.csv', {}, 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      for (const rawLine of text.split('\n')) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const parts = line.split(',');
        const ip = (parts[1] || '').trim();
        const port = (parts[2] || '').trim();
        if (isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip)) {
          ipsSet.add(ip);
          if (items.length < 120) {
            items.push({
              indicator: ip,
              type: 'ip',
              severity: 'Crítico',
              malwareFamily: 'SSL C2 Certificate',
              category: 'SSL Blacklist',
              isCompromisedIp: true,
              lastSeen: (parts[0] || now).trim(),
              description: `IP utilizando certificado SSL asociado a botnet/C2 (puerto ${port || '443'})`,
            });
          }
        }
      }
      return {
        status: 'ok',
        payload: { ips: Array.from(ipsSet).slice(0, 3000), domains: [], items },
        totalCount: ipsSet.size,
      };
    }

    if (def.id === 'cins') {
      const res = await fetchWithTimeout('https://cinsscore.com/list/ci-badguys.txt', {}, 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      let total = 0;
      for (const rawLine of text.split('\n')) {
        const ip = rawLine.trim();
        if (!ip || ip.startsWith('#')) continue;
        if (isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip)) {
          total++;
          if (ipsSet.size < 4000) ipsSet.add(ip);
          if (items.length < 80) {
            items.push({
              indicator: ip,
              type: 'ip',
              severity: 'Alto',
              malwareFamily: 'Scanner / Compromised Host',
              category: 'CINS Army',
              isCompromisedIp: true,
              lastSeen: now,
              description: 'IP listada en CINS Army por actividad maliciosa sostenida',
            });
          }
        }
      }
      return {
        status: 'ok',
        payload: { ips: Array.from(ipsSet), domains: [], items },
        totalCount: total,
      };
    }

    if (def.id === 'et_compromised') {
      const res = await fetchWithTimeout(
        'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
        {},
        8000
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      let total = 0;
      for (const rawLine of text.split('\n')) {
        const ip = rawLine.trim();
        if (!ip || ip.startsWith('#')) continue;
        if (isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip)) {
          total++;
          if (ipsSet.size < 4000) ipsSet.add(ip);
          if (items.length < 100) {
            items.push({
              indicator: ip,
              type: 'ip',
              severity: 'Crítico',
              malwareFamily: 'Compromised Host',
              category: 'Emerging Threats',
              isCompromisedIp: true,
              lastSeen: now,
              description: 'IP comprometida confirmada en Proofpoint Emerging Threats',
            });
          }
        }
      }
      return {
        status: 'ok',
        payload: { ips: Array.from(ipsSet), domains: [], items },
        totalCount: total,
      };
    }

    if (def.id === 'tor_exit') {
      const res = await fetchWithTimeout('https://check.torproject.org/torbulkexitlist', {}, 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      let total = 0;
      for (const rawLine of text.split('\n')) {
        const ip = rawLine.trim();
        if (!ip || ip.startsWith('#')) continue;
        if (isValidIpv4(ip) && !isPrivateOrReservedIpv4(ip)) {
          total++;
          if (ipsSet.size < 3000) ipsSet.add(ip);
          if (items.length < 60) {
            items.push({
              indicator: ip,
              type: 'ip',
              severity: 'Medio',
              malwareFamily: null,
              category: 'Tor Exit Node',
              isCompromisedIp: false,
              lastSeen: now,
              description: 'Nodo de salida activo de la red Tor (anonimización)',
            });
          }
        }
      }
      return {
        status: 'ok',
        payload: { ips: Array.from(ipsSet), domains: [], items },
        totalCount: total,
      };
    }

    // 8. OpenPhish Community Phishing Feed (free active phishing URLs & domains)
    if (def.id === 'openphish') {
      const cfg = await getProviderById(env, 'feed_openphish');
      if (cfg && !cfg.enabled) {
        return {
          status: 'degraded',
          payload: { ips: [], domains: [], items: [] },
          totalCount: 0,
          errorMessage: 'Desactivado desde Administración → APIs OSINT',
        };
      }
      const feedUrl = cfg?.endpointTemplate || 'https://openphish.com/feed.txt';
      const res = await fetchWithTimeout(feedUrl, {}, cfg?.timeoutMs || 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      let total = 0;
      for (const rawLine of text.split('\n')) {
        const line = rawLine.trim();
        if (!line || !line.startsWith('http')) continue;
        const parsed = extractHostFromUrl(line);
        if (!parsed) continue;
        total++;
        if (parsed.isIp) {
          if (ipsSet.size < 1500) ipsSet.add(parsed.host);
        } else {
          if (domainsSet.size < 2500) domainsSet.add(parsed.host);
        }
        if (items.length < 75) {
          items.push({
            indicator: parsed.host,
            type: parsed.isIp ? 'ip' : 'domain',
            severity: 'Crítico',
            malwareFamily: 'Phishing',
            category: 'Phishing Activo',
            isCompromisedIp: parsed.isIp,
            lastSeen: now,
            description: `URL de phishing activo reportada en OpenPhish: ${line.slice(0, 120)}`,
          });
        }
      }
      return {
        status: 'ok',
        payload: { ips: Array.from(ipsSet), domains: Array.from(domainsSet), items },
        totalCount: total,
      };
    }

    return {
      status: 'error',
      payload: { ips: [], domains: [], items: [] },
      totalCount: 0,
      errorMessage: 'Feed no soportado',
    };
  } catch (err) {
    return {
      status: 'error',
      payload: { ips: [], domains: [], items: [] },
      totalCount: 0,
      errorMessage: err instanceof Error ? err.message : 'Error de red',
    };
  }
}

export async function syncAllThreatFeeds(env: WorkerEnv): Promise<ThreatFeedStatus[]> {
  const now = new Date().toISOString();
  const results = await Promise.all(
    FEED_DEFINITIONS.map(async (def) => {
      const res = await fetchSingleFeed(def, env);
      if (res.status === 'ok') {
        await env.DB.prepare(
          `INSERT INTO threat_feed_cache (feed_id, feed_name, category, status, indicator_count, payload_json, synced_at, error_message)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
           ON CONFLICT(feed_id) DO UPDATE SET
             feed_name = excluded.feed_name,
             category = excluded.category,
             status = excluded.status,
             indicator_count = excluded.indicator_count,
             payload_json = excluded.payload_json,
             synced_at = excluded.synced_at,
             error_message = NULL`
        )
          .bind(
            def.id,
            def.name,
            def.category,
            'ok',
            res.totalCount,
            JSON.stringify(res.payload),
            now
          )
          .run();
        return {
          feedId: def.id,
          feedName: def.name,
          category: def.category,
          status: 'ok' as const,
          indicatorCount: res.totalCount,
          syncedAt: now,
          errorMessage: null,
        };
      } else {
        // Keep previous cached data if present, only update status/error
        const existing = await env.DB.prepare(
          'SELECT indicator_count, synced_at FROM threat_feed_cache WHERE feed_id = ?'
        )
          .bind(def.id)
          .first<{ indicator_count: number; synced_at: string }>();

        if (!existing) {
          await env.DB.prepare(
            `INSERT INTO threat_feed_cache (feed_id, feed_name, category, status, indicator_count, payload_json, synced_at, error_message)
             VALUES (?, ?, ?, ?, 0, ?, ?, ?)`
          )
            .bind(
              def.id,
              def.name,
              def.category,
              'error',
              JSON.stringify({ ips: [], domains: [], items: [] }),
              now,
              res.errorMessage || 'Sin respuesta'
            )
            .run();
        } else {
          await env.DB.prepare(
            `UPDATE threat_feed_cache SET status = ?, error_message = ? WHERE feed_id = ?`
          )
            .bind('degraded', res.errorMessage || 'Error temporal', def.id)
            .run();
        }

        return {
          feedId: def.id,
          feedName: def.name,
          category: def.category,
          status: existing ? ('degraded' as const) : ('error' as const),
          indicatorCount: existing?.indicator_count ?? 0,
          syncedAt: existing?.synced_at ?? now,
          errorMessage: res.errorMessage || 'Error de conexión',
        };
      }
    })
  );

  return results;
}

export async function getThreatFeedIndex(env: WorkerEnv, autoSyncIfEmpty = true): Promise<ThreatFeedIndex> {
  let rows = (
    await env.DB.prepare(
      'SELECT feed_id, feed_name, category, status, indicator_count, payload_json, synced_at, error_message FROM threat_feed_cache'
    ).all<{
      feed_id: string;
      feed_name: string;
      category: string;
      status: string;
      indicator_count: number;
      payload_json: string;
      synced_at: string;
      error_message: string | null;
    }>()
  ).results;

  // Auto-sync if cache is empty or older than 6 hours
  const oldestValid = Date.now() - 6 * 60 * 60 * 1000;
  const isStale =
    rows.length === 0 ||
    rows.every((r) => !r.synced_at || new Date(r.synced_at).getTime() < oldestValid);

  if (autoSyncIfEmpty && isStale) {
    await syncAllThreatFeeds(env);
    rows = (
      await env.DB.prepare(
        'SELECT feed_id, feed_name, category, status, indicator_count, payload_json, synced_at, error_message FROM threat_feed_cache'
      ).all<{
        feed_id: string;
        feed_name: string;
        category: string;
        status: string;
        indicator_count: number;
        payload_json: string;
        synced_at: string;
        error_message: string | null;
      }>()
    ).results;
  }

  const rowMap = new Map(rows.map((r) => [r.feed_id, r]));
  const feeds: ThreatFeedStatus[] = [];
  const ipMatches: ThreatFeedIndex['ipMatches'] = new Map();
  const domainMatches: ThreatFeedIndex['domainMatches'] = new Map();
  const allItems: StoredFeedItem[] = [];
  let lastSyncedAt: string | null = null;

  for (const def of FEED_DEFINITIONS) {
    const row = rowMap.get(def.id);
    if (!row) {
      feeds.push({
        feedId: def.id,
        feedName: def.name,
        category: def.category,
        status: 'pending',
        indicatorCount: 0,
        syncedAt: null,
        errorMessage: null,
      });
      continue;
    }

    if (row.synced_at && (!lastSyncedAt || row.synced_at > lastSyncedAt)) {
      lastSyncedAt = row.synced_at;
    }

    feeds.push({
      feedId: row.feed_id,
      feedName: row.feed_name,
      category: row.category,
      status: (row.status as ThreatFeedStatus['status']) || 'ok',
      indicatorCount: row.indicator_count,
      syncedAt: row.synced_at,
      errorMessage: row.error_message,
    });

    try {
      const payload = JSON.parse(row.payload_json) as FeedCachePayload;
      for (const ip of payload.ips || []) {
        let entry = ipMatches.get(ip);
        if (!entry) {
          entry = {
            sources: new Set<string>(),
            severities: [],
            malware: new Set<string>(),
            isCompromised: false,
            isTor: false,
          };
          ipMatches.set(ip, entry);
        }
        entry.sources.add(def.name);
        entry.severities.push(def.severity);
        if (def.isCompromisedIpFeed) entry.isCompromised = true;
        if (def.id === 'tor_exit') entry.isTor = true;
      }

      for (const dom of payload.domains || []) {
        let entry = domainMatches.get(dom);
        if (!entry) {
          entry = { sources: new Set<string>(), severities: [], malware: new Set<string>() };
          domainMatches.set(dom, entry);
        }
        entry.sources.add(def.name);
        entry.severities.push(def.severity);
      }

      for (const item of payload.items || []) {
        allItems.push({ ...item, category: item.category || def.category });
        if (item.type === 'ip' && item.malwareFamily) {
          ipMatches.get(item.indicator)?.malware.add(item.malwareFamily);
        }
        if (item.type === 'domain' && item.malwareFamily) {
          domainMatches.get(item.indicator)?.malware.add(item.malwareFamily);
        }
      }
    } catch {
      // Ignore malformed cache JSON
    }
  }

  return { feeds, ipMatches, domainMatches, allItems, lastSyncedAt };
}

function highestSeverity(list: SeverityLevel[]): SeverityLevel {
  const rank: Record<SeverityLevel, number> = { Crítico: 4, Alto: 3, Medio: 2, Bajo: 1, Info: 0 };
  let best: SeverityLevel = 'Medio';
  for (const s of list) {
    if (rank[s] > rank[best]) best = s;
  }
  return best;
}

const ipCountryCache = new Map<string, { code: string; name: string }>();

function isoCodeToSpanishName(code: string): string {
  const upper = code.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(upper)) return 'Internacional';
  try {
    const display = new Intl.DisplayNames(['es'], { type: 'region' });
    return display.of(upper) || upper;
  } catch {
    return upper;
  }
}

async function resolveIpCountryQuick(ip: string): Promise<{ code: string; name: string } | null> {
  const cached = ipCountryCache.get(ip);
  if (cached) return cached;

  // 1. GeoJS (Cloudflare-Workers-safe, no shared egress rate limit)
  try {
    const res = await fetchWithTimeout(
      `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`,
      { headers: { Accept: 'application/json' } },
      3500
    );
    if (res.ok) {
      const data = (await res.json()) as { country_code?: string; country?: string };
      const code = (data.country_code || '').trim().toUpperCase();
      if (/^[A-Z]{2}$/.test(code) && code !== 'XX') {
        const result = { code, name: isoCodeToSpanishName(code) || data.country || code };
        ipCountryCache.set(ip, result);
        return result;
      }
    }
  } catch {
    // Fallback below
  }

  // 2. RIPEstat MaxMind GeoLite
  try {
    const res = await fetchWithTimeout(
      `https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=${encodeURIComponent(ip)}`,
      { headers: { Accept: 'application/json' } },
      3500
    );
    if (res.ok) {
      const json = (await res.json()) as {
        data?: { located_resources?: Array<{ locations?: Array<{ country?: string }> }> };
      };
      const code = (json.data?.located_resources?.[0]?.locations?.[0]?.country || '').trim().toUpperCase();
      if (/^[A-Z]{2}$/.test(code) && code !== 'XX') {
        const result = { code, name: isoCodeToSpanishName(code) };
        ipCountryCache.set(ip, result);
        return result;
      }
    }
  } catch {
    // Fallback below
  }

  // 3. ipwho.is
  try {
    const res = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 3000);
    if (res.ok) {
      const data = (await res.json()) as { success?: boolean; country_code?: string; country?: string };
      if (data.success && data.country_code && /^[A-Za-z]{2}$/.test(data.country_code)) {
        const code = data.country_code.toUpperCase();
        const result = { code, name: isoCodeToSpanishName(code) || data.country || code };
        ipCountryCache.set(ip, result);
        return result;
      }
    }
  } catch {
    // Fallback below
  }

  // 4. ipinfo.io
  try {
    const res = await fetchWithTimeout(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, {}, 3000);
    if (res.ok) {
      const data = (await res.json()) as { country?: string };
      if (data.country && /^[A-Za-z]{2}$/.test(data.country)) {
        const code = data.country.toUpperCase();
        const result = { code, name: isoCodeToSpanishName(code) };
        ipCountryCache.set(ip, result);
        return result;
      }
    }
  } catch {
    // Fallback below
  }

  // 5. RIPEstat RIR-Geo authoritative fallback
  try {
    const res = await fetchWithTimeout(
      `https://stat.ripe.net/data/rir-geo/data.json?resource=${encodeURIComponent(ip)}`,
      { headers: { Accept: 'application/json' } },
      3500
    );
    if (res.ok) {
      const json = (await res.json()) as {
        data?: { located_resources?: Array<{ location?: string }> };
      };
      const code = (json.data?.located_resources?.[0]?.location || '').trim().toUpperCase();
      if (/^[A-Z]{2}$/.test(code) && code !== 'EU') {
        const result = { code, name: isoCodeToSpanishName(code) };
        ipCountryCache.set(ip, result);
        return result;
      }
    }
  } catch {
    // Ignore
  }
  return null;
}

export async function getThreatsOverview(env: WorkerEnv): Promise<ThreatsOverviewResponse> {
  const idx = await getThreatFeedIndex(env, true);

  // Build deduplicated active compromised IPs list prioritizing multi-source & Feodo/ThreatFox/ET
  const compMap = new Map<string, CompromisedIpEntry>();
  const iocs: CorrelatedIOC[] = [];
  const seenIocKey = new Set<string>();

  for (const item of idx.allItems) {
    const key = `${item.type}:${item.indicator}`;
    const ipMeta = item.type === 'ip' ? idx.ipMatches.get(item.indicator) : undefined;
    const domMeta = item.type === 'domain' ? idx.domainMatches.get(item.indicator) : undefined;
    const sources = ipMeta
      ? Array.from(ipMeta.sources)
      : domMeta
        ? Array.from(domMeta.sources)
        : [item.category];
    const sev = ipMeta
      ? highestSeverity(ipMeta.severities)
      : domMeta
        ? highestSeverity(domMeta.severities)
        : item.severity;
    const cc = (item.countryCode || '').trim().toUpperCase();
    const cn = cc.length === 2 ? isoCodeToSpanishName(cc) : item.countryName || 'Internacional';
    const flag = countryCodeToFlag(cc);

    if (item.type === 'ip' && (item.isCompromisedIp || ipMeta?.isCompromised)) {
      if (!compMap.has(item.indicator)) {
        compMap.set(item.indicator, {
          ip: item.indicator,
          sources,
          severity: sev,
          malwareFamily: item.malwareFamily || (ipMeta && Array.from(ipMeta.malware)[0]) || null,
          countryCode: cc,
          countryName: cn,
          flag,
          firstSeen: item.lastSeen,
        });
      }
    }

    if (!seenIocKey.has(key) && iocs.length < 220) {
      seenIocKey.add(key);
      iocs.push({
        id: `feed-${key}`,
        indicator: item.indicator,
        type: item.type,
        category: item.category,
        isCompromisedIp: item.type === 'ip' && Boolean(item.isCompromisedIp || ipMeta?.isCompromised),
        severity: sev,
        sources,
        countryCode: cc,
        countryName: cn,
        flag,
        malwareFamily: item.malwareFamily || null,
        description: item.description,
        lastSeen: item.lastSeen,
      });
    }
  }

  // Sort compromised IPs: most sources first, then Crítico first
  const sevWeight: Record<SeverityLevel, number> = { Crítico: 4, Alto: 3, Medio: 2, Bajo: 1, Info: 0 };
  const compromisedIps = Array.from(compMap.values())
    .sort((a, b) => b.sources.length - a.sources.length || sevWeight[b.severity] - sevWeight[a.severity])
    .slice(0, 60);

  // Enrich top 15 compromised IPs missing countryCode with real geolocation + flag
  const toEnrich = compromisedIps.slice(0, 15).filter((c) => !c.countryCode);
  if (toEnrich.length > 0) {
    await Promise.all(
      toEnrich.map(async (entry) => {
        const geo = await resolveIpCountryQuick(entry.ip);
        if (geo) {
          entry.countryCode = geo.code;
          entry.countryName = geo.name;
          entry.flag = countryCodeToFlag(geo.code);
        }
      })
    );
    const enrichedMap = new Map(compromisedIps.map((c) => [c.ip, c]));
    for (const ioc of iocs) {
      if (ioc.type === 'ip' && !ioc.countryCode) {
        const found = enrichedMap.get(ioc.indicator);
        if (found?.countryCode) {
          ioc.countryCode = found.countryCode;
          ioc.countryName = found.countryName;
          ioc.flag = found.flag;
        }
      }
    }
  }

  return {
    feeds: idx.feeds,
    compromisedIps,
    iocs,
    integrations: [
      { name: 'AbuseIPDB v2', envKey: 'ABUSEIPDB_API_KEY', configured: Boolean(env.ABUSEIPDB_API_KEY?.trim()) },
      { name: 'URLhaus API v1', envKey: 'URLHAUS_AUTH_KEY', configured: Boolean(env.URLHAUS_AUTH_KEY?.trim()) },
      { name: 'VirusTotal v3', envKey: 'VIRUSTOTAL_API_KEY', configured: Boolean(env.VIRUSTOTAL_API_KEY?.trim()) },
      { name: 'AlienVault OTX', envKey: 'OTX_API_KEY', configured: Boolean(env.OTX_API_KEY?.trim()) },
      { name: 'GreyNoise Community', envKey: 'GREYNOISE_API_KEY', configured: Boolean(env.GREYNOISE_API_KEY?.trim()) },
      { name: 'Have I Been Pwned', envKey: 'HIBP_API_KEY', configured: Boolean(env.HIBP_API_KEY?.trim()) },
    ],
    lastSyncedAt: idx.lastSyncedAt,
  };
}

export async function queryExternalThreatApis(
  ip: string,
  domain: string | null,
  env: WorkerEnv
): Promise<{
  results: ExternalIntelResult[];
  extraFlaggedSources: string[];
  urlhausMaliciousCount: number;
  abuseConfidenceScore: number;
  vtMaliciousCount: number;
}> {
  const results: ExternalIntelResult[] = [];
  const extraFlaggedSources: string[] = [];
  let urlhausMaliciousCount = 0;
  let abuseConfidenceScore = 0;
  let vtMaliciousCount = 0;

  const hostTarget = domain || ip;

  const tasks: Array<Promise<void>> = [];

  // 1. URLhaus Host Lookup (API v1 with Auth-Key if present)
  tasks.push(
    (async () => {
      if (!env.URLHAUS_AUTH_KEY?.trim()) {
        results.push({
          provider: 'URLhaus API v1',
          configured: false,
          status: 'unconfigured',
          verdict: 'Feed público activo',
          details: 'Configure URLHAUS_AUTH_KEY en Secrets para consultas de host en tiempo real vía API v1.',
        });
        return;
      }
      try {
        const body = new URLSearchParams({ host: hostTarget });
        const res = await fetchWithTimeout(
          'https://urlhaus-api.abuse.ch/v1/host/',
          {
            method: 'POST',
            headers: {
              'Auth-Key': env.URLHAUS_AUTH_KEY.trim(),
              'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: body.toString(),
          },
          6000
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = (await res.json()) as {
          query_status?: string;
          url_count?: number;
          urls?: Array<{ threat?: string }>;
        };
        const count = Number(data.url_count || 0);
        urlhausMaliciousCount = count;
        if (count > 0) {
          extraFlaggedSources.push('abuse.ch URLhaus API v1');
        }
        results.push({
          provider: 'URLhaus API v1',
          configured: true,
          status: 'checked',
          verdict: count > 0 ? `${count} URLs maliciosas` : 'Sin registros',
          details:
            count > 0
              ? `Se detectaron ${count} URLs asociadas a distribución de malware para ${hostTarget}.`
              : `No se hallaron URLs maliciosas reportadas para ${hostTarget}.`,
          scoreOrCount: count,
        });
      } catch (e) {
        results.push({
          provider: 'URLhaus API v1',
          configured: true,
          status: 'error',
          verdict: 'No disponible',
          details: e instanceof Error ? e.message : 'Error consultando URLhaus',
        });
      }
    })()
  );

  // 2. AbuseIPDB v2
  tasks.push(
    (async () => {
      if (!env.ABUSEIPDB_API_KEY?.trim() || !isValidIpv4(ip)) {
        results.push({
          provider: 'AbuseIPDB v2',
          configured: Boolean(env.ABUSEIPDB_API_KEY?.trim()),
          status: 'unconfigured',
          verdict: 'Opcional',
          details: 'Configure ABUSEIPDB_API_KEY en Secrets para puntuación de abuso en tiempo real.',
        });
        return;
      }
      try {
        const res = await fetchWithTimeout(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
          {
            headers: {
              Key: env.ABUSEIPDB_API_KEY.trim(),
              Accept: 'application/json',
            },
          },
          6000
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = (await res.json()) as {
          data?: { abuseConfidenceScore?: number; totalReports?: number; isp?: string };
        };
        const score = Number(json.data?.abuseConfidenceScore ?? 0);
        const reports = Number(json.data?.totalReports ?? 0);
        abuseConfidenceScore = score;
        if (score >= 25) extraFlaggedSources.push('AbuseIPDB v2');
        results.push({
          provider: 'AbuseIPDB v2',
          configured: true,
          status: 'checked',
          verdict: score >= 50 ? `Riesgo Alto (${score}%)` : score > 0 ? `Sospechoso (${score}%)` : 'Limpio (0%)',
          details: `Confianza de abuso: ${score}% con ${reports} reportes en los últimos 90 días.`,
          scoreOrCount: score,
        });
      } catch (e) {
        results.push({
          provider: 'AbuseIPDB v2',
          configured: true,
          status: 'error',
          verdict: 'Error',
          details: e instanceof Error ? e.message : 'Error consultando AbuseIPDB',
        });
      }
    })()
  );

  // 3. VirusTotal v3
  tasks.push(
    (async () => {
      if (!env.VIRUSTOTAL_API_KEY?.trim()) {
        results.push({
          provider: 'VirusTotal v3',
          configured: false,
          status: 'unconfigured',
          verdict: 'Opcional',
          details: 'Configure VIRUSTOTAL_API_KEY en Secrets para correlación multimotor.',
        });
        return;
      }
      try {
        const endpoint = domain
          ? `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`
          : `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
        const res = await fetchWithTimeout(
          endpoint,
          { headers: { 'x-apikey': env.VIRUSTOTAL_API_KEY.trim() } },
          6500
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = (await res.json()) as {
          data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
        };
        const stats = json.data?.attributes?.last_analysis_stats;
        const malicious = Number(stats?.malicious ?? 0);
        const suspicious = Number(stats?.suspicious ?? 0);
        vtMaliciousCount = malicious;
        if (malicious >= 2) extraFlaggedSources.push('VirusTotal v3');
        results.push({
          provider: 'VirusTotal v3',
          configured: true,
          status: 'checked',
          verdict: malicious > 0 ? `${malicious} motores maliciosos` : suspicious > 0 ? `${suspicious} sospechosos` : 'Limpio',
          details: `Detecciones multimotor: ${malicious} maliciosas, ${suspicious} sospechosas.`,
          scoreOrCount: malicious,
        });
      } catch (e) {
        results.push({
          provider: 'VirusTotal v3',
          configured: true,
          status: 'error',
          verdict: 'Error',
          details: e instanceof Error ? e.message : 'Error consultando VirusTotal',
        });
      }
    })()
  );

  // 4. AlienVault OTX
  tasks.push(
    (async () => {
      if (!env.OTX_API_KEY?.trim()) {
        results.push({
          provider: 'AlienVault OTX',
          configured: false,
          status: 'unconfigured',
          verdict: 'Opcional',
          details: 'Configure OTX_API_KEY en Secrets para pulsos de amenazas OTX.',
        });
        return;
      }
      try {
        const endpoint = domain
          ? `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/general`
          : `https://otx.alienvault.com/api/v1/indicators/IPv4/${encodeURIComponent(ip)}/general`;
        const res = await fetchWithTimeout(
          endpoint,
          { headers: { 'X-OTX-API-KEY': env.OTX_API_KEY.trim() } },
          6000
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = (await res.json()) as { pulse_info?: { count?: number } };
        const pulses = Number(json.pulse_info?.count ?? 0);
        if (pulses >= 3) extraFlaggedSources.push('AlienVault OTX');
        results.push({
          provider: 'AlienVault OTX',
          configured: true,
          status: 'checked',
          verdict: pulses > 0 ? `${pulses} pulsos activos` : 'Sin pulsos',
          details: `Encontrado en ${pulses} pulsos de inteligencia comunitaria OTX.`,
          scoreOrCount: pulses,
        });
      } catch (e) {
        results.push({
          provider: 'AlienVault OTX',
          configured: true,
          status: 'error',
          verdict: 'Error',
          details: e instanceof Error ? e.message : 'Error consultando OTX',
        });
      }
    })()
  );

  // 5. URLScan.io (Public Search API — enhanced with optional URLSCAN_API_KEY)
  tasks.push(
    (async () => {
      try {
        const q = domain ? `page.domain:${domain}` : `ip:${ip}`;
        const headers: Record<string, string> = { Accept: 'application/json' };
        const hasKey = Boolean(env.URLSCAN_API_KEY?.trim());
        if (hasKey) {
          headers['API-Key'] = env.URLSCAN_API_KEY!.trim();
        }
        const res = await fetchWithTimeout(
          `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=8`,
          { headers },
          5500
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = (await res.json()) as {
          total?: number;
          results?: Array<{ verdicts?: { overall?: { malicious?: boolean } } }>;
        };
        const total = Number(json.total ?? 0);
        const maliciousScans = (json.results || []).filter((r) => r.verdicts?.overall?.malicious).length;
        if (maliciousScans > 0) extraFlaggedSources.push('URLScan.io');
        results.push({
          provider: 'URLScan.io',
          configured: true,
          status: 'checked',
          verdict: maliciousScans > 0 ? `${maliciousScans} escaneos maliciosos` : `${total} registros históricos`,
          details:
            maliciousScans > 0
              ? `URLScan.io reporta ${maliciousScans} capturas recientes clasificadas como maliciosas.`
              : `Consultado en URLScan.io (${total} escaneos públicos indexados).`,
          scoreOrCount: maliciousScans,
        });
      } catch {
        results.push({
          provider: 'URLScan.io',
          configured: true,
          status: 'error',
          verdict: 'Sin respuesta',
          details: 'URLScan.io no respondió dentro del tiempo límite.',
        });
      }
    })()
  );

  // 6. GreyNoise Community (works publicly or with GREYNOISE_API_KEY)
  tasks.push(
    (async () => {
      if (!isValidIpv4(ip)) return;
      try {
        const headers: Record<string, string> = { Accept: 'application/json' };
        if (env.GREYNOISE_API_KEY?.trim()) {
          headers.key = env.GREYNOISE_API_KEY.trim();
        }
        const res = await fetchWithTimeout(
          `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`,
          { headers },
          5500
        );
        if (res.status === 404) {
          results.push({
            provider: 'GreyNoise Community',
            configured: true,
            status: 'checked',
            verdict: 'Sin ruido masivo',
            details: 'La IP no figura como escáner masivo de Internet en GreyNoise.',
          });
          return;
        }
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = (await res.json()) as {
          noise?: boolean;
          riot?: boolean;
          classification?: string;
          name?: string;
          message?: string;
        };
        if (json.classification === 'malicious') {
          extraFlaggedSources.push('GreyNoise Community');
        }
        results.push({
          provider: 'GreyNoise Community',
          configured: true,
          status: 'checked',
          verdict:
            json.classification === 'malicious'
              ? 'Malicioso (Escaneo masivo)'
              : json.riot
                ? `Benigno RIOT (${json.name || 'Servicio común'})`
                : json.noise
                  ? `Ruido Internet (${json.classification || 'unknown'})`
                  : 'No clasificado',
          details: json.message || `Clasificación GreyNoise: ${json.classification || 'desconocida'}.`,
        });
      } catch {
        results.push({
          provider: 'GreyNoise Community',
          configured: Boolean(env.GREYNOISE_API_KEY?.trim()),
          status: 'error',
          verdict: 'Límite / No disponible',
          details: 'GreyNoise Community alcanzó el límite público o no respondió.',
        });
      }
    })()
  );

  // 7. CrowdSec CTI (optional free API key — 50 req/day community threat intelligence)
  if (env.CROWDSEC_API_KEY?.trim() && isValidIpv4(ip)) {
    tasks.push(
      (async () => {
        try {
          const res = await fetchWithTimeout(
            `https://cti.api.crowdsec.net/v2/smoke/${encodeURIComponent(ip)}`,
            {
              headers: {
                'x-api-key': env.CROWDSEC_API_KEY!.trim(),
                Accept: 'application/json',
              },
            },
            5500
          );
          if (res.status === 404) {
            results.push({
              provider: 'CrowdSec CTI',
              configured: true,
              status: 'checked',
              verdict: 'Sin reportes comunitarios',
              details: 'La IP no registra comportamiento atacante en la red comunitaria de CrowdSec.',
            });
            return;
          }
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const json = (await res.json()) as {
            reputation?: string;
            ip_range_score?: number;
            background_noise_score?: number;
            behaviors?: Array<{ label?: string; name?: string }>;
          };
          const rep = (json.reputation || 'unknown').toLowerCase();
          const behaviors = (json.behaviors || [])
            .map((b) => b.label || b.name || '')
            .filter(Boolean)
            .slice(0, 4);
          if (rep === 'malicious' || rep === 'suspicious') {
            extraFlaggedSources.push('CrowdSec CTI');
          }
          results.push({
            provider: 'CrowdSec CTI',
            configured: true,
            status: 'checked',
            verdict:
              rep === 'malicious'
                ? 'Malicioso (CrowdSec)'
                : rep === 'suspicious'
                  ? 'Sospechoso (CrowdSec)'
                  : rep === 'safe' || rep === 'benign'
                    ? 'Benigno'
                    : `Clasificación: ${rep}`,
            details: behaviors.length
              ? `Comportamientos observados: ${behaviors.join(', ')}.`
              : `Reputación comunitaria CrowdSec: ${rep}.`,
            scoreOrCount: json.background_noise_score,
          });
        } catch {
          results.push({
            provider: 'CrowdSec CTI',
            configured: true,
            status: 'error',
            verdict: 'Error',
            details: 'No se pudo consultar la API CrowdSec CTI.',
          });
        }
      })()
    );
  } else {
    results.push({
      provider: 'CrowdSec CTI',
      configured: false,
      status: 'unconfigured',
      verdict: 'API key opcional',
      details: 'Configura CROWDSEC_API_KEY en el servidor (plan gratuito 50 req/día) para reputación comunitaria.',
    });
  }

  await Promise.all(tasks);
  return { results, extraFlaggedSources, urlhausMaliciousCount, abuseConfidenceScore, vtMaliciousCount };
}
