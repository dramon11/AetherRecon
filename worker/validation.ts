import type { AssetType } from '../shared/types.ts';

const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const DOMAIN_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
export const CVE_REGEX = /^CVE-\d{4}-\d{4,7}$/i;

export function countryCodeToFlag(code: string | null | undefined): string {
  if (!code || code.length !== 2) return '🌐';
  const upper = code.toUpperCase();
  if (!/^[A-Z]{2}$/.test(upper)) return '🌐';
  return String.fromCodePoint(
    0x1f1e6 + (upper.charCodeAt(0) - 65),
    0x1f1e6 + (upper.charCodeAt(1) - 65)
  );
}

export function isoCodeToSpanishName(code: string | null | undefined, fallbackName?: string): string {
  const upper = (code || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(upper)) return fallbackName || 'Desconocido';
  try {
    const display = new Intl.DisplayNames(['es'], { type: 'region' });
    const resolved = display.of(upper);
    if (resolved && resolved !== upper) return resolved;
  } catch {
    // Fallback below
  }
  return fallbackName || upper;
}

export function isValidIpv4(ip: string): boolean {
  const m = IPV4_REGEX.exec(ip.trim());
  if (!m) return false;
  return [m[1], m[2], m[3], m[4]].every((octet) => {
    const n = Number(octet);
    return Number.isInteger(n) && n >= 0 && n <= 255 && String(n) === octet;
  });
}

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const m = IPV4_REGEX.exec(ip.trim());
  if (!m) return true;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  const d = Number(m[4]);
  if ([a, b, c, d].some((n) => n < 0 || n > 255)) return true;

  // 0.0.0.0/8 (this network)
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC1918 private)
  if (a === 10) return true;
  // 100.64.0.0/10 (CGNAT)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (link-local & cloud metadata)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC1918 private)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24, 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  // 192.168.0.0/16 (RFC1918 private)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (benchmarking), 198.51.100.0/24
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  // 203.0.113.0/24 (TEST-NET-3)
  if (a === 203 && b === 0 && c === 113) return true;
  // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
  if (a >= 224) return true;

  return false;
}

export function isPrivateOrReservedIpv6(ip: string): boolean {
  const lower = ip.trim().toLowerCase();
  if (!lower.includes(':')) return true;
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA fc00::/7
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true; // link-local fe80::/10
  if (lower.startsWith('ff')) return true; // multicast
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (isValidIpv4(mapped)) return isPrivateOrReservedIpv4(mapped);
  }
  return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  if (isValidIpv4(ip)) return isPrivateOrReservedIpv4(ip);
  if (ip.includes(':')) return isPrivateOrReservedIpv6(ip);
  return true;
}

export function normalizeAndValidateTarget(raw: string): {
  ok: true;
  target: string;
  assetType: AssetType;
} | {
  ok: false;
  error: string;
} {
  let cleaned = raw.trim().toLowerCase();
  if (!cleaned) {
    return { ok: false, error: 'El objetivo no puede estar vacío.' };
  }

  // Strip protocol, path, query, port if user pasted a URL
  cleaned = cleaned.replace(/^https?:\/\//i, '');
  cleaned = cleaned.split('/')[0] ?? '';
  cleaned = cleaned.split('?')[0] ?? '';
  cleaned = cleaned.split('#')[0] ?? '';
  // Remove port for IPv4 or domain (keep IPv6 intact)
  if (!cleaned.startsWith('[') && (cleaned.match(/:/g) || []).length === 1) {
    cleaned = cleaned.split(':')[0] ?? '';
  }
  cleaned = cleaned.replace(/\.+$/, '').trim();

  if (!cleaned || cleaned.length > 253) {
    return { ok: false, error: 'Formato de objetivo inválido o demasiado largo.' };
  }

  // Block localhost and internal suffixes
  if (
    cleaned === 'localhost' ||
    cleaned.endsWith('.localhost') ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal') ||
    cleaned.endsWith('.home.arpa') ||
    cleaned.endsWith('.lan') ||
    cleaned === 'metadata.google.internal'
  ) {
    return { ok: false, error: 'Objetivo bloqueado por seguridad: no se permiten direcciones locales o internas.' };
  }

  if (isValidIpv4(cleaned)) {
    if (isPrivateOrReservedIpv4(cleaned)) {
      return { ok: false, error: `La IP ${cleaned} pertenece a un rango privado, loopback o reservado (bloqueado por SSRF).` };
    }
    return { ok: true, target: cleaned, assetType: 'ip' };
  }

  if (DOMAIN_REGEX.test(cleaned)) {
    const tld = cleaned.split('.').pop() ?? '';
    if (tld.length < 2 || /^\d+$/.test(tld)) {
      return { ok: false, error: 'Dominio inválido: extensión TLD no reconocida.' };
    }
    return { ok: true, target: cleaned, assetType: 'domain' };
  }

  return { ok: false, error: `Objetivo inválido "${cleaned}". Ingrese una IPv4 pública o un dominio válido.` };
}

export function validateEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
}

export function validateUsername(username: string): boolean {
  return /^[a-zA-Z0-9._-]{3,40}$/.test(username.trim());
}

export function sanitizeCsvCell(value: string): string {
  const s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    return `'${s}`;
  }
  return s;
}
