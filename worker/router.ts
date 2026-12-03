import type {
  AuditLogEntry,
  AuthUser,
  OwnershipTag,
  PortExposure,
  ReconAssetRecord,
  ReconPayload,
  UserRole,
} from '../shared/types.ts';
import type { WorkerEnv } from './types.ts';
import {
  generateId,
  hashPasswordPBKDF2,
  randomHex,
  sha256Hex,
  verifyPasswordPBKDF2,
} from './crypto.ts';
import {
  countryCodeToFlag,
  normalizeAndValidateTarget,
  validateEmail,
  validateUsername,
} from './validation.ts';
import {
  analyzeNetFlowData,
  countActiveOpenPorts,
  lookupCveDetails,
  recalculateAssetRiskFromPayload,
  runFullReconScan,
  verifyAssetPortsLive,
} from './osint.ts';
import { getThreatsOverview, syncAllThreatFeeds } from './threatFeeds.ts';
import { handleEnterpriseRoutes, recordAssetSnapshot } from './tprmRoutes.ts';
import { handleAdminProviderRoutes } from './providerConfig.ts';
import { checkDarkWebIdentity } from './enterpriseOsint.ts';

const SESSION_COOKIE_NAME = 'aetherrecon_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const VALID_TAGS: OwnershipTag[] = ['Propio', 'Tercero', 'Proveedor', 'Crítico'];

interface UserRow {
  id: string;
  username: string;
  email: string;
  full_name: string;
  password_hash: string;
  password_salt: string;
  role: UserRole;
  is_active: number;
  created_at: string;
  last_login_at: string | null;
}

interface ReconAssetRow {
  id: string;
  user_id: string;
  target: string;
  asset_type: 'ip' | 'domain';
  ownership_tag: OwnershipTag;
  risk_score: number;
  risk_grade: 'A' | 'B' | 'C' | 'D' | 'F';
  threat_verdict: 'Limpio' | 'Sospechoso' | 'Comprometido';
  country_code: string;
  country_name: string;
  primary_ip: string;
  open_ports_count: number;
  cve_count: number;
  subdomain_count: number;
  takeover_risk_count: number;
  ioc_count: number;
  payload_json: string;
  analyst_notes: string;
  analyzed_at: string;
  updated_at: string;
}

function mapUserRow(r: UserRow): AuthUser {
  return {
    id: r.id,
    username: r.username,
    email: r.email,
    fullName: r.full_name || r.username,
    role: r.role,
    isActive: r.is_active === 1,
    createdAt: r.created_at,
    lastLoginAt: r.last_login_at,
  };
}

function mapAssetRow(r: ReconAssetRow, includePayload: boolean): ReconAssetRecord {
  let payload: ReconPayload | undefined;
  let org = '';
  let city = '';
  try {
    const parsed = JSON.parse(r.payload_json) as ReconPayload;
    org = parsed.geo?.org || '';
    city = parsed.geo?.city || '';
    if (includePayload) payload = parsed;
  } catch {
    // ignore malformed payload
  }
  return {
    id: r.id,
    userId: r.user_id,
    target: r.target,
    assetType: r.asset_type,
    ownershipTag: r.ownership_tag,
    riskScore: r.risk_score,
    riskGrade: r.risk_grade,
    threatVerdict: r.threat_verdict,
    countryCode: r.country_code,
    countryName: r.country_name,
    flag: countryCodeToFlag(r.country_code),
    primaryIp: r.primary_ip,
    openPortsCount: r.open_ports_count,
    cveCount: r.cve_count,
    subdomainCount: r.subdomain_count,
    takeoverRiskCount: r.takeover_risk_count,
    iocCount: r.ioc_count,
    analystNotes: r.analyst_notes || '',
    analyzedAt: r.analyzed_at,
    updatedAt: r.updated_at,
    org,
    city,
    ...(includePayload ? { payload } : {}),
  };
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...(extraHeaders || {}),
  });
  return new Response(JSON.stringify(data), { status, headers });
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const map: Record<string, string> = {};
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    map[k] = decodeURIComponent(v);
  }
  return map;
}

function buildSessionCookie(token: string, request: Request): string {
  const url = new URL(request.url);
  const proto = request.headers.get('x-forwarded-proto') || url.protocol.replace(':', '');
  const isSecure = proto === 'https';
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  if (isSecure) {
    return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=${maxAge}`;
  }
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

function buildClearCookie(request: Request): string {
  const url = new URL(request.url);
  const proto = request.headers.get('x-forwarded-proto') || url.protocol.replace(':', '');
  const isSecure = proto === 'https';
  if (isSecure) {
    return `${SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=0`;
  }
  return `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
}

function extractSessionToken(request: Request): string | null {
  const auth = request.headers.get('authorization');
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (token) return token;
  }
  const cookies = parseCookies(request.headers.get('cookie'));
  return cookies[SESSION_COOKIE_NAME] || null;
}

function checkCsrfGuard(request: Request): boolean {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  // Bearer token auth or explicit custom X-Requested-With header defends against CSRF
  if (request.headers.get('authorization')?.toLowerCase().startsWith('bearer ')) return true;
  if (request.headers.get('x-requested-with') === 'AetherRecon') return true;
  const origin = request.headers.get('origin');
  const host = request.headers.get('x-forwarded-host') || request.headers.get('host');
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      return originHost === host;
    } catch {
      return false;
    }
  }
  return false;
}

async function ensureEnvBootstrapAdmin(env: WorkerEnv): Promise<void> {
  const username = env.BOOTSTRAP_ADMIN_USERNAME?.trim();
  const email = env.BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
  const password = env.BOOTSTRAP_ADMIN_PASSWORD?.trim();
  if (!username || !email || !password || password.length < 8) return;

  const countRow = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM users').first<{ cnt: number }>();
  if ((countRow?.cnt ?? 0) > 0) return;

  const { hash, salt } = await hashPasswordPBKDF2(password);
  const now = new Date().toISOString();
  const id = generateId();
  await env.DB.prepare(
    `INSERT INTO users (id, username, email, full_name, password_hash, password_salt, role, is_active, created_at, last_login_at)
     VALUES (?, ?, ?, ?, ?, ?, 'admin', 1, ?, NULL)`
  )
    .bind(id, username, email, 'Administrador Inicial', hash, salt, now)
    .run();

  await logAudit(env, id, 'BOOTSTRAP_ENV_ADMIN', `Administrador inicial ${username} (${email}) aprovisionado desde entorno`);
}

async function logAudit(
  env: WorkerEnv,
  actorUserId: string | null,
  action: string,
  targetDetail: string
): Promise<void> {
  const now = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO audit_logs (id, actor_user_id, action, target_detail, created_at)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(generateId(), actorUserId, action, targetDetail.slice(0, 500), now)
    .run();
}

async function getAuthenticatedUser(request: Request, env: WorkerEnv): Promise<{ user: AuthUser; tokenHash: string } | null> {
  const token = extractSessionToken(request);
  if (!token) return null;

  const tokenHash = await sha256Hex(token);
  const now = new Date().toISOString();

  const row = await env.DB.prepare(
    `SELECT u.id, u.username, u.email, u.full_name, u.password_hash, u.password_salt, u.role, u.is_active, u.created_at, u.last_login_at, s.expires_at
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?`
  )
    .bind(tokenHash)
    .first<UserRow & { expires_at: string }>();

  if (!row) return null;
  if (row.expires_at <= now || row.is_active !== 1) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return null;
  }

  return { user: mapUserRow(row), tokenHash };
}

async function createSession(userId: string, env: WorkerEnv): Promise<string> {
  const token = randomHex(32);
  const tokenHash = await sha256Hex(token);
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();

  // Opportunistic cleanup of expired sessions
  await env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(now).run();
  await env.DB.prepare(
    'INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'
  )
    .bind(tokenHash, userId, expiresAt, now)
    .run();

  return token;
}

async function parseJsonBody<T>(request: Request): Promise<T | null> {
  try {
    return (await request.json()) as T;
  } catch {
    return null;
  }
}

export async function handleApiRequest(request: Request, env: WorkerEnv): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  try {
    await ensureEnvBootstrapAdmin(env);

    if (!checkCsrfGuard(request)) {
      return jsonResponse({ error: 'Solicitud bloqueada por protección de origen.' }, 403);
    }

    // ====================================================
    // 1. AUTH & BOOTSTRAP ROUTES
    // ====================================================
    if (path === '/api/auth/status' && method === 'GET') {
      const countRow = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM users').first<{ cnt: number }>();
      const needsBootstrap = (countRow?.cnt ?? 0) === 0;
      const auth = needsBootstrap ? null : await getAuthenticatedUser(request, env);
      return jsonResponse({
        needsBootstrap,
        user: auth?.user ?? null,
      });
    }

    if (path === '/api/auth/bootstrap' && method === 'POST') {
      const countRow = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM users').first<{ cnt: number }>();
      if ((countRow?.cnt ?? 0) > 0) {
        return jsonResponse(
          { error: 'La configuración inicial ya fue completada. El registro público está deshabilitado.' },
          403
        );
      }

      const body = await parseJsonBody<{
        fullName?: string;
        username?: string;
        email?: string;
        password?: string;
      }>(request);

      const fullName = (body?.fullName || '').trim();
      const username = (body?.username || '').trim().toLowerCase();
      const email = (body?.email || '').trim().toLowerCase();
      const password = body?.password || '';

      if (!fullName || fullName.length < 2) {
        return jsonResponse({ error: 'Ingresa el nombre completo del administrador.' }, 400);
      }
      if (!validateUsername(username)) {
        return jsonResponse({ error: 'El nombre de usuario debe tener entre 3 y 40 caracteres alfanuméricos.' }, 400);
      }
      if (!validateEmail(email)) {
        return jsonResponse({ error: 'Ingresa un correo electrónico válido.' }, 400);
      }
      if (password.length < 8) {
        return jsonResponse({ error: 'La contraseña debe tener al menos 8 caracteres.' }, 400);
      }

      const { hash, salt } = await hashPasswordPBKDF2(password);
      const now = new Date().toISOString();
      const userId = generateId();

      // Atomic check-and-insert so race conditions cannot create two bootstrap admins
      const insertRes = await env.DB.prepare(
        `INSERT INTO users (id, username, email, full_name, password_hash, password_salt, role, is_active, created_at, last_login_at)
         SELECT ?, ?, ?, ?, ?, ?, 'admin', 1, ?, ?
         WHERE NOT EXISTS (SELECT 1 FROM users)`
      )
        .bind(userId, username, email, fullName, hash, salt, now, now)
        .run();

      if (!insertRes.meta || (insertRes.meta.changes ?? 0) === 0) {
        return jsonResponse({ error: 'El administrador inicial ya fue creado.' }, 403);
      }

      await logAudit(env, userId, 'BOOTSTRAP_ADMIN', `Creación de administrador inicial ${username} (${email})`);
      const token = await createSession(userId, env);

      const user: AuthUser = {
        id: userId,
        username,
        email,
        fullName,
        role: 'admin',
        isActive: true,
        createdAt: now,
        lastLoginAt: now,
      };

      return jsonResponse(
        { user, token },
        201,
        { 'Set-Cookie': buildSessionCookie(token, request) }
      );
    }

    if (path === '/api/auth/login' && method === 'POST') {
      const body = await parseJsonBody<{ identifier?: string; password?: string }>(request);
      const identifier = (body?.identifier || '').trim().toLowerCase();
      const password = body?.password || '';

      if (!identifier || !password) {
        return jsonResponse({ error: 'Ingresa tu usuario/email y contraseña.' }, 400);
      }

      const row = await env.DB.prepare(
        `SELECT id, username, email, full_name, password_hash, password_salt, role, is_active, created_at, last_login_at
         FROM users
         WHERE lower(email) = ? OR lower(username) = ?
         LIMIT 1`
      )
        .bind(identifier, identifier)
        .first<UserRow>();

      if (!row) {
        return jsonResponse({ error: 'Credenciales inválidas.' }, 401);
      }
      if (row.is_active !== 1) {
        return jsonResponse({ error: 'Esta cuenta está desactivada. Contacta al administrador.' }, 403);
      }

      const valid = await verifyPasswordPBKDF2(password, row.password_hash, row.password_salt);
      if (!valid) {
        return jsonResponse({ error: 'Credenciales inválidas.' }, 401);
      }

      const now = new Date().toISOString();
      await env.DB.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').bind(now, row.id).run();
      const token = await createSession(row.id, env);
      const user = mapUserRow({ ...row, last_login_at: now });

      return jsonResponse(
        { user, token },
        200,
        { 'Set-Cookie': buildSessionCookie(token, request) }
      );
    }

    if (path === '/api/auth/logout' && method === 'POST') {
      const auth = await getAuthenticatedUser(request, env);
      if (auth) {
        await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(auth.tokenHash).run();
      }
      return jsonResponse({ ok: true }, 200, { 'Set-Cookie': buildClearCookie(request) });
    }

    // All remaining routes require an authenticated active session
    const auth = await getAuthenticatedUser(request, env);
    if (!auth) {
      return jsonResponse({ error: 'Sesión no válida o expirada. Inicia sesión nuevamente.' }, 401);
    }

    if (path === '/api/auth/me' && method === 'GET') {
      return jsonResponse({ user: auth.user });
    }

    // ====================================================
    // 2. ADMIN ROUTES (admin role strictly required)
    // ====================================================
    if (path.startsWith('/api/admin/')) {
      if (auth.user.role !== 'admin') {
        return jsonResponse({ error: 'Acceso denegado: se requiere rol de Administrador.' }, 403);
      }

      const providerResp = await handleAdminProviderRoutes(request, path, method, env, auth.user, logAudit);
      if (providerResp) return providerResp;

      if (path === '/api/admin/users' && method === 'GET') {
        const rows = (
          await env.DB.prepare(
            `SELECT id, username, email, full_name, password_hash, password_salt, role, is_active, created_at, last_login_at
             FROM users
             ORDER BY created_at DESC`
          ).all<UserRow>()
        ).results;
        return jsonResponse({ users: rows.map(mapUserRow) });
      }

      if (path === '/api/admin/users' && method === 'POST') {
        const body = await parseJsonBody<{
          fullName?: string;
          username?: string;
          email?: string;
          password?: string;
          role?: UserRole;
          isActive?: boolean;
        }>(request);

        const fullName = (body?.fullName || '').trim();
        const username = (body?.username || '').trim().toLowerCase();
        const email = (body?.email || '').trim().toLowerCase();
        const password = body?.password || '';
        const role: UserRole = body?.role === 'admin' ? 'admin' : 'analyst';
        const isActive = body?.isActive === false ? 0 : 1;

        if (!fullName || fullName.length < 2) {
          return jsonResponse({ error: 'Ingresa el nombre completo del usuario.' }, 400);
        }
        if (!validateUsername(username)) {
          return jsonResponse({ error: 'Usuario inválido (3-40 caracteres: letras, números, . _ -).' }, 400);
        }
        if (!validateEmail(email)) {
          return jsonResponse({ error: 'Correo electrónico inválido.' }, 400);
        }
        if (password.length < 8) {
          return jsonResponse({ error: 'La contraseña temporal debe tener al menos 8 caracteres.' }, 400);
        }

        const dup = await env.DB.prepare(
          'SELECT id FROM users WHERE lower(email) = ? OR lower(username) = ? LIMIT 1'
        )
          .bind(email, username)
          .first<{ id: string }>();
        if (dup) {
          return jsonResponse({ error: 'Ya existe un usuario con ese correo o nombre de usuario.' }, 409);
        }

        const { hash, salt } = await hashPasswordPBKDF2(password);
        const now = new Date().toISOString();
        const newId = generateId();

        await env.DB.prepare(
          `INSERT INTO users (id, username, email, full_name, password_hash, password_salt, role, is_active, created_at, last_login_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
        )
          .bind(newId, username, email, fullName, hash, salt, role, isActive, now)
          .run();

        await logAudit(
          env,
          auth.user.id,
          'CREATE_USER',
          `Creó usuario ${username} (${email}) con rol ${role} [${isActive ? 'activo' : 'inactivo'}]`
        );

        return jsonResponse(
          {
            user: {
              id: newId,
              username,
              email,
              fullName,
              role,
              isActive: isActive === 1,
              createdAt: now,
              lastLoginAt: null,
            } satisfies AuthUser,
          },
          201
        );
      }

      const resetMatch = /^\/api\/admin\/users\/([^/]+)\/reset-password$/.exec(path);
      if (resetMatch && method === 'POST') {
        const targetUserId = decodeURIComponent(resetMatch[1]);
        const body = await parseJsonBody<{ newPassword?: string }>(request);
        const newPassword = body?.newPassword || '';
        if (newPassword.length < 8) {
          return jsonResponse({ error: 'La nueva contraseña debe tener al menos 8 caracteres.' }, 400);
        }

        const existing = await env.DB.prepare('SELECT id, username, email FROM users WHERE id = ?')
          .bind(targetUserId)
          .first<{ id: string; username: string; email: string }>();
        if (!existing) {
          return jsonResponse({ error: 'Usuario no encontrado.' }, 404);
        }

        const { hash, salt } = await hashPasswordPBKDF2(newPassword);
        await env.DB.prepare('UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?')
          .bind(hash, salt, targetUserId)
          .run();
        // Invalidate existing sessions for that user
        await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetUserId).run();

        await logAudit(
          env,
          auth.user.id,
          'RESET_PASSWORD',
          `Restableció la contraseña de ${existing.username} (${existing.email})`
        );
        return jsonResponse({ ok: true });
      }

      const userIdMatch = /^\/api\/admin\/users\/([^/]+)$/.exec(path);
      if (userIdMatch && method === 'PATCH') {
        const targetUserId = decodeURIComponent(userIdMatch[1]);
        const body = await parseJsonBody<{
          role?: UserRole;
          isActive?: boolean;
          fullName?: string;
          username?: string;
          email?: string;
          password?: string;
        }>(request);

        const targetUser = await env.DB.prepare(
          'SELECT id, username, email, full_name, password_hash, password_salt, role, is_active, created_at, last_login_at FROM users WHERE id = ?'
        )
          .bind(targetUserId)
          .first<UserRow>();
        if (!targetUser) {
          return jsonResponse({ error: 'Usuario no encontrado.' }, 404);
        }

        const nextRole: UserRole =
          body?.role === 'admin' || body?.role === 'analyst' ? body.role : targetUser.role;
        const nextActive =
          typeof body?.isActive === 'boolean' ? (body.isActive ? 1 : 0) : targetUser.is_active;

        let nextName = targetUser.full_name;
        if (typeof body?.fullName === 'string') {
          const trimmed = body.fullName.trim();
          if (trimmed.length < 2) {
            return jsonResponse({ error: 'El nombre completo debe tener al menos 2 caracteres.' }, 400);
          }
          nextName = trimmed;
        }

        let nextUsername = targetUser.username;
        if (typeof body?.username === 'string') {
          const normalized = body.username.trim().toLowerCase();
          if (!validateUsername(normalized)) {
            return jsonResponse({ error: 'Usuario inválido (3-40 caracteres: letras, números, . _ -).' }, 400);
          }
          nextUsername = normalized;
        }

        let nextEmail = targetUser.email;
        if (typeof body?.email === 'string') {
          const normalized = body.email.trim().toLowerCase();
          if (!validateEmail(normalized)) {
            return jsonResponse({ error: 'Correo electrónico inválido.' }, 400);
          }
          nextEmail = normalized;
        }

        if (nextUsername !== targetUser.username || nextEmail !== targetUser.email) {
          const dup = await env.DB.prepare(
            'SELECT id FROM users WHERE (lower(email) = ? OR lower(username) = ?) AND id != ? LIMIT 1'
          )
            .bind(nextEmail, nextUsername, targetUserId)
            .first<{ id: string }>();
          if (dup) {
            return jsonResponse({ error: 'Ya existe otro usuario con ese correo o nombre de usuario.' }, 409);
          }
        }

        let nextHash = targetUser.password_hash;
        let nextSalt = targetUser.password_salt;
        let passwordChanged = false;
        if (typeof body?.password === 'string' && body.password.length > 0) {
          if (body.password.length < 8) {
            return jsonResponse({ error: 'La nueva contraseña debe tener al menos 8 caracteres.' }, 400);
          }
          const hashed = await hashPasswordPBKDF2(body.password);
          nextHash = hashed.hash;
          nextSalt = hashed.salt;
          passwordChanged = true;
        }

        // Protect last active admin from being deactivated or demoted
        if (targetUser.role === 'admin' && targetUser.is_active === 1 && (nextRole !== 'admin' || nextActive === 0)) {
          const activeAdmins = await env.DB.prepare(
            "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1"
          ).first<{ cnt: number }>();
          if ((activeAdmins?.cnt ?? 0) <= 1) {
            return jsonResponse(
              { error: 'No se puede desactivar ni degradar al último administrador activo del sistema.' },
              400
            );
          }
        }

        await env.DB.prepare(
          `UPDATE users
           SET full_name = ?, username = ?, email = ?, role = ?, is_active = ?, password_hash = ?, password_salt = ?
           WHERE id = ?`
        )
          .bind(nextName, nextUsername, nextEmail, nextRole, nextActive, nextHash, nextSalt, targetUserId)
          .run();

        if (nextActive === 0) {
          await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetUserId).run();
        } else if (passwordChanged && targetUserId !== auth.user.id) {
          await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetUserId).run();
        }

        const changes: string[] = [];
        if (nextUsername !== targetUser.username) changes.push(`usuario=${targetUser.username}→${nextUsername}`);
        if (nextEmail !== targetUser.email) changes.push(`email=${nextEmail}`);
        if (nextName !== targetUser.full_name) changes.push(`nombre=${nextName}`);
        if (nextRole !== targetUser.role) changes.push(`rol=${nextRole}`);
        if (nextActive !== targetUser.is_active) changes.push(`estado=${nextActive ? 'activo' : 'inactivo'}`);
        if (passwordChanged) changes.push('contraseña actualizada');

        await logAudit(
          env,
          auth.user.id,
          'UPDATE_USER',
          `Editó ${nextUsername}: ${changes.length ? changes.join(', ') : 'sin cambios'}`
        );

        const updatedUser: AuthUser = {
          id: targetUser.id,
          username: nextUsername,
          email: nextEmail,
          fullName: nextName,
          role: nextRole,
          isActive: nextActive === 1,
          createdAt: targetUser.created_at,
          lastLoginAt: targetUser.last_login_at,
        };

        return jsonResponse({ ok: true, user: updatedUser });
      }

      if (userIdMatch && method === 'DELETE') {
        const targetUserId = decodeURIComponent(userIdMatch[1]);
        const targetUser = await env.DB.prepare(
          'SELECT id, username, email, role, is_active FROM users WHERE id = ?'
        )
          .bind(targetUserId)
          .first<UserRow>();
        if (!targetUser) {
          return jsonResponse({ error: 'Usuario no encontrado.' }, 404);
        }

        if (targetUser.role === 'admin' && targetUser.is_active === 1) {
          const activeAdmins = await env.DB.prepare(
            "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1"
          ).first<{ cnt: number }>();
          if ((activeAdmins?.cnt ?? 0) <= 1) {
            return jsonResponse(
              { error: 'No puedes eliminar al último administrador activo.' },
              400
            );
          }
        }

        await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetUserId).run();
        await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(targetUserId).run();

        await logAudit(
          env,
          auth.user.id,
          'DELETE_USER',
          `Eliminó la cuenta de ${targetUser.username} (${targetUser.email})`
        );

        return jsonResponse({ ok: true });
      }

      if (path === '/api/admin/audit-logs' && method === 'GET') {
        const rows = (
          await env.DB.prepare(
            `SELECT a.id, a.actor_user_id, u.username AS actor_username, a.action, a.target_detail, a.created_at
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.actor_user_id
             ORDER BY a.created_at DESC
             LIMIT 100`
          ).all<{
            id: string;
            actor_user_id: string | null;
            actor_username: string | null;
            action: string;
            target_detail: string;
            created_at: string;
          }>()
        ).results;

        const logs: AuditLogEntry[] = rows.map((r) => ({
          id: r.id,
          actorUserId: r.actor_user_id,
          actorUsername: r.actor_username || 'Sistema',
          action: r.action,
          targetDetail: r.target_detail,
          createdAt: r.created_at,
        }));

        return jsonResponse({ logs });
      }
    }

    // ====================================================
    // 3. RECON / VAULT ROUTES
    // ====================================================
    if (path === '/api/assets' && method === 'GET') {
      const includePayload = url.searchParams.get('full') === '1';
      const rows = (
        await env.DB.prepare(
          `SELECT * FROM recon_assets ORDER BY analyzed_at DESC LIMIT 300`
        ).all<ReconAssetRow>()
      ).results;

      return jsonResponse({
        assets: rows.map((r) => mapAssetRow(r, includePayload)),
      });
    }

    const assetNotesMatch = /^\/api\/assets\/([^/]+)\/notes$/.exec(path);
    if (assetNotesMatch && method === 'PATCH') {
      const assetId = decodeURIComponent(assetNotesMatch[1]);
      const body = await parseJsonBody<{ analystNotes?: string; ownershipTag?: OwnershipTag }>(request);
      const existing = await env.DB.prepare('SELECT id, ownership_tag FROM recon_assets WHERE id = ?')
        .bind(assetId)
        .first<{ id: string; ownership_tag: OwnershipTag }>();
      if (!existing) {
        return jsonResponse({ error: 'Activo no encontrado en la bóveda.' }, 404);
      }

      const notes = typeof body?.analystNotes === 'string' ? body.analystNotes.slice(0, 5000) : '';
      const nextTag =
        body?.ownershipTag && VALID_TAGS.includes(body.ownershipTag)
          ? body.ownershipTag
          : existing.ownership_tag;
      const now = new Date().toISOString();

      await env.DB.prepare(
        'UPDATE recon_assets SET analyst_notes = ?, ownership_tag = ?, updated_at = ? WHERE id = ?'
      )
        .bind(notes, nextTag, now, assetId)
        .run();

      return jsonResponse({ ok: true, updatedAt: now, ownershipTag: nextTag, analystNotes: notes });
    }

    const assetVerifyPortsMatch = /^\/api\/assets\/([^/]+)\/verify-ports$/.exec(path);
    if (assetVerifyPortsMatch && method === 'POST') {
      const assetId = decodeURIComponent(assetVerifyPortsMatch[1]);
      const body = await parseJsonBody<{ extraPorts?: number[] }>(request);
      const row = await env.DB.prepare('SELECT * FROM recon_assets WHERE id = ?')
        .bind(assetId)
        .first<ReconAssetRow>();
      if (!row) {
        return jsonResponse({ error: 'Activo no encontrado en la bóveda.' }, 404);
      }

      let payload: ReconPayload;
      try {
        payload = JSON.parse(row.payload_json) as ReconPayload;
      } catch {
        return jsonResponse({ error: 'Datos del activo corruptos; ejecuta un re-escaneo completo.' }, 422);
      }

      const targetIp = payload.primaryIp || row.primary_ip || '';
      if (!targetIp) {
        return jsonResponse({ error: 'Este activo no tiene una dirección IPv4 pública resuelta para verificar puertos.' }, 400);
      }

      const extraPorts = Array.isArray(body?.extraPorts)
        ? body.extraPorts
            .map((p) => Number(p))
            .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
            .slice(0, 10)
        : [];

      const { ports, verifiedAt } = await verifyAssetPortsLive(
        targetIp,
        payload.shodan?.ports || [],
        env,
        payload.assetType === 'domain' ? payload.target : undefined,
        extraPorts
      );

      const updatedPayload = recalculateAssetRiskFromPayload({
        ...payload,
        shodan: {
          ...(payload.shodan || { ip: targetIp, hostnames: [], tags: [], cpes: [], vulns: [], available: true }),
          ip: targetIp,
          ports,
          available: true,
        },
      });

      const openPortsCount = countActiveOpenPorts(ports);
      const now = new Date().toISOString();

      await env.DB.prepare(
        `UPDATE recon_assets SET
          risk_score = ?, risk_grade = ?, threat_verdict = ?, open_ports_count = ?,
          payload_json = ?, updated_at = ?
         WHERE id = ?`
      )
        .bind(
          updatedPayload.riskScore,
          updatedPayload.riskGrade,
          updatedPayload.threatVerdict,
          openPortsCount,
          JSON.stringify(updatedPayload),
          now,
          assetId
        )
        .run();

      const updatedRow: ReconAssetRow = {
        ...row,
        risk_score: updatedPayload.riskScore,
        risk_grade: updatedPayload.riskGrade,
        threat_verdict: updatedPayload.threatVerdict,
        open_ports_count: openPortsCount,
        payload_json: JSON.stringify(updatedPayload),
        updated_at: now,
      };

      const summary = {
        open: ports.filter((p) => !p.state || p.state === 'Abierto').length,
        filtered: ports.filter((p) => p.state === 'Filtrado').length,
        closed: ports.filter((p) => p.state === 'Cerrado').length,
        unverified: ports.filter((p) => p.state === 'No verificado').length,
        total: ports.length,
      };

      return jsonResponse({ asset: mapAssetRow(updatedRow, true), verifiedAt, summary });
    }

    const assetMatch = /^\/api\/assets\/([^/]+)$/.exec(path);
    if (assetMatch && method === 'GET') {
      const assetId = decodeURIComponent(assetMatch[1]);
      const row = await env.DB.prepare('SELECT * FROM recon_assets WHERE id = ?')
        .bind(assetId)
        .first<ReconAssetRow>();
      if (!row) {
        return jsonResponse({ error: 'Activo no encontrado.' }, 404);
      }
      return jsonResponse({ asset: mapAssetRow(row, true) });
    }

    if (assetMatch && method === 'DELETE') {
      const assetId = decodeURIComponent(assetMatch[1]);
      const row = await env.DB.prepare('SELECT id, target FROM recon_assets WHERE id = ?')
        .bind(assetId)
        .first<{ id: string; target: string }>();
      if (!row) {
        return jsonResponse({ error: 'Activo no encontrado.' }, 404);
      }
      await env.DB.prepare('DELETE FROM recon_assets WHERE id = ?').bind(assetId).run();
      return jsonResponse({ ok: true, deletedId: assetId });
    }

    if (path === '/api/recon/scan' && method === 'POST') {
      const body = await parseJsonBody<{ target?: string; ownershipTag?: OwnershipTag }>(request);
      const validated = normalizeAndValidateTarget(body?.target || '');
      if (!validated.ok) {
        return jsonResponse({ error: validated.error }, 400);
      }

      const ownershipTag: OwnershipTag =
        body?.ownershipTag && VALID_TAGS.includes(body.ownershipTag) ? body.ownershipTag : 'Propio';

      const existing = await env.DB.prepare(
        'SELECT id, analyst_notes, primary_ip, country_code, country_name, payload_json FROM recon_assets WHERE target = ? LIMIT 1'
      )
        .bind(validated.target)
        .first<{
          id: string;
          analyst_notes: string;
          primary_ip: string;
          country_code: string;
          country_name: string;
          payload_json: string;
        }>();

      let previousGeo: ReconPayload['geo'] | null = null;
      let previousPorts: PortExposure[] = [];
      if (existing) {
        try {
          const prevPayload = JSON.parse(existing.payload_json) as ReconPayload;
          if (prevPayload?.geo && prevPayload.geo.countryCode) {
            previousGeo = prevPayload.geo;
          }
          if (Array.isArray(prevPayload?.shodan?.ports) && prevPayload.shodan.ports.length > 0) {
            previousPorts = prevPayload.shodan.ports;
          }
        } catch {
          // ignore malformed previous payload
        }
        if (!previousGeo && existing.country_code && /^[A-Z]{2}$/i.test(existing.country_code.trim())) {
          const cc = existing.country_code.trim().toUpperCase();
          previousGeo = {
            ip: existing.primary_ip || '',
            countryCode: cc,
            countryName: existing.country_name || cc,
            flag: countryCodeToFlag(cc),
            city: 'N/D',
            region: '',
            isp: 'Desconocido',
            org: 'Desconocida',
            asn: 'N/D',
            latitude: null,
            longitude: null,
            source: 'fallback',
          };
        }
      }

      const payload = await runFullReconScan(validated.target, validated.assetType, env, {
        primaryIp: existing?.primary_ip || undefined,
        geo: previousGeo,
        ports: previousPorts,
      });
      const now = new Date().toISOString();

      const takeoverCount = payload.subdomains.filter((s) => s.takeoverRisk).length;
      const assetId = existing?.id || generateId();
      const preservedNotes = existing?.analyst_notes || '';

      const openPortsCount = countActiveOpenPorts(payload.shodan.ports);

      if (existing) {
        await env.DB.prepare(
          `UPDATE recon_assets SET
            user_id = ?, asset_type = ?, ownership_tag = ?, risk_score = ?, risk_grade = ?,
            threat_verdict = ?, country_code = ?, country_name = ?, primary_ip = ?,
            open_ports_count = ?, cve_count = ?, subdomain_count = ?, takeover_risk_count = ?,
            ioc_count = ?, payload_json = ?, analyzed_at = ?, updated_at = ?
           WHERE id = ?`
        )
          .bind(
            auth.user.id,
            validated.assetType,
            ownershipTag,
            payload.riskScore,
            payload.riskGrade,
            payload.threatVerdict,
            payload.geo.countryCode,
            payload.geo.countryName,
            payload.primaryIp,
            openPortsCount,
            payload.shodan.vulns.length,
            payload.subdomains.length,
            takeoverCount,
            payload.iocs.length,
            JSON.stringify(payload),
            payload.analyzedAt,
            now,
            assetId
          )
          .run();
      } else {
        await env.DB.prepare(
          `INSERT INTO recon_assets (
            id, user_id, target, asset_type, ownership_tag, risk_score, risk_grade,
            threat_verdict, country_code, country_name, primary_ip, open_ports_count,
            cve_count, subdomain_count, takeover_risk_count, ioc_count, payload_json,
            analyst_notes, analyzed_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)`
        )
          .bind(
            assetId,
            auth.user.id,
            validated.target,
            validated.assetType,
            ownershipTag,
            payload.riskScore,
            payload.riskGrade,
            payload.threatVerdict,
            payload.geo.countryCode,
            payload.geo.countryName,
            payload.primaryIp,
            openPortsCount,
            payload.shodan.vulns.length,
            payload.subdomains.length,
            takeoverCount,
            payload.iocs.length,
            JSON.stringify(payload),
            payload.analyzedAt,
            now
          )
          .run();
      }

      // Record Attack Surface Drift snapshot in D1 for historical change detection
      await recordAssetSnapshot(env, assetId, validated.target, payload);

      const record: ReconAssetRecord = {
        id: assetId,
        userId: auth.user.id,
        target: validated.target,
        assetType: validated.assetType,
        ownershipTag,
        riskScore: payload.riskScore,
        riskGrade: payload.riskGrade,
        threatVerdict: payload.threatVerdict,
        countryCode: payload.geo.countryCode,
        countryName: payload.geo.countryName,
        flag: payload.geo.flag,
        primaryIp: payload.primaryIp,
        openPortsCount,
        cveCount: payload.shodan.vulns.length,
        subdomainCount: payload.subdomains.length,
        takeoverRiskCount: takeoverCount,
        iocCount: payload.iocs.length,
        analystNotes: preservedNotes,
        analyzedAt: payload.analyzedAt,
        updatedAt: now,
        org: payload.geo.org,
        city: payload.geo.city,
        payload,
      };

      return jsonResponse({ asset: record }, 200);
    }

    // ====================================================
    // 4. THREAT INTEL & NETFLOW ROUTES
    // ====================================================
    if (path === '/api/threats/overview' && method === 'GET') {
      const overview = await getThreatsOverview(env);
      return jsonResponse(overview);
    }

    if (path === '/api/threats/sync' && method === 'POST') {
      await syncAllThreatFeeds(env);
      const overview = await getThreatsOverview(env);
      return jsonResponse(overview);
    }

    if (path === '/api/netflow/analyze' && method === 'POST') {
      const body = await parseJsonBody<{ content?: string }>(request);
      const content = body?.content || '';
      if (!content.trim()) {
        return jsonResponse({ error: 'Proporciona registros NetFlow/IPFIX en formato CSV o JSON.' }, 400);
      }
      if (content.length > 2_500_000) {
        return jsonResponse({ error: 'El archivo NetFlow supera el límite de 2.5 MB.' }, 413);
      }
      const analysis = await analyzeNetFlowData(content, env);
      return jsonResponse({ analysis });
    }

    // ====================================================
    // 5. INTERACTIVE CVE LOOKUP (CVEdetails + MITRE + NVD)
    // ====================================================
    const cveMatch = /^\/api\/cve\/([^/]+)$/.exec(path);
    if (cveMatch && method === 'GET') {
      const cveId = decodeURIComponent(cveMatch[1]);
      const details = await lookupCveDetails(cveId);
      return jsonResponse({ cve: details });
    }

    if (path === '/api/darkweb/check-identity' && method === 'POST') {
      const body = await parseJsonBody<{ query?: string }>(request);
      const query = typeof body?.query === 'string' ? body.query.trim() : '';
      if (!query) {
        return jsonResponse({ error: 'Proporciona un correo electrónico o nombre de usuario para verificar.' }, 400);
      }
      const result = await checkDarkWebIdentity(query);
      return jsonResponse({ result });
    }

    // ====================================================
    // 6. ENTERPRISE EASM & TPRM ROUTES (Drift, Vendors, Remediation SLA)
    // ====================================================
    const enterpriseResp = await handleEnterpriseRoutes(request, path, method, url, env, auth.user, logAudit);
    if (enterpriseResp) {
      return enterpriseResp;
    }

    return jsonResponse({ error: 'Endpoint no encontrado.' }, 404);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Error interno del servidor.';
    const status = message.includes('inválido') || message.includes('SSRF') || message.includes('NetFlow') ? 400 : 500;
    return jsonResponse({ error: message }, status);
  }
}
