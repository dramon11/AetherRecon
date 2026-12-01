import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { handleApiRequest } from './worker/router.ts';
import type {
  D1AllResult,
  D1DatabaseLike,
  D1PreparedStatementLike,
  D1RunResult,
  WorkerEnv,
} from './worker/types.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

class LocalD1PreparedStatement implements D1PreparedStatementLike {
  private db: DatabaseSync;
  private query: string;
  private params: unknown[] = [];

  constructor(db: DatabaseSync, query: string) {
    this.db = db;
    this.query = query;
  }

  bind(...values: unknown[]): D1PreparedStatementLike {
    this.params = values.map((v) => (v === undefined ? null : v));
    return this;
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const stmt = this.db.prepare(this.query);
    const row = stmt.get(...(this.params as Array<string | number | null | Uint8Array>)) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;
    if (colName) {
      return (row[colName] as T) ?? null;
    }
    return row as T;
  }

  async all<T = Record<string, unknown>>(): Promise<D1AllResult<T>> {
    const stmt = this.db.prepare(this.query);
    const results = stmt.all(...(this.params as Array<string | number | null | Uint8Array>)) as T[];
    return { results, success: true };
  }

  async run(): Promise<D1RunResult> {
    const stmt = this.db.prepare(this.query);
    const info = stmt.run(...(this.params as Array<string | number | null | Uint8Array>));
    return {
      success: true,
      meta: {
        changes: Number(info.changes ?? 0),
        last_row_id: Number(info.lastInsertRowid ?? 0),
      },
    };
  }
}

class LocalD1Database implements D1DatabaseLike {
  private db: DatabaseSync;

  constructor(dbPath: string) {
    const resolvedPath = path.resolve(__dirname, dbPath);
    fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });
    this.db = new DatabaseSync(resolvedPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.runMigrations();
  }

  private runMigrations(): void {
    const migDir = path.resolve(__dirname, 'migrations');
    if (!fs.existsSync(migDir)) return;
    const files = fs
      .readdirSync(migDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();
    for (const file of files) {
      const sql = fs.readFileSync(path.join(migDir, file), 'utf-8');
      this.db.exec(sql);
    }
  }

  prepare(query: string): D1PreparedStatementLike {
    return new LocalD1PreparedStatement(this.db, query);
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);

  const dbPath = process.env.LOCAL_DB_PATH || './.local/aetherrecon.sqlite';
  const localDb = new LocalD1Database(dbPath);

  const workerEnv: WorkerEnv = {
    DB: localDb,
    APP_ENV: process.env.NODE_ENV || 'development',
    BOOTSTRAP_ADMIN_USERNAME: process.env.BOOTSTRAP_ADMIN_USERNAME,
    BOOTSTRAP_ADMIN_EMAIL: process.env.BOOTSTRAP_ADMIN_EMAIL,
    BOOTSTRAP_ADMIN_PASSWORD: process.env.BOOTSTRAP_ADMIN_PASSWORD,
    ABUSEIPDB_API_KEY: process.env.ABUSEIPDB_API_KEY,
    URLHAUS_AUTH_KEY: process.env.URLHAUS_AUTH_KEY,
    VIRUSTOTAL_API_KEY: process.env.VIRUSTOTAL_API_KEY,
    OTX_API_KEY: process.env.OTX_API_KEY,
    GREYNOISE_API_KEY: process.env.GREYNOISE_API_KEY,
    HIBP_API_KEY: process.env.HIBP_API_KEY,
    URLSCAN_API_KEY: process.env.URLSCAN_API_KEY,
    CROWDSEC_API_KEY: process.env.CROWDSEC_API_KEY,
  };

  // Raw body capture for /api/* so we pass an exact Web Request to the Worker router
  app.use('/api', express.raw({ type: '*/*', limit: '4mb' }), async (req, res) => {
    try {
      const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
      const host = (req.headers['x-forwarded-host'] as string) || req.headers.host || 'localhost:3000';
      const fullUrl = `${proto}://${host}${req.originalUrl}`;

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else {
          headers.set(k, v);
        }
      }

      const method = req.method.toUpperCase();
      const hasBody = method !== 'GET' && method !== 'HEAD';
      const bodyBuffer = hasBody && Buffer.isBuffer(req.body) && req.body.length > 0 ? req.body : undefined;

      const webRequest = new Request(fullUrl, {
        method,
        headers,
        body: bodyBuffer ? new Uint8Array(bodyBuffer) : undefined,
      });

      const webResponse = await handleApiRequest(webRequest, workerEnv);
      res.status(webResponse.status);

      webResponse.headers.forEach((value, key) => {
        if (key.toLowerCase() === 'set-cookie') {
          res.append('Set-Cookie', value);
        } else {
          res.setHeader(key, value);
        }
      });

      const responseBytes = Buffer.from(await webResponse.arrayBuffer());
      res.send(responseBytes);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Error interno en el servidor local.' });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`AetherRecon server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start AetherRecon server:', err);
  process.exit(1);
});
