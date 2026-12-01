export interface D1RunResult {
  success: boolean;
  meta?: {
    changes?: number;
    last_row_id?: number;
  };
}

export interface D1AllResult<T = Record<string, unknown>> {
  results: T[];
  success: boolean;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1AllResult<T>>;
  run(): Promise<D1RunResult>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface FetcherLike {
  fetch(request: Request): Promise<Response>;
}

export interface WorkerEnv {
  DB: D1DatabaseLike;
  ASSETS?: FetcherLike;
  APP_ENV?: string;
  BOOTSTRAP_ADMIN_USERNAME?: string;
  BOOTSTRAP_ADMIN_EMAIL?: string;
  BOOTSTRAP_ADMIN_PASSWORD?: string;
  ABUSEIPDB_API_KEY?: string;
  URLHAUS_AUTH_KEY?: string;
  VIRUSTOTAL_API_KEY?: string;
  OTX_API_KEY?: string;
  GREYNOISE_API_KEY?: string;
  HIBP_API_KEY?: string;
  URLSCAN_API_KEY?: string;
  CROWDSEC_API_KEY?: string;
}
