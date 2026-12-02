export type UserRole = 'admin' | 'analyst';
export type AssetType = 'ip' | 'domain';
export type OwnershipTag = 'Propio' | 'Tercero' | 'Proveedor' | 'Crítico';
export type RiskGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type ThreatVerdict = 'Limpio' | 'Sospechoso' | 'Comprometido';
export type SeverityLevel = 'Crítico' | 'Alto' | 'Medio' | 'Bajo' | 'Info';

export interface AuthUser {
  id: string;
  username: string;
  email: string;
  fullName: string;
  role: UserRole;
  isActive: boolean;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface AuditLogEntry {
  id: string;
  actorUserId: string | null;
  actorUsername?: string;
  action: string;
  targetDetail: string;
  createdAt: string;
}

export interface GeoAsnInfo {
  ip: string;
  countryCode: string;
  countryName: string;
  flag: string;
  city: string;
  region: string;
  isp: string;
  org: string;
  asn: string;
  latitude: number | null;
  longitude: number | null;
  source: 'geojs.io' | 'ipwho.is' | 'ipinfo.io' | 'ripestat' | 'fallback';
}

export type PortState = 'Abierto' | 'Filtrado' | 'Cerrado' | 'No verificado';

export interface PortExposure {
  port: number;
  service: string;
  risk: SeverityLevel;
  note: string;
  state?: PortState;
  verificationSource?: string;
  latencyMs?: number | null;
  banner?: string | null;
  verifiedAt?: string | null;
}

export interface ShodanInfo {
  ip: string;
  ports: PortExposure[];
  hostnames: string[];
  tags: string[];
  cpes: string[];
  vulns: string[];
  available: boolean;
}

export interface SubdomainEntry {
  hostname: string;
  source:
    | 'crt.sh'
    | 'HackerTarget'
    | 'Shodan InternetDB'
    | 'Reverse DNS (PTR)'
    | 'Reverse IP'
    | 'OTX Passive DNS';
  cname: string | null;
  takeoverRisk: boolean;
  takeoverProvider: string | null;
  resolvedIp: string | null;
}

export interface EmailSecurityAudit {
  spf: {
    present: boolean;
    record: string | null;
    policy: 'strict' | 'softfail' | 'neutral' | 'permissive' | 'missing';
    score: number;
  };
  dkim: {
    present: boolean;
    selectorsFound: string[];
    score: number;
  };
  dmarc: {
    present: boolean;
    record: string | null;
    policy: 'reject' | 'quarantine' | 'none' | 'missing';
    rua: string | null;
    score: number;
  };
}

export interface DnsInfo {
  a: string[];
  aaaa: string[];
  mx: string[];
  txt: string[];
  ns: string[];
  cname: string[];
  caa: string[];
  emailSecurity: EmailSecurityAudit;
  hasDnssecOrCaa: boolean;
}

export interface SslTlsInfo {
  ctCertCount: number;
  latestIssuer: string | null;
  notBefore: string | null;
  notAfter: string | null;
  daysUntilExpiry: number | null;
  status: 'Válido' | 'Por vencer' | 'Expirado' | 'Sin datos CT';
  httpsReachable: boolean;
}

export interface DnsblHit {
  provider: string;
  zone: string;
  listed: boolean;
  response: string | null;
}

export interface BreachInfo {
  source: 'HIBP' | 'XposedOrNot' | 'Sin datos';
  breachCount: number;
  breaches: Array<{
    name: string;
    date: string | null;
    records?: string;
    dataClasses?: string[];
  }>;
}

export interface BgpNetflowInfo {
  prefix: string | null;
  asns: string[];
  holder: string | null;
  upstreamNeighbors: string[];
  downstreamNeighbors: string[];
  isTorExit: boolean;
  observedFlowsSummary: {
    totalNeighbors: number;
    routedStatus: string;
    torDetected: boolean;
    threatFeedMatches: number;
  };
}

export interface CorrelatedIOC {
  id: string;
  indicator: string;
  type: 'ip' | 'domain' | 'url' | 'cve';
  category: string;
  isCompromisedIp: boolean;
  severity: SeverityLevel;
  sources: string[];
  countryCode: string;
  countryName: string;
  flag: string;
  malwareFamily: string | null;
  description: string;
  lastSeen: string;
}

export interface ExternalIntelResult {
  provider: string;
  configured: boolean;
  status: 'checked' | 'unconfigured' | 'error';
  verdict: string;
  details: string;
  scoreOrCount?: number;
}

export interface RiskFactorBreakdown {
  id: number;
  key: string;
  name: string;
  score: number;
  weight: number;
  status: 'Óptimo' | 'Moderado' | 'Alto Riesgo' | 'Crítico';
  findings: string[];
  recommendations: string[];
}

export interface HttpHeaderCheck {
  name: string;
  present: boolean;
  value: string | null;
  status: 'ok' | 'warn' | 'missing';
  recommendation: string;
}

export interface HttpSecurityAudit {
  url: string;
  reachable: boolean;
  statusCode: number | null;
  serverHeader: string | null;
  poweredBy: string | null;
  wafDetected: string | null;
  headers: HttpHeaderCheck[];
  cookieIssues: string[];
  securityTxt: {
    present: boolean;
    url: string | null;
    contact: string | null;
    expires: string | null;
  };
  score: number;
}

export interface RdapDomainInfo {
  available: boolean;
  registrar: string | null;
  createdDate: string | null;
  updatedDate: string | null;
  expiryDate: string | null;
  daysUntilExpiry: number | null;
  transferLock: boolean;
  dnssecSigned: boolean;
  statuses: string[];
}

export interface CveRiskEnrichment {
  cveId: string;
  inCisaKev: boolean;
  kevDateAdded: string | null;
  kevDueDate: string | null;
  kevRansomware: string | null;
  kevName: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  priority: 'Urgente (KEV)' | 'Crítico (EPSS)' | 'Alto' | 'Moderado';
}

export type ComplianceFramework = 'ISO 27001:2022' | 'NIST CSF 2.0' | 'SOC 2' | 'PCI-DSS 4.0';

export interface ComplianceControlMapping {
  framework: ComplianceFramework;
  controlId: string;
  controlName: string;
  factorIds: number[];
  score: number;
  status: 'Cumple' | 'Parcial' | 'No Cumple';
  gapSummary: string;
}

export interface AttackSurfaceDriftEntry {
  id: string;
  assetId: string;
  target: string;
  capturedAt: string;
  riskScore: number;
  riskGrade: RiskGrade;
  scoreDelta: number;
  openPortsCount: number;
  cveCount: number;
  subdomainsCount: number;
  takeoverRiskCount: number;
  iocCount: number;
  sslDaysLeft: number | null;
  newPorts: number[];
  closedPorts: number[];
  newCves: string[];
  resolvedCves: string[];
  subdomainDelta: number;
  takeoverDelta: number;
  iocDelta: number;
  alerts: string[];
}

export interface DarkWebPasswordStats {
  total: number;
  tooWeakQty: number;
  tooWeakPct: number;
  weakQty: number;
  weakPct: number;
  mediumQty: number;
  mediumPct: number;
  strongQty: number;
  strongPct: number;
}

export interface DarkWebAntivirusStats {
  total: number;
  foundPct: number;
  notFoundPct: number;
  freePct: number;
  topList: Array<{ name: string; count: number }>;
}

export interface DarkWebInfostealerInfo {
  available: boolean;
  source: 'Hudson Rock Cavalier';
  stealersCount: number;
  employeesCompromised: number;
  usersCompromised: number;
  thirdPartyDomains: number;
  totalCorporateServices: number;
  totalUrls?: number;
  lastStealerDate: string | null;
  lastEmployeeCompromised?: string | null;
  lastUserCompromised?: string | null;
  topStealers: string[];
  stealerFamilies?: Array<{ name: string; count: number }>;
  employeeUrls?: Array<{ url: string; occurrence: number; type: string }>;
  userUrls?: Array<{ url: string; occurrence: number; type: string }>;
  thirdPartyList?: Array<{ domain: string; occurrence: number }>;
  applications?: string[];
  employeePasswords?: DarkWebPasswordStats | null;
  userPasswords?: DarkWebPasswordStats | null;
  antiviruses?: DarkWebAntivirusStats | null;
  exposedAccountsTotal?: number;
  exposedAccounts?: Array<{
    email: string;
    username: string;
    source: 'ProxyNova COMB';
  }>;
  summary: string;
}

export interface DarkWebIdentityCheckResult {
  query: string;
  queryType: 'email' | 'username';
  checkedAt: string;
  hudsonRock: {
    checked: boolean;
    compromised: boolean;
    message: string;
    totalCorporateServices: number;
    totalUserServices: number;
    stealers: Array<{
      dateCompromised: string | null;
      stealerFamily: string | null;
      computerName: string | null;
      operatingSystem: string | null;
      ip: string | null;
      antiviruses: string[];
      topLogins: string[];
    }>;
  };
  xposedOrNot: {
    checked: boolean;
    breachCount: number;
    breaches: string[];
  };
  leakCheck: {
    checked: boolean;
    foundCount: number;
    exposedFields: string[];
    sources: Array<{ name: string; date: string | null }>;
  };
}

export interface WebObservatoryInfo {
  observatoryAvailable: boolean;
  grade: string | null;
  score: number | null;
  testsPassed: number;
  testsFailed: number;
  testsQuantity: number;
  detailsUrl: string | null;
  hstsPreloadStatus: 'preloaded' | 'pending' | 'unknown' | 'unavailable';
}

export interface AdvancedNetworkSignals {
  rpkiStatus: 'valid' | 'invalid' | 'unknown' | 'unavailable';
  rpkiPrefix: string | null;
  rpkiAsn: string | null;
  mtaStsPresent: boolean;
  mtaStsRecord: string | null;
  bimiPresent: boolean;
  bimiRecord: string | null;
}

export interface ReconPayload {
  target: string;
  assetType: AssetType;
  analyzedAt: string;
  primaryIp: string;
  geo: GeoAsnInfo;
  shodan: ShodanInfo;
  dns: DnsInfo | null;
  subdomains: SubdomainEntry[];
  ssl: SslTlsInfo;
  dnsbl: DnsblHit[];
  breaches: BreachInfo;
  bgp: BgpNetflowInfo;
  externalIntel: ExternalIntelResult[];
  iocs: CorrelatedIOC[];
  compromisedIps: CorrelatedIOC[];
  factors: RiskFactorBreakdown[];
  riskScore: number;
  riskGrade: RiskGrade;
  threatVerdict: ThreatVerdict;
  httpSecurity?: HttpSecurityAudit;
  rdap?: RdapDomainInfo | null;
  cveIntel?: CveRiskEnrichment[];
  compliance?: ComplianceControlMapping[];
  darkWebIntel?: DarkWebInfostealerInfo;
  webObservatory?: WebObservatoryInfo;
  advancedSignals?: AdvancedNetworkSignals;
}

export interface ReconAssetRecord {
  id: string;
  userId: string;
  target: string;
  assetType: AssetType;
  ownershipTag: OwnershipTag;
  riskScore: number;
  riskGrade: RiskGrade;
  threatVerdict: ThreatVerdict;
  countryCode: string;
  countryName: string;
  flag: string;
  primaryIp: string;
  openPortsCount: number;
  cveCount: number;
  subdomainCount: number;
  takeoverRiskCount: number;
  iocCount: number;
  analystNotes: string;
  analyzedAt: string;
  updatedAt: string;
  org?: string;
  city?: string;
  payload?: ReconPayload;
}

export interface ThreatFeedStatus {
  feedId: string;
  feedName: string;
  category: string;
  status: 'ok' | 'degraded' | 'error' | 'pending';
  indicatorCount: number;
  syncedAt: string | null;
  errorMessage?: string | null;
}

export interface CompromisedIpEntry {
  ip: string;
  sources: string[];
  severity: SeverityLevel;
  malwareFamily: string | null;
  countryCode: string;
  countryName: string;
  flag: string;
  firstSeen: string;
}

export interface ThreatsOverviewResponse {
  feeds: ThreatFeedStatus[];
  compromisedIps: CompromisedIpEntry[];
  iocs: CorrelatedIOC[];
  integrations: Array<{
    name: string;
    envKey: string;
    configured: boolean;
  }>;
  lastSyncedAt: string | null;
}

export interface NetFlowAnomaly {
  id: string;
  type: 'Escaneo de Puertos' | 'Beaconing' | 'Exfiltración' | 'Puerto Crítico' | 'IP Maliciosa / IOC';
  severity: SeverityLevel;
  sourceIp: string;
  destIp: string;
  destPort: number | null;
  description: string;
  matchedFeeds: string[];
  countryCode?: string;
  countryName?: string;
  flag?: string;
}

export interface NetFlowAnalysisResponse {
  totalFlows: number;
  uniqueSourceIps: number;
  uniqueDestIps: number;
  totalBytes: number;
  externalIpsChecked: number;
  maliciousMatches: number;
  anomalies: NetFlowAnomaly[];
  topTalkers: Array<{
    ip: string;
    flows: number;
    bytes: number;
    uniquePorts: number;
    matchedFeeds: string[];
  }>;
  correlatedIocs: CorrelatedIOC[];
}

export interface CveDetailResponse {
  cveId: string;
  description: string;
  cvssScore: number | null;
  severity: string;
  publishedDate: string | null;
  cwe: string | null;
  source: 'CVEdetails.com' | 'MITRE CVE v5' | 'NIST NVD v2';
  cvedetailsUrl: string;
}

export type VendorTier = 'Tier 1' | 'Tier 2' | 'Tier 3';
export type DataClassification = 'Pública' | 'Interna' | 'Confidencial' | 'Regulada (PII/PCI)';
export type QuestionnaireAnswer = 'Sí' | 'Parcial' | 'No' | 'Pendiente';

export interface VendorQuestionnaireItem {
  id: string;
  category: string;
  question: string;
  answer: QuestionnaireAnswer;
}

export interface VendorLinkedAssetSummary {
  id: string;
  target: string;
  assetType: AssetType;
  riskScore: number;
  riskGrade: RiskGrade;
  threatVerdict: ThreatVerdict;
  countryCode: string;
  countryName: string;
  cveCount: number;
  kevCount: number;
}

export interface VendorRecord {
  id: string;
  name: string;
  tier: VendorTier;
  category: string;
  dataClassification: DataClassification;
  contactName: string;
  contactEmail: string;
  countryCode: string;
  countryName: string;
  questionnaireScore: number;
  questionnaire: VendorQuestionnaireItem[];
  notes: string;
  linkedAssetIds: string[];
  linkedAssets: VendorLinkedAssetSummary[];
  technicalScore: number | null;
  technicalGrade: RiskGrade | null;
  inherentRiskScore: number;
  residualRiskScore: number;
  residualRiskLevel: 'Crítico' | 'Alto' | 'Medio' | 'Bajo';
  openTasksCount: number;
  kevCount: number;
  createdAt: string;
  updatedAt: string;
}

export type RemediationStatus = 'Abierto' | 'En remediación' | 'Mitigado' | 'Riesgo aceptado';
export type RemediationSeverity = 'Crítico' | 'Alto' | 'Medio' | 'Bajo';

export interface RemediationTask {
  id: string;
  assetId: string | null;
  vendorId: string | null;
  vendorName?: string | null;
  target: string;
  title: string;
  description: string;
  severity: RemediationSeverity;
  frameworkRef: string;
  status: RemediationStatus;
  assignee: string;
  dueDate: string;
  isOverdue: boolean;
  evidenceNotes: string;
  createdAt: string;
  updatedAt: string;
}

export type OsintProviderCategory = 'geo' | 'doh' | 'vuln' | 'recon';

export interface OsintProviderConfig {
  id: string;
  category: OsintProviderCategory;
  name: string;
  description: string;
  endpointTemplate: string;
  defaultEndpoint: string;
  placeholders: string[];
  enabled: boolean;
  priority: number;
  timeoutMs: number;
  updatedAt: string | null;
}

export interface SecretServiceStatus {
  envKey: string;
  name: string;
  category: string;
  configured: boolean;
}

export interface OsintProviderTestResult {
  id: string;
  ok: boolean;
  statusCode: number | null;
  latencyMs: number;
  testedUrl: string;
  message: string;
}

