export type RiskLevel = 'SAFE' | 'SUSPICIOUS' | 'HIGH';

export type RecommendedAction = 'ALLOW' | 'WARN_AND_VERIFY' | 'BLOCK_AND_REDIRECT';

export interface SignalFinding {
  id: string;
  layer: 0 | 1 | 2 | 3;
  title: string;
  detail: string;
  points: number;
  severity: 'safe' | 'info' | 'warning' | 'critical';
}

export interface LayerExecutionTrace {
  layer: 0 | 1 | 2 | 3;
  name: string;
  status: 'passed' | 'flagged' | 'blocked' | 'skipped';
  durationMs: number;
  summary: string;
}

export interface OfficialBrandEntry {
  id: string;
  brand: string;
  category:
    | 'Governo & Impostos'
    | 'Bancos & Fintechs'
    | 'Luz, Água & Contas'
    | 'Entregas & Correios'
    | 'E-commerce & Varejo'
    | 'Operadoras & Internet'
    | ' Companhias Aéreas & Saúde';
  /** Lista de domínios raiz oficiais (eTLD+1), ex: ['correios.com.br'] */
  domains: string[];
  officialUrl: string;
  /** Termos de busca por voz/texto associados */
  keywords: string[];
  /** Termos esperados na Razão Social / Tag 59 do Pix oficial */
  expectedReceiverTokens: string[];
}

export interface DomainParseInfo {
  normalizedUrl: string;
  hostname: string;
  rootDomain: string;
  subdomain: string;
  publicSuffix: string;
  pathname: string;
  isShortener: boolean;
  isOfficialAllowlist: boolean;
  isRestrictedBrGovTld: boolean;
  matchedOfficialBrand?: OfficialBrandEntry;
  impersonatedBrand?: OfficialBrandEntry;
  hasPunycode: boolean;
  isHighAbuseTld: boolean;
  typosquatDistance?: number;
}

export interface RdapResult {
  checked: boolean;
  source: 'registro.br' | 'rdap.org' | 'simulated' | 'unavailable';
  createdAt?: string;
  domainAgeDays?: number;
  ownerName?: string;
  ownerDocument?: string;
}

export interface SafeBrowsingResult {
  checked: boolean;
  mode: 'google_api' | 'local_feeds_fallback';
  hit: boolean;
  threatTypes: string[];
}

export interface PixEmvDecoded {
  raw: string;
  isValidFormat: boolean;
  crcValid: boolean;
  payloadFormatIndicator?: string;
  gui?: string;
  pixKey?: string;
  dynamicUrl?: string;
  description?: string;
  merchantCategoryCode?: string;
  currency?: string;
  amount?: string;
  countryCode?: string;
  receiverName?: string; // Tag 59
  receiverCity?: string; // Tag 60
  txId?: string;
}

export interface CnpjAuditResult {
  cnpj: string;
  formattedCnpj: string;
  checksumValid: boolean;
  checkedOnline: boolean;
  razaoSocial?: string;
  nomeFantasia?: string;
  situacaoCadastral?: string;
  dataInicioAtividade?: string;
  companyAgeDays?: number;
  cnaeDescricao?: string;
  isSuspicious: boolean;
  suspicionReasons: string[];
}

export interface PageInspectionResult {
  inspected: boolean;
  source: 'backend_fetch' | 'simulated_demo' | 'skipped_cors';
  finalUrl?: string;
  redirectChain?: string[];
  pageTitle?: string;
  h1Text?: string;
  metaDescription?: string;
  asksSensitiveData: string[];
  detectedBrandInHtml?: OfficialBrandEntry;
  brandDomainMismatch: boolean;
  extractedPixCodes: PixEmvDecoded[];
  pixReceiverMismatch: boolean;
  extractedCnpjs: CnpjAuditResult[];
}

export interface GeminiStructuredVerdict {
  risk_level: RiskLevel;
  score: number;
  scam_type: string;
  user_explanation: string;
  recommended_action: RecommendedAction;
  safe_official_url?: string;
  analyzedByModel?: string;
}

export interface PipelineAuditReport {
  inputType: 'url' | 'pix' | 'search';
  originalInput: string;
  finalUrl?: string;
  score: number;
  riskLevel: RiskLevel;
  recommendedAction: RecommendedAction;
  scamType: string;
  userExplanation: string;
  safeOfficialUrl?: string;
  safeOfficialBrand?: string;
  totalDurationMs: number;
  domainInfo?: DomainParseInfo;
  rdap?: RdapResult;
  safeBrowsing?: SafeBrowsingResult;
  pageInspection?: PageInspectionResult;
  standalonePix?: PixEmvDecoded;
  geminiVerdict?: GeminiStructuredVerdict;
  findings: SignalFinding[];
  layers: LayerExecutionTrace[];
}

export interface SafeSearchResultItem {
  title: string;
  url: string;
  snippet: string;
  source: 'official_allowlist' | 'google_search_grounding';
  audit: PipelineAuditReport;
}

export interface SafeSearchResponse {
  query: string;
  aiSummary: string;
  recommendedOfficial?: OfficialBrandEntry;
  results: SafeSearchResultItem[];
  durationMs: number;
}

export interface AppSettings {
  safeBrowsingApiKey: string;
  geminiApiKeyOverride: string;
  voiceAlertsEnabled: boolean;
  autoSubmitVoice: boolean;
}
