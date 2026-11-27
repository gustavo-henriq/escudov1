import { DEMO_SCENARIOS_BY_HOST } from '../data/demoScenarios';
import {
  analyzeDomain,
  buildLexicalFindings,
  matchOfficialBrandsByQuery,
  normalizeUrlCandidate,
} from './domainAnalyzer';
import {
  buildDeterministicFallbackVerdict,
  generateGeminiVerdictDirect,
  runGeminiGroundedSearchDirect,
  type GeminiDossierInput,
} from './geminiService';
import { inspectHtmlContent } from './htmlAnalyzer';
import { checkGoogleSafeBrowsing, lookupDomainRdap } from './networkSignals';
import { doesPixReceiverMismatchBrand, parsePixEmv } from './pixParser';
import type {
  LayerExecutionTrace,
  PageInspectionResult,
  PipelineAuditReport,
  RecommendedAction,
  RiskLevel,
  SafeSearchResponse,
  SafeSearchResultItem,
  SignalFinding,
} from '../types/security';

export interface PipelineRuntimeOptions {
  safeBrowsingApiKey?: string;
  geminiApiKey?: string;
  /** Quando false, pula a chamada LLM para auditorias em lote de resultados de busca já seguros */
  enableGeminiLayer3?: boolean;
}

function getEnvGeminiKey(): string {
  try {
    return (process.env.GEMINI_API_KEY as string) || '';
  } catch {
    return '';
  }
}

function getEnvSafeBrowsingKey(): string {
  try {
    return (process.env.SAFE_BROWSING_API_KEY as string) || '';
  } catch {
    return '';
  }
}

async function tryBackendInspectUrl(url: string): Promise<{
  available: boolean;
  finalUrl?: string;
  redirectChain?: string[];
  html?: string;
}> {
  if (typeof window === 'undefined') return { available: false };
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3800);
    const res = await fetch('/api/inspect-url', {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    clearTimeout(timer);
    if (!res.ok) return { available: false };
    const data = await res.json();
    return {
      available: true,
      finalUrl: data.finalUrl,
      redirectChain: data.redirectChain,
      html: data.html,
    };
  } catch {
    return { available: false };
  }
}

async function requestSafeBrowsingHybrid(
  url: string,
  userKey?: string
) {
  const customKey = (userKey || getEnvSafeBrowsingKey()).trim();
  if (customKey) {
    return checkGoogleSafeBrowsing(url, customKey);
  }
  // Tenta usar chave do servidor Express/Cloud Run se disponível
  if (typeof window !== 'undefined') {
    try {
      const res = await fetch('/api/safe-browsing', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // Fallback silencioso para verificação local
    }
  }
  return checkGoogleSafeBrowsing(url, '');
}

async function requestGeminiVerdictHybrid(
  dossier: GeminiDossierInput,
  userGeminiKey?: string
) {
  const key = (userGeminiKey || '').trim();
  if (key) {
    return generateGeminiVerdictDirect(dossier, key);
  }
  if (typeof window !== 'undefined') {
    try {
      const res = await fetch('/api/verdict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dossier }),
      });
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // Fallback para chamada direta se GEMINI_API_KEY injetada no Vite
    }
  }
  return generateGeminiVerdictDirect(dossier, getEnvGeminiKey());
}

/**
 * Executa o Pipeline Anti-Golpe em Cascata de 4 Camadas para uma URL.
 */
export async function auditUrlPipeline(
  rawUrl: string,
  options: PipelineRuntimeOptions = {}
): Promise<PipelineAuditReport> {
  const pipelineStart = performance.now();
  const findings: SignalFinding[] = [];
  const layers: LayerExecutionTrace[] = [];

  // =========================================================================
  // CAMADA 0: Allowlist Oficial + Parsing estrito de eTLD+1 (< 1 ms)
  // =========================================================================
  const l0Start = performance.now();
  let domainInfo = analyzeDomain(rawUrl);
  const lexicalFindings = buildLexicalFindings(domainInfo);
  const l0Duration = Math.max(0.2, Number((performance.now() - l0Start).toFixed(2)));

  if (domainInfo.isOfficialAllowlist) {
    findings.push(...lexicalFindings);
    layers.push(
      {
        layer: 0,
        name: 'Camada 0: Allowlist Oficial (eTLD+1)',
        status: 'passed',
        durationMs: l0Duration,
        summary: `Domínio raiz "${domainInfo.rootDomain}" validado na Allowlist Oficial. Liberação imediata com custo zero.`,
      },
      {
        layer: 1,
        name: 'Camada 1: RDAP + Google Safe Browsing',
        status: 'skipped',
        durationMs: 0,
        summary: 'Pulado (site oficial verificado na Camada 0).',
      },
      {
        layer: 2,
        name: 'Camada 2: HTML/DOM + Pix EMV + CNPJ',
        status: 'skipped',
        durationMs: 0,
        summary: 'Pulado (site oficial verificado na Camada 0).',
      },
      {
        layer: 3,
        name: 'Camada 3: Gemini 3.8 Structured Output',
        status: 'skipped',
        durationMs: 0,
        summary: 'Pulado (economia de latência e tokens).',
      }
    );

    const brandName = domainInfo.matchedOfficialBrand?.brand || domainInfo.rootDomain;
    return {
      inputType: 'url',
      originalInput: rawUrl,
      finalUrl: domainInfo.normalizedUrl,
      score: 0,
      riskLevel: 'SAFE',
      recommendedAction: 'ALLOW',
      scamType: 'Site Oficial Verificado',
      userExplanation: `Endereço oficial confirmado (${domainInfo.rootDomain}) pertencente a ${brandName}. Seguro para acessar.`,
      safeOfficialUrl:
        domainInfo.matchedOfficialBrand?.officialUrl || domainInfo.normalizedUrl,
      safeOfficialBrand: brandName,
      totalDurationMs: Number((performance.now() - pipelineStart).toFixed(1)),
      domainInfo,
      findings,
      layers,
    };
  }

  layers.push({
    layer: 0,
    name: 'Camada 0: Allowlist Oficial (eTLD+1)',
    status: 'flagged',
    durationMs: l0Duration,
    summary: `Domínio raiz "${domainInfo.rootDomain}" não consta na Allowlist Oficial. Prosseguindo para Camada 1.`,
  });
  findings.push(...lexicalFindings);

  // =========================================================================
  // CAMADA 1: Sinais Léxicos + Desencurtamento + RDAP + Google Safe Browsing
  // =========================================================================
  const l1Start = performance.now();

  // Se for encurtador (bit.ly, tinyurl, etc.), tenta desencurtar no backend primeiro
  let backendPreFetch: Awaited<ReturnType<typeof tryBackendInspectUrl>> | undefined;
  if (domainInfo.isShortener) {
    backendPreFetch = await tryBackendInspectUrl(domainInfo.normalizedUrl);
    if (backendPreFetch.finalUrl && backendPreFetch.finalUrl !== domainInfo.normalizedUrl) {
      domainInfo = analyzeDomain(backendPreFetch.finalUrl);
      findings.push({
        id: 'shortener-expanded',
        layer: 1,
        title: 'Link Encurtado Expandido (301/302)',
        detail: `Redirecionou para o domínio real "${domainInfo.rootDomain}".`,
        points: 5,
        severity: 'info',
      });
      findings.push(...buildLexicalFindings(domainInfo));
    }
  }

  const [rdap, safeBrowsing] = await Promise.all([
    lookupDomainRdap(domainInfo.rootDomain),
    requestSafeBrowsingHybrid(domainInfo.normalizedUrl, options.safeBrowsingApiKey),
  ]);

  if (safeBrowsing.hit) {
    findings.push({
      id: 'google-safe-browsing-hit',
      layer: 1,
      title: 'Bloqueado pelo Google Safe Browsing API',
      detail: `URL reportada oficialmente por: ${safeBrowsing.threatTypes.join(', ')}.`,
      points: 100,
      severity: 'critical',
    });
  }

  if (rdap.domainAgeDays !== undefined) {
    if (rdap.domainAgeDays < 15) {
      findings.push({
        id: 'rdap-very-young',
        layer: 1,
        title: `Domínio Recém-Criado há ${rdap.domainAgeDays} dia(s) (RDAP)`,
        detail: `Registrado recentemente (${rdap.source}). Golpes brasileiros costumam usar domínios com menos de 15 dias.`,
        points: 40,
        severity: 'critical',
      });
    } else if (rdap.domainAgeDays < 30) {
      findings.push({
        id: 'rdap-young-30d',
        layer: 1,
        title: `Domínio Jovem: ${rdap.domainAgeDays} dias de criação (RDAP)`,
        detail: `Domínio com menos de 30 dias exige cautela redobrada antes de pagamentos.`,
        points: 25,
        severity: 'warning',
      });
    } else {
      findings.push({
        id: 'rdap-established',
        layer: 1,
        title: `Idade do Domínio: ${rdap.domainAgeDays} dias (${rdap.source})`,
        detail: rdap.ownerName
          ? `Titular registrado: ${rdap.ownerName}${rdap.ownerDocument ? ` (${rdap.ownerDocument})` : ''}.`
          : 'Domínio não é recém-criado.',
        points: 0,
        severity: 'info',
      });
    }
  }

  const l1Duration = Math.round(performance.now() - l1Start);

  // Curto-circuito na Camada 1 se bateu direto no Google Safe Browsing (+100 pts)
  if (safeBrowsing.hit) {
    layers.push(
      {
        layer: 1,
        name: 'Camada 1: Léxico + RDAP + Safe Browsing',
        status: 'blocked',
        durationMs: l1Duration,
        summary: `Ameaça confirmada no Google Safe Browsing (${safeBrowsing.threatTypes.join(', ')}). Bloqueio imediato.`,
      },
      {
        layer: 2,
        name: 'Camada 2: HTML/DOM + Pix EMV + CNPJ',
        status: 'skipped',
        durationMs: 0,
        summary: 'Bloqueado preventivamente na Camada 1.',
      },
      {
        layer: 3,
        name: 'Camada 3: Gemini 3.8 Structured Output',
        status: 'skipped',
        durationMs: 0,
        summary: 'Bloqueio determinístico imediato (+100 pts).',
      }
    );

    const officialFallback = domainInfo.impersonatedBrand;
    return {
      inputType: 'url',
      originalInput: rawUrl,
      finalUrl: domainInfo.normalizedUrl,
      score: 100,
      riskLevel: 'HIGH',
      recommendedAction: 'BLOCK_AND_REDIRECT',
      scamType: 'Ameaça Confirmada (Google Safe Browsing)',
      userExplanation: `O Google Safe Browsing identificou esta página como perigosa (${safeBrowsing.threatTypes.join(
        ', '
      )}). O acesso foi bloqueado para proteger seus dados e seu dinheiro.`,
      safeOfficialUrl: officialFallback?.officialUrl,
      safeOfficialBrand: officialFallback?.brand,
      totalDurationMs: Math.round(performance.now() - pipelineStart),
      domainInfo,
      rdap,
      safeBrowsing,
      findings,
      layers,
    };
  }

  const scoreAfterL1 = Math.max(
    0,
    Math.min(100, findings.reduce((sum, f) => sum + f.points, 0))
  );

  layers.push({
    layer: 1,
    name: 'Camada 1: Léxico + RDAP + Safe Browsing',
    status: scoreAfterL1 >= 30 ? 'flagged' : 'passed',
    durationMs: l1Duration,
    summary: `Score parcial: ${scoreAfterL1} pts (${
      rdap.domainAgeDays !== undefined ? `idade RDAP: ${rdap.domainAgeDays}d` : 'RDAP consultado'
    }).`,
  });

  // =========================================================================
  // CAMADA 2: Inspeção da Página HTML + Auditoria de Pix EMV + CNPJ BrasilAPI
  // =========================================================================
  const l2Start = performance.now();
  let pageInspection: PageInspectionResult | undefined;

  const demoFixture = DEMO_SCENARIOS_BY_HOST[domainInfo.rootDomain];
  if (demoFixture) {
    pageInspection = await inspectHtmlContent(
      demoFixture.simulatedHtml,
      domainInfo,
      'simulated_demo',
      domainInfo.normalizedUrl
    );
  } else {
    const fetched =
      backendPreFetch || (await tryBackendInspectUrl(domainInfo.normalizedUrl));
    if (fetched.available && fetched.html) {
      if (fetched.finalUrl && fetched.finalUrl !== domainInfo.normalizedUrl) {
        domainInfo = analyzeDomain(fetched.finalUrl);
      }
      pageInspection = await inspectHtmlContent(
        fetched.html,
        domainInfo,
        'backend_fetch',
        fetched.finalUrl || domainInfo.normalizedUrl,
        fetched.redirectChain
      );
    } else {
      pageInspection = {
        inspected: false,
        source: 'skipped_cors',
        asksSensitiveData: [],
        brandDomainMismatch: false,
        extractedPixCodes: [],
        pixReceiverMismatch: false,
        extractedCnpjs: [],
      };
    }
  }

  if (pageInspection.inspected) {
    if (pageInspection.brandDomainMismatch && pageInspection.detectedBrandInHtml) {
      // Evita duplicar se já pontuou imitação léxica exata, somando a confirmação visual do HTML
      findings.push({
        id: 'html-brand-domain-mismatch',
        layer: 2,
        title: `Página Finge Ser "${pageInspection.detectedBrandInHtml.brand}" no HTML`,
        detail: `O título/conteúdo exibe "${pageInspection.pageTitle || pageInspection.detectedBrandInHtml.brand}", mas está hospedado em "${domainInfo.rootDomain}".`,
        points: 55,
        severity: 'critical',
      });
    }

    if (pageInspection.asksSensitiveData.length > 0) {
      findings.push({
        id: 'html-sensitive-inputs',
        layer: 2,
        title: `Solicita Dados Sensíveis (${pageInspection.asksSensitiveData.join(', ').toUpperCase()})`,
        detail: 'Formulário captura credenciais ou pagamentos fora de um domínio oficial verificado.',
        points: 25,
        severity: 'warning',
      });
    }

    if (pageInspection.pixReceiverMismatch && pageInspection.extractedPixCodes[0]) {
      const badPix = pageInspection.extractedPixCodes[0];
      const claimed = pageInspection.detectedBrandInHtml?.brand || 'a marca exibida';
      findings.push({
        id: 'pix-emv-receiver-mismatch',
        layer: 2,
        title: `Golpe Provado no Pix: Recebedor Divergente ("${badPix.receiverName}")`,
        detail: `A página imita ${claimed}, mas a Tag 59 do código Pix envia o dinheiro para "${badPix.receiverName}" (${badPix.receiverCity || 'BR'}).`,
        points: 60,
        severity: 'critical',
      });
    }

    for (const cnpjAudit of pageInspection.extractedCnpjs) {
      if (cnpjAudit.isSuspicious) {
        findings.push({
          id: `cnpj-suspicious-${cnpjAudit.cnpj}`,
          layer: 2,
          title: `Alerta de CNPJ no Rodapé (${cnpjAudit.formattedCnpj})`,
          detail: cnpjAudit.suspicionReasons.join(' '),
          points: 35,
          severity: 'critical',
        });
      }
    }
  }

  const l2Duration = Math.round(performance.now() - l2Start);
  const rawScoreAfterL2 = Math.max(
    0,
    Math.min(100, findings.reduce((sum, f) => sum + f.points, 0))
  );

  layers.push({
    layer: 2,
    name: 'Camada 2: HTML/DOM + Pix EMV + CNPJ',
    status: !pageInspection.inspected
      ? 'skipped'
      : rawScoreAfterL2 >= 60
      ? 'blocked'
      : rawScoreAfterL2 >= 30
      ? 'flagged'
      : 'passed',
    durationMs: l2Duration,
    summary: pageInspection.inspected
      ? `HTML analisado (${pageInspection.extractedPixCodes.length} Pix EMV, ${pageInspection.asksSensitiveData.length} campos sensíveis).`
      : 'Sem acesso direto ao HTML (CORS); veredito baseado nas Camadas 1 e 3.',
  });

  // =========================================================================
  // CAMADA 3: Veredito Estruturado com Gemini 3.8 Flash
  // Acionada para casos cinzentos (30–59) ou para gerar explicação rica em golpes (>= 30)
  // =========================================================================
  const targetBrand =
    pageInspection.detectedBrandInHtml || domainInfo.impersonatedBrand;

  const dossier: GeminiDossierInput = {
    url: pageInspection.finalUrl || domainInfo.normalizedUrl,
    root_domain: domainInfo.rootDomain,
    subdomain: domainInfo.subdomain || undefined,
    domain_age_days: rdap.domainAgeDays,
    rdap_owner: rdap.ownerName,
    safe_browsing_hit: safeBrowsing.hit,
    safe_browsing_threats: safeBrowsing.threatTypes,
    preliminary_score: rawScoreAfterL2,
    page_title: pageInspection.pageTitle,
    h1_text: pageInspection.h1Text,
    asks_sensitive_data: pageInspection.asksSensitiveData,
    pix_receiver_name: pageInspection.extractedPixCodes[0]?.receiverName,
    pix_amount: pageInspection.extractedPixCodes[0]?.amount,
    matched_brand_in_text: targetBrand?.brand,
    official_domain_for_brand: targetBrand?.domains[0],
    official_url_for_brand: targetBrand?.officialUrl,
    cnpj_findings: pageInspection.extractedCnpjs.flatMap((c) => c.suspicionReasons),
    triggered_signals: findings.filter((f) => f.points > 0).map((f) => f.title),
  };

  let finalScore = rawScoreAfterL2;
  let riskLevel: RiskLevel =
    finalScore >= 60 ? 'HIGH' : finalScore >= 30 ? 'SUSPICIOUS' : 'SAFE';
  let recommendedAction: RecommendedAction =
    riskLevel === 'HIGH'
      ? 'BLOCK_AND_REDIRECT'
      : riskLevel === 'SUSPICIOUS'
      ? 'WARN_AND_VERIFY'
      : 'ALLOW';

  const shouldCallGemini =
    options.enableGeminiLayer3 !== false && finalScore >= 30;

  let geminiVerdict = buildDeterministicFallbackVerdict(dossier);

  if (shouldCallGemini) {
    const l3Start = performance.now();
    geminiVerdict = await requestGeminiVerdictHybrid(dossier, options.geminiApiKey);
    const l3Duration = Math.round(performance.now() - l3Start);

    // Mantém piso mínimo de segurança caso tenhamos provas matemáticas (ex: Pix falso)
    finalScore =
      rawScoreAfterL2 >= 75
        ? Math.max(rawScoreAfterL2, geminiVerdict.score)
        : geminiVerdict.score;
    riskLevel =
      finalScore >= 60 ? 'HIGH' : finalScore >= 30 ? 'SUSPICIOUS' : 'SAFE';
    recommendedAction =
      riskLevel === 'HIGH'
        ? 'BLOCK_AND_REDIRECT'
        : riskLevel === 'SUSPICIOUS'
        ? 'WARN_AND_VERIFY'
        : 'ALLOW';

    layers.push({
      layer: 3,
      name: 'Camada 3: Gemini 3.8 Structured Output',
      status: riskLevel === 'HIGH' ? 'blocked' : riskLevel === 'SUSPICIOUS' ? 'flagged' : 'passed',
      durationMs: l3Duration,
      summary: `Análise concluída via ${geminiVerdict.analyzedByModel || 'Gemini 3.8 Flash'}.`,
    });
  } else {
    layers.push({
      layer: 3,
      name: 'Camada 3: Gemini 3.8 Structured Output',
      status: 'skipped',
      durationMs: 0,
      summary: 'Score baixo (< 30 pts) — sem necessidade de acionar LLM.',
    });
  }

  return {
    inputType: 'url',
    originalInput: rawUrl,
    finalUrl: pageInspection.finalUrl || domainInfo.normalizedUrl,
    score: finalScore,
    riskLevel,
    recommendedAction,
    scamType: geminiVerdict.scam_type,
    userExplanation: geminiVerdict.user_explanation,
    safeOfficialUrl: geminiVerdict.safe_official_url || targetBrand?.officialUrl,
    safeOfficialBrand: targetBrand?.brand,
    totalDurationMs: Math.round(performance.now() - pipelineStart),
    domainInfo,
    rdap,
    safeBrowsing,
    pageInspection,
    geminiVerdict,
    findings,
    layers,
  };
}

/**
 * Audita diretamente um código Pix Copia e Cola (000201...) colado no campo de pesquisa.
 */
export async function auditStandalonePix(
  rawPix: string,
  claimedBrandQuery?: string
): Promise<PipelineAuditReport> {
  const start = performance.now();
  const decoded = parsePixEmv(rawPix);
  const findings: SignalFinding[] = [];

  if (!decoded.isValidFormat) {
    return {
      inputType: 'pix',
      originalInput: rawPix,
      score: 65,
      riskLevel: 'HIGH',
      recommendedAction: 'BLOCK_AND_REDIRECT',
      scamType: 'Código Pix Corrompido ou Inválido',
      userExplanation:
        'Este texto começa como um Pix Copia e Cola, mas a estrutura EMV do Banco Central está inválida ou truncada.',
      totalDurationMs: Math.round(performance.now() - start),
      standalonePix: decoded,
      findings: [
        {
          id: 'pix-invalid-tlv',
          layer: 2,
          title: 'Estrutura TLV Inválida',
          detail: 'Não foi possível ler os campos obrigatórios (Tag 26 / Tag 59).',
          points: 65,
          severity: 'critical',
        },
      ],
      layers: [
        {
          layer: 2,
          name: 'Camada 2: Decoder Pix EMV (Banco Central)',
          status: 'blocked',
          durationMs: 1,
          summary: 'Payload Pix inválido.',
        },
      ],
    };
  }

  let score = 0;
  if (!decoded.crcValid) {
    score += 45;
    findings.push({
      id: 'pix-bad-crc16',
      layer: 2,
      title: 'Assinatura CRC16 Inválida (Tag 63)',
      detail: 'O código Pix foi adulterado manualmente e falhou na verificação matemática CRC16-CCITT.',
      points: 45,
      severity: 'critical',
    });
  } else {
    findings.push({
      id: 'pix-valid-crc16',
      layer: 2,
      title: 'Estrutura BR Code & CRC16 Válidos',
      detail: `Recebedor real revelado na Tag 59: "${decoded.receiverName}" (${decoded.receiverCity || 'BR'}).`,
      points: 0,
      severity: 'info',
    });
  }

  const receiverUpper = (decoded.receiverName || '').toUpperCase();
  const isIntermediaryGateway =
    /INTERM|PAGAMENTOS DIGITAIS|GATEWAY|CASH|PAY\b|CRIPTO|LTDA ME/.test(receiverUpper);

  if (isIntermediaryGateway) {
    score += 35;
    findings.push({
      id: 'pix-intermediary-psp',
      layer: 2,
      title: `Recebedor é Intermediadora Genérica ("${decoded.receiverName}")`,
      detail:
        'Contas de luz, impostos (Gov.br/Detran) e taxas dos Correios NUNCA têm intermediadoras genéricas ou pessoas físicas como beneficiário no Pix.',
      points: 35,
      severity: 'warning',
    });
  }

  if (claimedBrandQuery) {
    const matchedBrand = matchOfficialBrandsByQuery(claimedBrandQuery)[0];
    if (matchedBrand && doesPixReceiverMismatchBrand(decoded, matchedBrand)) {
      score += 60;
      findings.push({
        id: 'pix-brand-mismatch',
        layer: 2,
        title: `Divergência com ${matchedBrand.brand}`,
        detail: `O dinheiro NÃO vai para ${matchedBrand.brand}, mas sim para "${decoded.receiverName}".`,
        points: 60,
        severity: 'critical',
      });
    }
  }

  score = Math.min(100, score);
  const riskLevel: RiskLevel =
    score >= 60 ? 'HIGH' : score >= 30 ? 'SUSPICIOUS' : 'SAFE';

  return {
    inputType: 'pix',
    originalInput: rawPix,
    score,
    riskLevel,
    recommendedAction:
      riskLevel === 'HIGH'
        ? 'BLOCK_AND_REDIRECT'
        : 'WARN_AND_VERIFY',
    scamType:
      riskLevel === 'HIGH'
        ? 'Pix Suspeito de Golpe / Beneficiário Divergente'
        : 'Raio-X do Pix Copia e Cola Concluído',
    userExplanation: `Este código Pix enviará ${
      decoded.amount ? `R$ ${decoded.amount}` : 'o pagamento'
    } diretamente para "${decoded.receiverName}" na cidade "${
      decoded.receiverCity || 'N/A'
    }" (Chave/PSP: ${
      decoded.pixKey || decoded.dynamicUrl || 'Dinâmico'
    }). Só confirme no seu banco se você realmente estiver comprando dessa pessoa ou empresa!`,
    totalDurationMs: Math.max(1, Math.round(performance.now() - start)),
    standalonePix: decoded,
    findings,
    layers: [
      {
        layer: 2,
        name: 'Camada 2: Decoder Pix EMV (TLV + CRC16)',
        status: riskLevel === 'HIGH' ? 'blocked' : 'flagged',
        durationMs: 1,
        summary: `Tag 59 decodificada: ${decoded.receiverName}`,
      },
    ],
  };
}

/**
 * Executa Busca Segura por Voz ou Texto:
 * 1. Encontra canais oficiais imediatos na Allowlist (< 1 ms)
 * 2. Consulta Gemini 3.8 Flash + Google Search Grounding (backend ou cliente)
 * 3. Audita cada URL retornada no pipeline de 4 camadas antes de mostrar ao usuário!
 */
export async function executeSafeVoiceOrTextSearch(
  query: string,
  options: PipelineRuntimeOptions = {}
): Promise<SafeSearchResponse> {
  const start = performance.now();
  const localBrandHits = matchOfficialBrandsByQuery(query);

  // Tenta Grounded Search via backend /api/grounded-search ou direto no SDK
  let groundedData: Awaited<ReturnType<typeof runGeminiGroundedSearchDirect>> = null;
  const customGeminiKey = (options.geminiApiKey || '').trim();

  if (customGeminiKey) {
    groundedData = await runGeminiGroundedSearchDirect(query, customGeminiKey);
  } else if (typeof window !== 'undefined') {
    try {
      const res = await fetch('/api/grounded-search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query }),
      });
      if (res.ok) {
        groundedData = await res.json();
      }
    } catch {
      // Fallback para chave injetada no Vite
    }
    if (!groundedData) {
      groundedData = await runGeminiGroundedSearchDirect(query, getEnvGeminiKey());
    }
  } else {
    groundedData = await runGeminiGroundedSearchDirect(query, getEnvGeminiKey());
  }

  const candidateMap = new Map<
    string,
    { title: string; url: string; snippet: string; source: 'official_allowlist' | 'google_search_grounding' }
  >();

  for (const official of localBrandHits) {
    candidateMap.set(official.officialUrl.toLowerCase(), {
      title: `${official.brand} — Canal Oficial Verificado`,
      url: official.officialUrl,
      snippet: `Acesso direto e protegido ao portal oficial (${official.domains[0]}) na categoria ${official.category}.`,
      source: 'official_allowlist',
    });
  }

  if (groundedData?.candidates) {
    for (const item of groundedData.candidates) {
      const norm = normalizeUrlCandidate(item.url);
      if (!norm) continue;
      const key = norm.toLowerCase();
      if (!candidateMap.has(key)) {
        candidateMap.set(key, {
          title: item.title,
          url: norm,
          snippet: item.snippet,
          source: 'google_search_grounding',
        });
      }
    }
  }

  const candidates = Array.from(candidateMap.values()).slice(0, 6);

  // Audita todos os resultados em paralelo!
  const auditedResults: SafeSearchResultItem[] = await Promise.all(
    candidates.map(async (cand) => {
      const audit = await auditUrlPipeline(cand.url, {
        ...options,
        enableGeminiLayer3: false, // Evita N chamadas LLM extras nos itens da lista
      });
      return {
        ...cand,
        audit,
      };
    })
  );

  // Ordena colocando sites Oficiais (score 0) primeiro e bloqueados por último
  auditedResults.sort((a, b) => a.audit.score - b.audit.score);

  const recommendedOfficial = localBrandHits[0];
  const defaultSummary = recommendedOfficial
    ? `Identificamos que você procura por ${recommendedOfficial.brand}. Use sempre o endereço oficial (${recommendedOfficial.domains[0]}) abaixo e evite links patrocinados que pedem Pix imediato.`
    : groundedData?.aiSummary ||
      `Auditamos os endereços encontrados para "${query}". Verifique o selo de segurança antes de clicar.`;

  return {
    query,
    aiSummary: groundedData?.aiSummary || defaultSummary,
    recommendedOfficial,
    results: auditedResults,
    durationMs: Math.round(performance.now() - start),
  };
}

/**
 * Classifica automaticamente se a entrada (falada ou digitada) é:
 * 1. Código Pix Copia e Cola (000201...)
 * 2. URL / Domínio direto
 * 3. Pesquisa por voz ou texto ("segunda via conta de luz Enel")
 */
export function classifyUserInput(raw: string): 'pix' | 'url' | 'search' {
  const trimmed = raw.trim();
  if (/^000201[0-9A-Za-z.*\-_/@:$%+]{25,}/.test(trimmed.replace(/\s+/g, ''))) {
    return 'pix';
  }
  if (normalizeUrlCandidate(trimmed)) {
    return 'url';
  }
  return 'search';
}
