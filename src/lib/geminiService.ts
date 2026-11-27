import { GoogleGenAI, ThinkingLevel } from '@google/genai';
import type {
  GeminiStructuredVerdict,
  RiskLevel,
} from '../types/security';

export const GEMINI_FLASH_MODEL = 'gemini-3.8-flash';
export const GEMINI_LIVE_MODEL = 'gemini-3.8-live';

export interface GeminiDossierInput {
  url: string;
  root_domain: string;
  subdomain?: string;
  domain_age_days?: number;
  rdap_owner?: string;
  safe_browsing_hit: boolean;
  safe_browsing_threats?: string[];
  preliminary_score: number;
  page_title?: string;
  h1_text?: string;
  asks_sensitive_data: string[];
  pix_receiver_name?: string;
  pix_amount?: string;
  matched_brand_in_text?: string;
  official_domain_for_brand?: string;
  official_url_for_brand?: string;
  cnpj_findings?: string[];
  triggered_signals: string[];
}

const VERDICT_JSON_SCHEMA = {
  type: 'object',
  properties: {
    risk_level: {
      type: 'string',
      enum: ['SAFE', 'SUSPICIOUS', 'HIGH'],
      description: 'Nível de risco final após julgar o dossiê técnico.',
    },
    score: {
      type: 'integer',
      description: 'Pontuação final de risco entre 0 (seguro) e 100 (golpe confirmado).',
    },
    scam_type: {
      type: 'string',
      description:
        'Classificação curta em português (ex: "Site Oficial Verificado", "Falsa taxa de entrega / Phishing", "Falsa 2ª via de boleto", "Loja suspeita recém-criada").',
    },
    user_explanation: {
      type: 'string',
      description:
        'Explicação clara, direta e humana em português brasileiro (2 a 3 frases) explicando exatamente por que o site é seguro, suspeito ou golpe.',
    },
    recommended_action: {
      type: 'string',
      enum: ['ALLOW', 'WARN_AND_VERIFY', 'BLOCK_AND_REDIRECT'],
    },
    safe_official_url: {
      type: 'string',
      description:
        'URL oficial verdadeira da marca (https://...) caso o site esteja imitando uma instituição conhecida, ou string vazia se não aplicável.',
    },
  },
  required: [
    'risk_level',
    'score',
    'scam_type',
    'user_explanation',
    'recommended_action',
    'safe_official_url',
  ],
};

const GROUNDED_SEARCH_SCHEMA = {
  type: 'object',
  properties: {
    ai_summary: {
      type: 'string',
      description:
        'Orientação curta (1 a 2 frases) em português indicando qual é o canal oficial seguro para o que o usuário pediu e alertando contra anúncios falsos.',
    },
    results: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          title: { type: 'string' },
          url: { type: 'string' },
          snippet: { type: 'string' },
        },
        required: ['title', 'url', 'snippet'],
      },
    },
  },
  required: ['ai_summary', 'results'],
};

export function buildDeterministicFallbackVerdict(
  dossier: GeminiDossierInput
): GeminiStructuredVerdict {
  const score = Math.max(0, Math.min(100, dossier.preliminary_score));
  const risk_level: RiskLevel =
    score >= 60 ? 'HIGH' : score >= 30 ? 'SUSPICIOUS' : 'SAFE';

  if (risk_level === 'HIGH') {
    const reasons: string[] = [];
    if (dossier.safe_browsing_hit) {
      reasons.push('consta na lista de ameaças do Google Safe Browsing');
    }
    if (dossier.domain_age_days !== undefined && dossier.domain_age_days < 30) {
      reasons.push(`foi registrado há apenas ${dossier.domain_age_days} dia(s)`);
    }
    if (dossier.matched_brand_in_text && dossier.official_domain_for_brand) {
      reasons.push(
        `usa o nome "${dossier.matched_brand_in_text}" fora do endereço oficial (${dossier.official_domain_for_brand})`
      );
    }
    if (dossier.pix_receiver_name) {
      reasons.push(
        `o Pix Copia e Cola envia o dinheiro para "${dossier.pix_receiver_name}" em vez da empresa oficial`
      );
    }

    const reasonText =
      reasons.length > 0
        ? `Este site ${reasons.join(', ')}.`
        : `Foram detectados múltiplos sinais críticos de fraude no domínio ${dossier.root_domain}.`;

    return {
      risk_level: 'HIGH',
      score,
      scam_type: dossier.pix_receiver_name
        ? 'Golpe de Falso Pagamento Pix / Phishing'
        : dossier.matched_brand_in_text
        ? `Clone / Imitação de ${dossier.matched_brand_in_text}`
        : 'Alto Risco de Phishing / Fraude',
      user_explanation: `${reasonText} Não digite seu CPF, senha nem pague qualquer Pix nesta página.`,
      recommended_action: 'BLOCK_AND_REDIRECT',
      safe_official_url: dossier.official_url_for_brand || '',
      analyzedByModel: 'Motor Determinístico Local (Camadas 0–2)',
    };
  }

  if (risk_level === 'SUSPICIOUS') {
    return {
      risk_level: 'SUSPICIOUS',
      score,
      scam_type: 'Domínio Não Verificado — Requer Atenção',
      user_explanation: `O domínio "${dossier.root_domain}" não faz parte da lista oficial verificada e apresentou alertas moderados (${dossier.triggered_signals.join(
        '; '
      )}). Confira o CNPJ e o destinatário do Pix antes de qualquer pagamento.`,
      recommended_action: 'WARN_AND_VERIFY',
      safe_official_url: dossier.official_url_for_brand || '',
      analyzedByModel: 'Motor Determinístico Local (Camadas 0–2)',
    };
  }

  return {
    risk_level: 'SAFE',
    score,
    scam_type: 'Nenhum Sinal de Golpe Detectado',
    user_explanation: `Não encontramos alertas de phishing, clonagem de marca ou listas de bloqueio para "${dossier.root_domain}".`,
    recommended_action: 'ALLOW',
    safe_official_url: '',
    analyzedByModel: 'Motor Determinístico Local (Camadas 0–2)',
  };
}

/**
 * Camada 3 — Julgamento semântico com Gemini 3.8 Flash Structured Output
 */
export async function generateGeminiVerdictDirect(
  dossier: GeminiDossierInput,
  apiKey: string
): Promise<GeminiStructuredVerdict> {
  const cleanKey = apiKey.trim();
  if (!cleanKey) {
    return buildDeterministicFallbackVerdict(dossier);
  }

  try {
    const ai = new GoogleGenAI({ apiKey: cleanKey });
    const prompt = `Você é um especialista brasileiro em segurança cibernética e prevenção a golpes digitais (Pix, boletos falsos, phishing Gov.br/bancos/varejo).
Analise o dossiê técnico JSON abaixo coletado pelas Camadas 1 e 2 e retorne o veredito estruturado em JSON.
Regras:
- Se houver divergência entre marca conhecida e root_domain, ou recebedor do Pix divergente da marca, classifique como HIGH (score >= 85) e recomende BLOCK_AND_REDIRECT.
- Explique em linguagem acessível para qualquer cidadão brasileiro em no máximo 3 frases curtas.
- Preencha safe_official_url com o site oficial legítimo da marca caso aplicável.

Dossiê Técnico:
${JSON.stringify(dossier, null, 2)}`;

    const response = await ai.models.generateContent({
      model: GEMINI_FLASH_MODEL,
      contents: prompt,
      config: {
        responseMimeType: 'application/json',
        responseJsonSchema: VERDICT_JSON_SCHEMA,
        thinkingConfig: {
          thinkingLevel: ThinkingLevel.LOW,
        },
      },
    });

    const rawText = response.text || '';
    const parsed = JSON.parse(rawText) as GeminiStructuredVerdict;
    return {
      ...parsed,
      score: Math.max(0, Math.min(100, Number(parsed.score) || dossier.preliminary_score)),
      analyzedByModel: GEMINI_FLASH_MODEL,
    };
  } catch {
    return buildDeterministicFallbackVerdict(dossier);
  }
}

export interface RawGroundedSearchOutput {
  aiSummary: string;
  candidates: Array<{ title: string; url: string; snippet: string }>;
}

/**
 * Busca Segura no Brasil usando Gemini 3.8 Flash + Google Search Grounding.
 */
export async function runGeminiGroundedSearchDirect(
  query: string,
  apiKey: string
): Promise<RawGroundedSearchOutput | null> {
  const cleanKey = apiKey.trim();
  if (!cleanKey) return null;

  try {
    const ai = new GoogleGenAI({ apiKey: cleanKey });
    const prompt = `O usuário brasileiro pesquisou (por voz ou texto): "${query}".
Use a busca do Google para encontrar os links OFICIAIS e mais confiáveis no Brasil para atender a esse pedido.
Priorize sempre domínios oficiais (.gov.br, sites oficiais de concessionárias de energia/água, bancos oficiais e grandes varejistas verificados) e NUNCA sugira links patrocinados suspeitos ou intermediários cobrando taxas.
Retorne até 5 resultados reais com URLs completas (https://...).`;

    const response = await ai.models.generateContent({
      model: GEMINI_FLASH_MODEL,
      contents: prompt,
      config: {
        tools: [{ googleSearch: {} }],
        responseMimeType: 'application/json',
        responseJsonSchema: GROUNDED_SEARCH_SCHEMA,
        thinkingConfig: {
          thinkingLevel: ThinkingLevel.LOW,
        },
      },
    });

    const parsed = JSON.parse(response.text || '{}') as {
      ai_summary?: string;
      results?: Array<{ title: string; url: string; snippet: string }>;
    };

    const list: Array<{ title: string; url: string; snippet: string }> = Array.isArray(
      parsed.results
    )
      ? [...parsed.results]
      : [];

    // Também aproveita groundingChunks reais caso o modelo tenha retornado menos links
    const chunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks;
    if (Array.isArray(chunks)) {
      for (const chunk of chunks) {
        const webUri = chunk.web?.uri;
        const webTitle = chunk.web?.title;
        if (
          webUri &&
          /^https?:\/\//i.test(webUri) &&
          !webUri.includes('vertexaisearch.cloud.google.com') &&
          !list.some((r) => r.url === webUri)
        ) {
          list.push({
            title: webTitle || webUri,
            url: webUri,
            snippet: 'Fonte verificada via Google Search Grounding.',
          });
        }
      }
    }

    return {
      aiSummary:
        parsed.ai_summary ||
        `Encontramos os canais mais seguros para "${query}" e auditamos cada endereço.`,
      candidates: list.slice(0, 5),
    };
  } catch {
    return null;
  }
}
