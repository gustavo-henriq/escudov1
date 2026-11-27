import type { RdapResult, SafeBrowsingResult } from '../types/security';
import { DEMO_SCENARIOS_BY_HOST } from '../data/demoScenarios';

/**
 * Consulta gratuita RDAP:
 * - Domínios .br -> https://rdap.registro.br/domain/{rootDomain} (traz criação + titular + CNPJ!)
 * - Demais domínios -> https://rdap.org/domain/{rootDomain}
 */
export async function lookupDomainRdap(rootDomain: string): Promise<RdapResult> {
  const cleanDomain = rootDomain.toLowerCase().trim();

  // Caso seja um dos domínios didáticos simulados que não existem no DNS público
  const demo = DEMO_SCENARIOS_BY_HOST[cleanDomain];
  if (demo?.simulatedRdap) {
    return demo.simulatedRdap;
  }

  const isBr = cleanDomain.endsWith('.br');
  const endpoint = isBr
    ? `https://rdap.registro.br/domain/${encodeURIComponent(cleanDomain)}`
    : `https://rdap.org/domain/${encodeURIComponent(cleanDomain)}`;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3200);
    const res = await fetch(endpoint, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    clearTimeout(timer);

    if (!res.ok) {
      return {
        checked: true,
        source: isBr ? 'registro.br' : 'rdap.org',
      };
    }

    const data = await res.json();
    const events: Array<{ eventAction?: string; eventDate?: string }> = Array.isArray(
      data.events
    )
      ? data.events
      : [];

    const regEvent = events.find(
      (e) => e.eventAction === 'registration' || e.eventAction === 'registered'
    );
    const createdAt = regEvent?.eventDate;
    let domainAgeDays: number | undefined;

    if (createdAt) {
      const createdMs = new Date(createdAt).getTime();
      if (!Number.isNaN(createdMs)) {
        domainAgeDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86_400_000));
      }
    }

    // Extrai titular e CNPJ/CPF do Registro.br quando presente em entities
    let ownerName: string | undefined;
    let ownerDocument: string | undefined;

    if (Array.isArray(data.entities)) {
      for (const ent of data.entities) {
        if (Array.isArray(ent.publicIds)) {
          const doc = ent.publicIds.find(
            (p: { type?: string; identifier?: string }) =>
              p.type === 'cnpj' || p.type === 'cpf'
          );
          if (doc?.identifier) ownerDocument = doc.identifier;
        }
        if (Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1])) {
          const fnEntry = ent.vcardArray[1].find(
            (row: unknown[]) => Array.isArray(row) && row[0] === 'fn'
          );
          if (fnEntry && typeof fnEntry[3] === 'string' && !ownerName) {
            ownerName = fnEntry[3];
          }
        }
      }
    }

    return {
      checked: true,
      source: isBr ? 'registro.br' : 'rdap.org',
      createdAt,
      domainAgeDays,
      ownerName,
      ownerDocument,
    };
  } catch {
    return {
      checked: false,
      source: 'unavailable',
    };
  }
}

const GOOGLE_SAFE_BROWSING_TEST_URLS: Record<string, string[]> = {
  'testsafebrowsing.appspot.com/s/phishing.html': ['SOCIAL_ENGINEERING'],
  'testsafebrowsing.appspot.com/s/malware.html': ['MALWARE'],
  'testsafebrowsing.appspot.com/s/unwanted.html': ['UNWANTED_SOFTWARE'],
};

/**
 * Consulta oficial à Google Safe Browsing API v4 (threatMatches:find).
 * Caso não haja API Key configurada, usa os endpoints de teste oficiais do Google + feeds locais de fallback.
 */
export async function checkGoogleSafeBrowsing(
  targetUrl: string,
  apiKey?: string
): Promise<SafeBrowsingResult> {
  const normalizedLower = targetUrl.toLowerCase();

  // URLs oficiais de teste do Google Safe Browsing sempre retornam hit determinístico
  for (const [pattern, threats] of Object.entries(GOOGLE_SAFE_BROWSING_TEST_URLS)) {
    if (normalizedLower.includes(pattern)) {
      return {
        checked: true,
        mode: apiKey ? 'google_api' : 'local_feeds_fallback',
        hit: true,
        threatTypes: threats,
      };
    }
  }

  const trimmedKey = (apiKey || '').trim();
  if (!trimmedKey) {
    return {
      checked: true,
      mode: 'local_feeds_fallback',
      hit: false,
      threatTypes: [],
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(
      trimmedKey
    )}`;

    const body = {
      client: {
        clientId: 'escudobr-antigolpe',
        clientVersion: '1.0.0',
      },
      threatInfo: {
        threatTypes: [
          'MALWARE',
          'SOCIAL_ENGINEERING',
          'UNWANTED_SOFTWARE',
          'POTENTIALLY_HARMFUL_APPLICATION',
        ],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url: targetUrl }],
      },
    };

    const res = await fetch(endpoint, {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    clearTimeout(timer);

    if (!res.ok) {
      return {
        checked: false,
        mode: 'local_feeds_fallback',
        hit: false,
        threatTypes: [],
      };
    }

    const data = await res.json();
    const matches: Array<{ threatType?: string }> = Array.isArray(data.matches)
      ? data.matches
      : [];

    const threatTypes = Array.from(
      new Set(matches.map((m) => m.threatType || 'SOCIAL_ENGINEERING'))
    );

    return {
      checked: true,
      mode: 'google_api',
      hit: threatTypes.length > 0,
      threatTypes,
    };
  } catch {
    return {
      checked: false,
      mode: 'local_feeds_fallback',
      hit: false,
      threatTypes: [],
    };
  }
}
