import { parse } from 'tldts';
import {
  HIGH_ABUSE_TLDS,
  OFFICIAL_ALLOWLIST,
  SUSPICIOUS_PATH_SLUGS,
  URL_SHORTENERS,
} from '../data/allowlist';
import type { DomainParseInfo, OfficialBrandEntry, SignalFinding } from '../types/security';

export function normalizeUrlCandidate(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;

  // Detecta se parece uma URL ou domínio
  const looksLikeUrl =
    /^https?:\/\//i.test(trimmed) ||
    /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/.*)?$/i.test(trimmed);

  if (!looksLikeUrl) return null;

  try {
    const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withProtocol);
    if (!parsed.hostname.includes('.')) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  const matrix: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 0; j <= b.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost
      );
    }
  }
  return matrix[a.length][b.length];
}

/**
 * Converte substituições visuais clássicas de homógrafos latinos (ex: rn -> m, 0 -> o, 1 -> l)
 */
function visualSkeleton(label: string): string {
  return label
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/[^a-z0-9]/g, '');
}

/**
 * Camada 0 + Camada 1 (Sinais Léxicos Locais < 2 ms)
 * Extrai eTLD+1 real usando Public Suffix List (tldts).
 */
export function analyzeDomain(rawUrl: string): DomainParseInfo {
  const normalizedUrl = normalizeUrlCandidate(rawUrl) || rawUrl;
  const urlObj = new URL(
    /^https?:\/\//i.test(normalizedUrl) ? normalizedUrl : `https://${normalizedUrl}`
  );

  const tldInfo = parse(urlObj.toString(), { allowPrivateDomains: false });
  const hostname = (tldInfo.hostname || urlObj.hostname).toLowerCase();
  const publicSuffix = (tldInfo.publicSuffix || '').toLowerCase();
  const rootDomain = (tldInfo.domain || hostname).toLowerCase();
  const subdomain = (tldInfo.subdomain || '').toLowerCase();
  const domainWithoutSuffix = (tldInfo.domainWithoutSuffix || '').toLowerCase();

  // Domínios governamentais/judiciais/bancários restritos no Registro.br (.gov.br, .jus.br, .mil.br, .leg.br, .b.br)
  const isRestrictedBrGovTld =
    hostname === 'gov.br' ||
    hostname.endsWith('.gov.br') ||
    hostname.endsWith('.jus.br') ||
    hostname.endsWith('.leg.br') ||
    hostname.endsWith('.mil.br') ||
    hostname.endsWith('.b.br');

  let matchedOfficialBrand: OfficialBrandEntry | undefined;
  for (const entry of OFFICIAL_ALLOWLIST) {
    const isExactMatch = entry.domains.some(
      (offDom) =>
        rootDomain === offDom.toLowerCase() ||
        hostname === offDom.toLowerCase() ||
        hostname.endsWith(`.${offDom.toLowerCase()}`)
    );
    // Cuidado crítico: hostname.endsWith('.gov.br') só vale se o publicSuffix/rootDomain realmente terminar naquele domínio!
    // Ex: em "gov.br.regularizacao-cpf.top", rootDomain é "regularizacao-cpf.top", então NÃO bate!
    if (isExactMatch && (entry.domains.includes(rootDomain) || isRestrictedBrGovTld)) {
      matchedOfficialBrand = entry;
      break;
    }
  }

  const isOfficialAllowlist = Boolean(matchedOfficialBrand) || isRestrictedBrGovTld;
  const isShortener = URL_SHORTENERS.has(rootDomain);
  const hasPunycode = hostname.includes('xn--');
  const topTld = publicSuffix.split('.').pop() || '';
  const isHighAbuseTld = HIGH_ABUSE_TLDS.has(topTld);

  // Se NÃO for oficial, procura tentativa de imitação de marca (subdomínio, caminho ou typosquatting)
  let impersonatedBrand: OfficialBrandEntry | undefined;
  let typosquatDistance: number | undefined;

  if (!isOfficialAllowlist) {
    const fullSearchableUrl = `${ subdomain } ${ domainWithoutSuffix } ${ urlObj.pathname }`.toLowerCase();

    for (const entry of OFFICIAL_ALLOWLIST) {
      for (const officialDom of entry.domains) {
        const officialCore = officialDom.split('.')[0].toLowerCase();
        if (officialCore.length < 3) continue;

        // 1. Marca oficial cravada no subdomínio, slug do domínio falso ou caminho (ex: gov.br.regularizacao.top ou rastreio-correios-taxa.shop)
        const brandRegex = new RegExp(`(^|[^a-z0-9])${officialCore}([^a-z0-9]|$)`, 'i');
        if (
          brandRegex.test(subdomain) ||
          brandRegex.test(domainWithoutSuffix) ||
          brandRegex.test(urlObj.pathname) ||
          subdomain.includes('gov.br')
        ) {
          impersonatedBrand = subdomain.includes('gov.br')
            ? OFFICIAL_ALLOWLIST.find((b) => b.id === 'gov-br') || entry
            : entry;
          break;
        }

        // 2. Distância de edição Levenshtein <= 2 ou esqueleto visual idêntico (ex: mercaddolivre, nubannk, rnercadolivre)
        if (officialCore.length >= 5 && domainWithoutSuffix.length >= 4) {
          const dist = levenshteinDistance(domainWithoutSuffix, officialCore);
          const skeletonMatch =
            visualSkeleton(domainWithoutSuffix) === visualSkeleton(officialCore) &&
            domainWithoutSuffix !== officialCore;

          if (dist <= 2 || skeletonMatch) {
            impersonatedBrand = entry;
            typosquatDistance = skeletonMatch ? 1 : dist;
            break;
          }
        }
      }
      if (impersonatedBrand) break;
    }
  }

  return {
    normalizedUrl: urlObj.toString(),
    hostname,
    rootDomain,
    subdomain,
    publicSuffix,
    pathname: urlObj.pathname,
    isShortener,
    isOfficialAllowlist,
    isRestrictedBrGovTld,
    matchedOfficialBrand,
    impersonatedBrand,
    hasPunycode,
    isHighAbuseTld,
    typosquatDistance,
  };
}

/**
 * Converte a análise léxica em achados objetivos e pontuação (Tabela Prática).
 */
export function buildLexicalFindings(info: DomainParseInfo): SignalFinding[] {
  const findings: SignalFinding[] = [];

  if (info.isOfficialAllowlist) {
    findings.push({
      id: 'allowlist-official',
      layer: 0,
      title: `Domínio Raiz Oficial Verificado (${info.rootDomain})`,
      detail: info.matchedOfficialBrand
        ? `Pertence oficialmente a ${info.matchedOfficialBrand.brand}. Validado via Public Suffix List (eTLD+1).`
        : `Domínio institucional brasileiro sob TLD restrito (${info.publicSuffix}).`,
      points: -100,
      severity: 'safe',
    });
    return findings;
  }

  if (info.hasPunycode) {
    findings.push({
      id: 'punycode-homograph',
      layer: 1,
      title: 'Ataque Homógrafo / Punycode (xn--)',
      detail: `O endereço "${info.hostname}" usa caracteres de outro alfabeto (Punycode) para imitar letras normais.`,
      points: 45,
      severity: 'critical',
    });
  }

  if (info.impersonatedBrand && info.typosquatDistance !== undefined) {
    findings.push({
      id: 'typosquatting',
      layer: 1,
      title: `Typosquatting imitando ${info.impersonatedBrand.brand}`,
      detail: `O domínio raiz "${info.rootDomain}" tem grafia quase idêntica (distância ${info.typosquatDistance}) ao site oficial "${info.impersonatedBrand.domains[0]}".`,
      points: 45,
      severity: 'critical',
    });
  } else if (info.impersonatedBrand) {
    findings.push({
      id: 'brand-in-fake-domain',
      layer: 1,
      title: `Marca "${info.impersonatedBrand.brand}" fora do Domínio Oficial`,
      detail: `A URL cita "${info.impersonatedBrand.brand}", mas o domínio raiz real (eTLD+1) é "${info.rootDomain}" e não "${info.impersonatedBrand.domains[0]}".`,
      points: 45,
      severity: 'critical',
    });
  }

  if (info.isHighAbuseTld) {
    findings.push({
      id: 'high-abuse-tld',
      layer: 1,
      title: `Terminação (.${info.publicSuffix}) de Alto Abuso em Fraudes`,
      detail: `Domínios terminados em .${info.publicSuffix} são baratos e amplamente usados em golpes efêmeros no Brasil.`,
      points: 15,
      severity: 'warning',
    });
  }

  const lowerFull = `${info.hostname}${info.pathname}`.toLowerCase();
  const matchedSlug = SUSPICIOUS_PATH_SLUGS.find((slug) => lowerFull.includes(slug));
  if (matchedSlug) {
    findings.push({
      id: 'urgency-scam-slug',
      layer: 1,
      title: `Termo de Urgência/Cobrança na URL ("${matchedSlug}")`,
      detail: 'Golpes usam palavras de bloqueio, taxa alfandegária ou regularização urgente em domínios externos.',
      points: 15,
      severity: 'warning',
    });
  }

  return findings;
}

/**
 * Busca rápida (< 1 ms) na Allowlist Oficial a partir da intenção falada ou digitada pelo usuário.
 */
export function matchOfficialBrandsByQuery(query: string): OfficialBrandEntry[] {
  const norm = query
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();

  if (!norm) return [];

  const scored = OFFICIAL_ALLOWLIST.map((entry) => {
    let score = 0;
    const brandNorm = entry.brand
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase();

    if (norm.includes(brandNorm) || brandNorm.includes(norm)) {
      score += 50;
    }

    for (const kw of entry.keywords) {
      const kwNorm = kw
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .toLowerCase();
      if (norm === kwNorm) score += 80;
      else if (norm.includes(kwNorm)) score += 35;
      else {
        const words = kwNorm.split(/\s+/).filter((w) => w.length >= 3);
        const hits = words.filter((w) => norm.includes(w)).length;
        if (hits > 0) score += hits * 12;
      }
    }

    return { entry, score };
  })
    .filter((item) => item.score >= 20)
    .sort((a, b) => b.score - a.score);

  return scored.slice(0, 4).map((s) => s.entry);
}
