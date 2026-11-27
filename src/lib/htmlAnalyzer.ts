import { OFFICIAL_ALLOWLIST } from '../data/allowlist';
import { auditCnpjWithBrasilApi, extractCnpjsFromText } from './cnpjChecker';
import {
  doesPixReceiverMismatchBrand,
  extractPixPayloadsFromText,
} from './pixParser';
import type {
  DomainParseInfo,
  OfficialBrandEntry,
  PageInspectionResult,
} from '../types/security';

function extractTagText(html: string, tagName: string): string | undefined {
  const regex = new RegExp(`<${tagName}[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const match = html.match(regex);
  if (!match?.[1]) return undefined;
  return match[1]
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 220);
}

function extractMetaDescription(html: string): string | undefined {
  const match =
    html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i);
  return match?.[1]?.trim().slice(0, 260);
}

function detectSensitiveFields(html: string): string[] {
  const found = new Set<string>();
  const lower = html.toLowerCase();

  if (
    /<input[^>]*(cpf|cadastro de pessoa)/i.test(html) ||
    /placeholder=["'][^"']*cpf/i.test(html)
  ) {
    found.add('cpf');
  }
  if (/<input[^>]*type=["']password["']/i.test(html) || /senha/i.test(lower) && /<form/i.test(html)) {
    found.add('senha');
  }
  if (
    /<input[^>]*(cartao|card|cc-number|cvv)/i.test(html) ||
    /n[uú]mero do cart[aã]o/i.test(lower)
  ) {
    found.add('cartão de crédito');
  }
  if (lower.includes('000201') || /pix copia e cola/i.test(lower)) {
    found.add('pagamento pix');
  }

  return Array.from(found);
}

function detectClaimedBrandInContent(textSample: string): OfficialBrandEntry | undefined {
  const norm = textSample
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();

  for (const entry of OFFICIAL_ALLOWLIST) {
    const brandClean = entry.brand
      .split('(')[0]
      .split('/')[0]
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .trim()
      .toLowerCase();

    if (brandClean.length >= 4) {
      const regex = new RegExp(`(^|[^a-z0-9])${brandClean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z0-9]|$)`, 'i');
      if (regex.test(norm)) {
        return entry;
      }
    }
  }
  return undefined;
}

/**
 * Analisa o HTML coletado na Camada 2:
 * - Divergência Marca Oficial no HTML × Domínio Raiz (+55 pts)
 * - Formulários sensíveis (CPF, senha, cartão, Pix)
 * - Extração e auditoria de Pix Copia e Cola (Tag 59 vs Marca) (+60 pts)
 * - Extração e auditoria de CNPJ via BrasilAPI
 */
export async function inspectHtmlContent(
  html: string,
  domainInfo: DomainParseInfo,
  source: 'backend_fetch' | 'simulated_demo',
  finalUrl?: string,
  redirectChain?: string[]
): Promise<PageInspectionResult> {
  const pageTitle = extractTagText(html, 'title');
  const h1Text = extractTagText(html, 'h1');
  const metaDescription = extractMetaDescription(html);

  const visibleSummary = [pageTitle, h1Text, metaDescription].filter(Boolean).join(' | ');
  const detectedBrandInHtml =
    detectClaimedBrandInContent(visibleSummary) || domainInfo.impersonatedBrand;

  const brandDomainMismatch = Boolean(
    detectedBrandInHtml &&
      !domainInfo.isOfficialAllowlist &&
      !detectedBrandInHtml.domains.includes(domainInfo.rootDomain)
  );

  const asksSensitiveData = detectSensitiveFields(html);
  const extractedPixCodes = extractPixPayloadsFromText(html);

  const pixReceiverMismatch = extractedPixCodes.some((pix) =>
    doesPixReceiverMismatchBrand(pix, detectedBrandInHtml)
  );

  const rawCnpjs = extractCnpjsFromText(html);
  const extractedCnpjs = await Promise.all(
    rawCnpjs.map((cnpj) => auditCnpjWithBrasilApi(cnpj))
  );

  return {
    inspected: true,
    source,
    finalUrl,
    redirectChain,
    pageTitle,
    h1Text,
    metaDescription,
    asksSensitiveData,
    detectedBrandInHtml,
    brandDomainMismatch,
    extractedPixCodes,
    pixReceiverMismatch,
    extractedCnpjs,
  };
}
