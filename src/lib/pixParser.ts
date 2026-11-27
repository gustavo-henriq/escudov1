import type { OfficialBrandEntry, PixEmvDecoded } from '../types/security';

/**
 * Calcula o CRC16-CCITT (polinômio 0x1021, valor inicial 0xFFFF) oficial do BR Code (Banco Central).
 */
export function computePixCrc16(payloadWithoutCrcValue: string): string {
  let crc = 0xffff;
  for (let i = 0; i < payloadWithoutCrcValue.length; i++) {
    crc ^= payloadWithoutCrcValue.charCodeAt(i) << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

function parseTlvMap(raw: string): Record<string, string> {
  const map: Record<string, string> = {};
  let i = 0;
  while (i + 4 <= raw.length) {
    const tag = raw.slice(i, i + 2);
    const lenStr = raw.slice(i + 2, i + 4);
    if (!/^\d{2}$/.test(lenStr)) {
      break;
    }
    const len = parseInt(lenStr, 10);
    if (i + 4 + len > raw.length) {
      break;
    }
    map[tag] = raw.slice(i + 4, i + 4 + len);
    i += 4 + len;
  }
  return map;
}

/**
 * Gera um BR Code (Pix Copia e Cola) válido com CRC16 real para testes e demonstrações.
 */
export function buildSamplePixEmv(params: {
  pixKey: string;
  receiverName: string;
  city: string;
  amount?: string;
  txId?: string;
}): string {
  const tlv = (tag: string, value: string) =>
    `${tag}${value.length.toString().padStart(2, '0')}${value}`;

  const merchantAccount =
    tlv('00', 'br.gov.bcb.pix') + tlv('01', params.pixKey);

  const receiverClean = params.receiverName.slice(0, 25).toUpperCase();
  const cityClean = params.city.slice(0, 15).toUpperCase();
  const txIdField = tlv('05', params.txId || '***');

  let payload =
    tlv('00', '01') +
    tlv('26', merchantAccount) +
    tlv('52', '0000') +
    tlv('53', '986') +
    (params.amount ? tlv('54', params.amount) : '') +
    tlv('58', 'BR') +
    tlv('59', receiverClean) +
    tlv('60', cityClean) +
    tlv('62', txIdField) +
    '6304';

  return payload + computePixCrc16(payload);
}

/**
 * Decodifica strings Pix Copia e Cola (padrão EMV / BR Code do Banco Central do Brasil).
 */
export function parsePixEmv(input: string): PixEmvDecoded {
  const cleaned = input.trim().replace(/[\r\n\t]+/g, '');
  if (!cleaned.startsWith('000201') || cleaned.length < 30) {
    return {
      raw: cleaned,
      isValidFormat: false,
      crcValid: false,
    };
  }

  const rootMap = parseTlvMap(cleaned);
  const accountMap = rootMap['26'] ? parseTlvMap(rootMap['26']) : {};
  const additionalMap = rootMap['62'] ? parseTlvMap(rootMap['62']) : {};

  let crcValid = false;
  const crcVal = rootMap['63'];
  if (crcVal && crcVal.length === 4 && cleaned.endsWith(`6304${crcVal}`)) {
    const payloadUpTo6304 = cleaned.slice(0, cleaned.length - 4);
    const expectedCrc = computePixCrc16(payloadUpTo6304);
    crcValid = crcVal.toUpperCase() === expectedCrc;
  }

  return {
    raw: cleaned,
    isValidFormat: rootMap['00'] === '01' && Boolean(rootMap['59']),
    crcValid,
    payloadFormatIndicator: rootMap['00'],
    gui: accountMap['00'],
    pixKey: accountMap['01'],
    description: accountMap['02'],
    dynamicUrl: accountMap['25'],
    merchantCategoryCode: rootMap['52'],
    currency: rootMap['53'],
    amount: rootMap['54'],
    countryCode: rootMap['58'],
    receiverName: rootMap['59'],
    receiverCity: rootMap['60'],
    txId: additionalMap['05'],
  };
}

/**
 * Extrai todos os códigos Pix Copia e Cola encontrados no HTML ou texto.
 */
export function extractPixPayloadsFromText(text: string): PixEmvDecoded[] {
  const normalized = text.replace(/[\r\n\t]+/g, '');
  const matches =
    normalized.match(/000201[0-9A-Za-z.*\-_/@:$%+ ]{25,420}?6304[0-9A-Fa-f]{4}/g) || [];
  const results: PixEmvDecoded[] = [];
  const seen = new Set<string>();

  for (const candidate of matches) {
    const decoded = parsePixEmv(candidate);
    if (decoded.isValidFormat && !seen.has(decoded.raw)) {
      seen.add(decoded.raw);
      results.push(decoded);
    }
  }
  return results;
}

function normalizeText(value: string): string {
  return value
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toUpperCase()
    .trim();
}

/**
 * Verifica se o recebedor real do Pix (Tag 59) diverge da marca oficial exibida na página.
 */
export function doesPixReceiverMismatchBrand(
  pix: PixEmvDecoded,
  brand?: OfficialBrandEntry
): boolean {
  if (!pix.receiverName || !brand) return false;
  const receiverNorm = normalizeText(pix.receiverName);

  const matchesExpected = brand.expectedReceiverTokens.some((token) =>
    receiverNorm.includes(normalizeText(token))
  );
  return !matchesExpected;
}
