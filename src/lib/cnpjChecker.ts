import type { CnpjAuditResult } from '../types/security';

export function formatCnpj(digits: string): string {
  const clean = digits.replace(/\D/g, '').slice(0, 14);
  if (clean.length !== 14) return digits;
  return `${clean.slice(0, 2)}.${clean.slice(2, 5)}.${clean.slice(5, 8)}/${clean.slice(8, 12)}-${clean.slice(12, 14)}`;
}

/**
 * Validação matemática oficial dos dígitos verificadores do CNPJ (Módulo 11).
 */
export function isValidCnpjChecksum(raw: string): boolean {
  const cnpj = raw.replace(/\D/g, '');
  if (cnpj.length !== 14 || /^(\d)\1{13}$/.test(cnpj)) return false;

  const calcDigit = (base: string, weights: number[]) => {
    const sum = base
      .split('')
      .reduce((acc, digit, idx) => acc + parseInt(digit, 10) * weights[idx], 0);
    const mod = sum % 11;
    return mod < 2 ? 0 : 11 - mod;
  };

  const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];

  const d1 = calcDigit(cnpj.slice(0, 12), w1);
  const d2 = calcDigit(cnpj.slice(0, 12) + d1.toString(), w2);

  return cnpj.endsWith(`${d1}${d2}`);
}

export function extractCnpjsFromText(text: string): string[] {
  const regex = /\b\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}\b/g;
  const matches = text.match(regex) || [];
  const unique = new Set<string>();
  for (const m of matches) {
    unique.add(m.replace(/\D/g, ''));
  }
  return Array.from(unique).slice(0, 3);
}

/**
 * Consulta gratuita na BrasilAPI para validar situação cadastral, idade do CNPJ e CNAE.
 */
export async function auditCnpjWithBrasilApi(rawCnpj: string): Promise<CnpjAuditResult> {
  const digits = rawCnpj.replace(/\D/g, '');
  const formattedCnpj = formatCnpj(digits);
  const checksumValid = isValidCnpjChecksum(digits);

  if (!checksumValid) {
    return {
      cnpj: digits,
      formattedCnpj,
      checksumValid: false,
      checkedOnline: false,
      isSuspicious: true,
      suspicionReasons: ['CNPJ com dígitos verificadores matematicamente inválidos (falso).'],
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3200);
    const res = await fetch(`https://brasilapi.com.br/api/cnpj/v1/${digits}`, {
      signal: controller.signal,
      headers: { Accept: 'application/json' },
    });
    clearTimeout(timer);

    if (!res.ok) {
      return {
        cnpj: digits,
        formattedCnpj,
        checksumValid: true,
        checkedOnline: true,
        isSuspicious: res.status === 404,
        suspicionReasons:
          res.status === 404
            ? ['CNPJ não encontrado na base da Receita Federal (BrasilAPI).']
            : [],
      };
    }

    const data = await res.json();
    const situacao = String(data.descricao_situacao_cadastral || '').toUpperCase();
    const inicioStr: string | undefined = data.data_inicio_atividade;
    let companyAgeDays: number | undefined;

    if (inicioStr) {
      const startMs = new Date(inicioStr).getTime();
      if (!Number.isNaN(startMs)) {
        companyAgeDays = Math.max(0, Math.floor((Date.now() - startMs) / 86_400_000));
      }
    }

    const suspicionReasons: string[] = [];
    if (situacao && situacao !== 'ATIVA') {
      suspicionReasons.push(`CNPJ consta como "${situacao}" na Receita Federal.`);
    }
    if (companyAgeDays !== undefined && companyAgeDays < 60) {
      suspicionReasons.push(`Empresa recém-aberta há apenas ${companyAgeDays} dias.`);
    }

    return {
      cnpj: digits,
      formattedCnpj,
      checksumValid: true,
      checkedOnline: true,
      razaoSocial: data.razao_social,
      nomeFantasia: data.nome_fantasia,
      situacaoCadastral: situacao || 'DESCONHECIDA',
      dataInicioAtividade: inicioStr,
      companyAgeDays,
      cnaeDescricao: data.cnae_fiscal_descricao,
      isSuspicious: suspicionReasons.length > 0,
      suspicionReasons,
    };
  } catch {
    return {
      cnpj: digits,
      formattedCnpj,
      checksumValid: true,
      checkedOnline: false,
      isSuspicious: false,
      suspicionReasons: [],
    };
  }
}
