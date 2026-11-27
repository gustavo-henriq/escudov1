import { describe, expect, it } from 'vitest';
import { analyzeDomain } from '../src/lib/domainAnalyzer';
import { isValidCnpjChecksum } from '../src/lib/cnpjChecker';
import {
  buildSamplePixEmv,
  doesPixReceiverMismatchBrand,
  parsePixEmv,
} from '../src/lib/pixParser';
import {
  auditStandalonePix,
  auditUrlPipeline,
  classifyUserInput,
} from '../src/lib/pipeline';
import { OFFICIAL_ALLOWLIST } from '../src/data/allowlist';

describe('EscudoBR — Pipeline Anti-Golpe de 4 Camadas', () => {
  it('Camada 0: libera instantaneamente domínios oficiais legítimos (score 0)', async () => {
    const report = await auditUrlPipeline('https://www.correios.com.br/enviar');
    expect(report.score).toBe(0);
    expect(report.riskLevel).toBe('SAFE');
    expect(report.domainInfo?.isOfficialAllowlist).toBe(true);
    expect(report.layers[1].status).toBe('skipped');
  });

  it('Camada 0 + 1: desmascara truque de subdomínio gov.br em TLD malicioso (.top)', () => {
    const info = analyzeDomain('https://gov.br.regularizacao-cpf.top/login');
    expect(info.rootDomain).toBe('regularizacao-cpf.top');
    expect(info.isOfficialAllowlist).toBe(false);
    expect(info.impersonatedBrand?.id).toBe('gov-br');
    expect(info.isHighAbuseTld).toBe(true);
  });

  it('Camada 1: detecta typosquatting (Levenshtein <= 2) contra grandes marcas', () => {
    const info = analyzeDomain('https://mercaddolivre.com.br/oferta');
    expect(info.isOfficialAllowlist).toBe(false);
    expect(info.impersonatedBrand?.id).toBe('mercado-livre');
    expect(info.typosquatDistance).toBeLessThanOrEqual(2);
  });

  it('Camada 1: bloqueia imediatamente URLs reportadas no Google Safe Browsing (+100 pts)', async () => {
    const report = await auditUrlPipeline(
      'https://testsafebrowsing.appspot.com/s/phishing.html'
    );
    expect(report.score).toBe(100);
    expect(report.riskLevel).toBe('HIGH');
    expect(report.recommendedAction).toBe('BLOCK_AND_REDIRECT');
  });

  it('Camada 2: decodifica Pix Copia e Cola (BR Code EMV + CRC16) e prova divergência de recebedor', () => {
    const rawPix = buildSamplePixEmv({
      pixKey: 'lucas.golpe@email.com',
      receiverName: 'LUCAS PEREIRA PAGAMENTOS',
      city: 'CURITIBA',
      amount: '89.90',
    });

    const decoded = parsePixEmv(rawPix);
    expect(decoded.isValidFormat).toBe(true);
    expect(decoded.crcValid).toBe(true);
    expect(decoded.receiverName).toBe('LUCAS PEREIRA PAGAMENTOS');
    expect(decoded.amount).toBe('89.90');

    const enelBrand = OFFICIAL_ALLOWLIST.find((b) => b.id === 'enel')!;
    expect(doesPixReceiverMismatchBrand(decoded, enelBrand)).toBe(true);
  });

  it('Camada 2: valida matematicamente dígitos verificadores de CNPJ (Módulo 11)', () => {
    // CNPJ real do Banco do Brasil: 00.000.000/0001-91
    expect(isValidCnpjChecksum('00.000.000/0001-91')).toBe(true);
    expect(isValidCnpjChecksum('11.222.333/0001-99')).toBe(false);
  });

  it('Pipeline Completo: bloqueia falsa taxa dos Correios com Pix divergente e sugere link oficial', async () => {
    const report = await auditUrlPipeline(
      'https://rastreio-correios-taxa.shop/pagar',
      { enableGeminiLayer3: false }
    );
    expect(report.riskLevel).toBe('HIGH');
    expect(report.score).toBeGreaterThanOrEqual(85);
    expect(report.safeOfficialUrl).toBe('https://www.correios.com.br');
    expect(report.pageInspection?.pixReceiverMismatch).toBe(true);
  });

  it('Classifica corretamente entrada entre busca por voz/texto, URL e Pix Copia e Cola', () => {
    const pix = buildSamplePixEmv({
      pixKey: '12345678909',
      receiverName: 'PAGAMENTOS DIGITAIS INTERM',
      city: 'SAO PAULO',
    });
    expect(classifyUserInput(pix)).toBe('pix');
    expect(classifyUserInput('segunda via conta de luz enel')).toBe('search');
    expect(classifyUserInput('correios.com.br')).toBe('url');

    return auditStandalonePix(pix, 'Correios').then((res) => {
      expect(res.riskLevel).toBe('HIGH');
    });
  });
});
