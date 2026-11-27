import { buildSamplePixEmv } from '../lib/pixParser';
import type { RdapResult } from '../types/security';

export interface SimulatedSiteFixture {
  hostname: string;
  simulatedRdap: RdapResult;
  simulatedHtml: string;
}

export const FAKE_CORREIOS_PIX = buildSamplePixEmv({
  pixKey: '49.812.309/0001-77',
  receiverName: 'PAGAMENTOS DIGITAIS INTERM',
  city: 'SAO PAULO',
  amount: '57.80',
  txId: 'TAXAALFANDEGA99',
});

export const FAKE_ENEL_PIX = buildSamplePixEmv({
  pixKey: 'lucas.pereira.pag@gmail.com',
  receiverName: 'LUCAS PEREIRA PAGAMENTOS',
  city: 'CURITIBA',
  amount: '148.90',
  txId: 'FATURALUZ02',
});

/**
 * Cenários de golpes brasileiros efêmeros (< 48h de vida) para teste imediato em 1 clique na interface,
 * demonstrando todas as 4 camadas mesmo para domínios já derrubados ou fictícios.
 */
export const DEMO_SCENARIOS_BY_HOST: Record<string, SimulatedSiteFixture> = {
  'rastreio-correios-taxa.shop': {
    hostname: 'rastreio-correios-taxa.shop',
    simulatedRdap: {
      checked: true,
      source: 'simulated',
      createdAt: new Date(Date.now() - 2 * 86_400_000).toISOString(),
      domainAgeDays: 2,
      ownerName: 'Privacy Protected / Namecheap',
    },
    simulatedHtml: `
      <html>
        <head>
          <title>Correios - Liberação Alfandegária de Encomenda Retida</title>
          <meta name="description" content="Minhas Importações Correios: pague a taxa postal via Pix para liberar seu objeto." />
        </head>
        <body>
          <h1>Correios - Aviso de Objeto Retido na Alfândega</h1>
          <form>
            <input name="cpf" placeholder="Digite seu CPF" />
            <input name="cep" placeholder="CEP de entrega" />
          </form>
          <div class="pix-box">
            <p>Pix Copia e Cola para liberação imediata (R$ 57,80):</p>
            <textarea>${FAKE_CORREIOS_PIX}</textarea>
          </div>
          <footer>CNPJ: 11.222.333/0001-99</footer>
        </body>
      </html>
    `,
  },
  'regularizacao-cpf.top': {
    hostname: 'regularizacao-cpf.top',
    simulatedRdap: {
      checked: true,
      source: 'simulated',
      createdAt: new Date(Date.now() - 1 * 86_400_000).toISOString(),
      domainAgeDays: 1,
      ownerName: 'Redacted for Privacy',
    },
    simulatedHtml: `
      <html>
        <head>
          <title>Gov.br - Receita Federal: Regularização de CPF Suspenso</title>
          <meta name="description" content="Evite o bloqueio das suas contas bancárias e chaves Pix. Regularize seu CPF no Gov.br." />
        </head>
        <body>
          <h1>Gov.br — Aviso de Pendência na Receita Federal</h1>
          <form>
            <input type="text" name="cpf" placeholder="CPF do Titular" />
            <input type="password" name="senha_gov" placeholder="Senha Gov.br" />
          </form>
        </body>
      </html>
    `,
  },
  '2via-enel-sp.xyz': {
    hostname: '2via-enel-sp.xyz',
    simulatedRdap: {
      checked: true,
      source: 'simulated',
      createdAt: new Date(Date.now() - 5 * 86_400_000).toISOString(),
      domainAgeDays: 5,
      ownerName: 'Domains By Proxy LLC',
    },
    simulatedHtml: `
      <html>
        <head>
          <title>Enel Distribuição SP - Segunda Via Rápida de Conta de Luz</title>
        </head>
        <body>
          <h1>Agência Virtual Enel — Emitir 2ª Via com Pix</h1>
          <form>
            <input name="cpf" placeholder="CPF do titular da instalação" />
          </form>
          <p>Código Pix Copia e Cola da Fatura Vencida:</p>
          <code>${FAKE_ENEL_PIX}</code>
        </body>
      </html>
    `,
  },
  'mercaddolivre-ofertas.site': {
    hostname: 'mercaddolivre-ofertas.site',
    simulatedRdap: {
      checked: true,
      source: 'simulated',
      createdAt: new Date(Date.now() - 9 * 86_400_000).toISOString(),
      domainAgeDays: 9,
      ownerName: 'WhoisGuard Protected',
    },
    simulatedHtml: `
      <html>
        <head>
          <title>Mercado Livre - Queima de Estoque Aniversário 80% OFF</title>
        </head>
        <body>
          <h1>Mercado Livre Oficial — Promoção Relâmpago</h1>
          <form>
            <input name="cpf" placeholder="CPF" />
            <input name="numero_cartao" placeholder="Número do Cartão de Crédito" />
            <input name="cvv" placeholder="CVV" />
          </form>
        </body>
      </html>
    `,
  },
};

export interface DemoQuickExample {
  label: string;
  badge: string;
  value: string;
  description: string;
}

export const QUICK_DEMO_EXAMPLES: DemoQuickExample[] = [
  {
    label: 'Busca Segura: "2ª via conta Enel"',
    badge: 'Busca IA + Allowlist',
    value: 'segunda via conta de luz Enel',
    description: 'Pesquisa natural que retorna o canal oficial verificado da Enel.',
  },
  {
    label: 'Golpe Subdomínio Gov.br',
    badge: 'Camada 0 + 1',
    value: 'https://gov.br.regularizacao-cpf.top/login',
    description: 'Desmascara truque de subdomínio falso (eTLD+1 = regularizacao-cpf.top).',
  },
  {
    label: 'Golpe Taxa Correios + Pix Falso',
    badge: 'Camada 2 (Pix EMV)',
    value: 'https://rastreio-correios-taxa.shop/pagar',
    description: 'Detecta página falsa de alfândega + Pix indo para recebedor divergente.',
  },
  {
    label: 'Auditar Código Pix Copia e Cola',
    badge: 'Raio-X BR Code',
    value: FAKE_ENEL_PIX,
    description: 'Decodifica Tag 59 (Recebedor), Cidade, Valor e CRC16 matematicamente.',
  },
  {
    label: 'Teste Google Safe Browsing',
    badge: 'API Google Hit',
    value: 'https://testsafebrowsing.appspot.com/s/phishing.html',
    description: 'URL oficial de teste de phishing do Google Safe Browsing (+100 pts).',
  },
  {
    label: 'Site Oficial: Correios',
    badge: 'Camada 0 (<1ms)',
    value: 'https://www.correios.com.br',
    description: 'Liberação instantânea com custo zero na Allowlist Oficial.',
  },
];
