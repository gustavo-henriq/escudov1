# 🛡️ EscudoBR — Busca Segura por Voz (`gemini-3.8-live`) & Anti-Golpe em 4 Camadas

Aplicação web full-stack projetada para **rodar no Google AI Studio** (com deploy de 1 clique no **Google Cloud Run**) ou localmente, permitindo que qualquer usuário brasileiro **pesquise por voz ou texto** e acesse serviços digitais com proteção contra phishing, boletos/sites falsos e golpes de Pix.

---

## ✨ Arquitetura Implementada

```text
Entrada por Voz (Gemini 3.8 Live) ou Texto (Busca / URL / Código Pix)
   │
   ├─► Se for Pesquisa ("2ª via Enel", "rastrear Correios"):
   │      Allowlist Oficial (<1 ms) + Gemini 3.8 Flash (Google Search Grounding)
   │      ──► Audita cada link retornado antes de exibir o botão "Acessar"!
   │
   └─► Pipeline Anti-Golpe em Cascata de 4 Camadas:
          ├─► [Camada 0: Allowlist + eTLD+1 via tldts (<1 ms)] ──► Oficial? ──► ✅ LIBERA (custo zero)
          ├─► [Camada 1: Léxico + RDAP (.br / global) + Google Safe Browsing API] ──► Hit? ──► 🚨 BLOQUEIA
          ├─► [Camada 2: HTML/DOM + Decoder Pix EMV (Tag 59 + CRC16) + CNPJ BrasilAPI] ──► Divergência? ──► 🚨 BLOQUEIA
          └─► [Camada 3: Gemini 3.8 Flash Structured Output] ──► Julga casos cinzentos + explicação clara + link oficial
```

### Principais Diferenciais
1. **Pesquisa por Voz com `gemini-3.8-live` (`@google/genai` `v1beta`)**:
   - Captura áudio PCM 16kHz mono via Web Audio API, envia via `session.sendRealtimeInput`, usa `inputAudioTranscription` com vocabulário brasileiro (`Pix`, `Gov.br`, `CPF`, `Enel`, `Sabesp`, `Correios`, `Detran`, `Nubank`, `Itaú`...) e dispara a pesquisa automaticamente ao pausar a fala.
   - Lê alertas graves de golpe em voz alta para acessibilidade imediata.
2. **Desmascaramento de Subdomínios Falsos (`tldts` Public Suffix List)**:
   - Em `https://gov.br.regularizacao-cpf.top/login`, extrai `rootDomain = regularizacao-cpf.top` em `< 1 ms`.
3. **RDAP Oficial Gratuito (`rdap.registro.br` + `rdap.org`)**:
   - Verifica a idade real do domínio (`< 15 dias` = alerta crítico) e titular/CNPJ em domínios `.br`.
4. **Google Safe Browsing API v4 (`threatMatches:find`)**:
   - Integração oficial com suporte a chave no servidor (`.env`) ou configurável diretamente no modal **APIs** da interface.
5. **Raio-X Matemático de Pix Copia e Cola (BR Code / Banco Central)**:
   - Decodifica tags TLV (`Tag 59` Nome Real do Recebedor, `Tag 60` Cidade, `Tag 54` Valor, `Tag 26` Chave/PSP) e valida assinatura `CRC16-CCITT (0x1021)` sem precisar de API bancária.

---

## 🚀 Como Rodar Localmente

```bash
# 1. Instalar dependências
npm install

# 2. Configurar variáveis de ambiente (opcional p/ teste inicial)
cp .env.example .env
# Preencha GEMINI_API_KEY e, opcionalmente, SAFE_BROWSING_API_KEY

# 3. Iniciar servidor full-stack (Express + Vite em http://localhost:3000)
npm run dev
```

### Rodar Testes Automatizados e Build
```bash
npm test
npm run typecheck
npm run build
```

---

## ☁️ Como Colocar Online no Google AI Studio & Cloud Run

Este repositório segue nativamente o padrão full-stack do **Google AI Studio Build**:
- [`metadata.json`](./metadata.json) já solicita `"microphone"` e `"clipboard-read"` em `requestFramePermissions` para que o microfone funcione dentro do preview do AI Studio.
- [`server.ts`](./server.ts) unifica Express + Vite na porta `3000` / `process.env.PORT` e inclui [`Dockerfile`](./Dockerfile) pronto para **Deploy to Cloud Run**.

1. Abra o [Google AI Studio](https://aistudio.google.com/) → **Build** → importe os arquivos deste repositório (ou conecte o repositório GitHub).
2. A variável `GEMINI_API_KEY` já é injetada automaticamente pelo Google AI Studio.
3. Para ativar a **Google Safe Browsing API** em produção:
   - Ative a *Safe Browsing API* no Google Cloud Console;
   - Cole sua chave clicando no botão **APIs** no topo do app (ou defina `SAFE_BROWSING_API_KEY` nas variáveis do Cloud Run).
4. Clique em **Deploy to Cloud Run** no canto superior direito do Google AI Studio para publicar com URL HTTPS pública!
