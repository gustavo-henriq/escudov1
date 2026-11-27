import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import {
  generateGeminiVerdictDirect,
  runGeminiGroundedSearchDirect,
} from './src/lib/geminiService';
import { checkGoogleSafeBrowsing } from './src/lib/networkSignals';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function isPrivateOrUnsafeHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  if (
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '0.0.0.0' ||
    h === '::1' ||
    h.endsWith('.local') ||
    h.endsWith('.internal')
  ) {
    return true;
  }
  // Bloqueia faixas privadas IPv4 (SSRF protection)
  if (
    /^10\./.test(h) ||
    /^192\.168\./.test(h) ||
    /^169\.254\./.test(h) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(h)
  ) {
    return true;
  }
  return false;
}

/**
 * Segue até 6 redirecionamentos 301/302 com segurança anti-SSRF e captura os primeiros 250KB do HTML
 * para alimentar a Camada 2 sem bloqueio de CORS no navegador.
 */
async function unshortenAndFetchHtml(initialUrl: string): Promise<{
  finalUrl: string;
  redirectChain: string[];
  html: string;
}> {
  let currentUrl = initialUrl;
  const redirectChain: string[] = [initialUrl];

  for (let hop = 0; hop < 6; hop++) {
    const parsed = new URL(currentUrl);
    if (!['http:', 'https:'].includes(parsed.protocol) || isPrivateOrUnsafeHost(parsed.hostname)) {
      throw new Error('Host bloqueado por política anti-SSRF.');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3200);
    const res = await fetch(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) EscudoBR-SecurityAudit/1.0',
        Accept: 'text/html,application/xhtml+xml',
      },
    });
    clearTimeout(timer);

    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get('location');
      if (!location) break;
      const nextUrl = new URL(location, currentUrl).toString();
      redirectChain.push(nextUrl);
      currentUrl = nextUrl;
      continue;
    }

    const contentType = res.headers.get('content-type') || '';
    if (!contentType.includes('text/html') && !contentType.includes('application/xhtml')) {
      return { finalUrl: currentUrl, redirectChain, html: '' };
    }

    const reader = res.body?.getReader();
    if (!reader) {
      const text = await res.text();
      return { finalUrl: currentUrl, redirectChain, html: text.slice(0, 250_000) };
    }

    const decoder = new TextDecoder('utf-8');
    let html = '';
    let totalBytes = 0;
    while (totalBytes < 250_000) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      totalBytes += value.byteLength;
      html += decoder.decode(value, { stream: true });
    }
    await reader.cancel().catch(() => {});
    return { finalUrl: currentUrl, redirectChain, html };
  }

  return { finalUrl: currentUrl, redirectChain, html: '' };
}

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;

  // Permite microfone e clipboard dentro do iframe de preview do Google AI Studio
  app.use((_req, res, next) => {
    res.setHeader(
      'Permissions-Policy',
      'microphone=*, clipboard-read=*'
    );
    next();
  });

  app.use(express.json({ limit: '512kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      backendActive: true,
      hasServerGeminiKey: Boolean(process.env.GEMINI_API_KEY),
      hasServerSafeBrowsingKey: Boolean(process.env.SAFE_BROWSING_API_KEY),
    });
  });

  // Fornece a chave ao WebSocket do Gemini 3.8 Live quando hospedado no ambiente Google AI Studio
  app.get('/api/live-token', (_req, res) => {
    res.json({
      apiKey: process.env.GEMINI_API_KEY || '',
    });
  });

  app.post('/api/inspect-url', async (req, res) => {
    const rawUrl = String(req.body?.url || '').trim();
    if (!rawUrl) {
      res.status(400).json({ error: 'URL obrigatória' });
      return;
    }
    try {
      const result = await unshortenAndFetchHtml(rawUrl);
      res.json(result);
    } catch (err) {
      res.status(200).json({
        finalUrl: rawUrl,
        redirectChain: [rawUrl],
        html: '',
        error: err instanceof Error ? err.message : 'Falha ao inspecionar página',
      });
    }
  });

  app.post('/api/safe-browsing', async (req, res) => {
    const url = String(req.body?.url || '').trim();
    const apiKey = String(req.body?.apiKey || process.env.SAFE_BROWSING_API_KEY || '').trim();
    if (!url) {
      res.status(400).json({ error: 'URL obrigatória' });
      return;
    }
    const result = await checkGoogleSafeBrowsing(url, apiKey);
    res.json(result);
  });

  app.post('/api/verdict', async (req, res) => {
    const dossier = req.body?.dossier;
    if (!dossier) {
      res.status(400).json({ error: 'Dossiê obrigatório' });
      return;
    }
    const verdict = await generateGeminiVerdictDirect(
      dossier,
      process.env.GEMINI_API_KEY || ''
    );
    res.json(verdict);
  });

  app.post('/api/grounded-search', async (req, res) => {
    const query = String(req.body?.query || '').trim();
    if (!query) {
      res.status(400).json({ error: 'Query obrigatória' });
      return;
    }
    const output = await runGeminiGroundedSearchDirect(
      query,
      process.env.GEMINI_API_KEY || ''
    );
    if (!output) {
      res.status(204).end();
      return;
    }
    res.json(output);
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`🛡️ EscudoBR rodando em http://localhost:${PORT}`);
  });
}

startServer();
