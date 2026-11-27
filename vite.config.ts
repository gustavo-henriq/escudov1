import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  return {
    plugins: [react(), tailwindcss()],
    define: {
      // Compatibilidade direta com o Google AI Studio Preview (injeta GEMINI_API_KEY quando rodando sem backend)
      'process.env.GEMINI_API_KEY': JSON.stringify(env.GEMINI_API_KEY || process.env.GEMINI_API_KEY || ''),
      'process.env.SAFE_BROWSING_API_KEY': JSON.stringify(
        env.SAFE_BROWSING_API_KEY || process.env.SAFE_BROWSING_API_KEY || ''
      ),
    },
    server: {
      port: 3000,
      host: '0.0.0.0',
    },
  };
});
