import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUpRight,
  BookOpenCheck,
  ClipboardPaste,
  Loader2,
  Mic,
  MicOff,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import { OFFICIAL_ALLOWLIST } from './data/allowlist';
import { QUICK_DEMO_EXAMPLES } from './data/demoScenarios';
import { AuditReportCard } from './components/AuditReportCard';
import { SafeSearchResults } from './components/SafeSearchResults';
import { SettingsModal } from './components/SettingsModal';
import {
  GeminiLiveVoiceController,
  type VoiceStatus,
} from './lib/liveVoiceClient';
import {
  auditStandalonePix,
  auditUrlPipeline,
  classifyUserInput,
  executeSafeVoiceOrTextSearch,
} from './lib/pipeline';
import type {
  AppSettings,
  PipelineAuditReport,
  SafeSearchResponse,
} from './types/security';

const STORAGE_SETTINGS_KEY = 'escudobr_settings_v1';

const DEFAULT_SETTINGS: AppSettings = {
  safeBrowsingApiKey: '',
  geminiApiKeyOverride: '',
  voiceAlertsEnabled: true,
  autoSubmitVoice: true,
};

export function App() {
  const [query, setQuery] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [voiceStatus, setVoiceStatus] = useState<VoiceStatus>('idle');
  const [voiceStatusText, setVoiceStatusText] = useState('');
  const [auditReport, setAuditReport] = useState<PipelineAuditReport | null>(null);
  const [searchResponse, setSearchResponse] = useState<SafeSearchResponse | null>(null);
  const [showSettings, setShowSettings] = useState(false);
  const [selectedCategory, setSelectedCategory] = useState<string>('Todos');
  const [backendHealth, setBackendHealth] = useState({
    backendActive: false,
    hasServerGeminiKey: false,
    hasServerSafeBrowsingKey: false,
  });

  const [settings, setSettings] = useState<AppSettings>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_SETTINGS_KEY);
      return saved ? { ...DEFAULT_SETTINGS, ...JSON.parse(saved) } : DEFAULT_SETTINGS;
    } catch {
      return DEFAULT_SETTINGS;
    }
  });

  const voiceControllerRef = useRef<GeminiLiveVoiceController | null>(null);

  useEffect(() => {
    voiceControllerRef.current = new GeminiLiveVoiceController();
    fetch('/api/health')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data?.backendActive) {
          setBackendHealth(data);
        }
      })
      .catch(() => {});

    return () => {
      voiceControllerRef.current?.stopListening();
    };
  }, []);

  const saveSettings = (next: AppSettings) => {
    setSettings(next);
    try {
      localStorage.setItem(STORAGE_SETTINGS_KEY, JSON.stringify(next));
    } catch {
      // ignore storage quota errors
    }
  };

  const detectedMode = useMemo(() => {
    if (!query.trim()) return null;
    return classifyUserInput(query);
  }, [query]);

  const runSubmission = async (rawValue: string) => {
    const trimmed = rawValue.trim();
    if (!trimmed) return;

    setIsLoading(true);
    setAuditReport(null);
    setSearchResponse(null);

    try {
      const inputKind = classifyUserInput(trimmed);
      const runtimeOpts = {
        safeBrowsingApiKey: settings.safeBrowsingApiKey,
        geminiApiKey: settings.geminiApiKeyOverride,
      };

      if (inputKind === 'pix') {
        const report = await auditStandalonePix(trimmed);
        setAuditReport(report);
        if (settings.voiceAlertsEnabled && report.riskLevel === 'HIGH') {
          voiceControllerRef.current?.speakSecurityAlert(
            `Atenção! ${report.scamType}. ${report.userExplanation}`
          );
        }
      } else if (inputKind === 'url') {
        const report = await auditUrlPipeline(trimmed, runtimeOpts);
        setAuditReport(report);
        if (settings.voiceAlertsEnabled && report.riskLevel === 'HIGH') {
          voiceControllerRef.current?.speakSecurityAlert(
            `Alerta de golpe! ${report.scamType}. ${report.userExplanation}`
          );
        }
      } else {
        const searchRes = await executeSafeVoiceOrTextSearch(trimmed, runtimeOpts);
        setSearchResponse(searchRes);
      }
    } finally {
      setIsLoading(false);
    }
  };

  const isListening =
    voiceStatus === 'connecting' ||
    voiceStatus === 'listening_gemini_live' ||
    voiceStatus === 'listening_browser_fallback';

  const toggleVoiceSearch = async () => {
    if (!voiceControllerRef.current) return;

    if (isListening) {
      await voiceControllerRef.current.stopListening();
      setVoiceStatus('idle');
      setVoiceStatusText('');
      return;
    }

    await voiceControllerRef.current.startListening(
      {
        onStatusChange: (status, detail) => {
          setVoiceStatus(status);
          setVoiceStatusText(detail || '');
        },
        onTranscriptUpdate: (transcript) => {
          setQuery(transcript);
        },
        onAutoSubmit: (finalQuery) => {
          setVoiceStatus('idle');
          setVoiceStatusText('');
          setQuery(finalQuery);
          runSubmission(finalQuery);
        },
      },
      {
        apiKeyOverride: settings.geminiApiKeyOverride,
        autoSubmit: settings.autoSubmitVoice,
      }
    );
  };

  const handlePasteClipboard = async () => {
    try {
      const clipText = await navigator.clipboard.readText();
      if (clipText?.trim()) {
        setQuery(clipText.trim());
        runSubmission(clipText.trim());
      }
    } catch {
      // Navegador pediu foco ou permissão manual
    }
  };

  const categories = useMemo(() => {
    const unique = Array.from(new Set(OFFICIAL_ALLOWLIST.map((b) => b.category)));
    return ['Todos', ...unique];
  }, []);

  const filteredAllowlist = useMemo(() => {
    if (selectedCategory === 'Todos') return OFFICIAL_ALLOWLIST.slice(0, 12);
    return OFFICIAL_ALLOWLIST.filter((b) => b.category === selectedCategory);
  }, [selectedCategory]);

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      {/* Glow de fundo sutil */}
      <div className="pointer-events-none fixed inset-x-0 top-0 h-96 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-emerald-500/12 via-slate-950/40 to-transparent" />

      {/* Topbar */}
      <header className="relative z-10 border-b border-slate-900/90 bg-slate-950/80 backdrop-blur-md">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => {
              setAuditReport(null);
              setSearchResponse(null);
              setQuery('');
            }}
            className="flex items-center gap-2.5 text-left cursor-pointer"
          >
            <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center">
              <Shield className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <span className="font-extrabold tracking-tight text-white text-lg">
                Escudo<span className="text-emerald-400">BR</span>
              </span>
              <span className="hidden sm:inline-block ml-2 text-[11px] font-mono px-2 py-0.5 rounded-full bg-slate-900 border border-slate-800 text-slate-400">
                Gemini 3.8 Live + Safe Browsing
              </span>
            </div>
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() =>
                saveSettings({
                  ...settings,
                  voiceAlertsEnabled: !settings.voiceAlertsEnabled,
                })
              }
              title="Ativar/Desativar leitura em voz alta de alertas de golpe"
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition cursor-pointer ${
                settings.voiceAlertsEnabled
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  : 'bg-slate-900 border-slate-800 text-slate-400'
              }`}
            >
              {settings.voiceAlertsEnabled ? (
                <Volume2 className="w-3.5 h-3.5" />
              ) : (
                <VolumeX className="w-3.5 h-3.5" />
              )}
              <span className="hidden md:inline">Voz de Alerta</span>
            </button>

            <button
              type="button"
              onClick={() => setShowSettings(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 transition cursor-pointer"
            >
              <Settings className="w-3.5 h-3.5 text-slate-400" />
              <span>APIs</span>
            </button>
          </div>
        </div>
      </header>

      {/* Conteúdo Principal */}
      <main className="relative z-10 flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8 md:py-12 space-y-8">
        {/* Hero + Omnibar com Voz Gemini 3.8 Live */}
        <section className="text-center max-w-3xl mx-auto space-y-5">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 text-xs font-medium">
            <Sparkles className="w-3.5 h-3.5" />
            Proteção Brasileira em 4 Camadas: eTLD+1 • RDAP • Safe Browsing • Pix EMV
          </div>

          <h1 className="text-3xl sm:text-4xl md:text-5xl font-extrabold tracking-tight text-white leading-tight">
            Pesquise por <span className="text-emerald-400">voz ou texto</span> e acesse sem cair em golpes.
          </h1>

          <p className="text-slate-400 text-sm sm:text-base max-w-2xl mx-auto">
            Fale o serviço que procura (<em>"2ª via da Enel"</em>, <em>"rastrear Correios"</em>), digite um endereço suspeito ou cole um <strong>Pix Copia e Cola</strong> para auditar quem realmente recebe o dinheiro.
          </p>

          {/* Barra Unificada de Pesquisa por Voz e Texto */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              runSubmission(query);
            }}
            className="pt-2"
          >
            <div
              className={`relative flex items-center rounded-2xl border bg-slate-900/95 p-2 shadow-2xl transition ${
                isListening
                  ? 'border-emerald-400 ring-4 ring-emerald-500/20'
                  : 'border-slate-700/90 focus-within:border-emerald-500/80'
              }`}
            >
              {/* Botão Microfone Gemini 3.8 Live */}
              <button
                type="button"
                onClick={toggleVoiceSearch}
                title="Pesquisar por voz com Gemini 3.8 Live"
                className={`relative flex items-center justify-center w-12 h-12 rounded-xl shrink-0 transition cursor-pointer ${
                  isListening
                    ? 'bg-rose-500 text-white'
                    : 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30'
                }`}
              >
                {isListening && (
                  <span className="absolute inset-0 rounded-xl bg-rose-500 animate-pulse-ring" />
                )}
                {isListening ? (
                  <MicOff className="w-5 h-5 relative z-10" />
                ) : (
                  <Mic className="w-5 h-5 relative z-10" />
                )}
              </button>

              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={
                  isListening
                    ? 'Pode falar... Ex: "emitir segunda via conta Sabesp"'
                    : 'Fale no microfone, pesquise um serviço, cole um link ou Pix (000201...)'
                }
                className="w-full bg-transparent px-3.5 py-3 text-sm sm:text-base text-white placeholder-slate-500 focus:outline-none"
              />

              {query && (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  className="p-2 text-slate-400 hover:text-white cursor-pointer"
                  aria-label="Limpar campo"
                >
                  <X className="w-4 h-4" />
                </button>
              )}

              <button
                type="button"
                onClick={handlePasteClipboard}
                title="Colar link ou Pix da área de transferência"
                className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2.5 mr-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium transition shrink-0 cursor-pointer"
              >
                <ClipboardPaste className="w-3.5 h-3.5" />
                Colar
              </button>

              <button
                type="submit"
                disabled={isLoading || !query.trim()}
                className="inline-flex items-center gap-2 px-5 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-sm transition shrink-0 cursor-pointer"
              >
                {isLoading ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <Search className="w-4 h-4" />
                )}
                <span className="hidden sm:inline">
                  {detectedMode === 'url'
                    ? 'Auditar Link'
                    : detectedMode === 'pix'
                    ? 'Auditar Pix'
                    : 'Pesquisar'}
                </span>
              </button>
            </div>

            {/* Indicador em tempo real da sessão Gemini 3.8 Live ou tipo detectado */}
            <div className="min-h-6 mt-2 flex items-center justify-between px-2 text-xs">
              {voiceStatusText ? (
                <span
                  className={`inline-flex items-center gap-2 font-medium ${
                    voiceStatus === 'error' ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  <span className="w-2 h-2 rounded-full bg-current animate-ping" />
                  {voiceStatusText}
                </span>
              ) : detectedMode ? (
                <span className="text-slate-400">
                  Modo detectado:{' '}
                  <strong className="text-slate-200">
                    {detectedMode === 'pix'
                      ? 'Auditoria Matemática de Pix Copia e Cola (EMV)'
                      : detectedMode === 'url'
                      ? 'Verificação de URL em 4 Camadas'
                      : 'Busca Segura no Google + Allowlist Oficial'}
                  </strong>
                </span>
              ) : (
                <span className="text-slate-500">
                  Dica: clique em um dos testes rápidos abaixo para ver cada camada em ação.
                </span>
              )}
            </div>
          </form>

          {/* Exemplos Rápidos em 1 Clique */}
          <div className="pt-1 flex flex-wrap items-center justify-center gap-2">
            {QUICK_DEMO_EXAMPLES.map((demo) => (
              <button
                key={demo.label}
                type="button"
                onClick={() => {
                  setQuery(demo.value);
                  runSubmission(demo.value);
                }}
                title={demo.description}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-slate-900/90 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition cursor-pointer"
              >
                <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-slate-950 text-emerald-400 border border-slate-800">
                  {demo.badge}
                </span>
                <span>{demo.label}</span>
              </button>
            ))}
          </div>
        </section>

        {/* Estado de Carregamento */}
        {isLoading && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center space-y-3">
            <Loader2 className="w-8 h-8 text-emerald-400 animate-spin mx-auto" />
            <p className="text-sm font-semibold text-white">
              Executando pipeline anti-golpe em cascata...
            </p>
            <p className="text-xs text-slate-400">
              Validando eTLD+1 (Public Suffix List), idade RDAP, Google Safe Browsing, Pix EMV e Gemini 3.8 Flash.
            </p>
          </div>
        )}

        {/* Resultado de Auditoria de URL ou Pix */}
        {!isLoading && auditReport && (
          <AuditReportCard
            report={auditReport}
            onSpeakExplanation={(text) =>
              voiceControllerRef.current?.speakSecurityAlert(text)
            }
          />
        )}

        {/* Resultados da Busca Segura por Voz/Texto */}
        {!isLoading && searchResponse && !auditReport && (
          <SafeSearchResults
            searchData={searchResponse}
            onInspectSingleReport={(report) => setAuditReport(report)}
          />
        )}

        {/* Catálogo Rápido da Camada 0 (Atalhos Oficiais Verificados no Brasil) */}
        {!isLoading && !auditReport && !searchResponse && (
          <section className="pt-4 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-900 pb-3">
              <div className="flex items-center gap-2">
                <BookOpenCheck className="w-5 h-5 text-emerald-400" />
                <h2 className="text-base font-bold text-white">
                  Atalhos Oficiais Verificados (Camada 0 — Acesso Direto Seguro)
                </h2>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {categories.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setSelectedCategory(cat)}
                    className={`px-2.5 py-1 rounded-lg text-xs font-medium transition cursor-pointer ${
                      selectedCategory === cat
                        ? 'bg-emerald-500 text-slate-950 font-bold'
                        : 'bg-slate-900 text-slate-400 hover:text-white border border-slate-800'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {filteredAllowlist.map((item) => (
                <a
                  key={item.id}
                  href={item.officialUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="group rounded-xl border border-slate-800/90 bg-slate-900/50 hover:bg-slate-900 hover:border-emerald-500/40 p-4 flex items-center justify-between gap-3 transition"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                      <span className="font-semibold text-sm text-white truncate">
                        {item.brand}
                      </span>
                    </div>
                    <span className="block text-xs font-mono text-slate-400 truncate">
                      {item.domains[0]}
                    </span>
                  </div>
                  <ArrowUpRight className="w-4 h-4 text-slate-500 group-hover:text-emerald-400 shrink-0 transition" />
                </a>
              ))}
            </div>
          </section>
        )}
      </main>

      {/* Rodapé */}
      <footer className="relative z-10 border-t border-slate-900 py-5 px-4 text-center text-xs text-slate-500">
        EscudoBR • Pipeline Anti-Golpe em 4 Camadas (Allowlist PSL + RDAP Registro.br + Google Safe Browsing API + Decoder Pix EMV BCB + Gemini 3.8 Live & Flash)
      </footer>

      <SettingsModal
        isOpen={showSettings}
        settings={settings}
        backendHealth={backendHealth}
        onSave={saveSettings}
        onClose={() => setShowSettings(false)}
      />
    </div>
  );
}

export default App;
