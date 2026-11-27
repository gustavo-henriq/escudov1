import React, { useState } from 'react';
import { Check, KeyRound, Shield, Volume2, X } from 'lucide-react';
import type { AppSettings } from '../types/security';

interface Props {
  isOpen: boolean;
  settings: AppSettings;
  backendHealth: {
    backendActive: boolean;
    hasServerGeminiKey: boolean;
    hasServerSafeBrowsingKey: boolean;
  };
  onSave: (next: AppSettings) => void;
  onClose: () => void;
}

export const SettingsModal: React.FC<Props> = ({
  isOpen,
  settings,
  backendHealth,
  onSave,
  onClose,
}) => {
  const [draft, setDraft] = useState<AppSettings>(settings);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-5">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-emerald-400" />
            <h2 className="text-lg font-bold text-white">
              Configurações de API & Voz
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="space-y-4 text-sm">
          {/* Status do Ambiente Google AI Studio / Cloud Run */}
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Backend Anti-CORS (Express):</span>
              <span
                className={
                  backendHealth.backendActive ? 'text-emerald-400 font-semibold' : 'text-amber-400'
                }
              >
                {backendHealth.backendActive ? 'Ativo (HTML + 301/302)' : 'Modo Browser SPA'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">GEMINI_API_KEY no Ambiente:</span>
              <span
                className={
                  backendHealth.hasServerGeminiKey
                    ? 'text-emerald-400 font-semibold'
                    : 'text-slate-400'
                }
              >
                {backendHealth.hasServerGeminiKey
                  ? 'Detectada Automaticamente'
                  : 'Não detectada no servidor'}
              </span>
            </div>
          </div>

          {/* Google Safe Browsing API Key */}
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300">
              Google Safe Browsing API Key (v4)
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
              <input
                type="password"
                value={draft.safeBrowsingApiKey}
                onChange={(e) =>
                  setDraft({ ...draft, safeBrowsingApiKey: e.target.value })
                }
                placeholder={
                  backendHealth.hasServerSafeBrowsingKey
                    ? 'Já configurada no servidor (opcional sobrescrever)'
                    : 'AIzaSy... (opcional — usa modo heurístico se vazia)'
                }
                className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-white text-sm focus:outline-none focus:border-emerald-500"
              />
            </div>
            <p className="text-xs text-slate-400">
              Ative gratuitamente a <em>Safe Browsing API</em> no Google Cloud Console para consultar listas oficiais de phishing em tempo real.
            </p>
          </div>

          {/* Override opcional da Gemini API Key */}
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300">
              Gemini API Key (Opcional — automática no Google AI Studio)
            </label>
            <input
              type="password"
              value={draft.geminiApiKeyOverride}
              onChange={(e) =>
                setDraft({ ...draft, geminiApiKeyOverride: e.target.value })
              }
              placeholder="Deixe em branco para usar GEMINI_API_KEY do AI Studio"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-white text-sm focus:outline-none focus:border-emerald-500"
            />
          </div>

          {/* Opções de Voz */}
          <div className="pt-2 space-y-3 border-t border-slate-800">
            <label className="flex items-center justify-between gap-3 cursor-pointer">
              <span className="flex items-center gap-2 text-slate-200">
                <Volume2 className="w-4 h-4 text-emerald-400" />
                Ler alertas graves de golpe em voz alta
              </span>
              <input
                type="checkbox"
                checked={draft.voiceAlertsEnabled}
                onChange={(e) =>
                  setDraft({ ...draft, voiceAlertsEnabled: e.target.checked })
                }
                className="w-4 h-4 accent-emerald-500"
              />
            </label>

            <label className="flex items-center justify-between gap-3 cursor-pointer">
              <span className="text-slate-200">
                Pesquisar automaticamente ao terminar de falar no microfone
              </span>
              <input
                type="checkbox"
                checked={draft.autoSubmitVoice}
                onChange={(e) =>
                  setDraft({ ...draft, autoSubmitVoice: e.target.checked })
                }
                className="w-4 h-4 accent-emerald-500"
              />
            </label>
          </div>
        </div>

        <div className="flex justify-end gap-2.5 pt-3 border-t border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-xl text-sm text-slate-300 hover:bg-slate-800 cursor-pointer"
          >
            Cancelar
          </button>
          <button
            type="button"
            onClick={() => {
              onSave(draft);
              onClose();
            }}
            className="inline-flex items-center gap-1.5 px-5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-sm cursor-pointer"
          >
            <Check className="w-4 h-4" />
            Salvar Configurações
          </button>
        </div>
      </div>
    </div>
  );
};
