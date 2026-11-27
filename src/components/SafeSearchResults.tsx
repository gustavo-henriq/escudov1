import React from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  SearchCheck,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { PipelineAuditReport, SafeSearchResponse } from '../types/security';

interface Props {
  searchData: SafeSearchResponse;
  onInspectSingleReport: (report: PipelineAuditReport) => void;
}

export const SafeSearchResults: React.FC<Props> = ({
  searchData,
  onInspectSingleReport,
}) => {
  return (
    <div className="space-y-5">
      {/* Resumo Orientativo da Busca Segura */}
      <div className="rounded-2xl border border-emerald-500/30 bg-gradient-to-r from-emerald-950/50 via-slate-900 to-slate-900 p-5">
        <div className="flex items-start gap-3.5">
          <div className="p-2.5 rounded-xl bg-emerald-500/15 border border-emerald-500/30 shrink-0">
            <Sparkles className="w-5 h-5 text-emerald-400" />
          </div>
          <div className="space-y-2 flex-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-bold uppercase tracking-wider text-emerald-300">
                Busca Protegida para "{searchData.query}"
              </span>
              <span className="text-xs font-mono text-slate-400">
                {searchData.results.length} resultado(s) auditados em {searchData.durationMs} ms
              </span>
            </div>
            <p className="text-sm md:text-base text-slate-200 leading-relaxed">
              {searchData.aiSummary}
            </p>
            {searchData.recommendedOfficial && (
              <div className="pt-2">
                <a
                  href={searchData.recommendedOfficial.officialUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-sm transition shadow-lg shadow-emerald-500/20"
                >
                  <ShieldCheck className="w-4 h-4" />
                  Acessar Direto: {searchData.recommendedOfficial.brand} (
                  {searchData.recommendedOfficial.domains[0]})
                  <ArrowUpRight className="w-4 h-4" />
                </a>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Lista de Resultados Auditados pelo Pipeline de 4 Camadas */}
      <div className="space-y-3">
        {searchData.results.length === 0 ? (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center text-slate-400 text-sm">
            Nenhum canal encontrado ainda. Tente dizer o nome da empresa (ex: "segunda via Sabesp", "rastrear Correios", "Gov.br") ou cole o link direto para auditoria.
          </div>
        ) : (
          searchData.results.map((item) => {
            const { audit } = item;
            const isOfficial = audit.domainInfo?.isOfficialAllowlist;
            const isHigh = audit.riskLevel === 'HIGH';
            const isSuspicious = audit.riskLevel === 'SUSPICIOUS';

            return (
              <div
                key={item.url}
                className={`rounded-2xl border p-5 transition ${
                  isOfficial
                    ? 'border-emerald-500/40 bg-slate-900/90 hover:border-emerald-400/60'
                    : isHigh
                    ? 'border-rose-500/40 bg-rose-950/20'
                    : 'border-slate-800 bg-slate-900/70 hover:border-slate-700'
                }`}
              >
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="space-y-1.5 max-w-2xl">
                    <div className="flex flex-wrap items-center gap-2">
                      {isOfficial ? (
                        <span className="inline-flex items-center gap-1 text-xs font-bold px-2.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                           Canal Oficial Verificado (Camada 0)
                        </span>
                      ) : isHigh ? (
                        <span className="inline-flex items-center gap-1 text-xs font-bold px-2.5 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          Bloqueado — Risco {audit.score}/100
                        </span>
                      ) : isSuspicious ? (
                        <span className="inline-flex items-center gap-1 text-xs font-bold px-2.5 py-0.5 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/40">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Atenção — Domínio Externo ({audit.score}/100)
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-xs font-medium px-2.5 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
                          Sem Alertas ({audit.score}/100)
                        </span>
                      )}

                      <span className="text-xs font-mono text-slate-400">
                        {audit.domainInfo?.rootDomain}
                      </span>
                    </div>

                    <h3 className="text-base md:text-lg font-bold text-white">
                      {item.title}
                    </h3>
                    <p className="text-xs md:text-sm text-slate-400 leading-relaxed">
                      {item.snippet}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => onInspectSingleReport(audit)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-950 hover:bg-slate-800 text-slate-300 text-xs font-medium border border-slate-800 transition cursor-pointer"
                    >
                      <SearchCheck className="w-3.5 h-3.5 text-emerald-400" />
                      Ver Laudo
                    </button>

                    {!isHigh && (
                      <a
                        href={item.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-bold transition ${
                          isOfficial
                            ? 'bg-emerald-500 hover:bg-emerald-400 text-slate-950'
                            : 'bg-slate-800 hover:bg-slate-700 text-white border border-slate-700'
                        }`}
                      >
                        Acessar
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      </a>
                    )}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
