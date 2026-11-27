import React from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowUpRight,
  Building2,
  CheckCircle2,
  Clock,
  Cpu,
  ExternalLink,
  Globe,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  Volume2,
} from 'lucide-react';
import type { PipelineAuditReport } from '../types/security';

interface Props {
  report: PipelineAuditReport;
  onSpeakExplanation: (text: string) => void;
}

export const AuditReportCard: React.FC<Props> = ({ report, onSpeakExplanation }) => {
  const isSafe = report.riskLevel === 'SAFE';
  const isHigh = report.riskLevel === 'HIGH';

  const bannerTheme = isHigh
    ? {
        border: 'border-rose-500/50',
        bg: 'bg-gradient-to-br from-rose-950/80 via-slate-900 to-slate-900',
        badge: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
        scoreRing: 'text-rose-400 border-rose-500/50 bg-rose-950/60',
        icon: <AlertOctagon className="w-8 h-8 text-rose-400 shrink-0" />,
        label: 'BLOQUEADO — ALTO RISCO DE GOLPE',
      }
    : isSafe
    ? {
        border: 'border-emerald-500/50',
        bg: 'bg-gradient-to-br from-emerald-950/70 via-slate-900 to-slate-900',
        badge: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
        scoreRing: 'text-emerald-400 border-emerald-500/50 bg-emerald-950/60',
        icon: <ShieldCheck className="w-8 h-8 text-emerald-400 shrink-0" />,
        label: 'SEGURO — ENDEREÇO VERIFICADO',
      }
    : {
        border: 'border-amber-500/50',
        bg: 'bg-gradient-to-br from-amber-950/70 via-slate-900 to-slate-900',
        badge: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        scoreRing: 'text-amber-400 border-amber-500/50 bg-amber-950/60',
        icon: <AlertTriangle className="w-8 h-8 text-amber-400 shrink-0" />,
        label: 'SUSPEITO — CAUTELA REDOBRADA',
      };

  const activePix =
    report.standalonePix || report.pageInspection?.extractedPixCodes?.[0];

  return (
    <div className="space-y-5">
      {/* Cartão Principal de Veredito */}
      <div
        className={`rounded-2xl border ${bannerTheme.border} ${bannerTheme.bg} p-6 shadow-2xl`}
      >
        <div className="flex flex-col md:flex-row md:items-start justify-between gap-5">
          <div className="flex items-start gap-4">
            <div className="p-3 rounded-xl bg-slate-950/70 border border-white/10">
              {bannerTheme.icon}
            </div>
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`text-xs font-bold tracking-wider uppercase px-2.5 py-1 rounded-full border ${bannerTheme.badge}`}
                >
                  {bannerTheme.label}
                </span>
                <span className="text-xs text-slate-400 flex items-center gap-1 bg-slate-950/60 px-2.5 py-1 rounded-full border border-slate-800">
                  <Clock className="w-3.5 h-3.5 text-slate-400" />
                  {report.totalDurationMs} ms
                </span>
              </div>

              <h2 className="text-xl md:text-2xl font-bold text-white">
                {report.scamType}
              </h2>

              <p className="text-slate-200 text-sm md:text-base leading-relaxed max-w-3xl">
                {report.userExplanation}
              </p>

              {report.finalUrl && (
                <div className="pt-1 flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <Globe className="w-3.5 h-3.5 text-slate-500" />
                  <span className="truncate max-w-xl">{report.finalUrl}</span>
                  {report.domainInfo && (
                    <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                      eTLD+1: <strong>{report.domainInfo.rootDomain}</strong>
                    </span>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Medidor de Score (0 a 100) */}
          <div className="flex md:flex-col items-center justify-between md:justify-center gap-2 shrink-0 border-t md:border-t-0 pt-4 md:pt-0 border-white/10">
            <div
              className={`w-20 h-20 rounded-2xl border-2 flex flex-col items-center justify-center ${bannerTheme.scoreRing}`}
            >
              <span className="text-2xl font-extrabold">{report.score}</span>
              <span className="text-[10px] uppercase tracking-wider opacity-80">
                Risco / 100
              </span>
            </div>
            <button
              type="button"
              onClick={() =>
                onSpeakExplanation(`${report.scamType}. ${report.userExplanation}`)
              }
              className="text-xs text-slate-300 hover:text-white flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950/70 hover:bg-slate-800 border border-slate-800 transition cursor-pointer"
            >
              <Volume2 className="w-3.5 h-3.5" />
              Ouvir alerta
            </button>
          </div>
        </div>

        {/* Botões de Ação Segura */}
        <div className="mt-6 pt-5 border-t border-white/10 flex flex-wrap items-center gap-3">
          {isSafe && report.finalUrl && (
            <a
              href={report.finalUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 px-5 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-sm transition shadow-lg shadow-emerald-500/20"
            >
              Acessar Site Verificado Agora
              <ArrowUpRight className="w-4 h-4" />
            </a>
          )}

          {!isSafe && report.safeOfficialUrl && (
            <a
              href={report.safeOfficialUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 px-5 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-sm transition shadow-lg shadow-emerald-500/20"
            >
              <ShieldCheck className="w-4 h-4" />
              Ir para o Site Oficial Seguro
              {report.safeOfficialBrand ? ` (${report.safeOfficialBrand})` : ''}
              <ExternalLink className="w-4 h-4" />
            </a>
          )}

          {!isSafe && report.finalUrl && !isHigh && (
            <a
              href={report.finalUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition"
            >
              Prosseguir por minha conta e risco
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          )}
        </div>
      </div>

      {/* Raio-X de Pix Copia e Cola (Camada 2) */}
      {activePix && activePix.isValidFormat && (
        <div className="rounded-2xl border border-indigo-500/30 bg-slate-900/90 p-5">
          <div className="flex items-center justify-between gap-2 mb-4">
            <div className="flex items-center gap-2.5">
              <QrCode className="w-5 h-5 text-indigo-400" />
              <h3 className="font-bold text-white text-sm md:text-base">
                Raio-X Matemático do Pix Copia e Cola (Padrão EMV Banco Central)
              </h3>
            </div>
            <span
              className={`text-xs px-2.5 py-0.5 rounded-full font-mono border ${
                activePix.crcValid
                  ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                  : 'bg-rose-500/10 text-rose-300 border-rose-500/30'
              }`}
            >
              CRC16: {activePix.crcValid ? 'VÁLIDO' : 'ADULTERADO'}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-sm">
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
              <span className="text-xs text-slate-400 block mb-1">
                Tag 59 — Recebedor Real do Dinheiro
              </span>
              <span className="font-bold text-white font-mono break-words">
                {activePix.receiverName || 'Não informado'}
              </span>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
              <span className="text-xs text-slate-400 block mb-1">
                Tag 60 — Cidade do Beneficiário
              </span>
              <span className="font-semibold text-slate-200 font-mono">
                {activePix.receiverCity || 'Não informada'}
              </span>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
              <span className="text-xs text-slate-400 block mb-1">
                Tag 54 — Valor Cobrado
              </span>
              <span className="font-semibold text-emerald-300 font-mono">
                {activePix.amount ? `R$ ${activePix.amount}` : 'Valor aberto'}
              </span>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
              <span className="text-xs text-slate-400 block mb-1">
                Tag 26 — Chave Pix / Provedor
              </span>
              <span className="font-semibold text-slate-200 font-mono text-xs break-all">
                {activePix.pixKey || activePix.dynamicUrl || 'QR Dinâmico'}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Pipeline em Cascata de 4 Camadas + Sinais Detectados */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Execução das Camadas */}
        <div className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center gap-2 mb-4">
            <Cpu className="w-4 h-4 text-emerald-400" />
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-300">
              Pipeline em Cascata (4 Camadas)
            </h3>
          </div>
          <div className="space-y-3">
            {report.layers.map((layer) => {
              const statusStyle =
                layer.status === 'passed'
                  ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-300'
                  : layer.status === 'blocked'
                  ? 'border-rose-500/40 bg-rose-950/30 text-rose-300'
                  : layer.status === 'flagged'
                  ? 'border-amber-500/30 bg-amber-950/20 text-amber-300'
                  : 'border-slate-800 bg-slate-950/40 text-slate-500';

              return (
                <div
                  key={`${layer.layer}-${layer.name}`}
                  className={`p-3 rounded-xl border ${statusStyle}`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs font-semibold">
                    <span>{layer.name}</span>
                    <span className="font-mono opacity-80">
                      {layer.status === 'skipped' ? 'PULADO' : `${layer.durationMs} ms`}
                    </span>
                  </div>
                  <p className="text-xs opacity-85 mt-1 leading-snug">{layer.summary}</p>
                </div>
              );
            })}
          </div>
        </div>

        {/* Evidências Técnicas e Sinais Pontuados */}
        <div className="lg:col-span-7 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between gap-2 mb-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400" />
              <h3 className="text-sm font-bold uppercase tracking-wider text-slate-300">
                Sinais Técnicos Auditados ({report.findings.length})
              </h3>
            </div>
            {report.safeBrowsing && (
              <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-slate-950 border border-slate-800 text-slate-400">
                Safe Browsing:{' '}
                {report.safeBrowsing.mode === 'google_api'
                  ? 'API Google Ativa'
                  : 'Modo Local / Teste'}
              </span>
            )}
          </div>

          <div className="space-y-2.5">
            {report.findings.map((finding) => {
              const badgeColor =
                finding.severity === 'critical'
                  ? 'bg-rose-500/20 text-rose-300 border-rose-500/30'
                  : finding.severity === 'warning'
                  ? 'bg-amber-500/20 text-amber-300 border-amber-500/30'
                  : finding.severity === 'safe'
                  ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30'
                  : 'bg-slate-800 text-slate-300 border-slate-700';

              return (
                <div
                  key={finding.id}
                  className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800/90 flex items-start justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      {finding.severity === 'safe' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                      ) : (
                        <Building2 className="w-4 h-4 text-slate-400 shrink-0" />
                      )}
                      <span className="text-sm font-semibold text-white">
                        {finding.title}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed pl-6">
                      {finding.detail}
                    </p>
                  </div>
                  <span
                    className={`text-xs font-mono font-bold px-2.5 py-1 rounded-lg border shrink-0 ${badgeColor}`}
                  >
                    {finding.points > 0
                      ? `+${finding.points} pts`
                      : finding.points < 0
                      ? 'OFICIAL'
                      : '0 pt'}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
