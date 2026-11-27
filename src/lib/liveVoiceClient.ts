import { GoogleGenAI, Modality } from '@google/genai';
import { GEMINI_LIVE_MODEL } from './geminiService';

export type VoiceStatus =
  | 'idle'
  | 'connecting'
  | 'listening_gemini_live'
  | 'listening_browser_fallback'
  | 'speaking_alert'
  | 'error';

export interface LiveVoiceCallbacks {
  onStatusChange: (status: VoiceStatus, detail?: string) => void;
  onTranscriptUpdate: (transcript: string, isFinal: boolean) => void;
  onAutoSubmit: (finalQuery: string) => void;
}

const BRAZILIAN_SCAM_VOCABULARY = [
  'Pix',
  'Gov.br',
  'CPF',
  'CNPJ',
  'Receita Federal',
  'Correios',
  'Enel',
  'Sabesp',
  'CPFL',
  'Cemig',
  'Detran',
  'IPVA',
  'Nubank',
  'Itaú',
  'Bradesco',
  'Caixa',
  'Banco do Brasil',
  'Santander',
  'Mercado Livre',
  'Magalu',
  'Serasa',
  'INSS',
  'segunda via',
  'boleto',
];

function floatTo16BitPcmBase64(float32Array: Float32Array): string {
  const buffer = new ArrayBuffer(float32Array.length * 2);
  const view = new DataView(buffer);
  for (let i = 0; i < float32Array.length; i++) {
    const s = Math.max(-1, Math.min(1, float32Array[i]));
    view.setInt16(i * 2, s < 0 ? s * 0x8000 : s * 0x7fff, true);
  }
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64Pcm24kToFloat32(base64: string): Float32Array {
  const binary = atob(base64);
  const sampleCount = Math.floor(binary.length / 2);
  const float32 = new Float32Array(sampleCount);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < sampleCount; i++) {
    float32[i] = view.getInt16(i * 2, true) / 32768;
  }
  return float32;
}

async function resolveClientLiveApiKey(overrideKey?: string): Promise<string> {
  if (overrideKey?.trim()) return overrideKey.trim();
  try {
    const res = await fetch('/api/live-token');
    if (res.ok) {
      const data = await res.json();
      if (data.apiKey) return data.apiKey;
    }
  } catch {
    // Continua para process.env
  }
  try {
    return (process.env.GEMINI_API_KEY as string) || '';
  } catch {
    return '';
  }
}

/**
 * Cliente de Voz em Tempo Real com `gemini-3.8-live` (@google/genai v1beta):
 * - Captura microfone em PCM 16kHz mono e envia via `session.sendRealtimeInput`
 * - Recebe `inputAudioTranscription` em tempo real para preencher o input de busca
 * - Dispara automaticamente a pesquisa ao detectar pausa na fala
 * - Inclui fallback automático para Web Speech API caso o usuário esteja testando sem GEMINI_API_KEY
 */
export class GeminiLiveVoiceController {
  private session: { sendRealtimeInput: (payload: unknown) => void; close?: () => void } | null =
    null;
  private mediaStream: MediaStream | null = null;
  private audioContext: AudioContext | null = null;
  private processorNode: ScriptProcessorNode | null = null;
  private silenceTimer: number | null = null;
  private accumulatedTranscript = '';
  private browserRecognition: unknown = null;
  private playbackContext: AudioContext | null = null;
  private nextPlayTime = 0;

  async startListening(
    callbacks: LiveVoiceCallbacks,
    options: { apiKeyOverride?: string; autoSubmit?: boolean } = {}
  ): Promise<void> {
    await this.stopListening();
    this.accumulatedTranscript = '';
    callbacks.onStatusChange('connecting', 'Conectando ao Gemini 3.8 Live...');

    const apiKey = await resolveClientLiveApiKey(options.apiKeyOverride);

    if (!apiKey) {
      this.startBrowserSpeechFallback(callbacks, options.autoSubmit !== false);
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          sampleRate: 16000,
          channelCount: 1,
          echoCancellation: true,
          noiseSuppression: true,
        },
      });
      this.mediaStream = stream;

      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { apiVersion: 'v1beta' },
      });

      const resetAutoSubmitTimer = () => {
        if (this.silenceTimer) window.clearTimeout(this.silenceTimer);
        if (options.autoSubmit === false) return;
        this.silenceTimer = window.setTimeout(() => {
          const finalQuery = this.accumulatedTranscript.trim();
          if (finalQuery.length >= 2) {
            callbacks.onTranscriptUpdate(finalQuery, true);
            this.stopListening();
            callbacks.onAutoSubmit(finalQuery);
          }
        }, 1500);
      };

      const liveSession = await ai.live.connect({
        model: GEMINI_LIVE_MODEL,
        config: {
          responseModalities: [Modality.AUDIO],
          systemInstruction: {
            parts: [
              {
                text: 'Você é o ouvinte silencioso de busca por voz do EscudoBR. Apenas escute a pesquisa falada do usuário sem responder, a menos que receba um pedido explícito para ler um alerta de segurança.',
              },
            ],
          },
          inputAudioTranscription: {
            customVocabulary: BRAZILIAN_SCAM_VOCABULARY,
          },
          outputAudioTranscription: {},
        },
        callbacks: {
          onopen: () => {
            callbacks.onStatusChange('listening_gemini_live', 'Ouvindo via Gemini 3.8 Live...');
          },
          onmessage: (message: {
            serverContent?: {
              inputTranscription?: { text?: string };
              turnComplete?: boolean;
              modelTurn?: { parts?: Array<{ inlineData?: { data?: string } }> };
            };
          }) => {
            const content = message.serverContent;
            if (!content) return;

            if (content.inputTranscription?.text) {
              this.accumulatedTranscript += content.inputTranscription.text;
              const cleaned = this.accumulatedTranscript.replace(/\s+/g, ' ').trim();
              callbacks.onTranscriptUpdate(cleaned, false);
              resetAutoSubmitTimer();
            }

            if (content.turnComplete && this.accumulatedTranscript.trim().length >= 2) {
              if (options.autoSubmit !== false) {
                if (this.silenceTimer) window.clearTimeout(this.silenceTimer);
                const finalQuery = this.accumulatedTranscript.replace(/\s+/g, ' ').trim();
                callbacks.onTranscriptUpdate(finalQuery, true);
                this.stopListening();
                callbacks.onAutoSubmit(finalQuery);
              }
            }

            if (content.modelTurn?.parts) {
              for (const part of content.modelTurn.parts) {
                if (part.inlineData?.data) {
                  this.enqueuePcm24kPlayback(part.inlineData.data);
                }
              }
            }
          },
          onerror: () => {
            // Se falhar conexão WebSocket (ex: chave inválida), cai suavemente pro reconhecimento nativo
            this.stopAudioCaptureOnly();
            this.startBrowserSpeechFallback(callbacks, options.autoSubmit !== false);
          },
          onclose: () => {
            // Sessão encerrada normalmente
          },
        },
      });

      this.session = liveSession as unknown as {
        sendRealtimeInput: (payload: unknown) => void;
        close?: () => void;
      };

      const audioCtx = new AudioContext({ sampleRate: 16000 });
      this.audioContext = audioCtx;
      const source = audioCtx.createMediaStreamSource(stream);
      const processor = audioCtx.createScriptProcessor(4096, 1, 1);
      this.processorNode = processor;

      processor.onaudioprocess = (event) => {
        if (!this.session) return;
        const inputData = event.inputBuffer.getChannelData(0);
        const base64Pcm = floatTo16BitPcmBase64(inputData);
        try {
          this.session.sendRealtimeInput({
            audio: {
              data: base64Pcm,
              mimeType: 'audio/pcm;rate=16000',
            },
          });
        } catch {
          // Ignora pacotes após fechamento da sessão
        }
      };

      source.connect(processor);
      processor.connect(audioCtx.destination);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Permissão de microfone negada';
      callbacks.onStatusChange('error', msg);
    }
  }

  private startBrowserSpeechFallback(
    callbacks: LiveVoiceCallbacks,
    autoSubmit: boolean
  ): void {
    const SpeechRec =
      (window as unknown as Record<string, unknown>).SpeechRecognition ||
      (window as unknown as Record<string, unknown>).webkitSpeechRecognition;

    if (!SpeechRec) {
      callbacks.onStatusChange(
        'error',
        'Configure sua GEMINI_API_KEY para usar voz com Gemini 3.8 Live.'
      );
      return;
    }

    const recognition = new (SpeechRec as new () => {
      lang: string;
      interimResults: boolean;
      continuous: boolean;
      onstart: () => void;
      onresult: (ev: {
        results: ArrayLike<{ isFinal: boolean; 0: { transcript: string } }>;
      }) => void;
      onerror: (ev: { error: string }) => void;
      onend: () => void;
      start: () => void;
      stop: () => void;
    })();

    recognition.lang = 'pt-BR';
    recognition.interimResults = true;
    recognition.continuous = false;

    recognition.onstart = () => {
      callbacks.onStatusChange(
        'listening_browser_fallback',
        'Ouvindo (Modo Local pt-BR — adicione GEMINI_API_KEY p/ Gemini 3.8 Live)'
      );
    };

    recognition.onresult = (event) => {
      let text = '';
      let isFinal = false;
      for (let i = 0; i < event.results.length; i++) {
        text += event.results[i][0].transcript;
        if (event.results[i].isFinal) isFinal = true;
      }
      const cleaned = text.trim();
      this.accumulatedTranscript = cleaned;
      callbacks.onTranscriptUpdate(cleaned, isFinal);
      if (isFinal && autoSubmit && cleaned.length >= 2) {
        callbacks.onAutoSubmit(cleaned);
      }
    };

    recognition.onerror = (ev) => {
      callbacks.onStatusChange('error', `Erro no microfone: ${ev.error}`);
    };

    recognition.onend = () => {
      callbacks.onStatusChange('idle');
    };

    this.browserRecognition = recognition;
    recognition.start();
  }

  private enqueuePcm24kPlayback(base64Data: string): void {
    try {
      if (!this.playbackContext) {
        this.playbackContext = new AudioContext({ sampleRate: 24000 });
        this.nextPlayTime = this.playbackContext.currentTime;
      }
      const ctx = this.playbackContext;
      const samples = base64Pcm24kToFloat32(base64Data);
      const audioBuffer = ctx.createBuffer(1, samples.length, 24000);
      audioBuffer.getChannelData(0).set(samples);

      const source = ctx.createBufferSource();
      source.buffer = audioBuffer;
      source.connect(ctx.destination);

      const startAt = Math.max(ctx.currentTime, this.nextPlayTime);
      source.start(startAt);
      this.nextPlayTime = startAt + audioBuffer.duration;
    } catch {
      // Ignora erro de saída de áudio se bloqueado pelo navegador
    }
  }

  private stopAudioCaptureOnly(): void {
    if (this.silenceTimer) {
      window.clearTimeout(this.silenceTimer);
      this.silenceTimer = null;
    }
    if (this.processorNode) {
      this.processorNode.disconnect();
      this.processorNode = null;
    }
    if (this.audioContext) {
      this.audioContext.close().catch(() => {});
      this.audioContext = null;
    }
    if (this.mediaStream) {
      this.mediaStream.getTracks().forEach((t) => t.stop());
      this.mediaStream = null;
    }
    if (this.session?.close) {
      try {
        this.session.close();
      } catch {
        // ignore
      }
    }
    this.session = null;
  }

  async stopListening(): Promise<void> {
    this.stopAudioCaptureOnly();
    if (this.browserRecognition) {
      try {
        (this.browserRecognition as { stop: () => void }).stop();
      } catch {
        // ignore
      }
      this.browserRecognition = null;
    }
  }

  /**
   * Lê em voz alta alertas críticos de golpe para acessibilidade imediata.
   */
  speakSecurityAlert(text: string): void {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;
    try {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text);
      utterance.lang = 'pt-BR';
      utterance.rate = 1.04;
      window.speechSynthesis.speak(utterance);
    } catch {
      // ignore
    }
  }
}
