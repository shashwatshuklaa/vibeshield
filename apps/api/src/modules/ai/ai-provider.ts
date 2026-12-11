import type { AiRuntimeConfig } from '../../config/env.js';

export interface AiCompletionRequest {
  systemInstruction: string;
  userPayload: string;
  timeoutMs: number;
}

export interface AiCompletionResponse {
  provider: string;
  model: string;
  rawText: string;
}

export interface AiProvider {
  readonly providerName: string;
  readonly modelName: string;
  generateStructuredJson(request: AiCompletionRequest): Promise<AiCompletionResponse>;
}

export class AiProviderError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'AiProviderError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
    });
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      throw new AiProviderError(504, 'AI_PROVIDER_TIMEOUT', 'AI provider request timed out');
    }
    throw new AiProviderError(502, 'AI_PROVIDER_UNAVAILABLE', 'AI provider could not be reached');
  } finally {
    clearTimeout(timer);
  }
}

export class OpenAiCompatibleProvider implements AiProvider {
  public readonly providerName = 'openai';
  public readonly modelName: string;
  private readonly apiKey: string;
  private readonly endpointUrl: string;

  constructor(config: Pick<AiRuntimeConfig, 'apiKey' | 'model' | 'baseUrl'>) {
    this.apiKey = config.apiKey;
    this.modelName = config.model;
    const base = (config.baseUrl ?? 'https://api.openai.com/v1').replace(/\/+$/, '');
    this.endpointUrl = `${base}/chat/completions`;
  }

  async generateStructuredJson(request: AiCompletionRequest): Promise<AiCompletionResponse> {
    const res = await fetchWithTimeout(
      this.endpointUrl,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({
          model: this.modelName,
          temperature: 0.1,
          response_format: { type: 'json_object' },
          messages: [
            { role: 'system', content: request.systemInstruction },
            { role: 'user', content: request.userPayload },
          ],
        }),
      },
      request.timeoutMs
    );

    if (!res.ok) {
      throw new AiProviderError(
        502,
        'AI_PROVIDER_ERROR',
        `AI provider returned status ${res.status}`
      );
    }

    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const rawText = data.choices?.[0]?.message?.content;
    if (typeof rawText !== 'string' || rawText.trim().length === 0) {
      throw new AiProviderError(502, 'AI_RESPONSE_INVALID', 'AI provider returned empty content');
    }

    return {
      provider: this.providerName,
      model: this.modelName,
      rawText,
    };
  }
}

export class AnthropicProvider implements AiProvider {
  public readonly providerName = 'anthropic';
  public readonly modelName: string;
  private readonly apiKey: string;
  private readonly endpointUrl: string;

  constructor(config: Pick<AiRuntimeConfig, 'apiKey' | 'model' | 'baseUrl'>) {
    this.apiKey = config.apiKey;
    this.modelName = config.model;
    const base = (config.baseUrl ?? 'https://api.anthropic.com/v1').replace(/\/+$/, '');
    this.endpointUrl = `${base}/messages`;
  }

  async generateStructuredJson(request: AiCompletionRequest): Promise<AiCompletionResponse> {
    const res = await fetchWithTimeout(
      this.endpointUrl,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': this.apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: this.modelName,
          max_tokens: 2048,
          temperature: 0.1,
          system: request.systemInstruction,
          messages: [{ role: 'user', content: request.userPayload }],
        }),
      },
      request.timeoutMs
    );

    if (!res.ok) {
      throw new AiProviderError(
        502,
        'AI_PROVIDER_ERROR',
        `AI provider returned status ${res.status}`
      );
    }

    const data = (await res.json()) as {
      content?: Array<{ type?: string; text?: string }>;
    };
    const rawText = data.content?.find((c) => c.type === 'text')?.text;
    if (typeof rawText !== 'string' || rawText.trim().length === 0) {
      throw new AiProviderError(502, 'AI_RESPONSE_INVALID', 'AI provider returned empty content');
    }

    return {
      provider: this.providerName,
      model: this.modelName,
      rawText,
    };
  }
}

export class GeminiProvider implements AiProvider {
  public readonly providerName = 'gemini';
  public readonly modelName: string;
  private readonly apiKey: string;
  private readonly baseUrl: string;

  constructor(config: Pick<AiRuntimeConfig, 'apiKey' | 'model' | 'baseUrl'>) {
    this.apiKey = config.apiKey;
    this.modelName = config.model;
    this.baseUrl = (config.baseUrl ?? 'https://generativelanguage.googleapis.com/v1beta').replace(
      /\/+$/,
      ''
    );
  }

  async generateStructuredJson(request: AiCompletionRequest): Promise<AiCompletionResponse> {
    const url = `${this.baseUrl}/models/${encodeURIComponent(this.modelName)}:generateContent`;
    const res = await fetchWithTimeout(
      url,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': this.apiKey,
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: request.systemInstruction }] },
          contents: [{ role: 'user', parts: [{ text: request.userPayload }] }],
          generationConfig: {
            temperature: 0.1,
            responseMimeType: 'application/json',
          },
        }),
      },
      request.timeoutMs
    );

    if (!res.ok) {
      throw new AiProviderError(
        502,
        'AI_PROVIDER_ERROR',
        `AI provider returned status ${res.status}`
      );
    }

    const data = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text;
    if (typeof rawText !== 'string' || rawText.trim().length === 0) {
      throw new AiProviderError(502, 'AI_RESPONSE_INVALID', 'AI provider returned empty content');
    }

    return {
      provider: this.providerName,
      model: this.modelName,
      rawText,
    };
  }
}

export function createAiProviderFromConfig(config: AiRuntimeConfig | null): AiProvider | null {
  if (!config) return null;
  switch (config.provider) {
    case 'openai':
      return new OpenAiCompatibleProvider(config);
    case 'anthropic':
      return new AnthropicProvider(config);
    case 'gemini':
      return new GeminiProvider(config);
  }
}
