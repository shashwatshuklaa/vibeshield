import { createHmac } from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import type { NotificationEventType, Severity } from '@vibeshield/types';

export interface SendNotificationEmailInput {
  toEmail: string;
  organizationId: string;
  eventId: string;
  eventType: NotificationEventType;
  severity: Severity;
  title: string;
  message: string;
  targetHref: string | null;
}

export interface NotificationEmailDeliveryResult {
  delivered: boolean;
  mode: 'configured' | 'not_configured';
  reason?: string;
}

export interface NotificationEmailProvider {
  sendNotificationEmail(
    input: SendNotificationEmailInput
  ): Promise<NotificationEmailDeliveryResult>;
}

/**
 * Default notification email provider when no SMTP / transactional email provider is configured.
 * Never claims email delivery when no provider is configured.
 */
export function createNoopNotificationEmailProvider(): NotificationEmailProvider {
  return {
    async sendNotificationEmail(): Promise<NotificationEmailDeliveryResult> {
      return {
        delivered: false,
        mode: 'not_configured',
        reason: 'Email delivery provider is not configured on this server.',
      };
    },
  };
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return 0;
  }
  return ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

function isBlockedIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  const inRange = (cidrBase: string, prefixLen: number): boolean => {
    const base = ipv4ToInt(cidrBase);
    const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
    return (n & mask) === (base & mask);
  };
  return (
    inRange('0.0.0.0', 8) || // Unspecified
    inRange('10.0.0.0', 8) || // RFC1918
    inRange('100.64.0.0', 10) || // CGNAT
    inRange('127.0.0.0', 8) || // Loopback
    inRange('169.254.0.0', 16) || // Link-local / Cloud metadata
    inRange('172.16.0.0', 12) || // RFC1918
    inRange('192.0.0.0', 24) || // IETF Protocol Assignments
    inRange('192.168.0.0', 16) || // RFC1918
    inRange('198.18.0.0', 15) || // Benchmarking
    inRange('224.0.0.0', 4) || // Multicast
    inRange('240.0.0.0', 4) // Reserved
  );
}

/**
 * Returns true if the IP address is loopback, private, link-local, multicast, or otherwise unsafe for outbound webhooks.
 */
export function isBlockedIpAddress(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  if (net.isIPv4(trimmed)) {
    return isBlockedIpv4(trimmed);
  }
  if (net.isIPv6(trimmed)) {
    if (trimmed === '::' || trimmed === '::1') return true;
    if (trimmed.startsWith('::ffff:')) {
      const mapped = trimmed.slice('::ffff:'.length);
      if (net.isIPv4(mapped)) {
        return isBlockedIpv4(mapped);
      }
    }
    if (trimmed.startsWith('fc') || trimmed.startsWith('fd')) return true; // ULA fc00::/7
    if (
      trimmed.startsWith('fe8') ||
      trimmed.startsWith('fe9') ||
      trimmed.startsWith('fea') ||
      trimmed.startsWith('feb')
    ) {
      return true; // Link-local fe80::/10
    }
    if (trimmed.startsWith('ff')) return true; // Multicast
    return false;
  }
  return true;
}

export type LookupHostnameFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

const defaultLookupHostname: LookupHostnameFn = async (hostname) => {
  return await dns.lookup(hostname, { all: true });
};

/**
 * Validates that a webhook destination uses HTTPS, has no embedded credentials,
 * does not target localhost or private/reserved IP ranges, and resolves only to public IPs.
 */
export async function validateWebhookDestinationUrl(
  rawUrl: string,
  options: { lookupHostname?: LookupHostnameFn; skipDnsLookup?: boolean } = {}
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid webhook URL');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Webhook destination must use HTTPS');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Webhook URL must not contain embedded credentials');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new Error('Webhook destination hostname is not permitted');
  }

  if (net.isIP(hostname) !== 0) {
    if (isBlockedIpAddress(hostname)) {
      throw new Error('Webhook destination IP address is in a blocked private or reserved range');
    }
    return parsed;
  }

  if (!options.skipDnsLookup) {
    const lookup = options.lookupHostname ?? defaultLookupHostname;
    const records = await lookup(hostname);
    if (!records || records.length === 0) {
      throw new Error('Webhook destination hostname did not resolve');
    }
    for (const rec of records) {
      if (isBlockedIpAddress(rec.address)) {
        throw new Error('Webhook destination resolved to a blocked private or reserved IP address');
      }
    }
  }

  return parsed;
}

export function computeWebhookSignature(
  signingSecret: string,
  timestampSec: number,
  eventId: string,
  rawBody: string
): string {
  const signedPayload = `${timestampSec}.${eventId}.${rawBody}`;
  const digest = createHmac('sha256', signingSecret).update(signedPayload).digest('hex');
  return `t=${timestampSec},v1=${digest}`;
}

export interface WebhookDeliveryResult {
  delivered: boolean;
  httpStatus: number | null;
  error?: string;
}

const MAX_WEBHOOK_RESPONSE_BYTES = 16 * 1024;
const WEBHOOK_TIMEOUT_MS = 5_000;

export async function deliverSignedWebhook(input: {
  url: string;
  signingSecret: string;
  organizationId: string;
  eventId: string;
  eventType: NotificationEventType;
  severity: Severity;
  title: string;
  message: string;
  targetHref: string | null;
  now?: Date;
  lookupHostname?: LookupHostnameFn;
  fetchFn?: typeof fetch;
}): Promise<WebhookDeliveryResult> {
  try {
    const validatedUrl = await validateWebhookDestinationUrl(input.url, {
      lookupHostname: input.lookupHostname,
    });

    const timestampSec = Math.floor((input.now ?? new Date()).getTime() / 1000);
    const bodyObject = {
      id: input.eventId,
      eventType: input.eventType,
      organizationId: input.organizationId,
      severity: input.severity,
      title: input.title,
      message: input.message,
      targetHref: input.targetHref,
      timestamp: new Date(timestampSec * 1000).toISOString(),
    };
    const rawBody = JSON.stringify(bodyObject);
    const signature = computeWebhookSignature(
      input.signingSecret,
      timestampSec,
      input.eventId,
      rawBody
    );

    const fetchImpl = input.fetchFn ?? fetch;
    const response = await fetchImpl(validatedUrl.toString(), {
      method: 'POST',
      redirect: 'manual',
      signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'VibeShield-Webhook/1.0',
        'X-VibeShield-Event': input.eventType,
        'X-VibeShield-Event-Id': input.eventId,
        'X-VibeShield-Timestamp': String(timestampSec),
        'X-VibeShield-Signature': signature,
      },
      body: rawBody,
    });

    // Reject redirects explicitly to prevent SSRF via 301/302/307/308
    if (response.status >= 300 && response.status < 400) {
      return {
        delivered: false,
        httpStatus: response.status,
        error: `Webhook redirect (${response.status}) rejected for SSRF protection`,
      };
    }

    // Drain bounded response body
    if (response.body) {
      const reader = response.body.getReader();
      let totalRead = 0;
      while (totalRead < MAX_WEBHOOK_RESPONSE_BYTES) {
        const chunk = await reader.read();
        if (chunk.done) break;
        totalRead += chunk.value?.byteLength ?? 0;
      }
      await reader.cancel().catch(() => undefined);
    }

    if (response.ok) {
      return { delivered: true, httpStatus: response.status };
    }

    return {
      delivered: false,
      httpStatus: response.status,
      error: `Webhook endpoint responded with HTTP ${response.status}`,
    };
  } catch (error) {
    return {
      delivered: false,
      httpStatus: null,
      error: error instanceof Error ? error.message : 'Webhook delivery failed',
    };
  }
}
