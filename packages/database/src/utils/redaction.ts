import {
  hasLoneSurrogate,
  hasUnsafeUnicodeOrControl,
  stripInvisibleAndBidiChars,
} from '@vibeshield/types';

const COMPLETE_PEM_PRIVATE_KEY_PATTERN =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----(?:\\n|[\s\S])*?-----END [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----/gi;

// Catch truncated or unclosed PEM blocks (e.g., split by upstream truncation) so trailing key material never leaks.
const TRUNCATED_PEM_PRIVATE_KEY_PATTERN =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----[\s\S]*/gi;

const X_ACCESS_TOKEN_URL_PATTERN = /(x-access-token:)(?!\[REDACTED\])[^\s@'"`<>]+/gi;

const MONGODB_CREDENTIAL_URI_PATTERN = /\bmongodb(?:\+srv)?:\/\/[^\s'"`<>()@]+@[^\s'"`<>()]+/gi;

const REDIS_CREDENTIAL_URI_PATTERN = /\brediss?:\/\/[^\s'"`<>()@]+@[^\s'"`<>()]+/gi;

const DATABASE_CREDENTIAL_URI_PATTERN =
  /\b(?:postgres(?:ql)?|mysql|mariadb|amqps?|mssql|sqlserver|cockroachdb|clickhouse|neo4j(?:\+s)?|oracle|s?ftps?):\/\/[^\s'"`<>()@]+@[^\s'"`<>()]+/gi;

const HTTP_URL_USERINFO_PATTERN =
  /(https?:\/\/)(?!x-access-token:\[REDACTED\]@)(?!\[REDACTED_CREDENTIALS\]@)([^/\s'"`<>@]+):([^/\s'"`<>@]*)@/gi;

const SENSITIVE_URL_QUERY_PARAM_PATTERN =
  /([?&#](?:access_token|refresh_token|id_token|api_?key|client_secret|password|passwd|pwd|webhook_secret|signing_secret|secret|token|auth(?:orization)?|sig(?:nature)?|x-amz-signature|x-amz-credential|x-amz-security-token|sas)=)(?!\[REDACTED\])([^&\s'"`<>#]+)/gi;

const BEARER_BASIC_HEADER_PATTERN = /\b(Bearer|Basic)\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{6,}/gi;

const AUTH_HEADER_PATTERN =
  /\b((?:Proxy-)?Authorization\s*:\s*)(?!(?:[A-Za-z0-9_-]+\s+)?\[REDACTED\])(?:([A-Za-z0-9_-]+\s+)([^\r\n'"`;]{6,})|([^\s\r\n'"`;]{6,}))/gi;

const API_KEY_HEADER_PATTERN =
  /\b(X-Api-Key|X-Auth-Token|Private-Token)\s*:\s*(?!\[REDACTED\])([^\s\r\n'"`;]{6,})/gi;

const GITHUB_TOKEN_PATTERN =
  /(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_=-]{10,}(?:\.[A-Za-z0-9_=-]+)*|github_pat_[A-Za-z0-9_]{16,})(?![A-Za-z0-9])/g;

const WEBHOOK_SECRET_PATTERN = /whsec_[A-Za-z0-9+/=_-]{10,}(?![A-Za-z0-9])/g;

const STANDALONE_JWT_PATTERN =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])/g;

const AWS_ACCESS_KEY_PATTERN =
  /(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}(?![A-Za-z0-9])/g;

const KNOWN_PROVIDER_SECRET_PATTERN =
  /(?<![A-Za-z0-9])(?:xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{16,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|hvs\.[A-Za-z0-9_-]{16,}|dop_v1_[a-f0-9]{32,})(?![A-Za-z0-9])/g;

const AZURE_CONN_SECRET_PATTERN =
  /\b(AccountKey|SharedAccessKey|SharedAccessSignature)\s*=\s*(?!\[REDACTED)([^;\s'"]{8,})/gi;

const CURL_USER_FLAG_PATTERN =
  /(\bcurl\b[^\r\n]*?\s(?:-u|--user)\s+['"]?)(?!\[REDACTED_CREDENTIALS\])([^:\s'"]+:[^\s'"]+)(['"]?)/gi;

const KEY_VALUE_SECRET_PATTERN =
  /(["']?(?:aws_secret_access_key|aws_session_token|private_key(?:_id)?|client_secret|webhook_secret|signing_secret|api_?key|access_?token|refresh_?token|auth_?token|bearer_?token|secret_?key|password|passwd|pwd|secret|token|credential)["']?\s*[:=]\s*["']?)(?!(?:[a-z0-9-]{1,16}_)?\[REDACTED)(?!null\b|true\b|false\b|undefined\b|process\.env\.|env\.|\$\{|<[A-Z_]+>)([^\s'"`,;}\])]{6,})(["']?)/gi;

const SENSITIVE_AUDIT_KEY_PATTERN =
  /token|secret|private.?key|password|authorization|cookie|pem|credential|signature|api.?key|verifier/i;

const ESC = String.fromCharCode(0x1b);
const BEL = String.fromCharCode(0x07);
const CSI = String.fromCharCode(0x9b);
const ST = String.fromCharCode(0x9c);
const OSC = String.fromCharCode(0x9d);

const ANSI_OSC_PATTERN = new RegExp(
  `${ESC}\\][^${BEL}${ESC}]*(?:${BEL}|${ESC}\\\\)|${OSC}[^${BEL}${ST}]*(?:${BEL}|${ST})`,
  'g'
);
const ANSI_CSI_PATTERN = new RegExp(`(?:${ESC}\\[|${CSI})[0-?]*[ -/]*[@-~]`, 'g');
const ANSI_OTHER_ESC_PATTERN = new RegExp(`${ESC}[@-Z\\\\-_]|${ESC}[ -/]+[@-~]`, 'g');

const SENSITIVE_URL_PARAM_NAMES = new Set([
  'access_token',
  'refresh_token',
  'id_token',
  'api_key',
  'apikey',
  'client_secret',
  'password',
  'passwd',
  'pwd',
  'secret',
  'webhook_secret',
  'signing_secret',
  'token',
  'auth',
  'authorization',
  'sig',
  'signature',
  'x-amz-signature',
  'x-amz-credential',
  'x-amz-security-token',
  'sas',
  'private_key',
  'credential',
]);

export const AUDIT_METADATA_MAX_BYTES = 4096;
const AUDIT_METADATA_MAX_DEPTH = 3;
const AUDIT_METADATA_MAX_KEYS = 25;
const AUDIT_METADATA_MAX_ARRAY_ITEMS = 20;
const AUDIT_METADATA_MAX_STRING_LENGTH = 500;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function expandSecretVariants(secrets: ReadonlyArray<string | undefined | null>): string[] {
  const variants = new Set<string>();

  for (const raw of secrets) {
    if (typeof raw !== 'string') {
      continue;
    }
    const trimmed = raw.trim();
    if (trimmed.length >= 4) {
      variants.add(raw);
      variants.add(trimmed);
      if (trimmed.includes('\\n')) {
        variants.add(trimmed.replace(/\\n/g, '\n'));
      }
      if (trimmed.includes('\n')) {
        variants.add(trimmed.replace(/\r?\n/g, '\\n'));
      }
    }
  }

  return Array.from(variants).sort((a, b) => b.length - a.length);
}

/**
 * Strips ANSI CSI/OSC/ESC terminal escape sequences and unsafe C0/C1 control characters.
 * Preserves `\n` and `\t` when `allowNewlinesAndTabs` is true, and strips Unicode bidi/zero-width
 * formatting characters without disturbing legitimate international text.
 */
export function stripAnsiAndUnsafeControls(
  input: string,
  options: { allowNewlinesAndTabs?: boolean } = {}
): string {
  const allowNewlinesAndTabs = options.allowNewlinesAndTabs === true;
  const normalizedLineEndings = allowNewlinesAndTabs
    ? input.replace(/\r\n|\r|\u2028|\u2029/g, '\n')
    : input.replace(/\r\n|[\r\n\u2028\u2029]/g, ' ');
  const withoutAnsi = normalizedLineEndings
    .replace(ANSI_OSC_PATTERN, '')
    .replace(ANSI_CSI_PATTERN, '')
    .replace(ANSI_OTHER_ESC_PATTERN, '');

  const withoutBidiAndInvisible = stripInvisibleAndBidiChars(withoutAnsi);

  let out = '';
  for (let i = 0; i < withoutBidiAndInvisible.length; i += 1) {
    const code = withoutBidiAndInvisible.charCodeAt(i);
    if (code <= 0x1f) {
      if (allowNewlinesAndTabs && (code === 0x09 || code === 0x0a)) {
        out += withoutBidiAndInvisible[i];
      }
      continue;
    }
    if (code >= 0x7f && code <= 0x9f) {
      continue;
    }
    out += withoutBidiAndInvisible[i];
  }
  return out;
}

/**
 * Slices a string to at most `maxLength` UTF-16 code units without splitting a surrogate pair.
 */
export function sliceUtf16Safely(input: string, maxLength: number): string {
  if (maxLength <= 0) {
    return '';
  }
  if (input.length <= maxLength) {
    return input;
  }
  let end = maxLength;
  const lastCode = input.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return input.slice(0, end);
}

/**
 * Redacts GitHub token prefixes, authorization/API-key headers, PEM private-key blocks
 * (complete and truncated), JWTs, webhook secrets, AWS/cloud tokens, credentialed database/HTTP
 * URLs, sensitive URL query parameters, key-value credential assignments, and explicit secret
 * values from strings, logs, or excerpts. Zero-width and bidi obfuscation are stripped prior to
 * matching so split tokens cannot evade redaction.
 */
export function redactGitHubSecrets(
  input: string,
  extraSecrets: ReadonlyArray<string | undefined | null> = []
): string {
  if (typeof input !== 'string' || input.length === 0) {
    return input;
  }

  let sanitized = stripInvisibleAndBidiChars(input)
    .replace(COMPLETE_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]')
    .replace(TRUNCATED_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]')
    .replace(X_ACCESS_TOKEN_URL_PATTERN, '$1[REDACTED]')
    .replace(MONGODB_CREDENTIAL_URI_PATTERN, '[REDACTED_MONGODB_URI]')
    .replace(REDIS_CREDENTIAL_URI_PATTERN, '[REDACTED_REDIS_URL]')
    .replace(DATABASE_CREDENTIAL_URI_PATTERN, '[REDACTED_DATABASE_URL]')
    .replace(HTTP_URL_USERINFO_PATTERN, '$1[REDACTED_CREDENTIALS]@')
    .replace(SENSITIVE_URL_QUERY_PARAM_PATTERN, '$1[REDACTED]')
    .replace(BEARER_BASIC_HEADER_PATTERN, '$1 [REDACTED]')
    .replace(
      AUTH_HEADER_PATTERN,
      (_match, prefix: string, scheme?: string) => `${prefix}${scheme ?? ''}[REDACTED]`
    )
    .replace(API_KEY_HEADER_PATTERN, '$1: [REDACTED]')
    .replace(GITHUB_TOKEN_PATTERN, '[REDACTED_GITHUB_TOKEN]');

  for (const secret of expandSecretVariants(extraSecrets)) {
    sanitized = sanitized.replace(new RegExp(escapeRegExp(secret), 'g'), '[REDACTED_SECRET]');
  }

  sanitized = sanitized
    .replace(WEBHOOK_SECRET_PATTERN, '[REDACTED_WEBHOOK_SECRET]')
    .replace(STANDALONE_JWT_PATTERN, '[REDACTED_JWT]')
    .replace(AWS_ACCESS_KEY_PATTERN, '[REDACTED_AWS_KEY]')
    .replace(KNOWN_PROVIDER_SECRET_PATTERN, '[REDACTED_SECRET]')
    .replace(AZURE_CONN_SECRET_PATTERN, '$1=[REDACTED_SECRET]')
    .replace(CURL_USER_FLAG_PATTERN, '$1[REDACTED_CREDENTIALS]$3')
    .replace(KEY_VALUE_SECRET_PATTERN, '$1[REDACTED_SECRET]$3');

  return sanitized;
}

/**
 * Redacts full input BEFORE safely bounding to `maxLength` so secrets spanning a truncation
 * boundary are replaced rather than left as partial secret fragments.
 */
export function redactAndBoundText(
  input: string,
  maxLength: number,
  extraSecrets: ReadonlyArray<string | undefined | null> = []
): string {
  const redacted = redactGitHubSecrets(input, extraSecrets);
  return sliceUtf16Safely(redacted, maxLength);
}

/**
 * Actively sanitizes and redacts a finding evidence excerpt:
 * - Strips ANSI CSI/OSC/ESC sequences, unsafe C0/C1 controls (preserving `\n` and `\t`),
 *   Unicode bidi controls, and zero-width invisibles.
 * - Redacts all recognized secret formats BEFORE bounding length.
 * - Safely bounds to `maxLength` without splitting UTF-16 surrogate pairs.
 */
export function sanitizeEvidenceExcerpt(input: string, maxLength: number): string {
  const controlSanitized = stripAnsiAndUnsafeControls(input, { allowNewlinesAndTabs: true });
  return redactAndBoundText(controlSanitized, maxLength);
}

const SENSITIVE_PATTERN_CHECKS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY/i,
  X_ACCESS_TOKEN_URL_PATTERN,
  MONGODB_CREDENTIAL_URI_PATTERN,
  REDIS_CREDENTIAL_URI_PATTERN,
  DATABASE_CREDENTIAL_URI_PATTERN,
  HTTP_URL_USERINFO_PATTERN,
  SENSITIVE_URL_QUERY_PARAM_PATTERN,
  BEARER_BASIC_HEADER_PATTERN,
  AUTH_HEADER_PATTERN,
  API_KEY_HEADER_PATTERN,
  GITHUB_TOKEN_PATTERN,
  WEBHOOK_SECRET_PATTERN,
  STANDALONE_JWT_PATTERN,
  AWS_ACCESS_KEY_PATTERN,
  KNOWN_PROVIDER_SECRET_PATTERN,
  AZURE_CONN_SECRET_PATTERN,
  CURL_USER_FLAG_PATTERN,
  KEY_VALUE_SECRET_PATTERN,
];

/**
 * Checks whether an arbitrary string contains any unredacted plaintext secret pattern
 * (stripping zero-width/bidi obfuscation prior to evaluation).
 */
export function containsSensitiveSecretPattern(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) {
    return false;
  }
  const normalized = stripInvisibleAndBidiChars(value);
  for (const pattern of SENSITIVE_PATTERN_CHECKS) {
    pattern.lastIndex = 0;
    if (pattern.test(normalized)) {
      pattern.lastIndex = 0;
      return true;
    }
    pattern.lastIndex = 0;
  }
  return false;
}

/**
 * Validates and canonically normalizes an HTTPS reference URL, rejecting:
 * - Leading/trailing whitespace, internal whitespace, backslashes, or unsafe Unicode/control chars
 * - Non-HTTPS protocols or embedded URL credentials (`username`, `password`, or `@` in authority)
 * - Embedded secret patterns or sensitive credential-bearing query/fragment parameters
 * Returns the canonical `parsed.href` string if safe, or `null` otherwise.
 */
export function normalizeSafeHttpsReferenceUrl(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0 || value.length > 500) {
    return null;
  }
  if (
    value !== value.trim() ||
    hasLoneSurrogate(value) ||
    hasUnsafeUnicodeOrControl(value) ||
    /[\s\\]/.test(value)
  ) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return null;
  }

  if (
    parsed.protocol !== 'https:' ||
    !parsed.hostname ||
    parsed.username.length > 0 ||
    parsed.password.length > 0
  ) {
    return null;
  }

  const afterScheme = value.slice('https://'.length);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (rawAuthority.includes('@')) {
    return null;
  }

  if (containsSensitiveSecretPattern(value) || containsSensitiveSecretPattern(parsed.href)) {
    return null;
  }

  for (const [paramKey] of parsed.searchParams) {
    if (SENSITIVE_URL_PARAM_NAMES.has(paramKey.toLowerCase())) {
      return null;
    }
  }

  if (parsed.hash.length > 1) {
    const fragment = parsed.hash.slice(1);
    for (const pair of fragment.split('&')) {
      const eqIdx = pair.indexOf('=');
      const rawKey = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
      let decodedKey = rawKey;
      try {
        decodedKey = decodeURIComponent(rawKey);
      } catch {
        // Keep rawKey if malformed percent encoding
      }
      if (SENSITIVE_URL_PARAM_NAMES.has(decodedKey.toLowerCase())) {
        return null;
      }
    }
  }

  if (parsed.href.length > 500) {
    return null;
  }

  return parsed.href;
}

export function isValidSafeHttpsReferenceUrl(value: unknown): boolean {
  return normalizeSafeHttpsReferenceUrl(value) !== null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as object | null;
  return proto === Object.prototype || proto === null;
}

function sanitizeAuditValue(
  value: unknown,
  extraSecrets: ReadonlyArray<string | undefined | null>,
  depth: number
): unknown {
  if (value === null || value === undefined) {
    return null;
  }

  if (typeof value === 'string') {
    return redactAndBoundText(value, AUDIT_METADATA_MAX_STRING_LENGTH, extraSecrets);
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }

  if (value instanceof Date) {
    return value.toISOString();
  }

  if (depth >= AUDIT_METADATA_MAX_DEPTH) {
    return '[TRUNCATED]';
  }

  if (Array.isArray(value)) {
    return value
      .slice(0, AUDIT_METADATA_MAX_ARRAY_ITEMS)
      .map((item) => sanitizeAuditValue(item, extraSecrets, depth + 1));
  }

  if (isPlainObject(value)) {
    const sanitizedObj: Record<string, unknown> = {};
    let keyCount = 0;

    for (const [key, entryValue] of Object.entries(value)) {
      if (SENSITIVE_AUDIT_KEY_PATTERN.test(key)) {
        continue;
      }
      if (keyCount >= AUDIT_METADATA_MAX_KEYS) {
        break;
      }
      sanitizedObj[key.slice(0, 64)] = sanitizeAuditValue(entryValue, extraSecrets, depth + 1);
      keyCount += 1;
    }

    return sanitizedObj;
  }

  return String(value).slice(0, AUDIT_METADATA_MAX_STRING_LENGTH);
}

/**
 * Sanitizes and bounds audit metadata objects, stripping secret-bearing keys and redacting
 * embedded credentials. Non-object non-null inputs are preserved so schema validators reject them.
 */
export function sanitizeAuditMetadata(
  metadata: unknown,
  extraSecrets: ReadonlyArray<string | undefined | null> = []
): unknown {
  if (metadata === undefined || metadata === null) {
    return {};
  }

  if (!isPlainObject(metadata)) {
    return metadata;
  }

  return sanitizeAuditValue(metadata, extraSecrets, 0) as Record<string, unknown>;
}

/**
 * Validates that sanitized audit metadata is a plain object within size and key-safety bounds.
 */
export function isValidAuditMetadata(value: unknown): boolean {
  if (!isPlainObject(value)) {
    return false;
  }

  for (const key of Object.keys(value)) {
    if (SENSITIVE_AUDIT_KEY_PATTERN.test(key)) {
      return false;
    }
  }

  try {
    const serialized = JSON.stringify(value);
    return Buffer.byteLength(serialized, 'utf8') <= AUDIT_METADATA_MAX_BYTES;
  } catch {
    return false;
  }
}
