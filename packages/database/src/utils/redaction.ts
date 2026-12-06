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

const REDACTED_PLACEHOLDER_BODY = '\\[REDACTED(?:_[A-Z0-9_]+)?\\]';

const X_ACCESS_TOKEN_URL_PATTERN = new RegExp(
  `(x-access-token:)(?!${REDACTED_PLACEHOLDER_BODY})[^\\s@'"\`<>]+`,
  'gi'
);

// Matches HTTP/HTTPS authority credentials (both `user:pass@` and username-only `token@`)
// without matching `@` inside path, query, or fragment segments.
const HTTP_URL_USERINFO_PATTERN = new RegExp(
  `(https?:\\/\\/)(?!x-access-token:${REDACTED_PLACEHOLDER_BODY}@)(?!${REDACTED_PLACEHOLDER_BODY}@(?![^/\\s'"\`<>?#]*@))([^/\\s'"\`<>?#]+@)`,
  'gi'
);

const DATABASE_URI_CANDIDATE_PATTERN =
  /\b(mongodb(?:\+srv)?|rediss?|postgres(?:ql)?|mysql|mariadb|amqps?|mssql|sqlserver|cockroachdb|clickhouse|neo4j(?:\+s)?|oracle|s?ftps?):\/\/([^\s'"`<>]+)/gi;

const SENSITIVE_URL_QUERY_PARAM_PATTERN = new RegExp(
  `([?&#](?:access_token|refresh_token|id_token|api_?key|client_secret|password|passwd|pwd|webhook_secret|signing_secret|secret|token|auth(?:orization)?|sig(?:nature)?|x-amz-signature|x-amz-credential|x-amz-security-token|sas)=)(?!${REDACTED_PLACEHOLDER_BODY})([^&\\s'"\`<>#]+)`,
  'gi'
);

const BEARER_BASIC_HEADER_PATTERN = new RegExp(
  `\\b(Bearer|Basic)[ \\t]+(?!${REDACTED_PLACEHOLDER_BODY})[A-Za-z0-9._~+/=-]{6,}`,
  'gi'
);

const AUTH_HEADER_PATTERN = new RegExp(
  `\\b((?:Proxy-)?Authorization[ \\t]*:[ \\t]*)(?!(?:[A-Za-z0-9_-]+[ \\t]+)?${REDACTED_PLACEHOLDER_BODY})(?:([A-Za-z0-9_-]+[ \\t]+)([^\\r\\n'"\`;]{2,})|([^\\s\\r\\n'"\`;]{4,})(?![ \\t]+[^\\s\\r\\n'"\`;]))`,
  'gi'
);

const API_KEY_HEADER_PATTERN = new RegExp(
  `\\b(X-Api-Key|X-Auth-Token|Private-Token)[ \\t]*:[ \\t]*(?!${REDACTED_PLACEHOLDER_BODY})([^\\s\\r\\n'"\`;]{4,})`,
  'gi'
);

const GITHUB_TOKEN_PATTERN =
  /(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_=-]{10,}(?:\.[A-Za-z0-9_=-]+)*|github_pat_[A-Za-z0-9_]{16,})(?![A-Za-z0-9])/g;

const WEBHOOK_SECRET_PATTERN = /whsec_[A-Za-z0-9+/=_-]{10,}(?![A-Za-z0-9])/g;

const STANDALONE_JWT_PATTERN =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])/g;

const AWS_ACCESS_KEY_PATTERN =
  /(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}(?![A-Za-z0-9])/g;

const KNOWN_PROVIDER_SECRET_PATTERN =
  /(?<![A-Za-z0-9])(?:xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{16,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|hvs\.[A-Za-z0-9_-]{16,}|dop_v1_[a-f0-9]{32,})(?![A-Za-z0-9])/g;

const AZURE_CONN_SECRET_PATTERN = new RegExp(
  `\\b(AccountKey|SharedAccessKey|SharedAccessSignature)[ \\t]*=[ \\t]*(?!${REDACTED_PLACEHOLDER_BODY})([^;\\s'"]{8,})`,
  'gi'
);

const CURL_USER_FLAG_PATTERN = new RegExp(
  `(\\bcurl\\b[^\\r\\n]*?\\s(?:-u|--user)\\s+['"]?)(?!${REDACTED_PLACEHOLDER_BODY})([^:\\s'"]+:[^\\s'"]+)(['"]?)`,
  'gi'
);

const SENSITIVE_ASSIGNMENT_KEY_LIST =
  'aws_secret_access_key|aws_session_token|private_key(?:_id)?|client_secret|webhook_secret|signing_secret|api_?key|access_?token|refresh_?token|auth_?token|bearer_?token|secret_?key|proxy[-_]?authorization|authorization|x[-_]api[-_]key|x[-_]auth[-_]token|private[-_]token|password|passwd|pwd|secret|token|credential';

const STRUCTURED_SECRET_ASSIGNMENT_PATTERN = new RegExp(
  `((?:(["'])(?:${SENSITIVE_ASSIGNMENT_KEY_LIST})\\2|(?<![A-Za-z0-9])(?:${SENSITIVE_ASSIGNMENT_KEY_LIST}))[ \\t]*[:=][ \\t]*)(?:"((?:\\\\.|[^"\\\\\\r\\n])*)"|'((?:\\\\.|[^'\\\\\\r\\n])*)'|(\\[REDACTED[^\\]]*\\]|[^\\s'"\`,;}\\])\\r\\n]+))`,
  'gi'
);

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

const MALFORMED_PERCENT_PATTERN = /%(?![0-9A-Fa-f]{2})/;
const ENCODED_PERCENT_PATTERN = /%[0-9A-Fa-f]{2}/;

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

function peelTrailingUnbalancedPunctuation(raw: string): { core: string; trailing: string } {
  let core = raw;
  let trailing = '';

  while (core.length > 0) {
    const lastChar = core[core.length - 1]!;
    if (lastChar === ',' || lastChar === ';' || lastChar === '.') {
      trailing = lastChar + trailing;
      core = core.slice(0, -1);
      continue;
    }
    if (lastChar === ')') {
      const openCount = (core.match(/\(/g) ?? []).length;
      const closeCount = (core.match(/\)/g) ?? []).length;
      if (closeCount > openCount) {
        trailing = lastChar + trailing;
        core = core.slice(0, -1);
        continue;
      }
    }
    if (lastChar === ']') {
      const openCount = (core.match(/\[/g) ?? []).length;
      const closeCount = (core.match(/\]/g) ?? []).length;
      if (closeCount > openCount) {
        trailing = lastChar + trailing;
        core = core.slice(0, -1);
        continue;
      }
    }
    break;
  }

  return { core, trailing };
}

function redactDatabaseCredentialUris(input: string): string {
  return input.replace(
    DATABASE_URI_CANDIDATE_PATTERN,
    (fullMatch: string, rawScheme: string, rawRest: string) => {
      const { core: rest, trailing } = peelTrailingUnbalancedPunctuation(rawRest);
      const authorityEnd = rest.search(/[/?#]/);
      const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
      if (!authority.includes('@')) {
        return fullMatch;
      }
      if (
        authority.startsWith('[REDACTED_CREDENTIALS]@') &&
        !authority.slice('[REDACTED_CREDENTIALS]@'.length).includes('@')
      ) {
        return fullMatch;
      }

      const lowerScheme = rawScheme.toLowerCase();
      if (lowerScheme === 'mongodb' || lowerScheme === 'mongodb+srv') {
        return `[REDACTED_MONGODB_URI]${trailing}`;
      }
      if (lowerScheme === 'redis' || lowerScheme === 'rediss') {
        return `[REDACTED_REDIS_URL]${trailing}`;
      }

      try {
        const parsed = new URL(`${rawScheme}://${rest}`);
        if (!parsed.hostname) {
          return `[REDACTED_DATABASE_URL]${trailing}`;
        }
        const atIdx = authority.lastIndexOf('@');
        const remainderAfterUserinfo = rest.slice(atIdx + 1);
        return `${rawScheme}://[REDACTED_CREDENTIALS]@${remainderAfterUserinfo}${trailing}`;
      } catch {
        return `[REDACTED_DATABASE_URL]${trailing}`;
      }
    }
  );
}

function isAlreadyRedactedOrSafePlaceholder(rawValue: string): boolean {
  const trimmed = rawValue.trim();
  if (trimmed.length < 4) {
    return true;
  }
  return (
    /^(?:[a-z0-9-]{1,16}[:_])?\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(trimmed) ||
    /^(?:Bearer|Basic|Token|Digest|ApiKey)[ \t]+\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(trimmed) ||
    /^(?:null|true|false|undefined)$/i.test(trimmed) ||
    /^(?:process\.env\.|env\.|\$\{|<[A-Z0-9_]+>)/i.test(trimmed)
  );
}

function redactStructuredSecretAssignments(input: string): string {
  return input.replace(
    STRUCTURED_SECRET_ASSIGNMENT_PATTERN,
    (
      fullMatch: string,
      prefix: string,
      _keyQuote: string | undefined,
      dqVal: string | undefined,
      sqVal: string | undefined,
      unquotedVal: string | undefined,
      offset: number,
      source: string
    ) => {
      if (dqVal !== undefined) {
        return isAlreadyRedactedOrSafePlaceholder(dqVal)
          ? fullMatch
          : `${prefix}"[REDACTED_SECRET]"`;
      }
      if (sqVal !== undefined) {
        return isAlreadyRedactedOrSafePlaceholder(sqVal)
          ? fullMatch
          : `${prefix}'[REDACTED_SECRET]'`;
      }
      if (unquotedVal !== undefined) {
        if (
          /^(?:Bearer|Basic|Token|ApiKey|Digest|OAuth)$/i.test(unquotedVal) &&
          /^[ \t]+\[REDACTED[^\]]*\]/.test(source.slice(offset + fullMatch.length))
        ) {
          return fullMatch;
        }
        return isAlreadyRedactedOrSafePlaceholder(unquotedVal)
          ? fullMatch
          : `${prefix}[REDACTED_SECRET]`;
      }
      return fullMatch;
    }
  );
}

/**
 * Strips ANSI CSI/OSC/ESC terminal escape sequences from a string without removing normal text.
 */
export function stripAnsiSequences(input: string): string {
  return input
    .replace(ANSI_OSC_PATTERN, '')
    .replace(ANSI_CSI_PATTERN, '')
    .replace(ANSI_OTHER_ESC_PATTERN, '');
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
  const withoutAnsi = stripAnsiSequences(normalizedLineEndings);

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
 * URLs, sensitive URL query parameters, structured JSON/YAML/quoted key-value credential
 * assignments, and explicit secret values from strings, logs, or excerpts. ANSI terminal escape
 * sequences, zero-width invisibles, and bidi obfuscation are stripped prior to matching so split
 * tokens cannot evade redaction.
 */
export function redactGitHubSecrets(
  input: string,
  extraSecrets: ReadonlyArray<string | undefined | null> = []
): string {
  if (typeof input !== 'string' || input.length === 0) {
    return input;
  }

  let sanitized = stripInvisibleAndBidiChars(stripAnsiSequences(input))
    .replace(COMPLETE_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]')
    .replace(TRUNCATED_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]')
    .replace(X_ACCESS_TOKEN_URL_PATTERN, '$1[REDACTED]');

  sanitized = redactDatabaseCredentialUris(sanitized)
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
    .replace(CURL_USER_FLAG_PATTERN, '$1[REDACTED_CREDENTIALS]$3');

  sanitized = redactStructuredSecretAssignments(sanitized);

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
];

/**
 * Checks whether an arbitrary string contains any unredacted plaintext secret pattern
 * (stripping ANSI/zero-width/bidi obfuscation prior to evaluation).
 */
export function containsSensitiveSecretPattern(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) {
    return false;
  }
  const normalized = stripInvisibleAndBidiChars(stripAnsiSequences(value));
  for (const pattern of SENSITIVE_PATTERN_CHECKS) {
    pattern.lastIndex = 0;
    if (pattern.test(normalized)) {
      pattern.lastIndex = 0;
      return true;
    }
    pattern.lastIndex = 0;
  }
  if (redactDatabaseCredentialUris(normalized) !== normalized) {
    return true;
  }
  if (redactStructuredSecretAssignments(normalized) !== normalized) {
    return true;
  }
  return false;
}

function boundedDecodePercent(
  raw: string,
  maxPasses = 3
): { ok: true; layers: string[] } | { ok: false } {
  if (MALFORMED_PERCENT_PATTERN.test(raw)) {
    return { ok: false };
  }
  const layers: string[] = [raw];
  let current = raw;
  for (let pass = 0; pass < maxPasses; pass += 1) {
    if (!ENCODED_PERCENT_PATTERN.test(current)) {
      return { ok: true, layers };
    }
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { ok: false };
    }
    if (next === current) {
      return { ok: true, layers };
    }
    layers.push(next);
    current = next;
  }
  // Reject deeper (> maxPasses) nested percent-encoding obfuscation
  if (ENCODED_PERCENT_PATTERN.test(current)) {
    try {
      if (decodeURIComponent(current) !== current) {
        return { ok: false };
      }
    } catch {
      return { ok: false };
    }
  }
  return { ok: true, layers };
}

function isSafeDecodedUrlSegment(rawSegment: string): boolean {
  if (rawSegment.length === 0) {
    return true;
  }
  const decoded = boundedDecodePercent(rawSegment);
  if (!decoded.ok) {
    return false;
  }
  for (const layer of decoded.layers) {
    if (
      hasLoneSurrogate(layer) ||
      hasUnsafeUnicodeOrControl(layer) ||
      containsSensitiveSecretPattern(layer)
    ) {
      return false;
    }
  }
  return true;
}

function hasSensitiveEncodedKey(rawKey: string): boolean {
  const decoded = boundedDecodePercent(rawKey);
  if (!decoded.ok) {
    return true;
  }
  for (const layer of decoded.layers) {
    const normalizedKey = layer.replace(/^\/+/, '').toLowerCase();
    if (SENSITIVE_URL_PARAM_NAMES.has(normalizedKey)) {
      return true;
    }
  }
  return false;
}

/**
 * Validates and canonically normalizes an HTTPS reference URL, rejecting:
 * - Leading/trailing whitespace, internal whitespace, backslashes, or unsafe Unicode/control chars
 * - Malformed or excessively nested percent encoding
 * - Non-HTTPS protocols or embedded URL credentials (`username`, `password`, or `@` in authority)
 * - Embedded or percent-encoded secret patterns across path, query, and fragment
 * - Sensitive credential-bearing query or fragment parameters (including `#?...` and `#/route?...`)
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
    /[\s\\]/.test(value) ||
    MALFORMED_PERCENT_PATTERN.test(value)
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

  if (
    !isSafeDecodedUrlSegment(parsed.pathname) ||
    !isSafeDecodedUrlSegment(parsed.search) ||
    !isSafeDecodedUrlSegment(parsed.hash)
  ) {
    return null;
  }

  for (const [paramKey, paramValue] of parsed.searchParams) {
    if (hasSensitiveEncodedKey(paramKey) || !isSafeDecodedUrlSegment(paramValue)) {
      return null;
    }
  }

  if (parsed.hash.length > 1) {
    const fragment = parsed.hash.slice(1);
    for (const pair of fragment.split(/[?&#;]/)) {
      if (pair.length === 0) {
        continue;
      }
      const eqIdx = pair.indexOf('=');
      const rawKey = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
      if (hasSensitiveEncodedKey(rawKey)) {
        return null;
      }
      if (eqIdx !== -1 && !isSafeDecodedUrlSegment(pair.slice(eqIdx + 1))) {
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
