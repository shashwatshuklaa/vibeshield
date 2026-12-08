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

const EXACT_UPPERCASE_REDACTED_PLACEHOLDER_REGEX = /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/;
// Horizontal whitespace (ASCII space/tab, NBSP U+00A0, vertical tab/form-feed, Unicode space separators)
// excluding all line breaks (`\r`, `\n`, `\u0085`, `\u2028`, `\u2029`).
const HWS = '[^\\S\\r\\n\\u0085\\u2028\\u2029]';
const SCHEME_PREFIXED_PLACEHOLDER_REGEX = new RegExp(
  `^(?:Bearer|Basic|Token|Digest|ApiKey)${HWS}+(\\[[^\\]]+\\])$`,
  'i'
);
const PREFIX_COLON_PLACEHOLDER_REGEX = /^(?:[a-z0-9-]{1,16}[:_])(\[[^\]]+\])$/i;

const X_ACCESS_TOKEN_URL_PATTERN = /(x-access-token:)([^\s@'"`<>]+)/gi;

// Matches HTTP/HTTPS authority credentials (both `user:pass@` and username-only `token@`)
// up to the final `@` in the authority without matching `@` inside path, query, or fragment segments.
const HTTP_URL_USERINFO_PATTERN = /(https?:\/\/)([^/\s'"`<>?#]+)(@)/gi;

const DATABASE_URI_CANDIDATE_PATTERN =
  /\b(mongodb(?:\+srv)?|rediss?|postgres(?:ql)?|mysql|mariadb|amqps?|mssql|sqlserver|cockroachdb|clickhouse|neo4j(?:\+s)?|oracle|s?ftps?):\/\/([^\s'"`<>]+)/gi;

const SENSITIVE_URL_QUERY_PARAM_PATTERN =
  /([?&#](?:access_token|refresh_token|id_token|api_?key|client_secret|password|passwd|pwd|webhook_secret|signing_secret|secret|token|auth(?:orization)?|sig(?:nature)?|x-amz-signature|x-amz-credential|x-amz-security-token|sas)=)([^&\s'"`<>#]+)/gi;

const BEARER_BASIC_HEADER_PATTERN = new RegExp(
  `\\b(Bearer|Basic)${HWS}+(\\[REDACTED[^\\s\\r\\n'"\`;]*|[A-Za-z0-9._~+/=-]{6,})`,
  'gi'
);

const AUTH_HEADER_PREFIX_PATTERN = new RegExp(`\\b((?:Proxy-)?Authorization${HWS}*:${HWS}*)`, 'gi');

const API_KEY_HEADER_PATTERN = new RegExp(
  `\\b(X-Api-Key|X-Auth-Token|Private-Token)${HWS}*:${HWS}*([^\\s\\r\\n'"\`;]{4,})`,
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

const AZURE_CONN_SECRET_PATTERN =
  /\b(AccountKey|SharedAccessKey|SharedAccessSignature)[ \t]*=[ \t]*([^;\s'"]{8,})/gi;

const CURL_USER_FLAG_PATTERN =
  /(\bcurl\b[^\r\n]*?\s(?:-u|--user)\s+['"]?)(\[REDACTED[^\s'"]*|[^:\s'"]+:[^\s'"]+)(['"]?)/gi;

const SENSITIVE_ASSIGNMENT_KEY_LIST =
  'aws_secret_access_key|aws_session_token|private_key(?:_id)?|client_secret|webhook_secret|signing_secret|api_?key|access_?token|refresh_?token|auth_?token|bearer_?token|secret_?key|proxy[-_]?authorization|authorization|x[-_]api[-_]key|x[-_]auth[-_]token|private[-_]token|password|passwd|pwd|secret|token|credential';

const STRUCTURED_SECRET_ASSIGNMENT_PATTERN = new RegExp(
  `((?:(["'])(?:${SENSITIVE_ASSIGNMENT_KEY_LIST})\\2|(?<![A-Za-z0-9])(?:${SENSITIVE_ASSIGNMENT_KEY_LIST}))[ \\t]*[:=][ \\t]*)(?:"((?:\\\\.|[^"\\\\\\r\\n])*)"|'((?:\\\\.|[^'\\\\\\r\\n])*)'|(\\[[^\\s'"\`,;}\\]\\)\\r\\n]*\\][^\\s'"\`,;}\\]\\)\\r\\n]*|[^\\s'"\`,;}\\]\\)\\r\\n]+))`,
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

function isValidUppercaseRedactedPlaceholder(rawValue: string): boolean {
  return EXACT_UPPERCASE_REDACTED_PLACEHOLDER_REGEX.test(rawValue);
}

function isSafeConfigOrLiteralPlaceholder(trimmed: string): boolean {
  return (
    /^(?:null|true|false|undefined)$/i.test(trimmed) ||
    /^(?:process\.env\.|env\.|\$\{|<[A-Z0-9_]+>)/i.test(trimmed)
  );
}

function isAlreadyRedactedOrSafePlaceholder(rawValue: string): boolean {
  const trimmed = rawValue.trim();
  if (trimmed.length < 4) {
    return true;
  }
  if (isValidUppercaseRedactedPlaceholder(trimmed) || isSafeConfigOrLiteralPlaceholder(trimmed)) {
    return true;
  }
  const schemeMatch = SCHEME_PREFIXED_PLACEHOLDER_REGEX.exec(trimmed);
  if (schemeMatch && isValidUppercaseRedactedPlaceholder(schemeMatch[1]!)) {
    return true;
  }
  const prefixMatch = PREFIX_COLON_PLACEHOLDER_REGEX.exec(trimmed);
  if (prefixMatch && isValidUppercaseRedactedPlaceholder(prefixMatch[1]!)) {
    return true;
  }
  return false;
}

function redactXAccessTokenUrls(input: string): string {
  return input.replace(X_ACCESS_TOKEN_URL_PATTERN, (fullMatch, prefix: string, value: string) =>
    isValidUppercaseRedactedPlaceholder(value) ? fullMatch : `${prefix}[REDACTED]`
  );
}

function redactHttpUrlUserinfo(input: string): string {
  return input.replace(
    HTTP_URL_USERINFO_PATTERN,
    (fullMatch, scheme: string, userinfo: string, atSign: string) => {
      if (isValidUppercaseRedactedPlaceholder(userinfo)) {
        return fullMatch;
      }
      if (
        /^x-access-token:/i.test(userinfo) &&
        isValidUppercaseRedactedPlaceholder(userinfo.slice('x-access-token:'.length))
      ) {
        return fullMatch;
      }
      return `${scheme}[REDACTED_CREDENTIALS]${atSign}`;
    }
  );
}

function redactSensitiveUrlQueryParams(input: string): string {
  return input.replace(
    SENSITIVE_URL_QUERY_PARAM_PATTERN,
    (fullMatch, prefix: string, rawValue: string) => {
      const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
      return isValidUppercaseRedactedPlaceholder(core)
        ? fullMatch
        : `${prefix}[REDACTED]${trailing}`;
    }
  );
}

function redactBearerBasicHeaders(input: string): string {
  return input.replace(
    BEARER_BASIC_HEADER_PATTERN,
    (fullMatch, scheme: string, rawValue: string) => {
      const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
      return isValidUppercaseRedactedPlaceholder(core)
        ? fullMatch
        : `${scheme} [REDACTED]${trailing}`;
    }
  );
}

function scanQuotedSegmentEnd(line: string, startIndex: number): { end: number; closed: boolean } {
  const quote = line[startIndex]!;
  let i = startIndex + 1;
  while (i < line.length) {
    if (line[i] === '\\' && i + 1 < line.length) {
      i += 2;
      continue;
    }
    if (line[i] === quote) {
      return { end: i + 1, closed: true };
    }
    i += 1;
  }
  return { end: line.length, closed: false };
}

/**
 * Scans a backslash-escaped quoted credential starting at `openBs` backslashes followed by `quote`
 * (e.g. `\"...\"`, `\\"..."`, `\\\"...\\\"`). Uses backslash-run parity so inner escaped quotes
 * and literal backslash runs (`bs = 1..8+`) are distinguished from outer closing delimiters.
 */
function scanJsonEscapedSegmentEnd(
  line: string,
  startIndex: number
): { end: number; closed: boolean } {
  let openBs = 0;
  while (startIndex + openBs < line.length && line[startIndex + openBs] === '\\') {
    openBs += 1;
  }
  const quote = line[startIndex + openBs]!;
  const openIsOdd = openBs % 2 === 1;
  let i = startIndex + openBs + 1;

  while (i < line.length) {
    if (line[i] === '\\') {
      let bsCount = 0;
      while (i + bsCount < line.length && line[i + bsCount] === '\\') {
        bsCount += 1;
      }
      const afterBsIdx = i + bsCount;
      if (afterBsIdx < line.length && line[afterBsIdx] === quote) {
        if (openIsOdd) {
          if (bsCount === openBs) {
            return { end: afterBsIdx + 1, closed: true };
          }
          if (bsCount % 2 === 1) {
            // Odd run > openBs (e.g., `\\\"` inside `\"...\"`): escaped literal backslashes +
            // escaped quote. Treat as closing only if immediately at EOL/outer-quote/`;`,
            // NOT on whitespace inside the credential (such as `\"a\\\" b\"`).
            const nextCh = line[afterBsIdx + 1];
            if (nextCh === undefined || nextCh === '"' || nextCh === "'" || nextCh === ';') {
              return { end: afterBsIdx + 1, closed: true };
            }
            i = afterBsIdx + 1;
            continue;
          }
          // Even backslash run before quote inside odd-escaped quote: literal backslashes followed
          // by an unescaped outer closing quote.
          return { end: afterBsIdx, closed: false };
        }

        // Even opening backslashes (e.g., `\\"`): matching even backslash run >= openBs closes;
        // odd run is an escaped inner quote; 0 backslashes is outer terminator.
        if (bsCount >= openBs && bsCount % 2 === 0) {
          return { end: afterBsIdx + 1, closed: true };
        }
        i = afterBsIdx + 1;
        continue;
      }
      i = afterBsIdx;
      continue;
    }
    // An unescaped outer quote closes the enclosing JSON/JS string before a closing escaped quote.
    if (line[i] === '"' || line[i] === quote) {
      return { end: i, closed: false };
    }
    i += 1;
  }
  return { end: line.length, closed: false };
}

const AUTH_SCHEME_PREFIX_REGEX = new RegExp(`^([A-Za-z0-9_-]+)(${HWS}+)(?=[^\\s;])`);
const AUTH_MULTI_PARAM_KEY_REGEX = new RegExp(`^([A-Za-z0-9_.-]+)${HWS}*=${HWS}*`);
const AUTH_MULTI_PARAM_UNQUOTED_REGEX = new RegExp(
  `^(?:[^\\s\\r\\n\\u0085\\u2028\\u2029,;"']|;(?!$|[\\s,;])(?![A-Za-z0-9_-]+${HWS}*[:=]))*`
);
const AUTH_RECOGNIZED_PARAM_NAME_REGEX =
  /^(?:username|realm|nonce|uri|response|algorithm|cnonce|opaque|qop|nc|domain|stale|charset|userhash|credential|signedheaders|signature|mac|ts|ext|hash)$/i;
const AUTH_COMMA_OR_SPACE_SEP_REGEX = new RegExp(
  `^${HWS}*,${HWS}*(?=[A-Za-z0-9_.-]+${HWS}*=)|^${HWS}+(?=[A-Za-z0-9_.-]+${HWS}*=)`
);
const AUTH_SEMICOLON_PARAM_SEP_REGEX = new RegExp(`^${HWS}*;${HWS}*(?=[A-Za-z0-9_.-]+${HWS}*=)`);

function readSingleAuthParamValueEnd(text: string, valueStart: number): number {
  if (valueStart < text.length && (text[valueStart] === '"' || text[valueStart] === "'")) {
    return scanQuotedSegmentEnd(text, valueStart).end;
  }
  if (valueStart < text.length && text[valueStart] === '\\') {
    const bsMatch = /^(\\+)(["'])/.exec(text.slice(valueStart));
    if (bsMatch) {
      return valueStart + scanJsonEscapedSegmentEnd(text.slice(valueStart), 0).end;
    }
  }
  const unquoted = AUTH_MULTI_PARAM_UNQUOTED_REGEX.exec(text.slice(valueStart));
  return valueStart + (unquoted ? unquoted[0].length : 0);
}

/**
 * Bounded state-machine parser for `key=value` authorization parameter chains (HTTP Digest,
 * AWS SigV4, MAC, etc.). Supports comma, space, and semicolon separators, including unknown
 * intermediate parameters (e.g., `mac=...; response=...`), while stopping before adjacent HTTP
 * headers (`; X-Api-Key: ...`) or trailing non-auth fields (`; unrelatedField=safe`).
 */
function scanAuthMultiParamEnd(text: string): number {
  let pos = 0;
  let lastEnd = 0;

  while (pos < text.length) {
    const keyMatch = AUTH_MULTI_PARAM_KEY_REGEX.exec(text.slice(pos));
    if (!keyMatch) {
      break;
    }
    pos = readSingleAuthParamValueEnd(text, pos + keyMatch[0].length);
    lastEnd = pos;

    const rest = text.slice(pos);
    const commaOrSpace = AUTH_COMMA_OR_SPACE_SEP_REGEX.exec(rest);
    if (commaOrSpace) {
      pos += commaOrSpace[0].length;
      continue;
    }

    const semiSep = AUTH_SEMICOLON_PARAM_SEP_REGEX.exec(rest);
    if (!semiSep) {
      break;
    }

    // Look ahead across `;`-delimited `key=val` segments: continue if the next key is a
    // recognized auth parameter OR if a later parameter in the semicolon chain is recognized.
    let probePos = pos + semiSep[0].length;
    let foundRecognized = false;
    while (probePos < text.length) {
      const nextKey = AUTH_MULTI_PARAM_KEY_REGEX.exec(text.slice(probePos));
      if (!nextKey) {
        break;
      }
      if (AUTH_RECOGNIZED_PARAM_NAME_REGEX.test(nextKey[1]!)) {
        foundRecognized = true;
        break;
      }
      probePos = readSingleAuthParamValueEnd(text, probePos + nextKey[0].length);
      const nextSep =
        AUTH_COMMA_OR_SPACE_SEP_REGEX.exec(text.slice(probePos)) ??
        AUTH_SEMICOLON_PARAM_SEP_REGEX.exec(text.slice(probePos));
      if (!nextSep) {
        break;
      }
      probePos += nextSep[0].length;
    }
    if (!foundRecognized) {
      break;
    }
    pos += semiSep[0].length;
  }

  return lastEnd;
}

/**
 * Parses and redacts unquoted, quoted, JSON-escaped quoted, single-character, and multi-parameter
 * (e.g. HTTP Digest / AWS SigV4 with `;`-delimited `SignedHeaders`) `Authorization` and
 * `Proxy-Authorization` header values across ASCII and Unicode horizontal whitespace without
 * consuming adjacent headers or truncating auth scheme keywords.
 */
function redactAuthorizationHeaders(input: string): string {
  AUTH_HEADER_PREFIX_PATTERN.lastIndex = 0;
  let result = '';
  let cursor = 0;
  let match: RegExpExecArray | null;

  while ((match = AUTH_HEADER_PREFIX_PATTERN.exec(input)) !== null) {
    const matchStart = match.index;
    if (matchStart < cursor) {
      continue;
    }

    const prefix = match[1]!;
    const valStart = matchStart + prefix.length;
    if (valStart >= input.length) {
      continue;
    }

    // Values opening immediately with quotes (`Authorization: "..."`) are handled by
    // `redactStructuredSecretAssignments` to preserve full quoted-string escaping semantics.
    if (input[valStart] === '"' || input[valStart] === "'") {
      continue;
    }

    let lineEnd = input.length;
    for (let i = valStart; i < input.length; i += 1) {
      const ch = input[i];
      if (ch === '\r' || ch === '\n' || ch === '\u0085' || ch === '\u2028' || ch === '\u2029') {
        lineEnd = i;
        break;
      }
    }
    if (valStart >= lineEnd) {
      continue;
    }

    const lineRest = input.slice(valStart, lineEnd);
    const schemeMatch = AUTH_SCHEME_PREFIX_REGEX.exec(lineRest);

    if (schemeMatch) {
      const schemePart = schemeMatch[0];
      const afterStart = schemePart.length;
      const afterScheme = lineRest.slice(afterStart);
      const escapedQuotePrefixMatch = /^(\\+)(["'])/.exec(afterScheme);

      if (afterScheme[0] === '"' || afterScheme[0] === "'") {
        const quoted = scanQuotedSegmentEnd(afterScheme, 0);
        const inner = quoted.closed ? afterScheme.slice(1, quoted.end - 1) : afterScheme.slice(1);
        // If `"` immediately closes an enclosing JSON/JS string (e.g., `"Authorization: Bearer ",`),
        // fall through to schemeless handling of `schemeMatch[1]`.
        if (!(quoted.closed && (inner.length === 0 || /^[,;}\])]/.test(inner)))) {
          const absCredStart = valStart + afterStart;
          const semiIdx = lineRest.indexOf(';', afterStart);
          const absCredEnd = quoted.closed
            ? absCredStart + quoted.end
            : valStart + (semiIdx !== -1 ? semiIdx : lineRest.length);
          const trimmedInner = inner.trim();
          const alreadyRedacted =
            quoted.closed && isValidUppercaseRedactedPlaceholder(trimmedInner);

          if (!alreadyRedacted) {
            result += input.slice(cursor, absCredStart) + '[REDACTED]';
            cursor = absCredEnd;
            AUTH_HEADER_PREFIX_PATTERN.lastIndex = cursor;
          } else {
            AUTH_HEADER_PREFIX_PATTERN.lastIndex = absCredEnd;
          }
          continue;
        }
      } else if (escapedQuotePrefixMatch) {
        const openPrefixLen = escapedQuotePrefixMatch[0].length;
        const quoted = scanJsonEscapedSegmentEnd(afterScheme, 0);
        const inner = quoted.closed
          ? afterScheme.slice(openPrefixLen, quoted.end - openPrefixLen)
          : afterScheme.slice(openPrefixLen);
        if (!(quoted.closed && (inner.length === 0 || /^[,;}\])]/.test(inner)))) {
          const absCredStart = valStart + afterStart;
          const semiIdx = lineRest.indexOf(';', afterStart);
          const absCredEnd =
            quoted.closed || quoted.end < afterScheme.length
              ? absCredStart + quoted.end
              : valStart + (semiIdx !== -1 ? semiIdx : lineRest.length);
          const trimmedInner = inner.trim();
          const alreadyRedacted =
            quoted.closed && isValidUppercaseRedactedPlaceholder(trimmedInner);

          if (!alreadyRedacted) {
            result += input.slice(cursor, absCredStart) + '[REDACTED]';
            cursor = absCredEnd;
            AUTH_HEADER_PREFIX_PATTERN.lastIndex = cursor;
          } else {
            AUTH_HEADER_PREFIX_PATTERN.lastIndex = absCredEnd;
          }
          continue;
        }
      } else {
        if (AUTH_MULTI_PARAM_KEY_REGEX.test(afterScheme)) {
          const paramEnd = scanAuthMultiParamEnd(afterScheme);
          if (paramEnd > 0) {
            const absCredStart = valStart + afterStart;
            const absCredEnd = absCredStart + paramEnd;
            const rawParams = input.slice(absCredStart, absCredEnd);
            if (!isValidUppercaseRedactedPlaceholder(rawParams)) {
              result += input.slice(cursor, absCredStart) + '[REDACTED]';
              cursor = absCredEnd;
              AUTH_HEADER_PREFIX_PATTERN.lastIndex = cursor;
            } else {
              AUTH_HEADER_PREFIX_PATTERN.lastIndex = absCredEnd;
            }
            continue;
          }
        }

        const singleTok = /^([^\s\r\n;"']+)/.exec(afterScheme);
        if (singleTok) {
          const { core } = peelTrailingUnbalancedPunctuation(singleTok[1]!);
          if (core.length > 0) {
            const absCredStart = valStart + afterStart;
            const absCredEnd = absCredStart + core.length;
            if (!isValidUppercaseRedactedPlaceholder(core)) {
              result += input.slice(cursor, absCredStart) + '[REDACTED]';
              cursor = absCredEnd;
              AUTH_HEADER_PREFIX_PATTERN.lastIndex = cursor;
            } else {
              AUTH_HEADER_PREFIX_PATTERN.lastIndex = absCredEnd;
            }
            continue;
          }
        }
      }
    }

    const bareTok = /^([^\s\r\n;"']+)/.exec(lineRest);
    if (bareTok) {
      const { core } = peelTrailingUnbalancedPunctuation(bareTok[1]!);
      if (
        core.length >= 4 &&
        !isValidUppercaseRedactedPlaceholder(core) &&
        !isSafeConfigOrLiteralPlaceholder(core)
      ) {
        const absCredStart = valStart;
        const absCredEnd = absCredStart + core.length;
        result += input.slice(cursor, absCredStart) + '[REDACTED]';
        cursor = absCredEnd;
        AUTH_HEADER_PREFIX_PATTERN.lastIndex = cursor;
      }
    }
  }

  result += input.slice(cursor);
  return result;
}

function redactApiKeyHeaders(input: string): string {
  return input.replace(
    API_KEY_HEADER_PATTERN,
    (fullMatch, headerName: string, rawValue: string) => {
      const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
      return isValidUppercaseRedactedPlaceholder(core) || isSafeConfigOrLiteralPlaceholder(core)
        ? fullMatch
        : `${headerName}: [REDACTED]${trailing}`;
    }
  );
}

function redactAzureConnectionSecrets(input: string): string {
  return input.replace(AZURE_CONN_SECRET_PATTERN, (fullMatch, key: string, rawValue: string) => {
    const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
    return isValidUppercaseRedactedPlaceholder(core)
      ? fullMatch
      : `${key}=[REDACTED_SECRET]${trailing}`;
  });
}

function redactCurlUserFlags(input: string): string {
  return input.replace(
    CURL_USER_FLAG_PATTERN,
    (fullMatch, prefix: string, credentials: string, closingQuote: string) =>
      isValidUppercaseRedactedPlaceholder(credentials)
        ? fullMatch
        : `${prefix}[REDACTED_CREDENTIALS]${closingQuote}`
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
          /^x-access-$/i.test(source.slice(Math.max(0, offset - 9), offset)) &&
          /^token:$/i.test(prefix)
        ) {
          const atIdx = unquotedVal.indexOf('@');
          if (atIdx !== -1 && isValidUppercaseRedactedPlaceholder(unquotedVal.slice(0, atIdx))) {
            return fullMatch;
          }
        }
        const trailingSlice = source.slice(offset + fullMatch.length);
        const trailingTokenMatch = new RegExp(
          `^${HWS}+(?:(\\\\?["'])(\\[[^\\]]+\\])\\1|(\\[[^\\]]+\\][^\\s'"\`,;}\\]\\)\\r\\n]*))`
        ).exec(trailingSlice);
        const isAuthHeaderKey = new RegExp(
          `^(?:proxy[-_]?)?authorization${HWS}*[:=]${HWS}*$`,
          'i'
        ).test(prefix);
        const isSchemeWord =
          /^(?:Bearer|Basic|Token|ApiKey|Digest|OAuth)$/i.test(unquotedVal) ||
          (isAuthHeaderKey && /^[A-Za-z0-9_-]+$/.test(unquotedVal));
        const trailingPlaceholder = trailingTokenMatch
          ? (trailingTokenMatch[2] ?? trailingTokenMatch[3])
          : undefined;
        if (
          isSchemeWord &&
          trailingPlaceholder &&
          isValidUppercaseRedactedPlaceholder(trailingPlaceholder)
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
    ? input.replace(/\r\n|\r|\u0085|\u2028|\u2029/g, '\n')
    : input.replace(/\r\n|[\r\n\u0085\u2028\u2029]/g, ' ');
  const withoutAnsi = stripAnsiSequences(normalizedLineEndings);

  const withoutBidiAndInvisible = stripInvisibleAndBidiChars(withoutAnsi);

  let out = '';
  for (let i = 0; i < withoutBidiAndInvisible.length; i += 1) {
    const code = withoutBidiAndInvisible.charCodeAt(i);
    if (code <= 0x1f) {
      if (allowNewlinesAndTabs) {
        if (code === 0x09 || code === 0x0a) {
          out += withoutBidiAndInvisible[i];
        } else if (code === 0x0b || code === 0x0c) {
          // Normalize vertical-tab / form-feed whitespace controls to space so tokens never fuse.
          out += ' ';
        }
      } else if (code === 0x09 || code === 0x0b || code === 0x0c) {
        // Normalize horizontal/vertical whitespace controls to spaces in single-line sinks.
        out += ' ';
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

function normalizeForSecretMatching(input: string): string {
  // Preserve CR, NEL (U+0085), and Unicode line/paragraph separators (U+2028/U+2029) as `\n`
  // before stripping invisible/bidi obfuscation so adjacent headers are never fused together.
  return stripInvisibleAndBidiChars(
    stripAnsiSequences(input).replace(/\r\n|[\r\u0085\u2028\u2029]/g, '\n')
  );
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

  let sanitized = normalizeForSecretMatching(input)
    .replace(COMPLETE_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]')
    .replace(TRUNCATED_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]');

  sanitized = redactXAccessTokenUrls(sanitized);
  sanitized = redactDatabaseCredentialUris(sanitized);
  sanitized = redactHttpUrlUserinfo(sanitized);
  sanitized = redactSensitiveUrlQueryParams(sanitized);
  sanitized = redactBearerBasicHeaders(sanitized);
  sanitized = redactAuthorizationHeaders(sanitized);
  sanitized = redactApiKeyHeaders(sanitized).replace(
    GITHUB_TOKEN_PATTERN,
    '[REDACTED_GITHUB_TOKEN]'
  );

  for (const secret of expandSecretVariants(extraSecrets)) {
    sanitized = sanitized.replace(new RegExp(escapeRegExp(secret), 'g'), '[REDACTED_SECRET]');
  }

  sanitized = sanitized
    .replace(WEBHOOK_SECRET_PATTERN, '[REDACTED_WEBHOOK_SECRET]')
    .replace(STANDALONE_JWT_PATTERN, '[REDACTED_JWT]')
    .replace(AWS_ACCESS_KEY_PATTERN, '[REDACTED_AWS_KEY]')
    .replace(KNOWN_PROVIDER_SECRET_PATTERN, '[REDACTED_SECRET]');

  sanitized = redactAzureConnectionSecrets(sanitized);
  sanitized = redactCurlUserFlags(sanitized);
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
  GITHUB_TOKEN_PATTERN,
  WEBHOOK_SECRET_PATTERN,
  STANDALONE_JWT_PATTERN,
  AWS_ACCESS_KEY_PATTERN,
  KNOWN_PROVIDER_SECRET_PATTERN,
];

/**
 * Checks whether an arbitrary string contains any unredacted plaintext secret pattern
 * (stripping ANSI/zero-width/bidi obfuscation prior to evaluation).
 */
export function containsSensitiveSecretPattern(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) {
    return false;
  }
  const normalized = normalizeForSecretMatching(value);
  for (const pattern of SENSITIVE_PATTERN_CHECKS) {
    pattern.lastIndex = 0;
    if (pattern.test(normalized)) {
      pattern.lastIndex = 0;
      return true;
    }
    pattern.lastIndex = 0;
  }
  if (
    redactXAccessTokenUrls(normalized) !== normalized ||
    redactDatabaseCredentialUris(normalized) !== normalized ||
    redactHttpUrlUserinfo(normalized) !== normalized ||
    redactSensitiveUrlQueryParams(normalized) !== normalized ||
    redactBearerBasicHeaders(normalized) !== normalized ||
    redactAuthorizationHeaders(normalized) !== normalized ||
    redactApiKeyHeaders(normalized) !== normalized ||
    redactAzureConnectionSecrets(normalized) !== normalized ||
    redactCurlUserFlags(normalized) !== normalized ||
    redactStructuredSecretAssignments(normalized) !== normalized
  ) {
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
