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
  `\\b(Bearer|Basic)(?:${HWS}+|\\n[ \\t]+)(\\[REDACTED[^\\s\\r\\n'"\`;\\\\]*|[A-Za-z0-9._~+/=-]{6,})`,
  'gi'
);

const AUTH_HEADER_PREFIX_PATTERN = new RegExp(`\\b((?:Proxy-)?Authorization${HWS}*:${HWS}*)`, 'gi');

const API_KEY_HEADER_PATTERN = new RegExp(
  `\\b(X-Api-Key|X-Auth-Token|Private-Token)${HWS}*:(?:${HWS}*|\\n[ \\t]+)([^\\s\\r\\n'"\`;]{4,})`,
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
  /(\bcurl\b[^\r\n]*?\s(?:-u|--user)\s+['"]?)(\[REDACTED[^\s'"\\]*|[^:\s'"]+:[^\s'"]+)(['"]?)/gi;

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
  `${ESC}\\][^${BEL}${ESC}\\r\\n]*(?:${BEL}|${ESC}\\\\)|${OSC}[^${BEL}${ST}\\r\\n]*(?:${BEL}|${ST})`,
  'g'
);
// Match well-formed CSI sequences (including colon-separated SGR like `38:2:255:0:0m`) with a
// required final byte `[@-~]`, common 0-param CSI sequences not followed by identifier chars,
// or bare malformed `ESC [` prefixes without consuming adjacent letters (`password`, `ghp_`).
const ANSI_CSI_PATTERN = new RegExp(
  `(?:${ESC}\\[|${CSI})[0-9;:?]+[ !$]*[@-~]|${ESC}\\[(?:[A-Z@\\\\^_\`~]|m(?![A-Za-z0-9_]))|${ESC}\\[`,
  'g'
);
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
  startIndex: number,
  options: { stopAtParamDelimiters?: boolean; stopAtDelimiters?: 'auth' | 'structural' } = {}
): { end: number; closed: boolean } {
  const delimiterMode =
    options.stopAtDelimiters ?? (options.stopAtParamDelimiters === true ? 'auth' : undefined);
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
          if (bsCount > openBs && bsCount % 2 === 1) {
            // Odd run > openBs (e.g., `\\\"` inside `\"...\"`): escaped literal backslashes +
            // escaped closing quote. Treat as closing at EOL, outer quote, or structural/auth
            // delimiters when scanning parameter or structured assignment values.
            const nextCh = line[afterBsIdx + 1];
            const isBoundary =
              nextCh === undefined ||
              nextCh === '"' ||
              nextCh === "'" ||
              (delimiterMode !== undefined &&
                (nextCh === ',' ||
                  nextCh === ';' ||
                  nextCh === '}' ||
                  nextCh === ']' ||
                  (delimiterMode === 'auth' && /\s/.test(nextCh))));
            if (isBoundary) {
              return { end: afterBsIdx + 1, closed: true };
            }
            i = afterBsIdx + 1;
            continue;
          }
          if (bsCount % 2 === 0) {
            // Even backslash run before quote inside odd-escaped quote: literal backslashes followed
            // by an unescaped outer closing quote.
            return { end: afterBsIdx, closed: false };
          }
          // Odd run < openBs: inner quote at a lower escaping level.
          i = afterBsIdx + 1;
          continue;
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
// HTTP token parameter name with optional RFC 5987/7616 `*` extension suffix (e.g. `username*=`).
const AUTH_MULTI_PARAM_KEY_REGEX = new RegExp(`^([A-Za-z0-9_.-]+\\*?)${HWS}*=${HWS}*`);
const AUTH_MULTI_PARAM_UNQUOTED_REGEX = new RegExp(
  `^(?:[^\\s\\r\\n\\u0085\\u2028\\u2029,;"']|'(?=[^\\s,;}\\]])|;(?!$|[\\s,;])(?![A-Za-z0-9_-]+\\*?${HWS}*[:=]))*`
);
const AUTH_COMMA_OR_SPACE_SEP_REGEX = new RegExp(
  `^${HWS}*,${HWS}*(?=[A-Za-z0-9_.-]+\\*?${HWS}*=)|^${HWS}+(?=[A-Za-z0-9_.-]+\\*?${HWS}*=)`
);
const AUTH_SEMICOLON_PARAM_SEP_REGEX = new RegExp(
  `^${HWS}*;${HWS}*(?=[A-Za-z0-9_.-]+\\*?${HWS}*=)`
);

const AUTH_MALFORMED_PARAM_KEY_REGEX = new RegExp(`^([^\\s=;,"':]{1,64})${HWS}*=${HWS}*`);
const AUTH_ADJACENT_HEADER_REGEX = new RegExp(`^[A-Za-z0-9-]+${HWS}*:`);
const AUTH_SEPARATOR_REGEX = new RegExp(`^${HWS}*[,;]${HWS}*`);

function readSingleAuthParamValueEnd(text: string, valueStart: number): number {
  if (valueStart < text.length && (text[valueStart] === '"' || text[valueStart] === "'")) {
    return scanQuotedSegmentEnd(text, valueStart).end;
  }
  if (valueStart < text.length && text[valueStart] === '\\') {
    const bsMatch = /^(\\+)(["'])/.exec(text.slice(valueStart));
    if (bsMatch) {
      return (
        valueStart +
        scanJsonEscapedSegmentEnd(text.slice(valueStart), 0, { stopAtParamDelimiters: true }).end
      );
    }
  }
  const unquoted = AUTH_MULTI_PARAM_UNQUOTED_REGEX.exec(text.slice(valueStart));
  return valueStart + (unquoted ? unquoted[0].length : 0);
}

const AWS4_PARAM_LOOKAHEAD_REGEX = new RegExp(
  `^(?:Credential|SignedHeaders|Signature)${HWS}*=`,
  'i'
);

/**
 * Bounded, fault-tolerant state-machine parser for `key=value` / `key*=value` authorization
 * parameter chains (HTTP Digest, AWS SigV4, MAC, etc.). Supports comma, space, and semicolon
 * separators (for AWS4, `;` only advances to another AWS4 parameter such as `SignedHeaders=` or
 * `Signature=` so trailing `; safe=ok` is preserved), skips unknown directives and malformed keys
 * when later `key=value` parameters follow, and stops cleanly before adjacent HTTP headers
 * (`; X-Api-Key: ...`) or trailing non-assignment prose.
 */
function scanAuthMultiParamEnd(text: string, scheme: string): number {
  let pos = 0;
  let lastEnd = 0;
  const isAws4 = /^AWS4-/i.test(scheme);

  while (pos < text.length) {
    const rest = text.slice(pos);
    if (pos === 0 && rest.startsWith('[')) {
      break;
    }
    if (AUTH_ADJACENT_HEADER_REGEX.test(rest)) {
      break;
    }

    const keyMatch =
      AUTH_MULTI_PARAM_KEY_REGEX.exec(rest) ?? AUTH_MALFORMED_PARAM_KEY_REGEX.exec(rest);
    if (keyMatch) {
      pos = readSingleAuthParamValueEnd(text, pos + keyMatch[0].length);
      lastEnd = pos;

      // Recover from malformed/unclosed quotes or stray quotes inside unquoted values that
      // terminate mid-token (e.g. `username="unclosed, response="6629fae"` or `username=abc"def`).
      const postVal = text.slice(pos);
      if (
        postVal.length > 0 &&
        !new RegExp(`^(?:${HWS}|[,;]|["'](?:${HWS}*[,;}\\]\\]]|$))`).test(postVal)
      ) {
        const gluedMatch = /^[^,;\r\n]+/.exec(postVal);
        if (gluedMatch) {
          pos += gluedMatch[0].length;
          lastEnd = pos;
        }
      }

      const afterVal = text.slice(pos);
      const sepMatch = AUTH_SEPARATOR_REGEX.exec(afterVal);
      if (sepMatch) {
        const isSemicolon = sepMatch[0].includes(';');
        const afterSep = afterVal.slice(sepMatch[0].length);
        if (isAws4 && isSemicolon && !AWS4_PARAM_LOOKAHEAD_REGEX.test(afterSep)) {
          // Preserve trailing `; safe=ok` etc. after AWS4 unless an AWS4 param follows.
          // Still allow skipping an unknown directive if an AWS4 param appears later on the line.
          const hasLaterAws4Param = /(?:^|[,;])\s*(?:Credential|SignedHeaders|Signature)\s*=/i.test(
            afterSep
          );
          if (!hasLaterAws4Param) {
            break;
          }
        }
        pos += sepMatch[0].length;
        continue;
      }

      const spaceSep = new RegExp(`^${HWS}+`).exec(afterVal);
      if (spaceSep) {
        const afterSpace = afterVal.slice(spaceSep[0].length);
        if (
          !AUTH_ADJACENT_HEADER_REGEX.test(afterSpace) &&
          (AUTH_MULTI_PARAM_KEY_REGEX.test(afterSpace) ||
            AUTH_MALFORMED_PARAM_KEY_REGEX.test(afterSpace))
        ) {
          pos += spaceSep[0].length;
          continue;
        }
      }

      break;
    }

    // Skip an unknown non-assignment directive (e.g. `customflag`) only up to the next `,` or `;`
    // separator; `lastEnd` is only updated when an actual `key=value` parameter is reached, so
    // trailing prose after the final parameter is never consumed.
    const nextSep = /^[^,;"'\r\n]+/.exec(rest);
    if (nextSep) {
      const afterToken = text.slice(pos + nextSep[0].length);
      const sepAfter = AUTH_SEPARATOR_REGEX.exec(afterToken);
      if (sepAfter) {
        pos += nextSep[0].length + sepAfter[0].length;
        continue;
      }
    }

    break;
  }

  return lastEnd;
}

/**
 * Computes the logical end offset of an HTTP `Authorization` / `Proxy-Authorization` header value,
 * safely unfolding RFC 7230 `obs-fold` continuation lines (`\n[ \t]+`) while stopping cleanly
 * before blank lines, non-indented headers, JSON structural lines, or unrelated indented prose.
 */
function findLogicalAuthHeaderEnd(input: string, valStart: number, firstLineEnd: number): number {
  let curEnd = firstLineEnd;
  const firstSegment = input.slice(valStart, firstLineEnd).trim();
  const isMultiParamScheme = /^(?:Digest|AWS4-[A-Za-z0-9-]+|OAuth|MAC)\b/i.test(firstSegment);
  const isSchemeOnly = /^(?:Bearer|Basic|Digest|Token|ApiKey|OAuth|AWS4-[A-Za-z0-9-]+)$/i.test(
    firstSegment
  );

  while (curEnd < input.length && input[curEnd] === '\n') {
    const nextStart = curEnd + 1;
    if (nextStart >= input.length || (input[nextStart] !== ' ' && input[nextStart] !== '\t')) {
      break;
    }

    let nextEnd = input.length;
    for (let i = nextStart; i < input.length; i += 1) {
      const ch = input[i];
      if (ch === '\r' || ch === '\n' || ch === '\u0085' || ch === '\u2028' || ch === '\u2029') {
        nextEnd = i;
        break;
      }
    }

    const nextLine = input.slice(nextStart, nextEnd);
    const trimmedNext = nextLine.trim();
    if (trimmedNext.length === 0) {
      break;
    }
    if (
      /^[}\]]/.test(trimmedNext) ||
      /^"[^"]+"[ \t]*:/.test(trimmedNext) ||
      AUTH_ADJACENT_HEADER_REGEX.test(trimmedNext)
    ) {
      break;
    }

    const prevTrimmed = input.slice(valStart, curEnd).trimEnd();
    const prevEndsWithContinuation =
      prevTrimmed.length === 0 || prevTrimmed.endsWith(',') || prevTrimmed.endsWith(';');
    const nextLooksLikeAuthParam =
      AUTH_MULTI_PARAM_KEY_REGEX.test(trimmedNext) ||
      AUTH_MALFORMED_PARAM_KEY_REGEX.test(trimmedNext) ||
      /^(?:Bearer|Basic|Digest|Token|ApiKey|OAuth|AWS4-[A-Za-z0-9-]+)\b/i.test(trimmedNext);

    if (
      prevEndsWithContinuation ||
      isSchemeOnly ||
      (isMultiParamScheme && nextLooksLikeAuthParam)
    ) {
      curEnd = nextEnd;
      continue;
    }

    break;
  }

  return curEnd;
}

/**
 * Parses and redacts unquoted, quoted, JSON-escaped quoted, single-character, folded (`obs-fold`),
 * and multi-parameter (e.g. HTTP Digest / AWS SigV4 with `;`-delimited `SignedHeaders`)
 * `Authorization` and `Proxy-Authorization` header values across ASCII and Unicode horizontal
 * whitespace without consuming adjacent headers or truncating auth scheme keywords.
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

    // Values opening immediately with quotes (`Authorization: "..."` or `Authorization: \"...\"`)
    // are handled by `redactStructuredSecretAssignments` to preserve full quoted-string escaping semantics.
    if (
      input[valStart] === '"' ||
      input[valStart] === "'" ||
      /^\\+["']/.test(input.slice(valStart))
    ) {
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

    const logicalEnd = findLogicalAuthHeaderEnd(input, valStart, lineEnd);
    if (valStart >= logicalEnd) {
      continue;
    }

    if (logicalEnd > lineEnd) {
      // Unfold `obs-fold` continuation lines (`\n[ \t]+`) and redact the logical header;
      // fail closed on ambiguous folded headers by redacting the entire folded value.
      const unfolded = input
        .slice(valStart, logicalEnd)
        .replace(/\n[ \t]+/g, ' ')
        .trimStart();
      const singleLineSynthetic = `Authorization: ${unfolded}`;
      const redactedSingle = redactAuthorizationHeaders(singleLineSynthetic);
      const redactedVal = redactedSingle.startsWith('Authorization: ')
        ? redactedSingle.slice('Authorization: '.length)
        : '[REDACTED]';
      const firstLineTrimmed = input.slice(valStart, lineEnd).trim();
      const isCleanlyRedacted =
        isAlreadyRedactedOrSafePlaceholder(redactedVal) ||
        /^[A-Za-z0-9_-]+\s+\[REDACTED(?:_[A-Z0-9_]+)?\]$/.test(redactedVal);
      const foldedReplacement = !isCleanlyRedacted
        ? /^(?:Bearer|Basic|Digest|Token|ApiKey|OAuth|AWS4-[A-Za-z0-9-]+)\b/i.test(firstLineTrimmed)
          ? `${firstLineTrimmed.split(/\s+/)[0]} [REDACTED]`
          : '[REDACTED]'
        : redactedVal;
      const wsBefore = !/[ \t]$/.test(prefix) ? ' ' : '';
      result += input.slice(cursor, valStart) + wsBefore + foldedReplacement;
      cursor = logicalEnd;
      AUTH_HEADER_PREFIX_PATTERN.lastIndex = cursor;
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
        const paramEnd = scanAuthMultiParamEnd(afterScheme, schemeMatch[1]!);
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

const API_KEY_HEADER_PREFIX_PATTERN = new RegExp(
  `\\b(X-Api-Key|X-Auth-Token|Private-Token)${HWS}*:(?:${HWS}*|\\n[ \\t]+)`,
  'gi'
);

function redactApiKeyHeaders(input: string): string {
  // First handle backslash-escaped quoted header values (e.g. `X-Api-Key: \"apikey_secret_123\"`).
  API_KEY_HEADER_PREFIX_PATTERN.lastIndex = 0;
  let result = '';
  let cursor = 0;
  let prefixMatch: RegExpExecArray | null;

  while ((prefixMatch = API_KEY_HEADER_PREFIX_PATTERN.exec(input)) !== null) {
    const matchStart = prefixMatch.index;
    if (matchStart < cursor) {
      continue;
    }
    const headerName = prefixMatch[1]!;
    const valStart = matchStart + prefixMatch[0].length;
    const bsQuoteMatch = /^(\\+)(["'])/.exec(input.slice(valStart));
    if (!bsQuoteMatch) {
      continue;
    }
    const openDelim = bsQuoteMatch[0];
    const seg = scanJsonEscapedSegmentEnd(input, valStart, { stopAtDelimiters: 'structural' });
    const valEnd = seg.end;
    const inner = seg.closed
      ? input.slice(valStart + openDelim.length, valEnd - openDelim.length)
      : input.slice(valStart + openDelim.length);
    if (!isAlreadyRedactedOrSafePlaceholder(inner)) {
      const replacement = seg.closed
        ? `${headerName}: ${openDelim}[REDACTED]${openDelim}`
        : `${headerName}: ${openDelim}[REDACTED]`;
      result += input.slice(cursor, matchStart) + replacement;
      cursor = valEnd;
      API_KEY_HEADER_PREFIX_PATTERN.lastIndex = cursor;
    } else {
      API_KEY_HEADER_PREFIX_PATTERN.lastIndex = valEnd;
    }
  }
  const withEscapedHandled = result + input.slice(cursor);

  return withEscapedHandled.replace(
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
  STRUCTURED_SECRET_ASSIGNMENT_PATTERN.lastIndex = 0;
  let result = '';
  let cursor = 0;
  let match: RegExpExecArray | null;

  while ((match = STRUCTURED_SECRET_ASSIGNMENT_PATTERN.exec(input)) !== null) {
    const matchStart = match.index;
    if (matchStart < cursor) {
      continue;
    }

    const fullMatch = match[0];
    const prefix = match[1]!;
    const dqVal = match[3];
    const sqVal = match[4];
    const unquotedVal = match[5];
    const matchEnd = matchStart + fullMatch.length;

    if (dqVal !== undefined) {
      if (!isAlreadyRedactedOrSafePlaceholder(dqVal)) {
        result += input.slice(cursor, matchStart) + `${prefix}"[REDACTED_SECRET]"`;
        cursor = matchEnd;
      }
      continue;
    }

    if (sqVal !== undefined) {
      if (!isAlreadyRedactedOrSafePlaceholder(sqVal)) {
        result += input.slice(cursor, matchStart) + `${prefix}'[REDACTED_SECRET]'`;
        cursor = matchEnd;
      }
      continue;
    }

    if (unquotedVal !== undefined) {
      const valStart = matchStart + prefix.length;
      const bsQuoteMatch = /^(\\+)(["'])/.exec(input.slice(valStart));
      if (bsQuoteMatch) {
        const openDelim = bsQuoteMatch[0];
        const seg = scanJsonEscapedSegmentEnd(input, valStart, { stopAtDelimiters: 'structural' });
        const valEnd = seg.end;
        const inner = seg.closed
          ? input.slice(valStart + openDelim.length, valEnd - openDelim.length)
          : input.slice(valStart + openDelim.length);
        if (!isAlreadyRedactedOrSafePlaceholder(inner)) {
          const replacement = seg.closed
            ? `${prefix}${openDelim}[REDACTED_SECRET]${openDelim}`
            : `${prefix}${openDelim}[REDACTED_SECRET]`;
          result += input.slice(cursor, matchStart) + replacement;
          cursor = valEnd;
          STRUCTURED_SECRET_ASSIGNMENT_PATTERN.lastIndex = cursor;
        } else {
          STRUCTURED_SECRET_ASSIGNMENT_PATTERN.lastIndex = valEnd;
        }
        continue;
      }

      if (
        /^x-access-$/i.test(input.slice(Math.max(0, matchStart - 9), matchStart)) &&
        /^token:$/i.test(prefix)
      ) {
        const atIdx = unquotedVal.indexOf('@');
        if (atIdx !== -1 && isValidUppercaseRedactedPlaceholder(unquotedVal.slice(0, atIdx))) {
          continue;
        }
      }

      const trailingSlice = input.slice(matchEnd);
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
        continue;
      }

      if (!isAlreadyRedactedOrSafePlaceholder(unquotedVal)) {
        result += input.slice(cursor, matchStart) + `${prefix}[REDACTED_SECRET]`;
        cursor = matchEnd;
      }
    }
  }

  result += input.slice(cursor);
  return result;
}

const ANSI_STICKY_PATTERN = new RegExp(
  `${ANSI_OSC_PATTERN.source}|${ANSI_CSI_PATTERN.source}|${ANSI_OTHER_ESC_PATTERN.source}`,
  'y'
);

interface NormalizedWithMap {
  text: string;
  origStarts: number[];
  origEnds: number[];
}

function normalizeLineEndings(input: string, allowNewlinesAndTabs: boolean): string {
  return allowNewlinesAndTabs
    ? input.replace(/\r\n|\r|\u0085|\u2028|\u2029/g, '\n')
    : input.replace(/\r\n|[\r\n\u0085\u2028\u2029]/g, ' ');
}

const AUTH_SCHEME_KEYWORD_BOUNDARY_REGEX =
  /(?:^|[^A-Za-z0-9_-])(?:Bearer|Basic|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256)$/i;

function normalizeControlAndAnsiWithMap(
  lineNormalized: string,
  allowNewlinesAndTabs: boolean,
  mode: 'collapsed' | 'scheme-collapsed' | 'spaced' | 'word-spaced'
): NormalizedWithMap {
  let text = '';
  const origStarts: number[] = [];
  const origEnds: number[] = [];
  let i = 0;

  while (i < lineNormalized.length) {
    const runStart = i;
    let sawBareControl = false;
    let sawAnsiOrInvisible = false;

    while (i < lineNormalized.length) {
      ANSI_STICKY_PATTERN.lastIndex = i;
      const ansiMatch = ANSI_STICKY_PATTERN.exec(lineNormalized);
      if (ansiMatch) {
        sawAnsiOrInvisible = true;
        i = ANSI_STICKY_PATTERN.lastIndex;
        continue;
      }

      const codeUnit = lineNormalized.charCodeAt(i);
      if (codeUnit <= 0x1f) {
        if (allowNewlinesAndTabs && (codeUnit === 0x09 || codeUnit === 0x0a)) {
          break;
        }
        sawBareControl = true;
        i += 1;
        continue;
      }

      if (codeUnit >= 0x7f && codeUnit <= 0x9f) {
        sawBareControl = true;
        i += 1;
        continue;
      }

      const cp = lineNormalized.codePointAt(i)!;
      const step = cp > 0xffff ? 2 : 1;
      if (cp > 0x9f && stripInvisibleAndBidiChars(lineNormalized.slice(i, i + step)) === '') {
        sawAnsiOrInvisible = true;
        i += step;
        continue;
      }

      break;
    }

    if (
      sawBareControl ||
      (sawAnsiOrInvisible &&
        (mode === 'spaced' ||
          (mode === 'word-spaced' &&
            /[A-Za-z0-9_]$/.test(text) &&
            (lineNormalized.startsWith('[REDACTED', i) ||
              /^[A-Za-z0-9_+-]+:\/\//.test(lineNormalized.slice(i)) ||
              /^[A-Za-z0-9_-]+[ \t]*[:=][ \t]*["'\\]*\[REDACTED/.test(lineNormalized.slice(i)))) ||
          (mode === 'scheme-collapsed' &&
            AUTH_SCHEME_KEYWORD_BOUNDARY_REGEX.test(text) &&
            /^[A-Za-z0-9_"'\\]/.test(lineNormalized.slice(i)))))
    ) {
      text += ' ';
      origStarts.push(runStart);
      origEnds.push(i);
      continue;
    }

    if (sawAnsiOrInvisible) {
      continue;
    }

    const cp = lineNormalized.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    const ch = lineNormalized.slice(i, i + step);
    text += ch;
    for (let u = 0; u < step; u += 1) {
      origStarts.push(i);
      origEnds.push(i + step);
    }
    i += step;
  }

  return { text, origStarts, origEnds };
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
  return normalizeControlAndAnsiWithMap(
    normalizeLineEndings(input, allowNewlinesAndTabs),
    allowNewlinesAndTabs,
    'collapsed'
  ).text;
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

const NON_ASCII_SPACE_SPLIT_SECRET_PATTERN =
  /(?<![A-Za-z0-9])(gh[pousr]_|github_pat_|whsec_|(?:sk|rk)_(?:live|test)_|sk-(?:proj-|svcacct-|admin-)?|glpat-|npm_|pypi-|hf_|dop_v1_)[\u00a0\u2000-\u200a\u202f\u205f\u3000]+([A-Za-z0-9_-]{8,})/g;

interface OrigSpanEdit {
  start: number;
  end: number;
  replacement: string;
}

function extractMappedEdits(mapRes: NormalizedWithMap, redacted: string): OrigSpanEdit[] {
  const src = mapRes.text;
  const edits: OrigSpanEdit[] = [];
  let si = 0;
  let di = 0;

  while (si < src.length && di < redacted.length) {
    if (src[si] === redacted[di]) {
      si += 1;
      di += 1;
      continue;
    }

    // Sync to the next matching anchor after the `[REDACTED...]` replacement.
    const rStart = di;
    let rEnd = di;
    if (redacted.startsWith('[REDACTED', di)) {
      const closeBracket = redacted.indexOf(']', di);
      rEnd = closeBracket !== -1 ? closeBracket + 1 : redacted.length;
    } else {
      const nextRedacted = redacted.indexOf('[REDACTED', di);
      if (nextRedacted !== -1) {
        const closeBracket = redacted.indexOf(']', nextRedacted);
        rEnd = closeBracket !== -1 ? closeBracket + 1 : redacted.length;
      } else {
        rEnd = redacted.length;
      }
    }

    const anchor = redacted.slice(rEnd, Math.min(redacted.length, rEnd + 8));
    let nextSi = src.length;
    if (anchor.length > 0) {
      const found = src.indexOf(anchor, si);
      if (found !== -1) {
        nextSi = found;
      }
    }

    if (si < nextSi && si < mapRes.origStarts.length) {
      const origStart = mapRes.origStarts[si]!;
      const origEnd = mapRes.origEnds[Math.min(nextSi - 1, mapRes.origEnds.length - 1)]!;
      edits.push({ start: origStart, end: origEnd, replacement: redacted.slice(rStart, rEnd) });
    }
    si = nextSi;
    di = rEnd;
  }

  return edits;
}

const CONTEXTUAL_SIGNATURE_ASSIGNMENT_PATTERN =
  /\b(Signature[ \t]*=[ \t]*)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|(\[[^\s'"`,;}\])\r\n]*\][^\s'"`,;}\])\r\n]*|[^\s'"`,;}\])\r\n]{4,}))/gi;
const SIGNATURE_AUTH_LINE_CONTEXT_REGEX =
  /\b(?:AWS4-[A-Za-z0-9-]+|Authorization|Proxy-Authorization|Credential|SignedHeaders)\b|\[REDACTED(?:_[A-Z0-9_]+)?\]/i;

function redactContextualSignatureAssignments(input: string): string {
  return input.replace(
    CONTEXTUAL_SIGNATURE_ASSIGNMENT_PATTERN,
    (
      fullMatch: string,
      prefix: string,
      dqVal: string | undefined,
      sqVal: string | undefined,
      unquotedVal: string | undefined,
      offset: number,
      source: string
    ) => {
      const lineStart = source.lastIndexOf('\n', offset) + 1;
      const rawLineEnd = source.indexOf('\n', offset);
      const lineEnd = rawLineEnd === -1 ? source.length : rawLineEnd;
      const line = source.slice(lineStart, lineEnd);
      const val = dqVal ?? sqVal ?? unquotedVal ?? '';
      if (isAlreadyRedactedOrSafePlaceholder(val)) {
        return fullMatch;
      }
      const isLongToken = unquotedVal !== undefined && /^[A-Za-z0-9+/=_-]{16,}$/.test(unquotedVal);
      if (!isLongToken && !SIGNATURE_AUTH_LINE_CONTEXT_REGEX.test(line)) {
        return fullMatch;
      }
      if (dqVal !== undefined) {
        return `${prefix}"[REDACTED_SECRET]"`;
      }
      if (sqVal !== undefined) {
        return `${prefix}'[REDACTED_SECRET]'`;
      }
      return `${prefix}[REDACTED_SECRET]`;
    }
  );
}

function redactNormalizedCore(
  normalized: string,
  extraSecrets: ReadonlyArray<string | undefined | null>
): string {
  let sanitized = normalized
    .replace(NON_ASCII_SPACE_SPLIT_SECRET_PATTERN, '$1$2')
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
  sanitized = redactContextualSignatureAssignments(sanitized);

  return sanitized;
}

/**
 * Redacts GitHub token prefixes, authorization/API-key headers, PEM private-key blocks
 * (complete and truncated), JWTs, webhook secrets, AWS/cloud tokens, credentialed database/HTTP
 * URLs, sensitive URL query parameters, structured JSON/YAML/quoted key-value credential
 * assignments, and explicit secret values from strings, logs, or excerpts. Uses both
 * boundary-spaced and collapsed representations when ANSI/invisible characters are present so
 * neither token fusion nor split secrets can evade redaction without relying on allowlists.
 */
export function redactGitHubSecrets(
  input: string,
  extraSecrets: ReadonlyArray<string | undefined | null> = []
): string {
  if (typeof input !== 'string' || input.length === 0) {
    return input;
  }

  const lineNormalized = normalizeLineEndings(input, true);
  const spacedMap = normalizeControlAndAnsiWithMap(lineNormalized, true, 'spaced');
  const schemeCollapsedMap = normalizeControlAndAnsiWithMap(
    lineNormalized,
    true,
    'scheme-collapsed'
  );
  const collapsedMap = normalizeControlAndAnsiWithMap(lineNormalized, true, 'collapsed');

  if (spacedMap.text === collapsedMap.text) {
    return redactNormalizedCore(collapsedMap.text, extraSecrets);
  }

  const redactedSpaced = redactNormalizedCore(spacedMap.text, extraSecrets);
  const redactedSchemeCollapsed =
    schemeCollapsedMap.text === collapsedMap.text
      ? undefined
      : redactNormalizedCore(schemeCollapsedMap.text, extraSecrets);
  const redactedCollapsed = redactNormalizedCore(collapsedMap.text, extraSecrets);

  const spacedChanged = redactedSpaced !== spacedMap.text;
  const schemeChanged =
    redactedSchemeCollapsed !== undefined && redactedSchemeCollapsed !== schemeCollapsedMap.text;
  const collapsedChanged = redactedCollapsed !== collapsedMap.text;

  if (!spacedChanged && !schemeChanged && !collapsedChanged) {
    return collapsedMap.text;
  }
  if (spacedChanged && !schemeChanged && !collapsedChanged) {
    return redactedSpaced;
  }
  if (schemeChanged && !spacedChanged && !collapsedChanged) {
    return redactedSchemeCollapsed!;
  }
  if (collapsedChanged && !spacedChanged && !schemeChanged) {
    return redactedCollapsed;
  }

  const edits: OrigSpanEdit[] = [];
  if (spacedChanged) {
    edits.push(...extractMappedEdits(spacedMap, redactedSpaced));
  }
  if (schemeChanged) {
    edits.push(...extractMappedEdits(schemeCollapsedMap, redactedSchemeCollapsed!));
  }
  if (collapsedChanged) {
    edits.push(...extractMappedEdits(collapsedMap, redactedCollapsed));
  }

  const allEdits = edits.sort((a, b) => a.start - b.start || b.end - a.end);

  const merged: OrigSpanEdit[] = [];
  for (const edit of allEdits) {
    const prev = merged[merged.length - 1];
    if (!prev || edit.start >= prev.end) {
      merged.push(edit);
    } else if (edit.end - edit.start > prev.end - prev.start) {
      merged[merged.length - 1] = edit;
    }
  }

  let rebuilt = '';
  let origCursor = 0;
  for (const edit of merged) {
    rebuilt += lineNormalized.slice(origCursor, edit.start) + edit.replacement;
    origCursor = edit.end;
  }
  rebuilt += lineNormalized.slice(origCursor);

  return normalizeControlAndAnsiWithMap(rebuilt, true, 'word-spaced').text;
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
 * - Redacts all recognized secret formats across raw ANSI/invisible/control boundaries BEFORE
 *   stripping controls or bounding length.
 * - Safely bounds to `maxLength` without splitting UTF-16 surrogate pairs.
 */
export function sanitizeEvidenceExcerpt(input: string, maxLength: number): string {
  return redactAndBoundText(input, maxLength);
}

const SENSITIVE_PATTERN_CHECKS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY/i,
  GITHUB_TOKEN_PATTERN,
  WEBHOOK_SECRET_PATTERN,
  STANDALONE_JWT_PATTERN,
  AWS_ACCESS_KEY_PATTERN,
  KNOWN_PROVIDER_SECRET_PATTERN,
];

function hasSensitivePatternInNormalized(normalized: string): boolean {
  const spaceNormalized = normalized.replace(NON_ASCII_SPACE_SPLIT_SECRET_PATTERN, '$1$2');
  for (const pattern of SENSITIVE_PATTERN_CHECKS) {
    pattern.lastIndex = 0;
    if (pattern.test(spaceNormalized)) {
      pattern.lastIndex = 0;
      return true;
    }
    pattern.lastIndex = 0;
  }
  if (
    redactXAccessTokenUrls(spaceNormalized) !== spaceNormalized ||
    redactDatabaseCredentialUris(spaceNormalized) !== spaceNormalized ||
    redactHttpUrlUserinfo(spaceNormalized) !== spaceNormalized ||
    redactSensitiveUrlQueryParams(spaceNormalized) !== spaceNormalized ||
    redactBearerBasicHeaders(spaceNormalized) !== spaceNormalized ||
    redactAuthorizationHeaders(spaceNormalized) !== spaceNormalized ||
    redactApiKeyHeaders(spaceNormalized) !== spaceNormalized ||
    redactAzureConnectionSecrets(spaceNormalized) !== spaceNormalized ||
    redactCurlUserFlags(spaceNormalized) !== spaceNormalized ||
    redactStructuredSecretAssignments(spaceNormalized) !== spaceNormalized ||
    redactContextualSignatureAssignments(spaceNormalized) !== spaceNormalized
  ) {
    return true;
  }
  return false;
}

/**
 * Checks whether an arbitrary string contains any unredacted plaintext secret pattern
 * across both boundary-spaced and collapsed ANSI/zero-width/bidi representations.
 */
export function containsSensitiveSecretPattern(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) {
    return false;
  }
  const lineNormalized = normalizeLineEndings(value, true);
  const collapsed = normalizeControlAndAnsiWithMap(lineNormalized, true, 'collapsed').text;
  if (hasSensitivePatternInNormalized(collapsed)) {
    return true;
  }
  const schemeCollapsed = normalizeControlAndAnsiWithMap(
    lineNormalized,
    true,
    'scheme-collapsed'
  ).text;
  if (schemeCollapsed !== collapsed && hasSensitivePatternInNormalized(schemeCollapsed)) {
    return true;
  }
  const spaced = normalizeControlAndAnsiWithMap(lineNormalized, true, 'spaced').text;
  if (spaced !== collapsed && hasSensitivePatternInNormalized(spaced)) {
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
