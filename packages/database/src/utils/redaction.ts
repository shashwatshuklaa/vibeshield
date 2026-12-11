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

const JSON_ESC_NL = '(?:\\\\r)?\\\\n';
const FOLD_WS = `(?:\\n|${JSON_ESC_NL})[ \\t]+`;

const BEARER_BASIC_HEADER_PATTERN = new RegExp(
  `\\b(Bearer|Basic)(?:${HWS}*(?:${FOLD_WS})+${HWS}*|${HWS}+)(\\[REDACTED[^\\s\\r\\n'"\`;\\\\]*|[A-Za-z0-9._~+/=-]{6,})`,
  'gi'
);

const AUTH_HEADER_PREFIX_PATTERN = new RegExp(
  `\\b((?:Proxy-)?Authorization${HWS}*:(?:${HWS}|${JSON_ESC_NL}[ \\t]+)*)`,
  'gi'
);

const API_KEY_HEADER_PATTERN = new RegExp(
  `\\b(X-Api-Key|X-Auth-Token|Private-Token)${HWS}*:(?:${HWS}*(?:${FOLD_WS})+${HWS}*|${HWS}*)([^\\s\\r\\n'"\`;]{4,})`,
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
  `((?:(["'])(?:${SENSITIVE_ASSIGNMENT_KEY_LIST})\\2|(?<![A-Za-z0-9])(?:${SENSITIVE_ASSIGNMENT_KEY_LIST}))(?:[ \\t]*:[ \\t]*(?:\\n+[ \\t]+)?|[ \\t]*=[ \\t]*))(?:"((?:\\\\.|[^"\\\\\\r\\n])*)"|'((?:\\\\.|[^'\\\\\\r\\n])*)'|(\\[[^\\s'"\`,;}\\]\\)\\r\\n]*\\][^\\s'"\`,;}\\]\\)\\r\\n]*|[^\\s'"\`,;}\\]\\)\\r\\n]+))`,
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

function replaceWithEdits(
  input: string,
  pattern: RegExp,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  replacer: (...args: any[]) => string,
  editsOut?: OrigSpanEdit[]
): string {
  return input.replace(pattern, (...args: unknown[]) => {
    const fullMatch = args[0] as string;
    const offset = args[args.length - 2] as number;
    const replacement = replacer(...args);
    if (editsOut && replacement !== fullMatch) {
      editsOut.push({ start: offset, end: offset + fullMatch.length, replacement });
    }
    return replacement;
  });
}

function redactDatabaseCredentialUris(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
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
    },
    editsOut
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

function redactXAccessTokenUrls(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
    X_ACCESS_TOKEN_URL_PATTERN,
    (fullMatch, prefix: string, value: string) =>
      isValidUppercaseRedactedPlaceholder(value) ? fullMatch : `${prefix}[REDACTED]`,
    editsOut
  );
}

function redactHttpUrlUserinfo(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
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
    },
    editsOut
  );
}

function redactSensitiveUrlQueryParams(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
    SENSITIVE_URL_QUERY_PARAM_PATTERN,
    (fullMatch, prefix: string, rawValue: string) => {
      const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
      return isValidUppercaseRedactedPlaceholder(core)
        ? fullMatch
        : `${prefix}[REDACTED]${trailing}`;
    },
    editsOut
  );
}

function redactBearerBasicHeaders(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
    BEARER_BASIC_HEADER_PATTERN,
    (fullMatch, scheme: string, rawValue: string) => {
      const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
      return isValidUppercaseRedactedPlaceholder(core)
        ? fullMatch
        : `${scheme} [REDACTED]${trailing}`;
    },
    editsOut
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
const AUTH_SEPARATOR_REGEX = new RegExp(`^${HWS}*[,;](?:${HWS}|${JSON_ESC_NL}[ \\t]*)*`);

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

      const spaceSep = new RegExp(`^(?:${HWS}|${JSON_ESC_NL}[ \\t]*)+`).exec(afterVal);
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
      // Allow whitespace-only folded lines if a valid non-empty folded continuation follows.
      let probeEnd = nextEnd;
      let foundNonEmpty = false;
      while (probeEnd < input.length && input[probeEnd] === '\n') {
        const pStart = probeEnd + 1;
        if (pStart >= input.length || (input[pStart] !== ' ' && input[pStart] !== '\t')) {
          break;
        }
        let pEnd = input.length;
        for (let i = pStart; i < input.length; i += 1) {
          const ch = input[i];
          if (ch === '\r' || ch === '\n' || ch === '\u0085' || ch === '\u2028' || ch === '\u2029') {
            pEnd = i;
            break;
          }
        }
        const pTrimmed = input.slice(pStart, pEnd).trim();
        if (pTrimmed.length > 0) {
          if (
            /^[}\]]/.test(pTrimmed) ||
            /^"[^"]+"[ \t]*:/.test(pTrimmed) ||
            AUTH_ADJACENT_HEADER_REGEX.test(pTrimmed)
          ) {
            break;
          }
          const prevTrimmed = input.slice(valStart, curEnd).trimEnd();
          const prevEndsWithContinuation =
            prevTrimmed.length === 0 || prevTrimmed.endsWith(',') || prevTrimmed.endsWith(';');
          const nextLooksLikeAuthParam =
            AUTH_MULTI_PARAM_KEY_REGEX.test(pTrimmed) ||
            AUTH_MALFORMED_PARAM_KEY_REGEX.test(pTrimmed) ||
            /^(?:Bearer|Basic|Digest|Token|ApiKey|OAuth|AWS4-[A-Za-z0-9-]+)\b/i.test(pTrimmed);
          if (
            prevEndsWithContinuation ||
            isSchemeOnly ||
            (isMultiParamScheme && nextLooksLikeAuthParam)
          ) {
            curEnd = pEnd;
            foundNonEmpty = true;
          }
          break;
        }
        probeEnd = pEnd;
      }
      if (!foundNonEmpty) {
        break;
      }
      continue;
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
function redactAuthorizationHeaders(input: string, editsOut?: OrigSpanEdit[]): string {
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
      const replacement = wsBefore + foldedReplacement;
      editsOut?.push({ start: valStart, end: logicalEnd, replacement });
      result += input.slice(cursor, valStart) + replacement;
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
            editsOut?.push({ start: absCredStart, end: absCredEnd, replacement: '[REDACTED]' });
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
            editsOut?.push({ start: absCredStart, end: absCredEnd, replacement: '[REDACTED]' });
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
            editsOut?.push({ start: absCredStart, end: absCredEnd, replacement: '[REDACTED]' });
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
              editsOut?.push({ start: absCredStart, end: absCredEnd, replacement: '[REDACTED]' });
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
        editsOut?.push({ start: absCredStart, end: absCredEnd, replacement: '[REDACTED]' });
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
  `\\b(X-Api-Key|X-Auth-Token|Private-Token)${HWS}*:(?:${HWS}*(?:${FOLD_WS})+${HWS}*|${HWS}*)`,
  'gi'
);

function redactEscapedApiKeyHeaders(input: string, editsOut?: OrigSpanEdit[]): string {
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
      editsOut?.push({ start: matchStart, end: valEnd, replacement });
      result += input.slice(cursor, matchStart) + replacement;
      cursor = valEnd;
      API_KEY_HEADER_PREFIX_PATTERN.lastIndex = cursor;
    } else {
      API_KEY_HEADER_PREFIX_PATTERN.lastIndex = valEnd;
    }
  }
  return result + input.slice(cursor);
}

function redactUnescapedApiKeyHeaders(input: string, editsOut?: OrigSpanEdit[]): string {
  return input.replace(
    API_KEY_HEADER_PATTERN,
    (fullMatch, headerName: string, rawValue: string, offset: number) => {
      const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
      if (isValidUppercaseRedactedPlaceholder(core) || isSafeConfigOrLiteralPlaceholder(core)) {
        return fullMatch;
      }
      const replacement = `${headerName}: [REDACTED]${trailing}`;
      editsOut?.push({ start: offset, end: offset + fullMatch.length, replacement });
      return replacement;
    }
  );
}

function redactApiKeyHeaders(input: string): string {
  return redactUnescapedApiKeyHeaders(redactEscapedApiKeyHeaders(input));
}

function redactAzureConnectionSecrets(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
    AZURE_CONN_SECRET_PATTERN,
    (fullMatch, key: string, rawValue: string) => {
      const { core, trailing } = peelTrailingUnbalancedPunctuation(rawValue);
      return isValidUppercaseRedactedPlaceholder(core)
        ? fullMatch
        : `${key}=[REDACTED_SECRET]${trailing}`;
    },
    editsOut
  );
}

function redactCurlUserFlags(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
    CURL_USER_FLAG_PATTERN,
    (fullMatch, prefix: string, credentials: string, closingQuote: string) =>
      isValidUppercaseRedactedPlaceholder(credentials)
        ? fullMatch
        : `${prefix}[REDACTED_CREDENTIALS]${closingQuote}`,
    editsOut
  );
}

function redactStructuredSecretAssignments(input: string, editsOut?: OrigSpanEdit[]): string {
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
        const replacement = `${prefix}"[REDACTED_SECRET]"`;
        editsOut?.push({ start: matchStart, end: matchEnd, replacement });
        result += input.slice(cursor, matchStart) + replacement;
        cursor = matchEnd;
      }
      continue;
    }

    if (sqVal !== undefined) {
      if (!isAlreadyRedactedOrSafePlaceholder(sqVal)) {
        const replacement = `${prefix}'[REDACTED_SECRET]'`;
        editsOut?.push({ start: matchStart, end: matchEnd, replacement });
        result += input.slice(cursor, matchStart) + replacement;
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
          editsOut?.push({ start: matchStart, end: valEnd, replacement });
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

      if (
        prefix.includes('\n') &&
        /^[A-Za-z0-9_.-]+:$/.test(unquotedVal) &&
        /^(?:[ \t]*\r?\n[ \t]+|[ \t]+)[^\s]/.test(input.slice(matchEnd))
      ) {
        STRUCTURED_SECRET_ASSIGNMENT_PATTERN.lastIndex = matchStart + prefix.length;
        continue;
      }

      if (!isAlreadyRedactedOrSafePlaceholder(unquotedVal)) {
        const replacement = `${prefix}[REDACTED_SECRET]`;
        editsOut?.push({ start: matchStart, end: matchEnd, replacement });
        result += input.slice(cursor, matchStart) + replacement;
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

interface BoundaryPoint {
  collapsedIdx: number;
  origStart: number;
}

interface NormalizedWithMap {
  text: string;
  origStarts: number[];
  origEnds: number[];
  boundaryPoints: BoundaryPoint[];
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
  mode: 'collapsed' | 'control-spaced' | 'scheme-collapsed' | 'spaced' | 'word-spaced'
): NormalizedWithMap {
  let text = '';
  const origStarts: number[] = [];
  const origEnds: number[] = [];
  const boundaryPoints: BoundaryPoint[] = [];
  let i = 0;

  while (i < lineNormalized.length) {
    const runStart = i;
    let sawBareControl = false;
    let sawWhitespaceControl = false;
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
        if (codeUnit === 0x0b || codeUnit === 0x0c) {
          sawWhitespaceControl = true;
        } else {
          sawBareControl = true;
        }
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
      sawWhitespaceControl ||
      (sawBareControl && mode !== 'collapsed' && mode !== 'scheme-collapsed') ||
      (sawAnsiOrInvisible &&
        (mode === 'spaced' ||
          (mode === 'word-spaced' &&
            /[A-Za-z0-9_]$/.test(text) &&
            (lineNormalized.startsWith('[REDACTED', i) ||
              /^(?:Bearer|Basic|Digest|Token|ApiKey|OAuth|AWS4-[A-Za-z0-9-]+)[ \t]+\[REDACTED/.test(
                lineNormalized.slice(i)
              ) ||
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

    if (sawAnsiOrInvisible || sawBareControl) {
      if (
        mode === 'collapsed' &&
        text.length > 0 &&
        i < lineNormalized.length &&
        /[A-Za-z0-9_]$/.test(text) &&
        /^[A-Za-z0-9_"'\\]/.test(lineNormalized.slice(i))
      ) {
        boundaryPoints.push({ collapsedIdx: text.length, origStart: i });
      }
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

  return { text, origStarts, origEnds, boundaryPoints };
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
    'control-spaced'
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

interface TrackedNormalizedText {
  text: string;
  origStarts: number[];
  origEnds: number[];
  isSynthetic: number[];
}

function createTrackedNormalizedText(mapRes: NormalizedWithMap): TrackedNormalizedText {
  return {
    text: mapRes.text,
    origStarts: mapRes.origStarts.slice(),
    origEnds: mapRes.origEnds.slice(),
    isSynthetic: new Array<number>(mapRes.text.length).fill(0),
  };
}

function applyEditsToTracked(
  state: TrackedNormalizedText,
  rawEdits: readonly OrigSpanEdit[],
  markSynthetic = true
): void {
  if (rawEdits.length === 0) {
    return;
  }

  const edits = rawEdits.slice().sort((a, b) => a.start - b.start || b.end - a.end);
  let nextText = '';
  const nextOrigStarts: number[] = [];
  const nextOrigEnds: number[] = [];
  const nextIsSynthetic: number[] = [];
  let cursor = 0;

  for (const edit of edits) {
    if (edit.start < cursor || edit.start > edit.end || edit.end > state.text.length) {
      continue;
    }

    const oldSlice = state.text.slice(edit.start, edit.end);
    if (oldSlice === edit.replacement) {
      continue;
    }

    // Trim common prefix and suffix so unchanged punctuation/prefixes keep exact original spans.
    let prefixLen = 0;
    const minLen = Math.min(oldSlice.length, edit.replacement.length);
    while (prefixLen < minLen && oldSlice[prefixLen] === edit.replacement[prefixLen]) {
      prefixLen += 1;
    }
    let suffixLen = 0;
    while (
      suffixLen < minLen - prefixLen &&
      oldSlice[oldSlice.length - 1 - suffixLen] ===
        edit.replacement[edit.replacement.length - 1 - suffixLen]
    ) {
      suffixLen += 1;
    }

    const effStart = edit.start + prefixLen;
    const effEnd = edit.end - suffixLen;
    const effRepl = edit.replacement.slice(prefixLen, edit.replacement.length - suffixLen);

    for (let k = cursor; k < effStart; k += 1) {
      nextText += state.text[k]!;
      nextOrigStarts.push(state.origStarts[k]!);
      nextOrigEnds.push(state.origEnds[k]!);
      nextIsSynthetic.push(state.isSynthetic[k]!);
    }

    const spanOrigStart =
      effStart < state.origStarts.length
        ? state.origStarts[effStart]!
        : edit.start < state.origStarts.length
          ? state.origStarts[edit.start]!
          : 0;
    const spanOrigEnd =
      effEnd > 0 && effEnd - 1 < state.origEnds.length
        ? state.origEnds[effEnd - 1]!
        : edit.end > 0 && edit.end - 1 < state.origEnds.length
          ? state.origEnds[edit.end - 1]!
          : spanOrigStart;

    nextText += effRepl;
    for (let k = 0; k < effRepl.length; k += 1) {
      nextOrigStarts.push(spanOrigStart);
      nextOrigEnds.push(spanOrigEnd);
      nextIsSynthetic.push(markSynthetic ? 1 : 0);
    }

    cursor = effEnd;
  }

  for (let k = cursor; k < state.text.length; k += 1) {
    nextText += state.text[k]!;
    nextOrigStarts.push(state.origStarts[k]!);
    nextOrigEnds.push(state.origEnds[k]!);
    nextIsSynthetic.push(state.isSynthetic[k]!);
  }

  state.text = nextText;
  state.origStarts = nextOrigStarts;
  state.origEnds = nextOrigEnds;
  state.isSynthetic = nextIsSynthetic;
}

function applyLoopPassTracked(
  state: TrackedNormalizedText,
  fn: (input: string, editsOut: OrigSpanEdit[]) => string
): void {
  const edits: OrigSpanEdit[] = [];
  fn(state.text, edits);
  applyEditsToTracked(state, edits, true);
}

function applyRegexReplaceTracked(
  state: TrackedNormalizedText,
  pattern: RegExp,
  replacement: string,
  markSynthetic = true
): void {
  const edits: OrigSpanEdit[] = [];
  replaceWithEdits(state.text, pattern, () => replacement, edits);
  applyEditsToTracked(state, edits, markSynthetic);
}

function extractTrackedOrigEdits(state: TrackedNormalizedText): OrigSpanEdit[] {
  const edits: OrigSpanEdit[] = [];
  let i = 0;
  while (i < state.text.length) {
    if (state.isSynthetic[i] !== 1) {
      i += 1;
      continue;
    }
    const runStart = i;
    let origStart = state.origStarts[i]!;
    let origEnd = state.origEnds[i]!;
    i += 1;
    while (i < state.text.length && state.isSynthetic[i] === 1) {
      if (state.origStarts[i]! < origStart) {
        origStart = state.origStarts[i]!;
      }
      if (state.origEnds[i]! > origEnd) {
        origEnd = state.origEnds[i]!;
      }
      i += 1;
    }
    edits.push({
      start: origStart,
      end: origEnd,
      replacement: state.text.slice(runStart, i),
    });
  }
  return edits;
}

const CONTEXTUAL_SIGNATURE_ASSIGNMENT_PATTERN =
  /\b(Signature[ \t]*=[ \t]*)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|(\[[^\s'"`,;}\])\r\n]*\][^\s'"`,;}\])\r\n]*|[^\s'"`,;}\])\r\n]{4,}))/gi;
const SIGNATURE_AUTH_LINE_CONTEXT_REGEX =
  /\b(?:AWS4-[A-Za-z0-9-]+|Authorization|Proxy-Authorization|Credential|SignedHeaders)\b|\[REDACTED(?:_[A-Z0-9_]+)?\]/i;

function redactContextualSignatureAssignments(input: string, editsOut?: OrigSpanEdit[]): string {
  return replaceWithEdits(
    input,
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
    },
    editsOut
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

function redactNormalizedCoreTracked(
  mapRes: NormalizedWithMap,
  extraSecrets: ReadonlyArray<string | undefined | null>
): { text: string; edits: OrigSpanEdit[] } {
  const state = createTrackedNormalizedText(mapRes);

  const spaceCollapseEdits: OrigSpanEdit[] = [];
  replaceWithEdits(
    state.text,
    NON_ASCII_SPACE_SPLIT_SECRET_PATTERN,
    (_m: string, p1: string, p2: string) => `${p1}${p2}`,
    spaceCollapseEdits
  );
  applyEditsToTracked(state, spaceCollapseEdits, false);

  applyRegexReplaceTracked(state, COMPLETE_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]');
  applyRegexReplaceTracked(state, TRUNCATED_PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM_PRIVATE_KEY]');

  applyLoopPassTracked(state, redactXAccessTokenUrls);
  applyLoopPassTracked(state, redactDatabaseCredentialUris);
  applyLoopPassTracked(state, redactHttpUrlUserinfo);
  applyLoopPassTracked(state, redactSensitiveUrlQueryParams);
  applyLoopPassTracked(state, redactBearerBasicHeaders);
  applyLoopPassTracked(state, redactAuthorizationHeaders);
  applyLoopPassTracked(state, redactEscapedApiKeyHeaders);
  applyLoopPassTracked(state, redactUnescapedApiKeyHeaders);
  applyRegexReplaceTracked(state, GITHUB_TOKEN_PATTERN, '[REDACTED_GITHUB_TOKEN]');

  for (const secret of expandSecretVariants(extraSecrets)) {
    applyRegexReplaceTracked(state, new RegExp(escapeRegExp(secret), 'g'), '[REDACTED_SECRET]');
  }

  applyRegexReplaceTracked(state, WEBHOOK_SECRET_PATTERN, '[REDACTED_WEBHOOK_SECRET]');
  applyRegexReplaceTracked(state, STANDALONE_JWT_PATTERN, '[REDACTED_JWT]');
  applyRegexReplaceTracked(state, AWS_ACCESS_KEY_PATTERN, '[REDACTED_AWS_KEY]');
  applyRegexReplaceTracked(state, KNOWN_PROVIDER_SECRET_PATTERN, '[REDACTED_SECRET]');

  applyLoopPassTracked(state, redactAzureConnectionSecrets);
  applyLoopPassTracked(state, redactCurlUserFlags);
  applyLoopPassTracked(state, redactStructuredSecretAssignments);
  applyLoopPassTracked(state, redactContextualSignatureAssignments);

  return { text: state.text, edits: extractTrackedOrigEdits(state) };
}

const MAX_BOUNDARY_SPLIT_WINDOWS = 512;

function buildBoundarySplitWindows(
  lineNormalized: string,
  collapsedMap: NormalizedWithMap
): { windows: NormalizedWithMap[]; exceededAtOrigStart?: number } {
  const points = collapsedMap.boundaryPoints;
  if (points.length === 0) {
    return { windows: [] };
  }

  const windows: NormalizedWithMap[] = [];
  const limit = Math.min(points.length, MAX_BOUNDARY_SPLIT_WINDOWS);
  for (let p = 0; p < limit; p += 1) {
    const { collapsedIdx, origStart } = points[p]!;
    let winStart = Math.max(0, collapsedIdx - 64);
    while (
      winStart > 0 &&
      collapsedIdx - winStart < 128 &&
      /[A-Za-z0-9_]/.test(collapsedMap.text[winStart - 1]!)
    ) {
      winStart -= 1;
    }

    let winEnd = Math.min(collapsedMap.text.length, collapsedIdx + 384);
    while (
      winEnd < collapsedMap.text.length &&
      winEnd - collapsedIdx < 1024 &&
      !/[\s\r\n]/.test(collapsedMap.text[winEnd]!)
    ) {
      winEnd += 1;
    }

    const origWinEnd =
      winEnd >= collapsedMap.text.length
        ? lineNormalized.length
        : collapsedMap.origEnds[winEnd - 1]!;
    const prefixText = collapsedMap.text.slice(winStart, collapsedIdx);
    const suffixMap = normalizeControlAndAnsiWithMap(
      lineNormalized.slice(origStart, origWinEnd),
      true,
      'scheme-collapsed'
    );

    const shiftedOrigStarts = suffixMap.origStarts.map((o) => o + origStart);
    const shiftedOrigEnds = suffixMap.origEnds.map((o) => o + origStart);
    windows.push({
      text: `${prefixText} ${suffixMap.text}`,
      origStarts: [
        ...collapsedMap.origStarts.slice(winStart, collapsedIdx),
        origStart,
        ...shiftedOrigStarts,
      ],
      origEnds: [
        ...collapsedMap.origEnds.slice(winStart, collapsedIdx),
        origStart,
        ...shiftedOrigEnds,
      ],
      boundaryPoints: [],
    });
  }

  let exceededAtOrigStart: number | undefined;
  if (points.length > MAX_BOUNDARY_SPLIT_WINDOWS) {
    // Fail closed on unexamined boundary-split tail so > MAX_BOUNDARY_SPLIT_WINDOWS distracting
    // sequences cannot shield a trailing credential from detection or redaction.
    let tailStart = points[MAX_BOUNDARY_SPLIT_WINDOWS]!.origStart;
    while (tailStart > 0 && !/[\s\r\n]/.test(lineNormalized[tailStart - 1]!)) {
      tailStart -= 1;
    }
    exceededAtOrigStart = tailStart;
  }

  return { windows, exceededAtOrigStart };
}

/**
 * Redacts GitHub token prefixes, authorization/API-key headers, PEM private-key blocks
 * (complete and truncated), JWTs, webhook secrets, AWS/cloud tokens, credentialed database/HTTP
 * URLs, sensitive URL query parameters, structured JSON/YAML/quoted key-value credential
 * assignments, and explicit secret values from strings, logs, or excerpts. Uses boundary-spaced,
 * collapsed, scheme-collapsed, and token-local boundary-split representations with exact
 * source-span tracking so neither token fusion nor mixed boundary/interior obfuscation can evade
 * redaction without relying on allowlists.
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

  const spacedRes = redactNormalizedCoreTracked(spacedMap, extraSecrets);
  const schemeRes =
    schemeCollapsedMap.text === collapsedMap.text
      ? undefined
      : redactNormalizedCoreTracked(schemeCollapsedMap, extraSecrets);
  const collapsedRes = redactNormalizedCoreTracked(collapsedMap, extraSecrets);
  const { windows: boundaryWindows, exceededAtOrigStart } = buildBoundarySplitWindows(
    lineNormalized,
    collapsedMap
  );
  const boundaryEdits: OrigSpanEdit[] = [];
  for (const win of boundaryWindows) {
    const winRes = redactNormalizedCoreTracked(win, extraSecrets);
    if (winRes.edits.length > 0) {
      boundaryEdits.push(...winRes.edits);
    }
  }
  if (exceededAtOrigStart !== undefined) {
    boundaryEdits.push({
      start: exceededAtOrigStart,
      end: lineNormalized.length,
      replacement: '[REDACTED]',
    });
  }

  const spacedChanged = spacedRes.edits.length > 0;
  const schemeChanged = schemeRes !== undefined && schemeRes.edits.length > 0;
  const collapsedChanged = collapsedRes.edits.length > 0;
  const boundaryChanged = boundaryEdits.length > 0;

  if (!spacedChanged && !schemeChanged && !collapsedChanged && !boundaryChanged) {
    return collapsedMap.text;
  }
  if (spacedChanged && !schemeChanged && !collapsedChanged && !boundaryChanged) {
    return spacedRes.text;
  }
  if (schemeChanged && !spacedChanged && !collapsedChanged && !boundaryChanged) {
    return schemeRes!.text;
  }
  if (collapsedChanged && !spacedChanged && !schemeChanged && !boundaryChanged) {
    return collapsedRes.text;
  }

  const edits: OrigSpanEdit[] = [
    ...spacedRes.edits,
    ...(schemeRes?.edits ?? []),
    ...collapsedRes.edits,
    ...boundaryEdits,
  ];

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
    rebuilt += lineNormalized.slice(origCursor, edit.start);
    if (
      edit.replacement.startsWith('[') &&
      (rebuilt.endsWith(ESC) || rebuilt.endsWith(CSI) || rebuilt.endsWith(OSC))
    ) {
      rebuilt = `${rebuilt.slice(0, -1)} `;
    }
    rebuilt += edit.replacement;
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
 * Centralized raw-first sanitizer for single-line logs, error messages, and bounded DB fields.
 * Redacts secrets on the raw input BEFORE collapsing ANSI/control/newline boundaries and
 * optionally bounding length.
 */
export function sanitizeSingleLineSafeText(
  input: string,
  maxLength?: number,
  extraSecrets: ReadonlyArray<string | undefined | null> = []
): string {
  const redacted = redactGitHubSecrets(input, extraSecrets);
  const singleLine = stripAnsiAndUnsafeControls(redacted, { allowNewlinesAndTabs: false });
  return typeof maxLength === 'number' ? sliceUtf16Safely(singleLine, maxLength) : singleLine;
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
  const collapsedMap = normalizeControlAndAnsiWithMap(lineNormalized, true, 'collapsed');
  if (hasSensitivePatternInNormalized(collapsedMap.text)) {
    return true;
  }
  const schemeCollapsed = normalizeControlAndAnsiWithMap(
    lineNormalized,
    true,
    'scheme-collapsed'
  ).text;
  if (schemeCollapsed !== collapsedMap.text && hasSensitivePatternInNormalized(schemeCollapsed)) {
    return true;
  }
  const spaced = normalizeControlAndAnsiWithMap(lineNormalized, true, 'spaced').text;
  if (spaced !== collapsedMap.text && hasSensitivePatternInNormalized(spaced)) {
    return true;
  }
  const { windows: boundaryWindows, exceededAtOrigStart } = buildBoundarySplitWindows(
    lineNormalized,
    collapsedMap
  );
  if (exceededAtOrigStart !== undefined) {
    return true;
  }
  for (const win of boundaryWindows) {
    if (hasSensitivePatternInNormalized(win.text)) {
      return true;
    }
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
