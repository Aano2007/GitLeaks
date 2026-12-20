/**
 * Shannon Entropy calculation and high-entropy token detection.
 *
 * Formula: H(X) = -sum( p(x) * log2(p(x)) )
 */

/**
 * Compute the Shannon entropy (bits per character) of a string.
 * @param {string} str
 * @returns {number}
 */
export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;

  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }

  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const TOKEN_REGEX = /[A-Za-z0-9+/_\-]{20,}={0,2}/g;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_ONLY_REGEX = /^[0-9a-f]+$/i;
const REPEATED_CHAR_REGEX = /^(.)\1+$/;
const PATH_LIKE_REGEX = /^(?:[A-Za-z0-9_.-]+\/){2,}/;

/**
 * Determine whether a candidate token looks like a secret rather than benign text
 * (URLs, paths, UUIDs, git SHAs, etc.).
 * @param {string} token
 * @param {string} fullLine
 * @returns {boolean}
 */
function isBenignToken(token, fullLine) {
  if (REPEATED_CHAR_REGEX.test(token)) return true;
  if (UUID_REGEX.test(token)) return true;
  if (PATH_LIKE_REGEX.test(token)) return true;

  // Skip pure lowercase/uppercase identifiers separated by underscores or hyphens
  // (e.g., VERY_LONG_ENVIRONMENT_VARIABLE_NAME)
  if (/^[A-Z][A-Z0-9_]+$/.test(token) && token.includes('_') && !/\d{4,}/.test(token)) {
    return true;
  }
  if (/^[a-z][a-z0-9_]+$/.test(token) && token.includes('_')) {
    return true;
  }
  if (/^[a-z][a-z0-9-]+$/.test(token) && token.includes('-') && !/\d{4,}/.test(token)) {
    return true;
  }

  // Skip tokens that are purely part of a URL path (http:// or https:// without query secret)
  const idx = fullLine.indexOf(token);
  if (idx > 0) {
    const before = fullLine.slice(Math.max(0, idx - 12), idx);
    if (/(?:https?:\/\/|\/)$/.test(before) && !/[?&](?:token|key|secret|auth|sig|password)=/i.test(before)) {
      return true;
    }
  }

  return false;
}

/**
 * Check if a string contains diverse character classes (reduces false positives).
 * @param {string} token
 * @returns {number} count of character classes present (0-4)
 */
function charClassCount(token) {
  let classes = 0;
  if (/[a-z]/.test(token)) classes++;
  if (/[A-Z]/.test(token)) classes++;
  if (/[0-9]/.test(token)) classes++;
  if (/[+/=_\-]/.test(token)) classes++;
  return classes;
}

/**
 * Find high-entropy secret candidates in a single line of text.
 * @param {string} line
 * @param {{ minLength?: number, base64Threshold?: number, hexThreshold?: number }} [options]
 * @returns {Array<{ match: string, entropy: number, reason: string }>}
 */
export function findHighEntropyTokens(line, options = {}) {
  const minLength = options.minLength ?? 20;
  const base64Threshold = options.base64Threshold ?? 4.3;
  const hexThreshold = options.hexThreshold ?? 3.6;

  const results = [];
  let m;
  TOKEN_REGEX.lastIndex = 0;

  while ((m = TOKEN_REGEX.exec(line)) !== null) {
    const token = m[0];
    if (token.length < minLength) continue;
    if (isBenignToken(token, line)) continue;

    const entropy = shannonEntropy(token);

    if (HEX_ONLY_REGEX.test(token)) {
      // Hex tokens (like 32/40/64-char API keys or secrets) have max theoretical entropy of 4.0.
      // Only flag long hex tokens when assigned to a secret-like context or >= 32 chars with high entropy.
      if (token.length >= 32 && entropy >= hexThreshold) {
        const hasSecretContext = /(?:key|secret|token|pass|auth|api|cred|hash|salt|sign)/i.test(line);
        if (hasSecretContext) {
          results.push({
            match: token,
            entropy: Number(entropy.toFixed(2)),
            reason: `High Entropy Hex String (${entropy.toFixed(2)} bits/char)`
          });
        }
      }
      continue;
    }

    const classes = charClassCount(token);
    if (classes >= 3 && entropy >= base64Threshold) {
      results.push({
        match: token,
        entropy: Number(entropy.toFixed(2)),
        reason: `High Entropy String (${entropy.toFixed(2)} bits/char)`
      });
    }
  }

  return results;
}
