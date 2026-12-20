import fs from 'node:fs';
import path from 'node:path';

/**
 * Check if a line contains an inline guardian ignore directive.
 * Examples:
 *   # guardian:ignore
 *   // guardian:ignore
 *   /* guardian:ignore *\/
 *   -- guardian:ignore
 *   <!-- guardian:ignore -->
 * @param {string} line
 * @returns {boolean}
 */
export function hasInlineIgnore(line) {
  return /guardian\s*:\s*ignore/i.test(line);
}

/**
 * Convert a simple glob pattern from .guardianignore into a RegExp.
 * Supports `*`, `**`, `?`, and directory/basename matching.
 * @param {string} pattern
 * @returns {RegExp}
 */
function globToRegex(pattern) {
  let normalized = pattern.trim().replace(/\\/g, '/');

  // If pattern ends with '/', match anything inside that directory
  if (normalized.endsWith('/')) {
    normalized += '**';
  }

  let regexStr = '';
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        // '**/' matches zero or more directories
        if (normalized[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 2;
        } else {
          regexStr += '.*';
          i += 1;
        }
      } else {
        regexStr += '[^/]*';
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regexStr += '\\' + ch;
    } else {
      regexStr += ch;
    }
  }

  // If the pattern has no slash, match either at root or in any subdirectory
  if (!pattern.trim().replace(/\\/g, '/').replace(/\/$/, '').includes('/')) {
    return new RegExp(`(?:^|/)${regexStr}$`);
  }
  return new RegExp(`^${regexStr}$`);
}

/**
 * Load ignore patterns from a `.guardianignore` file if present.
 * @param {string} rootDir
 * @returns {Array<{ raw: string, regex: RegExp }>}
 */
export function loadIgnorePatterns(rootDir) {
  const ignorePath = path.join(rootDir, '.guardianignore');
  if (!fs.existsSync(ignorePath)) {
    return [];
  }

  const content = fs.readFileSync(ignorePath, 'utf8');
  return content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'))
    .map((raw) => ({ raw, regex: globToRegex(raw) }));
}

/**
 * Check whether a relative file path should be ignored according to `.guardianignore` patterns.
 * @param {string} filePath
 * @param {Array<{ raw: string, regex: RegExp }>} patterns
 * @returns {boolean}
 */
export function isPathIgnored(filePath, patterns) {
  if (!patterns || patterns.length === 0) return false;
  const normalized = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  return patterns.some((p) => p.regex.test(normalized));
}
