import fs from 'node:fs';
import path from 'node:path';
import { ALL_RULES } from './rules.js';
import { findHighEntropyTokens } from './entropy.js';
import { hasInlineIgnore, isPathIgnored } from './ignore.js';

/**
 * Mask a sensitive string so the full secret is never printed to terminal logs.
 * @param {string} secret
 * @returns {string}
 */
export function maskSecret(secret) {
  if (!secret) return '***';
  const s = String(secret);
  if (s.length <= 6) {
    return `${s[0]}${'*'.repeat(Math.max(3, s.length - 1))}`;
  }
  if (s.length <= 12) {
    return `${s.slice(0, 2)}${'*'.repeat(s.length - 4)}${s.slice(-2)}`;
  }
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
}

/**
 * Check if a file path is a `.env` file (excluding safe templates like `.env.example`).
 * @param {string} filePath
 * @returns {boolean}
 */
export function isEnvFile(filePath) {
  const base = path.basename(filePath).toLowerCase();
  if (base === '.env.example' || base === '.env.sample' || base === '.env.template') {
    return false;
  }
  return base === '.env' || base.startsWith('.env.');
}

/**
 * Scan a single line of text with both Layer 1 (regex) and Layer 2 (Shannon entropy).
 * @param {string} file
 * @param {number} lineNumber
 * @param {string} line
 * @param {{ entropy?: boolean, pii?: boolean }} [options]
 * @returns {Array<object>}
 */
export function scanLine(file, lineNumber, line, options = {}) {
  if (!line || hasInlineIgnore(line)) return [];

  const checkEntropy = options.entropy ?? true;
  const checkPii = options.pii ?? true;

  const findings = [];
  const matchedValues = new Set();

  // Layer 1: Regex pattern matching
  for (const rule of ALL_RULES) {
    if (!checkPii && rule.category === 'pii') continue;

    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(line)) !== null) {
      const rawValue = rule.group ? m[rule.group] : m[0];
      if (!rawValue) continue;
      if (rule.filter && !rule.filter(rawValue, line)) continue;

      const dedupeKey = `${rule.id}:${rawValue}`;
      if (matchedValues.has(dedupeKey)) continue;
      // Skip PII email double-report when already matched inside a database URL with credentials
      if (
        rule.category === 'pii' &&
        Array.from(matchedValues).some((key) => key.startsWith('raw:') && key.slice(4).includes(rawValue))
      ) {
        continue;
      }
      matchedValues.add(dedupeKey);
      // Also record the raw value so Layer 2 doesn't double-report the exact same secret
      matchedValues.add(`raw:${rawValue}`);

      findings.push({
        file,
        line: lineNumber,
        layer: 1,
        ruleId: rule.id,
        ruleName: rule.name,
        category: rule.category,
        severity: rule.severity,
        maskedSecret: maskSecret(rawValue)
      });
    }
  }

  // Layer 2: Shannon entropy analysis
  if (checkEntropy) {
    const entropyHits = findHighEntropyTokens(line);
    for (const hit of entropyHits) {
      if (matchedValues.has(`raw:${hit.match}`)) continue;
      // Skip if this token is a substring of an already matched regex secret
      const alreadyCovered = Array.from(matchedValues).some(
        (key) => key.startsWith('raw:') && key.slice(4).includes(hit.match)
      );
      if (alreadyCovered) continue;

      matchedValues.add(`raw:${hit.match}`);
      findings.push({
        file,
        line: lineNumber,
        layer: 2,
        ruleId: 'high-entropy',
        ruleName: hit.reason,
        category: 'entropy',
        severity: 'high',
        entropy: hit.entropy,
        maskedSecret: maskSecret(hit.match)
      });
    }
  }

  return findings;
}

/**
 * Parse unified diff output from `git diff --cached -U0` into added lines with exact file & line numbers.
 * @param {string} diffText
 * @returns {Array<{ file: string, line: number, content: string }>}
 */
export function parseUnifiedDiff(diffText) {
  const entries = [];
  if (!diffText) return entries;

  const lines = diffText.split(/\r?\n/);
  let currentFile = null;
  let currentLine = 0;

  for (const line of lines) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (line.startsWith('+++ /dev/null')) {
      currentFile = null;
      continue;
    }
    if (line.startsWith('@@ ')) {
      const match = /\+(\d+)(?:,\d+)?/.exec(line);
      if (match) {
        currentLine = parseInt(match[1], 10);
      }
      continue;
    }
    if (!currentFile) continue;

    if (line.startsWith('+') && !line.startsWith('+++')) {
      entries.push({
        file: currentFile,
        line: currentLine,
        content: line.slice(1)
      });
      currentLine++;
    } else if (!line.startsWith('-') && !line.startsWith('\\')) {
      currentLine++;
    }
  }

  return entries;
}

/**
 * Scan raw text content of a file.
 * @param {string} filePath
 * @param {string} content
 * @param {{ entropy?: boolean, pii?: boolean }} [options]
 * @returns {Array<object>}
 */
export function scanContent(filePath, content, options = {}) {
  const lines = content.split(/\r?\n/);
  const findings = [];

  for (let i = 0; i < lines.length; i++) {
    findings.push(...scanLine(filePath, i + 1, lines[i], options));
  }
  return findings;
}

/**
 * Scan staged diff lines and staged filenames.
 * @param {string} diffText
 * @param {string[]} stagedFiles
 * @param {Array<{ raw: string, regex: RegExp }>} ignorePatterns
 * @param {{ entropy?: boolean, pii?: boolean }} [options]
 * @returns {{ findings: Array<object>, envWarnings: string[] }}
 */
export function scanStagedChanges(diffText, stagedFiles, ignorePatterns = [], options = {}) {
  const findings = [];
  const envWarnings = [];

  for (const file of stagedFiles) {
    if (isPathIgnored(file, ignorePatterns)) continue;
    if (isEnvFile(file)) {
      envWarnings.push(file);
    }
  }

  const addedLines = parseUnifiedDiff(diffText);
  for (const entry of addedLines) {
    if (isPathIgnored(entry.file, ignorePatterns)) continue;
    findings.push(...scanLine(entry.file, entry.line, entry.content, options));
  }

  return { findings, envWarnings };
}

/**
 * Recursively collect files in a directory, skipping `.git` and `node_modules`.
 * @param {string} targetPath
 * @returns {string[]}
 */
function collectFiles(targetPath) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];

  const results = [];
  const entries = fs.readdirSync(targetPath, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const full = path.join(targetPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

/**
 * Scan a file or directory on disk.
 * @param {string} targetPath
 * @param {string} rootDir
 * @param {Array<{ raw: string, regex: RegExp }>} ignorePatterns
 * @param {{ entropy?: boolean, pii?: boolean }} [options]
 * @returns {{ findings: Array<object>, envWarnings: string[], scannedFiles: number }}
 */
export function scanPath(targetPath, rootDir, ignorePatterns = [], options = {}) {
  const files = collectFiles(targetPath);
  const findings = [];
  const envWarnings = [];
  let scannedFiles = 0;

  for (const fullPath of files) {
    const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
    if (isPathIgnored(relPath, ignorePatterns)) continue;

    scannedFiles++;
    if (isEnvFile(relPath)) {
      envWarnings.push(relPath);
    }

    const content = fs.readFileSync(fullPath, 'utf8');
    // Skip binary files containing null bytes
    if (content.includes('\0')) continue;
    findings.push(...scanContent(relPath, content, options));
  }

  return { findings, envWarnings, scannedFiles };
}
