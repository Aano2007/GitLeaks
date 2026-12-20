/**
 * Color-coded terminal reporter for Secret & PII Guardian.
 */

const useColor = process.env.NO_COLOR === undefined && process.stdout.isTTY !== false;

const c = {
  reset: useColor ? '\x1b[0m' : '',
  bold: useColor ? '\x1b[1m' : '',
  dim: useColor ? '\x1b[2m' : '',
  red: useColor ? '\x1b[31m' : '',
  green: useColor ? '\x1b[32m' : '',
  yellow: useColor ? '\x1b[33m' : '',
  cyan: useColor ? '\x1b[36m' : '',
  magenta: useColor ? '\x1b[35m' : ''
};

function severityColor(severity) {
  switch (severity) {
    case 'critical':
      return `${c.bold}${c.red}`;
    case 'high':
      return c.red;
    case 'medium':
      return c.yellow;
    default:
      return c.cyan;
  }
}

/**
 * Print formatted scan results to stdout/stderr.
 * @param {{ findings: Array<object>, envWarnings: string[] }} result
 * @param {{ elapsedMs?: number, mode?: string }} [meta]
 */
export function printReport(result, meta = {}) {
  const { findings = [], envWarnings = [] } = result;
  const elapsed = meta.elapsedMs !== undefined ? ` (${meta.elapsedMs.toFixed(1)} ms)` : '';

  if (findings.length === 0 && envWarnings.length === 0) {
    console.log(`${c.green}${c.bold}✓ Secret Guardian:${c.reset} No secrets, PII, or .env files detected.${c.dim}${elapsed}${c.reset}`);
    return;
  }

  console.error('');
  console.error(`${c.bold}${c.red}✖ Secret Guardian blocked this operation!${c.reset}${c.dim}${elapsed}${c.reset}`);
  console.error(`${c.dim}────────────────────────────────────────────────────────────────${c.reset}`);

  if (envWarnings.length > 0) {
    console.error(`\n${c.bold}${c.yellow}⚠ .env File Safety Warning:${c.reset}`);
    for (const file of envWarnings) {
      console.error(`  ${c.yellow}•${c.reset} ${c.bold}${file}${c.reset} is staged/present.`);
      console.error(`    ${c.dim}Tip: Add ${file} to .gitignore and run: git rm --cached ${file}${c.reset}`);
    }
  }

  if (findings.length > 0) {
    console.error(`\n${c.bold}${c.red}Detected Leaks (${findings.length}):${c.reset}`);
    for (const f of findings) {
      const sev = severityColor(f.severity);
      const layerTag = f.layer === 1 ? 'Layer 1 • Regex' : 'Layer 2 • Entropy';
      console.error(
        `\n  ${c.cyan}${f.file}:${f.line}${c.reset}  ${sev}[${f.severity.toUpperCase()}]${c.reset}  ${c.bold}${f.ruleName}${c.reset}`
      );
      console.error(
        `    ${c.dim}${layerTag}${c.reset}  |  Match: ${c.magenta}${f.maskedSecret}${c.reset}`
      );
    }
  }

  console.error(`\n${c.dim}────────────────────────────────────────────────────────────────${c.reset}`);
  console.error(`${c.bold}How to fix:${c.reset}`);
  console.error(`  1. Remove the secret and move it to environment variables / a secret manager.`);
  console.error(`  2. For intentional dummy test values, add ${c.cyan}# guardian:ignore${c.reset} (or ${c.cyan}// guardian:ignore${c.reset}) on that line.`);
  console.error(`  3. To exclude a file path, add it to ${c.cyan}.guardianignore${c.reset}.`);
  console.error('');
}
