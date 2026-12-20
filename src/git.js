import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const HOOK_MARKER = '# managed-by: secret-guardian';

/**
 * Run a git command safely without invoking a shell.
 * @param {string[]} args
 * @param {string} cwd
 * @returns {string}
 */
function runGit(args, cwd) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 10 * 1024 * 1024
  });
}

/**
 * Find the root directory of the current Git repository.
 * @param {string} [cwd]
 * @returns {string}
 */
export function getRepoRoot(cwd = process.cwd()) {
  try {
    return runGit(['rev-parse', '--show-toplevel'], cwd).trim();
  } catch {
    throw new Error('Not inside a Git repository. Run `git init` first.');
  }
}

/**
 * Get the staged unified diff (added/modified lines only, zero context lines for exact line tracking).
 * @param {string} repoRoot
 * @returns {string}
 */
export function getStagedDiff(repoRoot) {
  return runGit(['diff', '--cached', '--no-color', '--diff-filter=ACMR', '-U0'], repoRoot);
}

/**
 * Get the list of staged file paths (added, copied, modified, or renamed).
 * @param {string} repoRoot
 * @returns {string[]}
 */
export function getStagedFiles(repoRoot) {
  const output = runGit(['diff', '--cached', '--name-only', '--diff-filter=ACMR'], repoRoot);
  return output
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

/**
 * Build the POSIX shell pre-commit hook script.
 * Works on Windows (Git Bash), macOS, and Linux.
 * @param {string} cliEntryPath
 * @returns {string}
 */
export function buildHookScript(cliEntryPath) {
  const posixPath = cliEntryPath.replace(/\\/g, '/');
  return `#!/bin/sh
${HOOK_MARKER}
# Git Pre-Commit Secret & PII Guardian

if command -v secret-guardian >/dev/null 2>&1; then
  exec secret-guardian scan --staged
elif [ -f "${posixPath}" ]; then
  exec node "${posixPath}" scan --staged
elif command -v npx >/dev/null 2>&1; then
  exec npx --yes @aano1825/secret-guardian scan --staged
else
  echo "Secret Guardian: CLI not found. Install with: npm install -g @aano1825/secret-guardian" >&2
  exit 1
fi
`;
}

/**
 * Install the pre-commit hook into `.git/hooks/pre-commit`.
 * @param {string} repoRoot
 * @param {string} cliEntryPath
 * @param {{ force?: boolean }} [options]
 * @returns {string} path to the installed hook
 */
export function installHook(repoRoot, cliEntryPath, options = {}) {
  const hooksDir = path.join(repoRoot, '.git', 'hooks');
  fs.mkdirSync(hooksDir, { recursive: true });

  const hookPath = path.join(hooksDir, 'pre-commit');
  if (fs.existsSync(hookPath) && !options.force) {
    const existing = fs.readFileSync(hookPath, 'utf8');
    if (!existing.includes(HOOK_MARKER)) {
      throw new Error(
        `A pre-commit hook already exists at ${hookPath}. Re-run with --force to overwrite it.`
      );
    }
  }

  const script = buildHookScript(cliEntryPath);
  fs.writeFileSync(hookPath, script, { encoding: 'utf8', mode: 0o755 });
  try {
    fs.chmodSync(hookPath, 0o755);
  } catch {
    // chmod is a no-op on some Windows filesystems
  }

  return hookPath;
}

/**
 * Uninstall the pre-commit hook if it was installed by secret-guardian.
 * @param {string} repoRoot
 * @returns {boolean} true if removed, false if not present
 */
export function uninstallHook(repoRoot) {
  const hookPath = path.join(repoRoot, '.git', 'hooks', 'pre-commit');
  if (!fs.existsSync(hookPath)) return false;

  const content = fs.readFileSync(hookPath, 'utf8');
  if (!content.includes(HOOK_MARKER)) {
    throw new Error(`Existing hook at ${hookPath} was not installed by secret-guardian.`);
  }

  fs.unlinkSync(hookPath);
  return true;
}
