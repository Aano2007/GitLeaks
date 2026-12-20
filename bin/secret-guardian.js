#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { loadIgnorePatterns } from '../src/ignore.js';
import { scanStagedChanges, scanPath } from '../src/scanner.js';
import { getRepoRoot, getStagedDiff, getStagedFiles, installHook, uninstallHook } from '../src/git.js';
import { printReport } from '../src/reporter.js';

const __filename = fileURLToPath(import.meta.url);
const VERSION = '1.0.0';

function printHelp() {
  console.log(`
Secret & PII Guardian v${VERSION}
Lightweight Git pre-commit scanner (Layer 1: Regex + Layer 2: Shannon Entropy)

Usage:
  secret-guardian init [--force]       Install pre-commit hook into .git/hooks/pre-commit
  secret-guardian scan [options]       Scan staged changes (default) or a file/directory
  secret-guardian uninstall            Remove the secret-guardian pre-commit hook

Scan options:
  --staged          Scan only staged Git changes (default)
  --path <target>   Scan a specific file or directory on disk
  --no-entropy      Disable Layer 2 Shannon entropy analysis
  --no-pii          Disable PII checks (email, phone, SSN, Aadhaar)
  --json            Output machine-readable JSON
  -h, --help        Show this help message
  -v, --version     Show version
`);
}

function parseFlags(args) {
  const flags = {
    staged: false,
    path: null,
    entropy: true,
    pii: true,
    json: false,
    force: false
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--staged') {
      flags.staged = true;
    } else if (arg === '--path') {
      flags.path = args[++i];
      if (!flags.path) {
        throw new Error('Missing value for --path');
      }
    } else if (arg === '--no-entropy') {
      flags.entropy = false;
    } else if (arg === '--no-pii') {
      flags.pii = false;
    } else if (arg === '--json') {
      flags.json = true;
    } else if (arg === '--force') {
      flags.force = true;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return flags;
}

function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === '-h' || command === '--help') {
    printHelp();
    process.exit(0);
  }

  if (command === '-v' || command === '--version') {
    console.log(VERSION);
    process.exit(0);
  }

  try {
    if (command === 'init') {
      const flags = parseFlags(args.slice(1));
      const repoRoot = getRepoRoot();
      const hookPath = installHook(repoRoot, __filename, { force: flags.force });
      console.log(`✓ Secret Guardian pre-commit hook installed at:\n  ${hookPath}`);
      console.log(`  Every \`git commit\` will now scan staged changes locally before committing.`);
      process.exit(0);
    }

    if (command === 'uninstall') {
      const repoRoot = getRepoRoot();
      const removed = uninstallHook(repoRoot);
      if (removed) {
        console.log('✓ Secret Guardian pre-commit hook removed.');
      } else {
        console.log('No secret-guardian hook found.');
      }
      process.exit(0);
    }

    if (command === 'scan') {
      const flags = parseFlags(args.slice(1));
      const start = performance.now();
      let result;

      if (flags.path) {
        const rootDir = process.cwd();
        const resolved = path.resolve(rootDir, flags.path);
        const ignorePatterns = loadIgnorePatterns(rootDir);
        result = scanPath(resolved, rootDir, ignorePatterns, {
          entropy: flags.entropy,
          pii: flags.pii
        });
      } else {
        const repoRoot = getRepoRoot();
        const ignorePatterns = loadIgnorePatterns(repoRoot);
        const diff = getStagedDiff(repoRoot);
        const stagedFiles = getStagedFiles(repoRoot);
        result = scanStagedChanges(diff, stagedFiles, ignorePatterns, {
          entropy: flags.entropy,
          pii: flags.pii
        });
      }

      const elapsedMs = performance.now() - start;
      const hasIssues = result.findings.length > 0 || result.envWarnings.length > 0;

      if (flags.json) {
        console.log(
          JSON.stringify(
            {
              ok: !hasIssues,
              elapsedMs: Number(elapsedMs.toFixed(2)),
              envWarnings: result.envWarnings,
              findings: result.findings
            },
            null,
            2
          )
        );
      } else {
        printReport(result, { elapsedMs });
      }

      process.exit(hasIssues ? 1 : 0);
    }

    console.error(`Unknown command: ${command}`);
    printHelp();
    process.exit(1);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}

main();
