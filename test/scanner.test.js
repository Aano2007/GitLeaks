import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { shannonEntropy, findHighEntropyTokens } from '../src/entropy.js';
import { isPathIgnored, loadIgnorePatterns, hasInlineIgnore } from '../src/ignore.js';
import {
  maskSecret,
  isEnvFile,
  scanLine,
  scanContent,
  parseUnifiedDiff,
  scanStagedChanges,
  scanPath
} from '../src/scanner.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const FIXTURES = path.join(__dirname, 'fixtures');
const CLI = path.join(ROOT, 'bin', 'secret-guardian.js');

test('shannonEntropy computes expected values', () => {
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaaaaaaaa'), 0);
  assert.ok(shannonEntropy('abcdefgh') > 2.9);
  assert.ok(shannonEntropy('q7Z9mP2xL8kR4vN1wT6yB3cF5hJ0dG9sA2eU7iO4') > 4.5);
});

test('findHighEntropyTokens catches random secrets and skips benign tokens', () => {
  const hits = findHighEntropyTokens('const token = "q7Z9mP2xL8kR4vN1wT6yB3cF5hJ0dG9sA2eU7iO4";');
  assert.equal(hits.length, 1);
  assert.match(hits[0].reason, /High Entropy String/);

  assert.equal(findHighEntropyTokens('const name = "calculateInvoiceTotalAmount";').length, 0);
  assert.equal(findHighEntropyTokens('const id = "550e8400-e29b-41d4-a716-446655440000";').length, 0);
  assert.equal(findHighEntropyTokens('const url = "https://docs.example.com/getting-started/installation-guide";').length, 0);
  assert.equal(findHighEntropyTokens('const FLAG = "VERY_LONG_ENVIRONMENT_VARIABLE_NAME";').length, 0);
});

test('maskSecret never reveals the full secret', () => {
  assert.equal(maskSecret('AKIAIOSFODNN7EXAMPLE'), 'AKIA****MPLE');
  assert.ok(!maskSecret('supersecret').includes('supersecret'));
  assert.ok(maskSecret('abc').startsWith('a*'));
});

test('isEnvFile flags real .env files and allows safe templates', () => {
  assert.equal(isEnvFile('.env'), true);
  assert.equal(isEnvFile('config/.env.local'), true);
  assert.equal(isEnvFile('.env.production'), true);
  assert.equal(isEnvFile('.env.example'), false);
  assert.equal(isEnvFile('.env.sample'), false);
  assert.equal(isEnvFile('.env.template'), false);
  assert.equal(isEnvFile('src/env.js'), false);
});

test('Layer 1 detects all secrets in leaky_config.py', () => {
  const content = fs.readFileSync(path.join(FIXTURES, 'leaky_config.py'), 'utf8');
  const findings = scanContent('leaky_config.py', content);
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  assert.ok(ruleIds.has('aws-access-key-id'), 'Should detect AWS Access Key ID');
  assert.ok(ruleIds.has('aws-secret-access-key'), 'Should detect AWS Secret Access Key');
  assert.ok(ruleIds.has('github-token'), 'Should detect GitHub PAT');
  assert.ok(ruleIds.has('openai-api-key'), 'Should detect OpenAI key');
  assert.ok(ruleIds.has('database-url-credentials'), 'Should detect DB URL credentials');
  assert.ok(ruleIds.has('high-entropy'), 'Should detect high-entropy custom token');
  assert.equal(findings.length, 6, 'Should produce 6 deduplicated findings');

  // Verify no raw secret value appears in maskedSecret
  for (const f of findings) {
    assert.ok(f.maskedSecret.includes('*'), `Masked secret should contain asterisks: ${f.maskedSecret}`);
  }
});

test('Layer 1 detects keys in leaky_keys.js and respects inline guardian:ignore', () => {
  const content = fs.readFileSync(path.join(FIXTURES, 'leaky_keys.js'), 'utf8');
  const findings = scanContent('leaky_keys.js', content);
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  assert.ok(ruleIds.has('private-key'), 'Should detect private key header');
  assert.ok(ruleIds.has('jwt-token'), 'Should detect JWT');
  assert.ok(!ruleIds.has('aws-access-key-id'), 'Line 4 has // guardian:ignore and must be skipped');

  // Build dummy Slack token at runtime so GitHub Push Protection doesn't flag the test file
  const dummySlack = ['xoxb', '123456789012', '123456789012', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('-');
  const slackFindings = scanLine('slack.js', 1, `const slack = "${dummySlack}";`);
  assert.ok(slackFindings.some((f) => f.ruleId === 'slack-token'), 'Should detect Slack token');
});

test('PII rules detect email, phone, SSN, and Aadhaar while skipping example.com', () => {
  const content = fs.readFileSync(path.join(FIXTURES, 'leaky_pii.csv'), 'utf8');
  const findings = scanContent('leaky_pii.csv', content);
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  assert.ok(ruleIds.has('pii-email'), 'Should detect non-example email');
  assert.ok(ruleIds.has('pii-phone'), 'Should detect phone number');
  assert.ok(ruleIds.has('pii-ssn'), 'Should detect SSN');
  assert.ok(ruleIds.has('pii-aadhaar'), 'Should detect Aadhaar');

  // Ensure line 4 (Safe Example) produced zero findings
  assert.equal(findings.filter((f) => f.line === 4).length, 0);
});

test('clean.js produces zero false positives', () => {
  const content = fs.readFileSync(path.join(FIXTURES, 'clean.js'), 'utf8');
  const findings = scanContent('clean.js', content);
  assert.equal(findings.length, 0);
});

test('inline ignore helper matches supported comment styles', () => {
  assert.equal(hasInlineIgnore('KEY=abc # guardian:ignore'), true);
  assert.equal(hasInlineIgnore('const k = "x"; // guardian:ignore'), true);
  assert.equal(hasInlineIgnore('/* guardian:ignore */'), true);
  assert.equal(hasInlineIgnore('const k = "x";'), false);
});

test('parseUnifiedDiff tracks exact line numbers for added lines', () => {
  const diff = [
    'diff --git a/app.js b/app.js',
    '+++ b/app.js',
    '@@ -10,0 +11,2 @@',
    '+const ok = true;',
    '+const key = "AKIAIOSFODNN7EXAMPLE";'
  ].join('\n');

  const entries = parseUnifiedDiff(diff);
  assert.equal(entries.length, 2);
  assert.equal(entries[1].file, 'app.js');
  assert.equal(entries[1].line, 12);

  const { findings } = scanStagedChanges(diff, ['app.js']);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, 'app.js');
  assert.equal(findings[0].line, 12);
});

test('scanPath catches .env file warning and supports .guardianignore', () => {
  const result = scanPath(FIXTURES, ROOT);
  assert.ok(result.envWarnings.some((f) => f.endsWith('.env')));
  assert.ok(result.findings.length > 0);

  const patterns = loadIgnorePatterns(ROOT);
  assert.equal(patterns.length, 0);

  const fakePatterns = [{ raw: 'test/fixtures/', regex: /^test\/fixtures\/.*$/ }];
  assert.equal(isPathIgnored('test/fixtures/.env', fakePatterns), true);
  const ignoredResult = scanPath(FIXTURES, ROOT, fakePatterns);
  assert.equal(ignoredResult.findings.length, 0);
  assert.equal(ignoredResult.envWarnings.length, 0);
});

test('scanLine handles --no-entropy and --no-pii flags', () => {
  const piiLine = 'email = "alice@company.io"';
  assert.equal(scanLine('a.txt', 1, piiLine, { pii: false }).length, 0);

  const entropyLine = 'CUSTOM_TOKEN=q7Z9mP2xL8kR4vN1wT6yB3cF5hJ0dG9sA2eU7iO4';
  assert.equal(scanLine('a.txt', 1, entropyLine, { entropy: false }).length, 0);
  assert.equal(scanLine('a.txt', 1, entropyLine, { entropy: true }).length, 1);
});

test('End-to-end Git pre-commit hook blocks leaks and allows clean/ignored commits', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-guardian-test-'));
  try {
    const git = (...args) =>
      execFileSync('git', args, { cwd: tmpDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

    git('init');
    git('config', 'user.email', 'test@example.com');
    git('config', 'user.name', 'Test User');

    // Install the pre-commit hook
    const initRes = spawnSync(process.execPath, [CLI, 'init'], { cwd: tmpDir, encoding: 'utf8' });
    assert.equal(initRes.status, 0, initRes.stderr);
    assert.ok(fs.existsSync(path.join(tmpDir, '.git', 'hooks', 'pre-commit')));

    // 1. Clean commit should succeed
    fs.writeFileSync(path.join(tmpDir, 'clean.js'), 'export const sum = (a, b) => a + b;\n');
    git('add', 'clean.js');
    const cleanCommit = spawnSync('git', ['commit', '-m', 'Add clean file'], {
      cwd: tmpDir,
      encoding: 'utf8'
    });
    assert.equal(cleanCommit.status, 0, `Clean commit should pass: ${cleanCommit.stderr}`);

    // 2. Leaky secret commit should be blocked (exit code != 0)
    fs.writeFileSync(path.join(tmpDir, 'secret.py'), 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n');
    git('add', 'secret.py');
    const leakCommit = spawnSync('git', ['commit', '-m', 'Accidental leak'], {
      cwd: tmpDir,
      encoding: 'utf8'
    });
    assert.notEqual(leakCommit.status, 0, 'Leak commit must be blocked');
    assert.match(leakCommit.stderr, /AWS Access Key ID/);
    git('reset', 'HEAD', 'secret.py');

    // 3. .env file commit should be blocked
    fs.writeFileSync(path.join(tmpDir, '.env'), 'FOO=bar\n');
    git('add', '.env');
    const envCommit = spawnSync('git', ['commit', '-m', 'Accidental env'], {
      cwd: tmpDir,
      encoding: 'utf8'
    });
    assert.notEqual(envCommit.status, 0, '.env commit must be blocked');
    assert.match(envCommit.stderr, /\.env File Safety Warning/);
    git('reset', 'HEAD', '.env');

    // 4. Inline guardian:ignore should allow commit
    fs.writeFileSync(
      path.join(tmpDir, 'dummy_test.py'),
      'DUMMY_KEY = "AKIAIOSFODNN7EXAMPLE"  # guardian:ignore\n'
    );
    git('add', 'dummy_test.py');
    const ignoreCommit = spawnSync('git', ['commit', '-m', 'Add dummy key with inline ignore'], {
      cwd: tmpDir,
      encoding: 'utf8'
    });
    assert.equal(ignoreCommit.status, 0, `Ignored commit should pass: ${ignoreCommit.stderr}`);

    // 5. .guardianignore should allow ignored file
    fs.writeFileSync(path.join(tmpDir, '.guardianignore'), 'secret.py\n');
    git('add', '.guardianignore', 'secret.py');
    const fileIgnoreCommit = spawnSync('git', ['commit', '-m', 'Allow ignored fixture'], {
      cwd: tmpDir,
      encoding: 'utf8'
    });
    assert.equal(fileIgnoreCommit.status, 0, `.guardianignore commit should pass: ${fileIgnoreCommit.stderr}`);

    // 6. Uninstall removes hook
    const uninstallRes = spawnSync(process.execPath, [CLI, 'uninstall'], { cwd: tmpDir, encoding: 'utf8' });
    assert.equal(uninstallRes.status, 0, uninstallRes.stderr);
    assert.equal(fs.existsSync(path.join(tmpDir, '.git', 'hooks', 'pre-commit')), false);
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    } catch {
      // Ignore Windows read-only .git object cleanup errors in temp directory
    }
  }
});
