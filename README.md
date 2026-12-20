# Secret & PII Guardian (`@aano1825/secret-guardian`)

A lightweight, **zero-dependency** Git pre-commit CLI security tool that scans your staged code changes locally in milliseconds—blocking API keys, passwords, private keys, `.env` files, and personal data (PII) **before they ever enter Git history**.

Published on npm as **`@aano1825/secret-guardian`** (current version: `1.0.0`).

---

## Table of Contents

- [Why This Tool Exists](#why-this-tool-exists)
- [How It Works](#how-it-works)
- [Features](#features)
- [Detection Coverage](#detection-coverage)
  - [Layer 1 — Secret Regex Rules](#layer-1--secret-regex-rules)
  - [Layer 1 — PII Regex Rules](#layer-1--pii-regex-rules)
  - [Layer 2 — Shannon Entropy Analysis](#layer-2--shannon-entropy-analysis)
  - [.env Safety Check](#env-safety-check)
- [Requirements](#requirements)
- [Installation](#installation)
  - [Option 1: Global npm Install (Recommended)](#option-1-global-npm-install-recommended)
  - [Option 2: Zero-Install with `npx`](#option-2-zero-install-with-npx)
  - [Option 3: From Source / Local Folder](#option-3-from-source--local-folder)
  - [Using on a Different Laptop](#using-on-a-different-laptop)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Example Output](#example-output)
- [Allowlisting & Ignoring False Positives](#allowlisting--ignoring-false-positives)
- [Project Architecture & File Breakdown](#project-architecture--file-breakdown)
- [Testing & Verification](#testing--verification)
- [Publishing & Updating on npm](#publishing--updating-on-npm)
- [Exit Codes](#exit-codes)
- [License](#license)

---

## Why This Tool Exists

Developers accidentally commit `.env` files, AWS keys, GitHub tokens, OpenAI keys, database passwords, and test datasets containing personal data every day:

- **Deleting it later doesn't fix it:** Even if you remove the key in a second commit 10 seconds later, the secret remains permanently in Git history.
- **Automated bots exploit fast:** Public commits are continuously scraped; leaked cloud keys can be abused in under a minute.
- **Compliance & PII risk:** Real emails, phone numbers, SSNs, or Aadhaar numbers committed in CSV/JSON fixtures create compliance exposure.

**Secret & PII Guardian** shifts security left—catching leaks **locally on your machine** at `git commit` time, offline, with zero external API calls.

---

## How It Works

```text
git commit -m "..."
   └── .git/hooks/pre-commit   (POSIX sh hook — works on Windows Git Bash, macOS, Linux)
          └── Hook fallback chain:
                1. Global `secret-guardian` on PATH
                2. Local `node "<cliEntryPath>" scan --staged`
                3. `npx --yes @aano1825/secret-guardian scan --staged`
                        │
                        ▼
          git diff --cached --no-color --diff-filter=ACMR -U0
          (scans ONLY staged added/modified lines + staged filenames)
                        │
                        ├── Ignore check (.guardianignore + inline `guardian:ignore`)
                        ├── .env Safety Check
                        ├── Layer 1: Regex Pattern Matching (Secrets + PII)
                        ├── Layer 2: Shannon Entropy Analysis  H(X) = -∑ p(x) log₂ p(x)
                        └── Deduplication & Secret Masking
                                │
                                ├── Leak / .env found → Print report & exit 1 (commit aborted)
                                └── Clean             → Print success & exit 0 (commit proceeds)
```

---

## Features

- **Zero external dependencies:** Built purely on Node.js built-in modules (`fs`, `path`, `child_process`, `perf_hooks`, `url`, `node:test`).
- **Fast & 100% local:** Scans only staged diff lines (`git diff --cached -U0`), typically finishing in **~4–15 ms** for files/directories with zero network calls.
- **Two-layer detection:** Combines deterministic regex rules (Layer 1) with Shannon entropy analysis (Layer 2) to catch unknown/custom tokens.
- **Exact file & line reporting:** Color-coded terminal output (auto-respects `NO_COLOR` and non-TTY streams) showing exact `file:line`, severity, layer, rule name, and a **masked** match—never printing raw secrets.
- **Smart deduplication:**
  - `=` in `KEY=VALUE` assignments is treated as a delimiter (only allowing up to 2 trailing base64 `=` padding characters) so Layer 2 doesn't double-report Layer 1 matches.
  - PII email detection skips substrings already matched inside a `database-url-credentials` URL (e.g., `pass@db.internal`).
- **`.env` safety check:** Warns and blocks staged `.env` and `.env.*` files while allowing safe templates (`.env.example`, `.env.sample`, `.env.template`).
- **Allowlisting:** Supports both inline comments (`guardian:ignore`) and repo-level `.guardianignore` glob patterns.
- **Machine-readable output:** `--json` flag outputs structured JSON for scripts and CI pipelines.
- **Cross-platform hook:** Installs a POSIX `sh` `.git/hooks/pre-commit` script compatible with Windows (Git Bash), macOS, and Linux.

---

## Detection Coverage

### Layer 1 — Secret Regex Rules

Defined in [`src/rules.js`](src/rules.js):

| Rule ID | Name | Severity | Matches |
|---|---|---|---|
| `aws-access-key-id` | AWS Access Key ID | `critical` | `AKIA`, `ASIA`, `AIDA`, or `AROA` + 16 alphanumeric chars |
| `aws-secret-access-key` | AWS Secret Access Key | `critical` | `aws_secret_access_key` / `aws_secret_key` / `secret_access_key` = 40 base64-like chars |
| `github-token` | GitHub Personal Access Token | `critical` | `ghp_`, `gho_`, `ghu_`, `ghs_`, or `ghr_` + 36+ chars |
| `github-fine-grained-pat` | GitHub Fine-Grained PAT | `critical` | `github_pat_` + 22+ chars |
| `openai-api-key` | OpenAI / API Secret Key | `critical` | `sk-` or `sk-proj-` + 20+ chars |
| `stripe-secret-key` | Stripe Secret Key | `critical` | `sk_live_`, `rk_live_`, `sk_test_`, or `rk_test_` + 16+ chars |
| `slack-token` | Slack Token | `critical` | `xoxb-` / `xoxa-` / `xoxp-` / `xoxr-` / `xoxs-` token format |
| `google-api-key` | Google API Key | `high` | `AIza` + 35 chars |
| `private-key` | Private Key Header | `critical` | `-----BEGIN (RSA \| DSA \| EC \| OPENSSH \| PGP \| ENCRYPTED )?PRIVATE KEY-----` |
| `jwt-token` | JSON Web Token (JWT) | `high` | Three dot-separated `eyJ...` base64url segments |
| `database-url-credentials` | Database Connection String with Credentials | `critical` | `postgres(ql)://`, `mysql://`, `mongodb(+srv)://`, `redis://`, `amqp://` with `user:pass@host` |
| `generic-secret-assignment` | Hardcoded Password / Secret Assignment | `high` | `password`, `passwd`, `pwd`, `api_key`, `apikey`, `secret`, `auth_token`, `access_token` assigned a quoted string of 8+ chars |

### Layer 1 — PII Regex Rules

| Rule ID | Name | Severity | Notes |
|---|---|---|---|
| `pii-email` | PII: Email Address | `medium` | Automatically ignores `@example.com`, `@example.org`, `@example.net`, `@users.noreply.github.com` |
| `pii-ssn` | PII: US Social Security Number (SSN) | `high` | `XXX-XX-XXXX` (excludes invalid `000`, `666`, `9xx`, `-00-`, `-0000`) |
| `pii-aadhaar` | PII: Aadhaar Number Pattern | `high` | 12-digit pattern starting with `2–9` separated by spaces or hyphens |
| `pii-phone` | PII: Phone Number | `medium` | Optional country code + area code + `XXX-XXXX` |

### Layer 2 — Shannon Entropy Analysis

Defined in [`src/entropy.js`](src/entropy.js). Calculates bits of entropy per character:

$$H(X) = -\sum_{i} p(x_i)\,\log_2 p(x_i)$$

- **Candidate tokens:** `[A-Za-z0-9+/_\-]{20,}={0,2}` (minimum length `20`).
- **Base64 / general threshold:** `>= 4.3` bits/char **and** at least `3` character classes (lowercase, uppercase, digits, symbols `+/=_-`).
- **Hex threshold:** `>= 3.6` bits/char, length `>= 32`, **and** secret-related context on the line (`key`, `secret`, `token`, `pass`, `auth`, `api`, `cred`, `hash`, `salt`, `sign`).
- **Benign false-positive filters:** Automatically skips repeated characters, UUIDs, file paths (`a/b/c`), `UPPER_SNAKE_CASE` constants, `lower_snake_case` / `kebab-case` identifiers, and normal URL path segments.

### `.env` Safety Check

Defined in [`src/scanner.js`](src/scanner.js):
- **Flags:** `.env` and any `.env.*` file (e.g., `.env.local`, `.env.production`).
- **Allows:** `.env.example`, `.env.sample`, `.env.template`, and non-env files like `src/env.js`.

---

## Requirements

- **Node.js ≥ 18** (tested on Node.js `v24.11.1`)
- **Git** (on Windows, Git for Windows provides the `sh.exe` used by Git hooks)

---

## Installation

### Option 1: Global npm Install (Recommended)

Install once globally, then run `secret-guardian init` in any Git repo:

```bash
npm install -g @aano1825/secret-guardian
cd path/to/your-project
secret-guardian init
```

### Option 2: Zero-Install with `npx`

Run directly without installing globally:

```bash
cd path/to/your-project
npx @aano1825/secret-guardian init
```

### Option 3: From Source / Local Folder

```bash
# Link the local CLI globally
cd path/to/GitLeaks
npm link

# Or run directly with Node (no PATH setup needed)
node "path/to/GitLeaks/bin/secret-guardian.js" init
```

> **Windows PowerShell tip:** If `secret-guardian` isn't recognized after `npm link` or `npm install -g`, reopen your terminal or add the path printed by `npm prefix -g` (typically `C:\Users\<you>\AppData\Roaming\npm`) to your User `PATH`.

### Using on a Different Laptop

Because `.git/hooks/pre-commit` is **local to each machine and not tracked by Git**, do this on each new laptop:

1. Ensure Node.js ≥ 18 and Git are installed.
2. Open your project folder (`cd path/to/your-project`).
3. Run:
   ```bash
   npm install -g @aano1825/secret-guardian
   secret-guardian init
   ```
   *(Or simply `npx @aano1825/secret-guardian init`.)*
4. Repeat `secret-guardian init` inside each cloned repo you want protected.

---

## Quick Start

```bash
# 1. Install the hook in your repository
secret-guardian init

# 2. Commit normally — scanning happens automatically
git add .
git commit -m "Add feature"
```

- If **clean**, you'll see: `✓ Secret Guardian: No secrets, PII, or .env files detected.` and the commit succeeds.
- If a **leak or `.env` file** is staged, Git aborts the commit and shows exact file paths, line numbers, rules triggered, and masked matches.

---

## CLI Reference

| Command | Description |
|---|---|
| `secret-guardian init` | Install the pre-commit hook into `.git/hooks/pre-commit`. Fails safely if a non-guardian hook already exists. |
| `secret-guardian init --force` | Overwrite an existing `.git/hooks/pre-commit` hook. |
| `secret-guardian scan` | Scan staged Git changes (same as `--staged`). |
| `secret-guardian scan --staged` | Explicitly scan only staged added/modified lines (`git diff --cached -U0`). |
| `secret-guardian scan --path <target>` | Scan a specific file or directory on disk (skips `.git`, `node_modules`, and binary files containing null bytes). |
| `secret-guardian scan --no-entropy` | Disable Layer 2 Shannon entropy analysis. |
| `secret-guardian scan --no-pii` | Disable PII rules (email, phone, SSN, Aadhaar). |
| `secret-guardian scan --json` | Print structured JSON output (`{ ok, elapsedMs, envWarnings, findings }`). |
| `secret-guardian uninstall` | Remove `.git/hooks/pre-commit` (only if it was installed by `secret-guardian`). |
| `secret-guardian -h` / `--help` | Show CLI usage information. |
| `secret-guardian -v` / `--version` | Show installed version (`1.0.0`). |

### Project `npm` Scripts (when working in this repo)

| Script | Runs |
|---|---|
| `npm test` | `node --test test/*.test.js` |
| `npm run scan` | `node ./bin/secret-guardian.js scan` |
| `npm run scan:fixtures` | `node ./bin/secret-guardian.js scan --path test/fixtures` |

---

## Example Output

Running `node ./bin/secret-guardian.js scan --path demo-leaks`:

```text
✖ Secret Guardian blocked this operation! (14.8 ms)
────────────────────────────────────────────────────────────────

⚠ .env File Safety Warning:
  • demo-leaks/.env is staged/present.
    Tip: Add demo-leaks/.env to .gitignore and run: git rm --cached demo-leaks/.env

Detected Leaks (18):

  demo-leaks/.env:3  [HIGH]  High Entropy String (4.91 bits/char)
    Layer 2 • Entropy  |  Match: 9xK2****J0dG

  demo-leaks/api-clients.js:2  [CRITICAL]  OpenAI / API Secret Key
    Layer 1 • Regex  |  Match: sk-p****6789

  demo-leaks/api-clients.js:3  [CRITICAL]  Stripe Secret Key
    Layer 1 • Regex  |  Match: sk_l****WxYz

  demo-leaks/api-clients.js:4  [CRITICAL]  Slack Token
    Layer 1 • Regex  |  Match: xoxb****UvWx

  demo-leaks/api-clients.js:6  [HIGH]  JSON Web Token (JWT)
    Layer 1 • Regex  |  Match: eyJh****sw5c

  demo-leaks/cloud-config.env.txt:2  [CRITICAL]  AWS Access Key ID
    Layer 1 • Regex  |  Match: AKIA****MPLE

  demo-leaks/cloud-config.env.txt:3  [CRITICAL]  AWS Secret Access Key
    Layer 1 • Regex  |  Match: wJal****EKEY

  demo-leaks/cloud-config.env.txt:4  [CRITICAL]  GitHub Personal Access Token
    Layer 1 • Regex  |  Match: ghp_****1234

  demo-leaks/cloud-config.env.txt:5  [CRITICAL]  GitHub Fine-Grained PAT
    Layer 1 • Regex  |  Match: gith****wxyz

  demo-leaks/customers.csv:2  [MEDIUM]  PII: Email Address
    Layer 1 • Regex  |  Match: alic****y.io

  demo-leaks/customers.csv:2  [HIGH]  PII: US Social Security Number (SSN)
    Layer 1 • Regex  |  Match: 12*******89

  demo-leaks/customers.csv:2  [HIGH]  PII: Aadhaar Number Pattern
    Layer 1 • Regex  |  Match: 2345****0123

  demo-leaks/customers.csv:2  [MEDIUM]  PII: Phone Number
    Layer 1 • Regex  |  Match: +1-4****0199

  demo-leaks/db-and-keys.py:2  [CRITICAL]  Database Connection String with Credentials
    Layer 1 • Regex  |  Match: post****prod

  demo-leaks/db-and-keys.py:3  [HIGH]  Hardcoded Password / Secret Assignment
    Layer 1 • Regex  |  Match: my_h****word

  demo-leaks/db-and-keys.py:6  [CRITICAL]  Private Key Header
    Layer 1 • Regex  |  Match: ----****----
```

### JSON Output (`--json`)

```json
{
  "ok": false,
  "elapsedMs": 14.9,
  "envWarnings": ["demo-leaks/.env"],
  "findings": [
    {
      "file": "demo-leaks/.env",
      "line": 3,
      "layer": 2,
      "ruleId": "high-entropy",
      "ruleName": "High Entropy String (4.91 bits/char)",
      "category": "entropy",
      "severity": "high",
      "entropy": 4.91,
      "maskedSecret": "9xK2****J0dG"
    }
  ]
}
```

---

## Allowlisting & Ignoring False Positives

### 1. Inline Ignore (single line)

Add `guardian:ignore` in any comment style on the line:

```python
DUMMY_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # guardian:ignore
```

```js
const testKey = "AKIAIOSFODNN7EXAMPLE"; // guardian:ignore
```

Also works with `/* guardian:ignore */`, `-- guardian:ignore`, and `<!-- guardian:ignore -->`.

### 2. `.guardianignore` File (paths & globs)

Create a `.guardianignore` file in your repository root (see [`.guardianignore.example`](.guardianignore.example)):

```gitignore
# Ignore test fixtures and snapshot files
test/fixtures/
docs/examples/*.md
*.snap
```

Supports comments (`#`), blank lines, directory suffixes (`dir/`), single-segment wildcards (`*`), multi-segment wildcards (`**`), and `?`.

---

## Project Architecture & File Breakdown

```text
GitLeaks/
├── bin/
│   └── secret-guardian.js     # CLI entry point (init, scan, uninstall, flags, exit codes)
├── src/
│   ├── rules.js               # Layer 1 regex definitions (12 secret rules + 4 PII rules)
│   ├── entropy.js             # Layer 2 Shannon entropy math & benign token filtering
│   ├── ignore.js              # Inline `guardian:ignore` check & `.guardianignore` glob matcher
│   ├── scanner.js             # Line scanner, masking, .env check, diff parser, path walker
│   ├── git.js                 # Git command wrapper & pre-commit hook installer/uninstaller
│   └── reporter.js            # Color-coded terminal output & remediation hints
├── test/
│   ├── scanner.test.js        # 13 unit + end-to-end Git pre-commit hook tests
│   └── fixtures/              # Dummy leaky & clean files used by automated tests
│       ├── .env
│       ├── clean.js
│       ├── leaky_config.py
│       ├── leaky_keys.js
│       └── leaky_pii.csv
├── demo-leaks/                # Optional dummy vulnerable files for manual hook testing
├── .guardianignore.example    # Sample ignore configuration
├── .gitignore
├── package.json               # Package metadata, npm bin, files allowlist, scripts
└── README.md
```

**Published npm tarball contents (`10 files`, `~10.7 kB` compressed):**
Only `bin/`, `src/`, `.guardianignore.example`, `package.json`, and `README.md` are published to npm—`test/fixtures/` and `demo-leaks/` are excluded via `"files"` in [`package.json`](package.json).

---

## Testing & Verification

### Automated Test Suite

```bash
npm test
```

Runs 13 tests in [`test/scanner.test.js`](test/scanner.test.js) covering:
- Shannon entropy math and benign token filtering
- Secret masking (never exposes raw values)
- `.env` file detection (flags `.env*`, allows `.env.example`/`.env.sample`/`.env.template`)
- All Layer 1 secret and PII rules on `test/fixtures/`
- Zero false positives on `clean.js`
- Inline `guardian:ignore` and `.guardianignore` glob matching
- Unified diff parsing (`git diff --cached -U0`) with exact line tracking
- `--no-entropy` and `--no-pii` flag behavior
- **End-to-end Git pre-commit hook test** in an isolated temporary repository (`init`, clean commit passes, AWS key blocked, `.env` blocked, inline ignore passes, `.guardianignore` passes, `uninstall` removes hook)

### Manual Testing Commands

```bash
# Scan the demo-leaks/ folder (human-readable)
node ./bin/secret-guardian.js scan --path demo-leaks

# Scan a single file
node ./bin/secret-guardian.js scan --path demo-leaks/api-clients.js

# JSON output with specific layers disabled
node ./bin/secret-guardian.js scan --path demo-leaks --no-pii --json
node ./bin/secret-guardian.js scan --path demo-leaks --no-entropy --json

# Test built-in fixtures and clean file
npm run scan:fixtures
node ./bin/secret-guardian.js scan --path test/fixtures/clean.js

# Test the live pre-commit hook
node ./bin/secret-guardian.js init
git add demo-leaks
git commit -m "Test secret guardian"   # Blocked!

# Unstage demo-leaks (before first commit use `git rm --cached`; after first commit use `git reset HEAD`)
git rm --cached -r demo-leaks
# Remove the hook
node ./bin/secret-guardian.js uninstall
```

To delete the temporary `demo-leaks/` folder afterward:
```powershell
# PowerShell
Remove-Item -Recurse -Force demo-leaks
```
```bash
# macOS / Linux / Git Bash
rm -rf demo-leaks
```

---

## Publishing & Updating on npm

When making changes to this package and publishing a new version:

```bash
# 1. Verify tests pass
npm test

# 2. Preview exact files to be published
npm pack --dry-run

# 3. Bump the version (patch / minor / major)
npm version patch

# 4. Publish to npm (2FA required)
npm publish --access public

# 5. Verify on the registry
npm view @aano1825/secret-guardian version
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean scan (no secrets, PII, or `.env` warnings), or `init` / `uninstall` / `--help` / `--version` succeeded |
| `1` | One or more secrets, PII matches, or `.env` warnings detected (aborts `git commit`), or a CLI/Git error occurred |

---

## License

MIT
