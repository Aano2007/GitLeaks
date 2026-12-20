/**
 * Layer 1: Regex pattern matching rules for known secret formats and PII.
 */

export const SECRET_RULES = [
  {
    id: 'aws-access-key-id',
    name: 'AWS Access Key ID',
    category: 'secret',
    severity: 'critical',
    regex: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g
  },
  {
    id: 'aws-secret-access-key',
    name: 'AWS Secret Access Key',
    category: 'secret',
    severity: 'critical',
    regex: /(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    group: 1
  },
  {
    id: 'github-token',
    name: 'GitHub Personal Access Token',
    category: 'secret',
    severity: 'critical',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g
  },
  {
    id: 'github-fine-grained-pat',
    name: 'GitHub Fine-Grained PAT',
    category: 'secret',
    severity: 'critical',
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g
  },
  {
    id: 'openai-api-key',
    name: 'OpenAI / API Secret Key',
    category: 'secret',
    severity: 'critical',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b/g
  },
  {
    id: 'stripe-secret-key',
    name: 'Stripe Secret Key',
    category: 'secret',
    severity: 'critical',
    regex: /\b(?:sk_live|rk_live|sk_test|rk_test)_[A-Za-z0-9]{16,}\b/g
  },
  {
    id: 'slack-token',
    name: 'Slack Token',
    category: 'secret',
    severity: 'critical',
    regex: /\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b/g
  },
  {
    id: 'google-api-key',
    name: 'Google API Key',
    category: 'secret',
    severity: 'high',
    regex: /\bAIza[0-9A-Za-z_\-]{35}\b/g
  },
  {
    id: 'private-key',
    name: 'Private Key Header',
    category: 'secret',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g
  },
  {
    id: 'jwt-token',
    name: 'JSON Web Token (JWT)',
    category: 'secret',
    severity: 'high',
    regex: /\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g
  },
  {
    id: 'database-url-credentials',
    name: 'Database Connection String with Credentials',
    category: 'secret',
    severity: 'critical',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+/gi
  },
  {
    id: 'generic-secret-assignment',
    name: 'Hardcoded Password / Secret Assignment',
    category: 'secret',
    severity: 'high',
    regex: /(?:password|passwd|pwd|api_key|apikey|secret|auth_token|access_token)\s*[:=]\s*['"]([^'"\s]{8,})['"]/gi,
    group: 1
  }
];

export const PII_RULES = [
  {
    id: 'pii-email',
    name: 'PII: Email Address',
    category: 'pii',
    severity: 'medium',
    regex: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g,
    filter: (match) => {
      // Ignore obvious placeholder/example domains
      const lower = match.toLowerCase();
      if (
        lower.endsWith('@example.com') ||
        lower.endsWith('@example.org') ||
        lower.endsWith('@example.net') ||
        lower.endsWith('@users.noreply.github.com')
      ) {
        return false;
      }
      return true;
    }
  },
  {
    id: 'pii-ssn',
    name: 'PII: US Social Security Number (SSN)',
    category: 'pii',
    severity: 'high',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g
  },
  {
    id: 'pii-aadhaar',
    name: 'PII: Aadhaar Number Pattern',
    category: 'pii',
    severity: 'high',
    regex: /\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b/g
  },
  {
    id: 'pii-phone',
    name: 'PII: Phone Number',
    category: 'pii',
    severity: 'medium',
    regex: /(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/g
  }
];

export const ALL_RULES = [...SECRET_RULES, ...PII_RULES];
