/**
 * Completely clean sample file with normal identifiers and comments.
 */
export function calculateInvoiceTotal(subtotalAmount, taxPercentageRate) {
  const taxMultiplier = taxPercentageRate / 100;
  const totalAmount = subtotalAmount + subtotalAmount * taxMultiplier;
  return Number(totalAmount.toFixed(2));
}

export const DOCS_URL = 'https://docs.example.com/getting-started/installation-guide';
export const SAMPLE_EMAIL = 'user@example.com';
export const REQUEST_ID = '550e8400-e29b-41d4-a716-446655440000';
