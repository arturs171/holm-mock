// src/logic.js
export const Status = {
  APPROVED: "APPROVED",
  PROCESSING: "PROCESSING",
  REJECTED: "REJECTED",
  BANK_ACCOUNT_STATEMENT_REQUIRED: "BANK_ACCOUNT_STATEMENT_REQUIRED",
  ADDITIONAL_BANK_ACCOUNT_STATEMENT_REQUIRED: "ADDITIONAL_BANK_ACCOUNT_STATEMENT_REQUIRED",
  VSAA_STATEMENT_REQUIRED: "VSAA_STATEMENT_REQUIRED",
  IDENTITY_DOCUMENT_REQUIRED: "IDENTITY_DOCUMENT_REQUIRED",
  REFINANCING_OBLIGATIONS_REQUIRED: "REFINANCING_OBLIGATIONS_REQUIRED",
  EXPIRED: "EXPIRED"
};

// простая модель решения
export function decidePreliminary(personalCode, productCode) {
  // демо-логика: по длине ПК
  if (!personalCode || !productCode) return Status.PROCESSING;
  if (String(personalCode).endsWith("7")) return Status.REJECTED;
  if (String(personalCode).endsWith("5")) return Status.BANK_ACCOUNT_STATEMENT_REQUIRED;
  return Status.APPROVED;
}

export function decideApplication(amount, periodInMonths) {
  const amt = Number(amount || 0);
  if (!amt) return Status.PROCESSING;
  if (amt < 1000) return Status.REJECTED;
  if (amt <= 3000) return Status.BANK_ACCOUNT_STATEMENT_REQUIRED;
  return Status.APPROVED; // для > 3000 делаем “автоапрув”
}

// генерация лимитов (из ответа Create application по их описанию maxAutomaticAmount/maxManualAmount/…)
export function limits(amount) {
  const a = Number(amount || 0);
  return {
    maxAutomaticAmount: Math.max(0, Math.min(a, 5000)),
    maxManualAmount: Math.max(0, a + 1000),
    maxRefinancingAmount: 0
  };
}
