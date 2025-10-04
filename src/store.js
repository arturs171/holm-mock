// src/store.js
export const db = {
  applications: new Map(), // ref -> {payload, status, maxAutomaticAmount, maxManualAmount, maxRefinancingAmount, callbacks:{}}
  prelims: new Map()       // nonce/id -> {status}
};

// idem: Idempotency-Key -> { bodyHash, ref, at }
export const idemStore = new Map();
export function idemCleanup(ttlMs = 10 * 60 * 1000) {
  const now = Date.now();
  for (const [k, v] of idemStore) if (now - v.at > ttlMs) idemStore.delete(k);
}
