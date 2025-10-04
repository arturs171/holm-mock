// src/server.js
import "dotenv/config";
import fs from "fs";
import express from "express";
import cors from "cors";
import morgan from "morgan";
import jwt from "jsonwebtoken";
import fetch from "node-fetch";
import crypto from "crypto";
import listEndpoints from "express-list-endpoints";

import { db, idemStore, idemCleanup } from "./store.js";
import { Status, decidePreliminary, decideApplication, limits } from "./logic.js";

// ===== env / flags =====
const PORT = process.env.PORT || 8081;
const OUTBOUND_BASE = process.env.OUTBOUND_BASE || "";
const OUTBOUND_FALLBACK_CALLBACK = process.env.OUTBOUND_FALLBACK_CALLBACK || "/callback/holm";
const AUTO_ENABLED = process.env.HOLM_AUTO_ENABLED === "1";
const AUTO_INTERMEDIATE_MS = Number(process.env.HOLM_AUTO_INTERMEDIATE_MS || 500);
const AUTO_FINAL_MS = Number(process.env.HOLM_AUTO_FINAL_MS || 2000);
const AUTO_FINAL_AFTER_PATCH_MS = Number(process.env.HOLM_AUTO_FINAL_AFTER_PATCH_MS || 2000);
const AUTO_FINAL_STATUS = String(process.env.HOLM_AUTO_FINAL_STATUS || "APPROVED").toUpperCase();
const AUTO_FINAL_RANDOM = process.env.HOLM_AUTO_FINAL_RANDOM === "1";
const AUTO_APPROVE_PROB = Math.min(1, Math.max(0, Number(process.env.HOLM_APPROVE_PROB ?? 0.5)));

// ===== partner public key (JWT verify) =====
const PARTNER_PUBLIC = fs.readFileSync("./keys/partner_public.pem", "utf8");

// ===== JWS / JWKS for callbacks =====
const HOLM_PRIV_PEM = fs.readFileSync("./keys/holm_private.pem", "utf8");
const HOLM_KID = process.env.HOLM_KID || "holm-key-1";

const b64u = {
  json: (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url"),
  str: (s) => Buffer.from(String(s)).toString("base64url"),
};

// Detached JWS header..signature (payload detached)
function signDetachedJws(body) {
  const header = { alg: "RS256", typ: "JOSE", kid: HOLM_KID, ts: Date.now() };
  const h64 = b64u.json(header);
  const p64 = b64u.str(body || "");
  const toSign = `${h64}.${p64}`;
  const signer = crypto.createSign("RSA-SHA256").update(toSign);
  const sig = signer.sign(HOLM_PRIV_PEM).toString("base64url");
  return `${h64}..${sig}`;
}
function jwsHeaders(signature, kid = HOLM_KID) {
  return {
    "X-JWS-Signature": signature,
    "X-JWS-Algorithm": "RS256",
    "X-JWS-Key-Id": kid,
  };
}
function exportJwks() {
  const pub = crypto.createPublicKey(HOLM_PRIV_PEM).export({ type: "spki", format: "pem" });
  return { keys: [{ kty: "RSA", kid: HOLM_KID, use: "sig", alg: "RS256", x5c: [pub] }] };
}

// ===== utils =====
function verifyJwt(req, res, next) {
  try {
    const h = String(req.headers.authorization || "");
    if (!h.startsWith("Bearer ")) throw new Error("missing_bearer");
    const token = h.slice(7);
    jwt.verify(token, PARTNER_PUBLIC, { algorithms: ["RS256"] });
    return next();
  } catch (e) {
    return res.status(401).json({
      title: "Unauthorized",
      status: 401,
      error: "unauthorized",
      detail: String(e?.message || e),
    });
  }
}
function ok(res, body) { return res.status(200).json(body); }
function problem(res, status, title, detail) {
  return res.status(status).json({
    title, status, detail, type: "about:blank", requestId: randomId("req"), timestamp: new Date().toISOString(),
  });
}
function randomId(prefix = "ref") { return `${prefix}-${Math.random().toString(36).slice(2, 8)}-${Date.now()}`; }

function hashBody(obj) {
  const json = JSON.stringify(obj || {});
  return crypto.createHash("sha256").update(json).digest("hex");
}
setInterval(() => idemCleanup(), 60_000).unref();

function up(s) { return String(s || "").toUpperCase(); }

const counters = { created: 0 };

// === timers per application (ref -> { autoFinal, afterDoc }) ===
const timers = new Map();

function stopTimers(ref) {
  const t = timers.get(ref);
  if (!t) return;
  if (t.autoFinal) clearTimeout(t.autoFinal);
  if (t.afterDoc) clearTimeout(t.afterDoc);
  timers.delete(ref);
}




function extractCallbacks(p) {
  const keys = Object.keys(p || {}).filter(k => k.endsWith("CallbackUrl"));
  const map = {};
  for (const k of keys) map[k] = String(p[k]);
  return map;
}
function pickCallbackUrls(callbacks, holmStatus) {
  const map = {
    APPROVED: "applicationApprovedCallbackUrl",
    DECLINED: "applicationRejectedCallbackUrl",
    REJECTED: "applicationRejectedCallbackUrl",
    PROCESSING: null,
    BANK_ACCOUNT_STATEMENT_REQUIRED: "applicationBankAccountStatementRequiredCallbackUrl",
    ADDITIONAL_BANK_ACCOUNT_STATEMENT_REQUIRED: "applicationAdditionalBankAccountStatementRequiredCallbackUrl",
    VSAA_STATEMENT_REQUIRED: "applicationVsaaStatementRequiredCallbackUrl",
    IDENTITY_DOCUMENT_REQUIRED: "applicationIdentityDocumentRequiredCallbackUrl",
    REFINANCING_OBLIGATIONS_REQUIRED: null,
    EXPIRED: "applicationExpiredCallbackUrl",
    CONTRACT_WAITING_FOR_SIGNATURE: "contractWaitingForSignatureCallbackUrl",
    CONTRACT_WAITING_FOR_PAYOUT: "contractWaitingForPayoutCallbackUrl",
    CONTRACT_PAYOUT_FAILED: "contractPayoutFailedCallbackUrl",
    CONTRACT_PAID_OUT: "contractPaidOutCallbackUrl",
  };
  const key = map[holmStatus] || null;
  if (!key) return [];
  const url = callbacks[key];
  return url ? [url] : [];
}
function normalizeStatus(s) {
  const S = up(s);
  if (S === "DECLINED") return "REJECTED"; // <-- алиас для отрицательного итога
  return Status[S] ? S : null;
}

function pickFinalStatus() {
  if (!AUTO_FINAL_RANDOM) return AUTO_FINAL_STATUS;
  return Math.random() < AUTO_APPROVE_PROB ? "APPROVED" : "DECLINED";
}


// === callback retries with backoff ===
const CB_MAX_RETRIES       = Number(process.env.HOLM_CB_MAX_RETRIES || 3);
const CB_BASE_DELAY_MS     = Number(process.env.HOLM_CB_BASE_DELAY_MS || 500);
const CB_JITTER_MS         = Number(process.env.HOLM_CB_JITTER_MS || 150);
const CB_RETRY_ON_STATUSES = new Set([408, 429, 500, 502, 503, 504]);
const CHAOS_DUP_PROB = Number(process.env.HOLM_CHAOS_DUPLICATE || 0);   // 0..1
const CHAOS_OOO_PROB = Number(process.env.HOLM_CHAOS_OUTOFORDER || 0);  // 0..1



function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function postWithRetries(url, headers, payload) {
  let attempt = 0, lastStatus = 0, lastText = "";
  while (true) {
    attempt++;
    try {
      const resp = await fetch(url, { method: "POST", headers, body: payload });
      lastStatus = resp.status;
      lastText   = await resp.text().catch(() => "");
      if (resp.ok) return { ok: true, lastStatus, lastText };
      if (!CB_RETRY_ON_STATUSES.has(resp.status) || attempt > CB_MAX_RETRIES) {
        return { ok: false, lastStatus, lastText };
      }
    } catch (e) {
      if (attempt > CB_MAX_RETRIES) return { ok: false, lastStatus: 0, lastText: String(e) };
    }
    const delay = CB_BASE_DELAY_MS * Math.pow(2, attempt - 1) + Math.floor(Math.random() * CB_JITTER_MS);
    await sleep(delay);
  }
}



async function sendStatusCallback(row, status, message = "") {
  const nextStatus = up(status);
  const isFinal = nextStatus === "APPROVED" || nextStatus === "REJECTED";

  // защёлка: если уже был финал — второй финал не шлём
  if (row.finalized && isFinal) {
    return { skipped: "already_final" };
  }

  const urls = pickCallbackUrls(row.callbacks, nextStatus);
  if (!urls?.length) return { error: "no_callback_url" };

  const body = { status: nextStatus, reference: row.reference, message: String(message || "") };
  const payload = JSON.stringify(body);
  const signature = signDetachedJws(payload);
  const headers = { "Content-Type": "application/json", ...jwsHeaders(signature) };
  if (row.traceId) headers["X-Request-Id"] = String(row.traceId);

  const forwarded = [];
  for (const url of urls) {
    const r = await postWithRetries(url, headers, payload);
    forwarded.push({ url, status: r.lastStatus, text: r.lastText });
  }

  // фиксация статуса и защёлка
  row.status = normalizeStatus(nextStatus) || nextStatus;
  if (isFinal) {
    row.finalized = true;
    stopTimers(row.reference); // тушим прочие таймеры
  }
  db.applications.set(row.reference, row);


  // хаос: дубликат
  if (Math.random() < CHAOS_DUP_PROB) {
    setTimeout(() => postWithRetries(urls[0], headers, payload), 200 + Math.floor(Math.random() * 300));
  }

  // хаос: out-of-order (шлём PROCESSING рядом с финалом)
  if (isFinal && Math.random() < CHAOS_OOO_PROB) {
    const pb = JSON.stringify({ status: "PROCESSING", reference: row.reference, message: "chaos processing" });
    const ps = signDetachedJws(pb);
    const ph = { "Content-Type": "application/json", ...jwsHeaders(ps) };
    if (row.traceId) ph["X-Request-Id"] = String(row.traceId);
    postWithRetries(urls[0], ph, pb);
  }


  return { ok: true, forwarded };
}

// ===== app =====
const app = express();
app.use(cors());
app.use(morgan("dev"));
app.use(express.json({ limit: "2mb" }));

// JWKS
app.get("/.well-known/jwks.json", (_req, res) => res.json(exportJwks()));

// Access test
app.post("/api/v1/check-access", verifyJwt, (req, res) => {
  const nonce = req.body?.nonce || null;
  return ok(res, nonce ? String(nonce) : "ok");
});

// Preliminary
app.post("/api/v1/preliminary-applications", verifyJwt, (req, res) => {
  const { personalCode, productCode } = req.body || {};
  if (!personalCode || !productCode) {
    return problem(res, 422, "Validation failed", "personalCode and productCode are required");
  }
  const status = decidePreliminary(personalCode, productCode);
  return ok(res, { status });
});

// Create application
app.post("/api/v1/applications", verifyJwt, async (req, res) => {
  const p = req.body || {};
  if (!p.amount || !p.periodInMonths || !p.personalCode || !p.productCode) {
    return problem(res, 422, "Validation failed", "amount, periodInMonths, personalCode, productCode required");
  }

  const idemKey = String(req.headers["idempotency-key"] || "");
  const bodyHash = hashBody(req.body);

  if (idemKey) {
    const hit = idemStore.get(idemKey);
    if (hit) {
      if (hit.bodyHash !== bodyHash) {
        return problem(res, 409, "Idempotency conflict", "different body for same Idempotency-Key");
      }
      const row = db.applications.get(hit.ref);
      const lim = limits(row?.payload?.amount);
      return ok(res, { reference: hit.ref, status: row.status, ...lim });
    }
  }

  const reference = p.reference && /^[A-Za-z0-9_-]{1,36}$/.test(p.reference)
    ? p.reference
    : randomId("hlv");

  let status = decideApplication(p.amount, p.periodInMonths);

  // "каждая 3-я" → VSAA
  counters.created += 1;
  if (counters.created % 3 === 0) {
    status = "VSAA_STATEMENT_REQUIRED";
    p._requiresVsaa = true;
  }

  const lim = limits(p.amount);
  const traceId = req.headers["x-request-id"] || req.headers["x-trace-id"] || null;

  db.applications.set(reference, {
    payload: p,
    reference,
    status,
    ...lim,
    callbacks: extractCallbacks(p),
    traceId,
    _autoAwaitDoc: false,
  });

  if (idemKey) {
    idemStore.set(idemKey, { bodyHash, ref: reference, at: Date.now() });
  }

  const response = { reference, status, ...lim, message: status === Status.APPROVED ? "Auto-approval mock" : "" };

  // auto-behavior
  if (AUTO_ENABLED) {
    const row = db.applications.get(reference);

    // промежуточный (как и раньше)
    if (status === "BANK_ACCOUNT_STATEMENT_REQUIRED" || status === "VSAA_STATEMENT_REQUIRED") {
      setTimeout(async () => {
        const r = db.applications.get(reference);
        if (!r) return;
        await sendStatusCallback(r, status, status === "VSAA_STATEMENT_REQUIRED" ? "doc required" : "open banking");
      }, AUTO_INTERMEDIATE_MS).unref();
    }

    // таймеры по веткам
    if (status === "BANK_ACCOUNT_STATEMENT_REQUIRED") {
      // только общий финал по таймеру
      const h = setTimeout(async () => {
        const r = db.applications.get(reference);
        if (!r) return;
        const final = pickFinalStatus();
        await sendStatusCallback(r, final, "auto final");
      }, AUTO_FINAL_MS);
      timers.set(reference, { autoFinal: h });
    }

    if (status === "VSAA_STATEMENT_REQUIRED") {
      // финал появится только после PATCH
      row._autoAwaitDoc = true;
      db.applications.set(reference, row);
      timers.set(reference, { afterDoc: null });
    }
  }


  return ok(res, response);
});

// Get status
app.get("/api/v1/applications/:reference", verifyJwt, (req, res) => {
  const ref = req.params.reference;
  const row = db.applications.get(ref);
  if (!row) return problem(res, 404, "Not Found", "application not found");
  return ok(res, { status: row.status, message: "", reference: ref });
});

// Delete app
app.delete("/api/v1/applications/:reference", verifyJwt, (req, res) => {
  const ref = req.params.reference;
  if (!db.applications.has(ref)) return problem(res, 404, "Not Found", "application not found");
  db.applications.delete(ref);
  return ok(res, "cancelled");
});

// Accept automatic amount (demo)
app.post("/api/v1/applications/:reference/accept-automatic-amount", verifyJwt, (req, res) => {
  const ref = req.params.reference;
  const row = db.applications.get(ref);
  if (!row) return problem(res, 404, "Not Found", "application not found");
  row.status = Status.APPROVED;
  db.applications.set(ref, row);
  return ok(res, { reference: ref, status: row.status });
});

// PATCH docs (VSAA)
app.patch("/api/v1/applications/:reference/docs", verifyJwt, (req, res) => {
  const row = db.applications.get(req.params.reference);
  if (!row) return problem(res, 404, "Not Found", "application not found");

  const docType = String(req.body?.docType || "").toUpperCase();
  row.history = row.history || [];
  row.history.push({ at: new Date().toISOString(), event: "doc_received", docType });
    // если документ по VSAA — переводим в PROCESSING (не обяз., но реалистично)
  if (row.status === "VSAA_STATEMENT_REQUIRED" && docType === "VSAA") {
    row.status = "PROCESSING";
  }
  db.applications.set(row.reference, row);

  // авто-финал ТОЛЬКО для VSAA-ветки
  if (AUTO_ENABLED && row.status === "PROCESSING" && docType === "VSAA") {
    const h = setTimeout(async () => {
      const r = db.applications.get(row.reference);
      if (!r) return;
      const final = pickFinalStatus();
      await sendStatusCallback(r, final, "auto final after doc");
      r._autoAwaitDoc = false;
      db.applications.set(r.reference, r);
    }, AUTO_FINAL_AFTER_PATCH_MS);
    const t = timers.get(row.reference) || {};
    t.afterDoc = h;
    timers.set(row.reference, t);
  }

  return res.status(202).json({ ok: true, reference: row.reference });

});

// simulate now
app.post("/simulate/:reference/:status", async (req, res) => {
  const ref = req.params.reference;
  const status = up(req.params.status);
  const row = db.applications.get(ref);
  if (!row) return problem(res, 404, "Not Found", "application not found");

  const urls = pickCallbackUrls(row.callbacks, status);
  if (!urls.length) return problem(res, 400, "Bad request", "no callback url configured for this status");

  try {
    const body = { status, reference: ref, message: String(req.body?.message || "") };
    const payload = JSON.stringify(body);
    const signature = signDetachedJws(payload);
    const headers = { "Content-Type": "application/json", ...jwsHeaders(signature) };
    if (row.traceId) headers["X-Request-Id"] = String(row.traceId);

    const results = [];
    for (const url of urls) {
      const r = await fetch(url, { method: "POST", headers, body: payload });
      results.push({ url, status: r.status, text: await r.text() });
    }
    const normalized = normalizeStatus(status);
    if (normalized) { row.status = normalized; db.applications.set(ref, row); }
    return ok(res, { ok: true, forwarded: results });
  } catch (e) {
    return problem(res, 502, "Upstream error", String(e?.message || e));
  }
});

// simulate after
app.post("/simulate/after/:ms/:reference/:status", (req, res) => {
  const ms = Math.max(0, Number(req.params.ms || 0));
  const ref = req.params.reference;
  const status = up(req.params.status);
  const row = db.applications.get(ref);
  if (!row) return problem(res, 404, "Not Found", "application not found");

  setTimeout(async () => {
    try {
      const body = { status, reference: ref, message: String(req.body?.message || "") };
      const payload = JSON.stringify(body);
      const signature = signDetachedJws(payload);
      const headers = { "Content-Type": "application/json", ...jwsHeaders(signature) };
      if (row.traceId) headers["X-Request-Id"] = String(row.traceId);

      const urls = pickCallbackUrls(row.callbacks, status);
      for (const url of urls) {
        try { await fetch(url, { method: "POST", headers, body: payload }); } catch {}
      }
      const normalized = normalizeStatus(status);
      if (normalized) { row.status = normalized; db.applications.set(ref, row); }
    } catch {}
  }, ms).unref();

  return ok(res, { ok: true, scheduledInMs: ms });
});

// simulate to outbound fallback (needs OUTBOUND_BASE)
app.post("/simulate/fallback/:reference/:status", async (req, res) => {
  const ref = req.params.reference;
  const status = req.params.status;
  const msg = String(req.body?.message || "");
  const row = db.applications.get(ref);
  if (!row) return problem(res, 404, "Not Found", "application not found");
  if (!OUTBOUND_BASE) return problem(res, 400, "Bad request", "OUTBOUND_BASE not set");

  const url = new URL(OUTBOUND_FALLBACK_CALLBACK, OUTBOUND_BASE).toString();
  const body = { status, reference: ref, message: msg };

  try {
    const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    row.status = normalizeStatus(status) || row.status;
    db.applications.set(ref, row);
    return ok(res, { ok: true, forwarded: [{ url, status: r.status, text: await r.text() }] });
  } catch (e) {
    return problem(res, 502, "Upstream error", String(e?.message || e));
  }
});

console.log(listEndpoints(app));

app.get("/health", (_req, res) => res.json({ ok: true, ts: new Date().toISOString() }));

app.listen(PORT, () => {
  console.log(`HolmBank mock listening on :${PORT}`);
});
