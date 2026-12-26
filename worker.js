/**
 * Mistake Detective — Cloudflare Worker Proxy
 *
 * Security & Verification Layers:
 *   1. Keeps GEMINI_API_KEY, PRO_CODES, and GOOGLE_CLIENT_ID safely on Cloudflare.
 *   2. Verifies Google Sign-In ID tokens (JWT) against Google's tokeninfo endpoint
 *      (checks signature via Google, audience, issuer, email_verified, and expiry).
 *   3. Verifies caller IP via Cloudflare's trusted CF-Connecting-IP header:
 *        - Optional country blocklist (env.BLOCKED_COUNTRIES)
 *        - Per-IP rate limit (25 requests/hour, generous for school Wi-Fi)
 *        - Per-IP free Google account cap (max 3 distinct Gmail accounts / 24h)
 *        - Stores SHA-256 hashed IPs for privacy (never raw IPs in KV)
 *   4. Supports optional Cloudflare KV binding (env.USAGE_KV) for persistent global
 *      limits & per-account quotas; falls back cleanly to in-memory Maps if unbound.
 *   5. Verifies X-Pro-Code against env.PRO_CODES (comma-separated, case-insensitive).
 *      Non-Pro traffic is ALWAYS forced onto Standard Mode (gemini-3.5-flash-lite).
 *
 * Quick Setup:
 *   1. wrangler secret put GEMINI_API_KEY
 *   2. wrangler secret put PRO_CODES              (comma-separated private codes)
 *   3. wrangler secret put GOOGLE_CLIENT_ID       (Web OAuth Client ID from Google Cloud)
 *   4. (Optional) Bind a KV namespace named USAGE_KV in wrangler.toml for persistent
 *      per-account credits and global IP protection across all edge locations.
 *   5. (Optional) wrangler secret put IP_HASH_SALT
 *   6. wrangler deploy
 */

// === CONFIGURATION ===
const ALLOWED_ORIGINS = [
  "https://empower1176-star.github.io",
  // Uncomment for local testing:
  // "http://localhost:8000",
  // "http://127.0.0.1:8000",
];

const STANDARD_MODEL = "gemini-3.5-flash-lite";
const ALLOWED_MODELS = new Set([
  "gemini-3.5-flash",
  "gemini-3.5-flash-lite",
]);

const MAX_BASE64_LENGTH = 8 * 1024 * 1024; // ~6 MB image limit

// Quota & Abuse Protection Constants
const FREE_SCAN_LIMIT = 5;
const FREE_TWIN_LIMIT = 1;
const RATE_LIMIT_MAX_REQUESTS = 25;
const RATE_LIMIT_WINDOW_SEC = 60 * 60; // 1 hour
const MAX_FREE_ACCOUNTS_PER_IP = 3;
const IP_ACCOUNT_WINDOW_SEC = 24 * 60 * 60; // 24 hours
const DEFAULT_HASH_SALT = "mistake-detective-ip-v1";

// In-memory fallback stores (used when env.USAGE_KV is not bound).
const memoryStore = new Map();
const tokenVerifyCache = new Map();

// === STORAGE HELPERS (Cloudflare KV with In-Memory TTL Fallback) ===
async function storeGet(env, key) {
  if (env?.USAGE_KV && typeof env.USAGE_KV.get === "function") {
    const val = await env.USAGE_KV.get(key, "json");
    return val ?? null;
  }
  const entry = memoryStore.get(key);
  if (!entry) return null;
  if (Date.now() >= entry.expiresAt) {
    memoryStore.delete(key);
    return null;
  }
  return entry.value;
}

async function storePut(env, key, value, ttlSeconds) {
  if (env?.USAGE_KV && typeof env.USAGE_KV.put === "function") {
    await env.USAGE_KV.put(key, JSON.stringify(value), {
      expirationTtl: Math.max(60, Math.floor(ttlSeconds)),
    });
    return;
  }
  memoryStore.set(key, {
    value,
    expiresAt: Date.now() + ttlSeconds * 1000,
  });
  if (memoryStore.size > 4000) {
    const now = Date.now();
    for (const [k, v] of memoryStore) {
      if (now >= v.expiresAt) memoryStore.delete(k);
    }
  }
}

// === CRYPTO & IP HELPERS ===
async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function maskIp(ip) {
  if (!ip || ip === "unknown" || ip === "local") return ip || "unknown";
  if (ip.includes(":")) {
    const parts = ip.split(":");
    return `${parts.slice(0, 2).join(":")}:xxxx:xxxx`;
  }
  const octets = ip.split(".");
  if (octets.length === 4) {
    return `${octets[0]}.${octets[1]}.xxx.xxx`;
  }
  return "verified";
}

function getClientIpMeta(request) {
  const cfIp = (request.headers.get("CF-Connecting-IP") || "").trim();
  const country = (request.cf?.country || request.headers.get("CF-IPCountry") || "").toUpperCase();
  const asn = request.cf?.asn ?? null;
  return {
    ip: cfIp || "local",
    hasTrustedIp: Boolean(cfIp),
    ipMasked: maskIp(cfIp || "local"),
    country,
    asn,
  };
}

function isCountryBlocked(country, env) {
  if (!country || !env?.BLOCKED_COUNTRIES || typeof env.BLOCKED_COUNTRIES !== "string") {
    return false;
  }
  const blocked = env.BLOCKED_COUNTRIES
    .split(",")
    .map(c => c.trim().toUpperCase())
    .filter(Boolean);
  return blocked.includes(country);
}

async function getIpRateState(env, ipHash, increment) {
  const now = Date.now();
  const key = `rl:${ipHash}`;
  let entry = await storeGet(env, key);

  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + RATE_LIMIT_WINDOW_SEC * 1000 };
  }

  if (increment) {
    if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
      };
    }
    entry.count += 1;
    const ttl = Math.max(60, Math.ceil((entry.resetAt - now) / 1000));
    await storePut(env, key, entry, ttl);
  }

  return {
    allowed: entry.count <= RATE_LIMIT_MAX_REQUESTS,
    remaining: Math.max(0, RATE_LIMIT_MAX_REQUESTS - entry.count),
    retryAfterSec: entry.count >= RATE_LIMIT_MAX_REQUESTS
      ? Math.max(1, Math.ceil((entry.resetAt - now) / 1000))
      : 0,
  };
}

async function checkAndTrackIpAccount(env, ipHash, userSub) {
  const key = `ipacc:${ipHash}`;
  let list = (await storeGet(env, key)) || [];
  if (!Array.isArray(list)) list = [];

  if (list.includes(userSub)) {
    return { allowed: true, accountsUsed: list.length };
  }
  if (list.length >= MAX_FREE_ACCOUNTS_PER_IP) {
    return { allowed: false, accountsUsed: list.length };
  }
  list.push(userSub);
  await storePut(env, key, list, IP_ACCOUNT_WINDOW_SEC);
  return { allowed: true, accountsUsed: list.length };
}

async function getUserUsage(env, userSub) {
  const key = `user:${userSub}`;
  const data = (await storeGet(env, key)) || { scansUsed: 0, twinUsed: 0 };
  const scansUsed = Math.max(0, Number(data.scansUsed) || 0);
  const twinUsed = Math.max(0, Number(data.twinUsed) || 0);
  return {
    scansUsed,
    twinUsed,
    remainingCredits: Math.max(0, FREE_SCAN_LIMIT - scansUsed),
  };
}

async function incrementUserUsage(env, userSub, field) {
  const current = await getUserUsage(env, userSub);
  const updated = {
    scansUsed: field === "scansUsed" ? current.scansUsed + 1 : current.scansUsed,
    twinUsed: field === "twinUsed" ? current.twinUsed + 1 : current.twinUsed,
  };
  // Persist for 1 year in KV (or isolate lifetime in memory fallback)
  await storePut(env, `user:${userSub}`, updated, 365 * 24 * 60 * 60);
  return {
    scansUsed: updated.scansUsed,
    twinUsed: updated.twinUsed,
    remainingCredits: Math.max(0, FREE_SCAN_LIMIT - updated.scansUsed),
  };
}

// === PRO CODE HELPERS ===
function getConfiguredProCodes(env) {
  if (!env || typeof env.PRO_CODES !== "string") return [];
  return env.PRO_CODES
    .split(",")
    .map(c => c.trim().toLowerCase())
    .filter(Boolean);
}

function isValidProCode(candidate, env) {
  if (typeof candidate !== "string") return false;
  const normalized = candidate.trim().toLowerCase();
  if (!normalized) return false;
  const validCodes = getConfiguredProCodes(env);
  if (!validCodes.length) return false;
  return validCodes.includes(normalized);
}

// === GOOGLE ID TOKEN VERIFICATION ===
function extractBearerToken(request) {
  const auth = request.headers.get("Authorization") || "";
  const match = auth.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

async function verifyGoogleIdToken(idToken, env) {
  if (!idToken || typeof idToken !== "string") {
    return { valid: false, error: "Missing Google ID token." };
  }
  const clientId = (env?.GOOGLE_CLIENT_ID || "").trim();
  if (!clientId) {
    return { valid: false, status: 503, error: "Server GOOGLE_CLIENT_ID secret is not configured." };
  }

  const cacheKey = await sha256Hex(idToken);
  const cached = tokenVerifyCache.get(cacheKey);
  if (cached && Date.now() < cached.cacheUntil) {
    return { valid: true, user: cached.user };
  }

  try {
    const res = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`
    );
    const info = await res.json().catch(() => ({}));
    if (!res.ok || info.error) {
      return { valid: false, status: 401, error: "Invalid or expired Google token." };
    }

    const validIss =
      info.iss === "https://accounts.google.com" || info.iss === "accounts.google.com";
    const emailVerified =
      info.email_verified === "true" || info.email_verified === true;
    const expMs = Number(info.exp) * 1000;

    if (info.aud !== clientId) {
      return { valid: false, status: 401, error: "Google token audience mismatch." };
    }
    if (!validIss) {
      return { valid: false, status: 401, error: "Invalid Google token issuer." };
    }
    if (!emailVerified) {
      return { valid: false, status: 401, error: "Google email address is not verified." };
    }
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      return { valid: false, status: 401, error: "Google session expired. Please sign in again." };
    }
    if (!info.sub || typeof info.sub !== "string") {
      return { valid: false, status: 401, error: "Invalid Google account identifier." };
    }

    const user = {
      sub: info.sub,
      email: info.email || "",
      name: info.name || "",
      picture: info.picture || "",
      emailVerified: true,
    };

    tokenVerifyCache.set(cacheKey, {
      user,
      cacheUntil: Math.min(expMs - 10_000, Date.now() + 5 * 60 * 1000),
    });
    if (tokenVerifyCache.size > 1000) {
      const now = Date.now();
      for (const [k, v] of tokenVerifyCache) {
        if (now >= v.cacheUntil) tokenVerifyCache.delete(k);
      }
    }

    return { valid: true, user };
  } catch {
    return { valid: false, status: 502, error: "Could not verify token with Google." };
  }
}

// === CORS & RESPONSE HELPERS ===
function buildCorsHeaders(origin) {
  const allowOrigin = ALLOWED_ORIGINS.includes(origin) ? origin : "";
  const headers = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Pro-Code",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
  if (allowOrigin) headers["Access-Control-Allow-Origin"] = allowOrigin;
  return headers;
}

function jsonResponse(payload, status, corsHeaders, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders,
      ...extraHeaders,
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";
    const corsHeaders = buildCorsHeaders(origin);

    // Handle CORS preflight
    if (request.method === "OPTIONS") {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return new Response("Forbidden origin", { status: 403 });
      }
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const supportedRoutes = new Set(["/analyze", "/verify-code", "/verify-google", "/verify-ip"]);
    if (!supportedRoutes.has(url.pathname)) {
      return jsonResponse(
        { error: "Not found. POST to /analyze, /verify-code, /verify-google, or /verify-ip." },
        404,
        corsHeaders
      );
    }

    if (request.method !== "POST") {
      return jsonResponse({ error: "Method not allowed. Use POST." }, 405, corsHeaders);
    }

    if (origin && !ALLOWED_ORIGINS.includes(origin)) {
      return jsonResponse({ error: "Origin not allowed." }, 403, corsHeaders);
    }

    // Trusted IP metadata (CF-Connecting-IP cannot be spoofed by browsers on Cloudflare)
    const ipMeta = getClientIpMeta(request);
    if (isCountryBlocked(ipMeta.country, env)) {
      return jsonResponse(
        { error: "Access from your region is currently restricted.", ipVerified: false },
        403,
        corsHeaders
      );
    }

    const salt = env?.IP_HASH_SALT || DEFAULT_HASH_SALT;
    const ipHash = await sha256Hex(`${ipMeta.ip}:${salt}`);

    // === Route: POST /verify-ip ===
    if (url.pathname === "/verify-ip") {
      const rl = await getIpRateState(env, ipHash, false);
      const ipAccounts = (await storeGet(env, `ipacc:${ipHash}`)) || [];
      return jsonResponse(
        {
          ipVerified: true,
          trustedHeader: ipMeta.hasTrustedIp,
          ipMasked: ipMeta.ipMasked,
          country: ipMeta.country || null,
          rateLimitRemaining: rl.remaining,
          rateLimitMax: RATE_LIMIT_MAX_REQUESTS,
          accountsUsedOnIp: Array.isArray(ipAccounts) ? ipAccounts.length : 0,
          maxAccountsPerIp: MAX_FREE_ACCOUNTS_PER_IP,
        },
        200,
        corsHeaders
      );
    }

    // === Route: POST /verify-code ===
    if (url.pathname === "/verify-code") {
      const rl = await getIpRateState(env, ipHash, true);
      if (!rl.allowed) {
        return jsonResponse(
          { valid: false, error: "Too many attempts. Please try again later." },
          429,
          corsHeaders,
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }

      try {
        const body = await request.json();
        const code = body?.code;
        if (isValidProCode(code, env)) {
          return jsonResponse({ valid: true, ipVerified: true }, 200, corsHeaders);
        }
        return jsonResponse({ valid: false, error: "Invalid code" }, 403, corsHeaders);
      } catch {
        return jsonResponse({ valid: false, error: "Invalid request body" }, 400, corsHeaders);
      }
    }

    // === Route: POST /verify-google ===
    if (url.pathname === "/verify-google") {
      const rl = await getIpRateState(env, ipHash, true);
      if (!rl.allowed) {
        return jsonResponse(
          { verified: false, error: "Too many verification attempts. Try again later." },
          429,
          corsHeaders,
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }

      try {
        const body = await request.json().catch(() => ({}));
        const idToken = body?.idToken || extractBearerToken(request);
        const check = await verifyGoogleIdToken(idToken, env);
        if (!check.valid) {
          return jsonResponse(
            { verified: false, error: check.error },
            check.status || 401,
            corsHeaders
          );
        }

        const ipAcc = await checkAndTrackIpAccount(env, ipHash, check.user.sub);
        if (!ipAcc.allowed) {
          return jsonResponse(
            {
              verified: false,
              code: "IP_ACCOUNT_LIMIT",
              error: `Free account limit reached on this IP (${MAX_FREE_ACCOUNTS_PER_IP} accounts / 24h). Use BYOK or a Pro code.`,
              ipMasked: ipMeta.ipMasked,
            },
            429,
            corsHeaders
          );
        }

        const usage = await getUserUsage(env, check.user.sub);
        return jsonResponse(
          {
            verified: true,
            user: check.user,
            ipVerified: true,
            ipMasked: ipMeta.ipMasked,
            country: ipMeta.country || null,
            remainingCredits: usage.remainingCredits,
            twinUsed: usage.twinUsed,
            rateLimitRemaining: rl.remaining,
          },
          200,
          corsHeaders
        );
      } catch {
        return jsonResponse({ verified: false, error: "Invalid request body." }, 400, corsHeaders);
      }
    }

    // === Route: POST /analyze ===
    if (!env.GEMINI_API_KEY) {
      return jsonResponse({ error: "Server missing GEMINI_API_KEY secret." }, 500, corsHeaders);
    }

    const proCodeHeader = request.headers.get("X-Pro-Code") || "";
    const isPro = isValidProCode(proCodeHeader, env);
    let verifiedUser = null;

    // Verify Google token if provided (never accept forged tokens even in optional mode)
    const bearerToken = extractBearerToken(request);
    if (bearerToken) {
      const check = await verifyGoogleIdToken(bearerToken, env);
      if (!check.valid) {
        return jsonResponse(
          { error: check.error, code: "AUTH_INVALID" },
          check.status || 401,
          corsHeaders
        );
      }
      verifiedUser = check.user;
    }

    // Require verified Google Sign-In on Free Tier whenever GOOGLE_CLIENT_ID is configured
    const requireGoogleAuth =
      Boolean((env?.GOOGLE_CLIENT_ID || "").trim()) &&
      env?.REQUIRE_GOOGLE_AUTH !== "false";

    if (!isPro && requireGoogleAuth && !verifiedUser) {
      return jsonResponse(
        {
          error: "Please verify your Google account first to use free scans.",
          code: "AUTH_REQUIRED",
        },
        401,
        corsHeaders
      );
    }

    // Enforce IP rate limit and per-account quotas for non-Pro requests
    if (!isPro) {
      const rl = await getIpRateState(env, ipHash, true);
      if (!rl.allowed) {
        return jsonResponse(
          {
            error: "Rate limit reached (25 requests/hour per IP). Try again later or switch to BYOK/PRO.",
          },
          429,
          corsHeaders,
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }

      if (verifiedUser) {
        const ipAcc = await checkAndTrackIpAccount(env, ipHash, verifiedUser.sub);
        if (!ipAcc.allowed) {
          return jsonResponse(
            {
              error: `Free account limit reached on this IP (${MAX_FREE_ACCOUNTS_PER_IP} accounts / 24h). Use BYOK or a Pro code.`,
              code: "IP_ACCOUNT_LIMIT",
            },
            429,
            corsHeaders
          );
        }
      }
    }

    try {
      const body = await request.json();
      const { task, mode, model, prompt, imageData, mimeType } = body || {};
      const isTwinTask = task === "twin";

      if (!prompt || typeof prompt !== "string") {
        return jsonResponse({ error: "Missing prompt." }, 400, corsHeaders);
      }

      if (!isTwinTask) {
        if (!imageData || typeof imageData !== "string") {
          return jsonResponse({ error: "Missing imageData." }, 400, corsHeaders);
        }
        if (imageData.length > MAX_BASE64_LENGTH) {
          return jsonResponse({ error: "Image is too large (max ~6 MB)." }, 413, corsHeaders);
        }
      }

      // Check per-account free quota before calling Gemini
      if (!isPro && verifiedUser) {
        const usage = await getUserUsage(env, verifiedUser.sub);
        if (isTwinTask && usage.twinUsed >= FREE_TWIN_LIMIT) {
          return jsonResponse(
            { error: "Free Twin Question limit reached. Upgrade, add BYOK, or redeem a Pro code.", twinUsed: usage.twinUsed },
            402,
            corsHeaders
          );
        }
        if (!isTwinTask && usage.remainingCredits <= 0) {
          return jsonResponse(
            { error: "No free scans remaining on this Google account.", remainingCredits: 0 },
            402,
            corsHeaders
          );
        }
      }

      // Force Standard Mode for all non-Pro requests regardless of client payload
      const requestedModel = ALLOWED_MODELS.has(model)
        ? model
        : mode === "deep"
          ? "gemini-3.5-flash"
          : STANDARD_MODEL;
      const safeModel = isPro ? requestedModel : STANDARD_MODEL;

      const safeMime =
        typeof mimeType === "string" && mimeType.startsWith("image/")
          ? mimeType
          : "image/jpeg";

      const parts = [{ text: prompt }];
      if (imageData && typeof imageData === "string") {
        parts.push({ inline_data: { mime_type: safeMime, data: imageData } });
      }

      const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${safeModel}:generateContent?key=${encodeURIComponent(env.GEMINI_API_KEY)}`;
      const geminiRes = await fetch(geminiUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts }],
          generationConfig: { responseMimeType: "application/json" },
        }),
      });

      const data = await geminiRes.json();
      if (!geminiRes.ok || data.error) {
        return jsonResponse(
          { error: data.error?.message || "Upstream Gemini API error." },
          geminiRes.status || 502,
          corsHeaders
        );
      }

      const rawText = (data.candidates?.[0]?.content?.parts?.[0]?.text || "")
        .trim()
        .replace(/^```json\s*/i, "")
        .replace(/```\s*$/, "");

      const result = JSON.parse(rawText);

      // Deduct per-account quota only after a successful response
      let usagePayload = {};
      if (!isPro && verifiedUser) {
        const updated = await incrementUserUsage(
          env,
          verifiedUser.sub,
          isTwinTask ? "twinUsed" : "scansUsed"
        );
        usagePayload = {
          remainingCredits: updated.remainingCredits,
          twinUsed: updated.twinUsed,
        };
      }

      return jsonResponse(
        {
          result,
          model: safeModel,
          tier: isPro ? "pro" : "free",
          ipVerified: true,
          ipMasked: ipMeta.ipMasked,
          country: ipMeta.country || null,
          ...usagePayload,
        },
        200,
        corsHeaders
      );
    } catch (err) {
      return jsonResponse(
        { error: err?.message || "Unexpected proxy error." },
        500,
        corsHeaders
      );
    }
  },
};
