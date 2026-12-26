/**
 * Mistake Detective — Cloudflare Worker Proxy
 *
 * Keeps GEMINI_API_KEY and PRO_CODES safely on the server while enforcing CORS
 * for your GitHub Pages site, verifying Pro access codes, forcing the free tier
 * onto Standard Mode, and guarding against abusive traffic with IP rate limits.
 *
 * Quick Setup:
 *   1. npm install -g wrangler
 *   2. wrangler login
 *   3. wrangler secret put GEMINI_API_KEY
 *   4. wrangler secret put PRO_CODES
 *      (comma-separated list of private codes, stored only as a Cloudflare secret)
 *   5. wrangler deploy
 */

// === CONFIGURATION ===
// Allowed browser origins for CORS.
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

// IP Rate Limit Guard (generous enough for a shared school Wi-Fi network).
// Note: In-memory maps reset per Worker isolate/recycle. For strict global
// enforcement across all Cloudflare edge locations, swap this with a
// Cloudflare KV, Durable Object, or Rate Limiting binding.
const RATE_LIMIT_MAX_REQUESTS = 25;
const RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000; // 1 hour
const ipBuckets = new Map();

function checkIpRateLimit(ip) {
  const now = Date.now();
  const key = ip || "unknown";
  let entry = ipBuckets.get(key);

  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };
  }

  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  entry.count += 1;
  ipBuckets.set(key, entry);

  // Opportunistic cleanup so the map stays small over long-lived isolates
  if (ipBuckets.size > 2000) {
    for (const [bucketIp, bucket] of ipBuckets) {
      if (now >= bucket.resetAt) ipBuckets.delete(bucketIp);
    }
  }

  return {
    allowed: true,
    remaining: RATE_LIMIT_MAX_REQUESTS - entry.count,
    retryAfterSec: 0,
  };
}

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

    // Only allow supported routes
    if (url.pathname !== "/analyze" && url.pathname !== "/verify-code") {
      return jsonResponse(
        { error: "Not found. POST to /analyze or /verify-code." },
        404,
        corsHeaders
      );
    }

    if (request.method !== "POST") {
      return jsonResponse({ error: "Method not allowed. Use POST." }, 405, corsHeaders);
    }

    // Block requests from disallowed browser origins
    if (origin && !ALLOWED_ORIGINS.includes(origin)) {
      return jsonResponse({ error: "Origin not allowed." }, 403, corsHeaders);
    }

    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";

    // === Route: POST /verify-code ===
    if (url.pathname === "/verify-code") {
      const rl = checkIpRateLimit(clientIp);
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
          return jsonResponse({ valid: true }, 200, corsHeaders);
        }
        return jsonResponse({ valid: false, error: "Invalid code" }, 403, corsHeaders);
      } catch {
        return jsonResponse({ valid: false, error: "Invalid request body" }, 400, corsHeaders);
      }
    }

    // === Route: POST /analyze ===
    if (!env.GEMINI_API_KEY) {
      return jsonResponse({ error: "Server missing GEMINI_API_KEY secret." }, 500, corsHeaders);
    }

    const proCodeHeader = request.headers.get("X-Pro-Code") || "";
    const isPro = isValidProCode(proCodeHeader, env);

    // Enforce IP rate limit for non-Pro traffic (Pro bypasses free-tier limits)
    if (!isPro) {
      const rl = checkIpRateLimit(clientIp);
      if (!rl.allowed) {
        return jsonResponse(
          { error: "Rate limit reached (25 requests/hour per IP). Try again later or switch to BYOK/PRO." },
          429,
          corsHeaders,
          { "Retry-After": String(rl.retryAfterSec) }
        );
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

      // Free tier is ALWAYS forced onto Standard Mode regardless of client payload.
      // Valid Pro requests may use any allowlisted model (including Deep Reasoning).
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

      // Future hook: Verify & decrement real per-user credits tied to Google/Gmail
      // identity (Supabase Auth + Supabase Postgres, D1, or KV) when !isPro.
      // Example:
      //   const remainingCredits = await checkAndDecrementCredits(env, userId);
      //   if (remainingCredits < 0) return jsonResponse({ error: "No credits left." }, 402, corsHeaders);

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

      // Return parsed JSON diagnosis / twin question (optionally include remainingCredits from your DB)
      return jsonResponse(
        { result, model: safeModel, tier: isPro ? "pro" : "free" },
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
