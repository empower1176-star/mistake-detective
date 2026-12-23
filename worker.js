/**
 * Mistake Detective — Cloudflare Worker Proxy Template
 *
 * Keeps your Gemini API key safely on the server while enforcing CORS for your
 * GitHub Pages site. Optionally connect Cloudflare KV / D1 / Supabase below
 * to track and deduct real server-side free scan credits.
 *
 * Quick Setup:
 *   1. npm install -g wrangler
 *   2. wrangler login
 *   3. Create a wrangler.toml pointing main = "worker.js"
 *   4. wrangler secret put GEMINI_API_KEY
 *   5. wrangler deploy
 *   6. Copy the deployed URL (https://<name>.<subdomain>.workers.dev/analyze)
 *      into BACKEND_PROXY_URL inside index.html.
 */

// === CONFIGURATION ===
// Add your production GitHub Pages origin (or custom domain) here.
const ALLOWED_ORIGINS = [
  "https://empower1176-star.github.io",
  // Uncomment for local testing:
  // "http://localhost:8000",
  // "http://127.0.0.1:8000",
];

const ALLOWED_MODELS = new Set([
  "gemini-3.5-flash",
  "gemini-3.5-flash-lite",
]);

const MAX_BASE64_LENGTH = 8 * 1024 * 1024; // ~6 MB image limit

function buildCorsHeaders(origin) {
  const allowOrigin = ALLOWED_ORIGINS.includes(origin) ? origin : "";
  const headers = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
  if (allowOrigin) headers["Access-Control-Allow-Origin"] = allowOrigin;
  return headers;
}

function jsonResponse(payload, status, corsHeaders) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders,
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

    // Route check
    if (url.pathname !== "/analyze") {
      return jsonResponse({ error: "Not found. POST to /analyze." }, 404, corsHeaders);
    }

    if (request.method !== "POST") {
      return jsonResponse({ error: "Method not allowed. Use POST." }, 405, corsHeaders);
    }

    // Block requests from disallowed browser origins
    if (origin && !ALLOWED_ORIGINS.includes(origin)) {
      return jsonResponse({ error: "Origin not allowed." }, 403, corsHeaders);
    }

    if (!env.GEMINI_API_KEY) {
      return jsonResponse({ error: "Server missing GEMINI_API_KEY secret." }, 500, corsHeaders);
    }

    try {
      const body = await request.json();
      const { mode, model, prompt, imageData, mimeType } = body || {};

      if (!imageData || typeof imageData !== "string") {
        return jsonResponse({ error: "Missing imageData." }, 400, corsHeaders);
      }
      if (imageData.length > MAX_BASE64_LENGTH) {
        return jsonResponse({ error: "Image is too large (max ~6 MB)." }, 413, corsHeaders);
      }
      if (!prompt || typeof prompt !== "string") {
        return jsonResponse({ error: "Missing prompt." }, 400, corsHeaders);
      }

      const safeModel = ALLOWED_MODELS.has(model)
        ? model
        : mode === "deep"
          ? "gemini-3.5-flash"
          : "gemini-3.5-flash-lite";

      const safeMime =
        typeof mimeType === "string" && mimeType.startsWith("image/")
          ? mimeType
          : "image/jpeg";

      // Optional: Verify & decrement real user credits here using Supabase, D1, or KV.
      // Example:
      //   const remainingCredits = await checkAndDecrementCredits(env, userId);
      //   if (remainingCredits < 0) return jsonResponse({ error: "No credits left." }, 402, corsHeaders);

      const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${safeModel}:generateContent?key=${encodeURIComponent(env.GEMINI_API_KEY)}`;
      const geminiRes = await fetch(geminiUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [
            {
              parts: [
                { text: prompt },
                { inline_data: { mime_type: safeMime, data: imageData } },
              ],
            },
          ],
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

      // Return parsed JSON diagnosis (and optionally include remainingCredits from your DB)
      return jsonResponse({ result, model: safeModel }, 200, corsHeaders);
    } catch (err) {
      return jsonResponse(
        { error: err?.message || "Unexpected proxy error." },
        500,
        corsHeaders
      );
    }
  },
};
