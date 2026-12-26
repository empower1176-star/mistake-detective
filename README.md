# Mistake Detective

**Visual Multimodal AI Diagnostic Tutor for Handwritten Student Work**  
Built for **ConstructEd 2026** — *Understand and Diagnose* Track.

Live App: https://empower1176-star.github.io/mistake-detective/

![Mistake Detective Preview](./og-preview.png)

## Overview
Mistake Detective lets students snap, upload, drag-and-drop, or paste (`Ctrl+V` / `Cmd+V` or the **Paste Image** button) a photo of handwritten or typed math and science solutions. Instead of handing over only the final answer, it checks each step independently, marks valid work **green**, flags the exact breakdown in **red**, coaches with **hint-first** clues and an interactive **Check My Fix** input, tracks recurring errors with **Mistake DNA**, generates **Twin Practice Questions**, and exports a shareable **Study Card PNG**.

## Key Features
- **Apple-Style Scroll-Driven Showcase:** Sticky intro section with lerp-smoothed 60fps progression, clickable step pills, **Auto-Play** mode, lined-notebook handwriting scan wipe, Twin Question & tutorial previews, and a floating **Skip to Scanner** link.
- **Fast Photo Pipeline:** Client-side canvas compression (resizes large phone photos up to `1600px` max edge / JPEG before upload), HEIC/unsupported-format error guidance, drag-and-drop upload, global `Ctrl+V` / `Cmd+V` clipboard paste, one-click **Paste Image** button, and instant photo clear/remove.
- **Line-by-Line Diagnostics & Self-Check:**
  - Green/red timeline diffing with animated Step Accuracy meter and specific error tags.
  - **Hint-First Socratic Coaching** (`Show Hint`, interactive **Check My Fix** self-check, `Reveal Full Fix`).
  - Targeted YouTube tutorial search links.
  - Resilient JSON parser fallback + inline **Try Again** button on scan errors.
- **Mistake DNA & Recent Scans History:** Tracks recurring error categories and saves the last 12 real diagnostic reports (plus generated Twin Questions) locally in `localStorage` so students can revisit past work before exams.
- **Twin Practice Questions & Study Card PNG Export:** Generates a similar problem targeting the student's mistake type and exports a dark-glassmorphic study card PNG (`mistake-detective-card.png`) using lazy-loaded `html2canvas`.
- **Dual Reasoning Modes:**
  - **Standard Mode (`gemini-3.5-flash-lite`):** Fast everyday homework diagnostics.
  - **Deep Reasoning Mode (`gemini-3.5-flash`):** Independent from-scratch verification for tougher multi-step and competition problems (unlocked via BYOK or Pro Access Code).
- **Zero-Key Instant Demo:** Interactive sample diagnosis (including Twin Question & Study Card export) with zero login or credits deducted.

## Architecture & Privacy
- **Frontend (`index.html`):** Single-file static web app hosted on GitHub Pages with no build step required.
- **Hybrid Access Model:**
  - **Free Tier:** Uses the Cloudflare Worker (`worker.js`) proxy with Standard Mode and configurable free preview limits.
  - **BYOK (Bring Your Own Key):** Calls the Google Gemini API directly from the user's browser using their own API key (`localStorage`), never passing through the Worker and unlocking Deep Reasoning + unlimited Twin Questions.
  - **PRO Mode:** Redeems a server-verified access code (`POST /verify-code`, `X-Pro-Code`) configured via Worker secret `env.PRO_CODES`.
- **Abuse Protection (`worker.js`):** Supports Google Sign-In ID token verification (`POST /verify-google`), Cloudflare IP verification & SHA-256 hashed IP caps (`POST /verify-ip`), and per-IP rate limiting (`25 req/hr`). Optional KV binding (`env.USAGE_KV`) enables persistent server-side tracking.
- **Zero Hardcoded Secrets:** All API keys, Pro codes, and OAuth secrets live in Cloudflare Worker environment secrets — never in the repository.

## Setup & Deployment
1. **Frontend:** Open `index.html` directly in a modern browser or deploy to GitHub Pages.
2. **Backend (Optional for Free/Pro Modes):** Deploy `worker.js` as a Cloudflare Worker and configure secrets (`GEMINI_API_KEY`, `PRO_CODES`, and optionally `GOOGLE_CLIENT_ID`).
3. **Google Sign-In (Optional):** Paste your Google Cloud Web OAuth Client ID into `GOOGLE_CLIENT_ID` in `index.html` and match it in the Worker environment.
4. **Payments (Optional):** Wire Razorpay/UPI or Stripe inside `openCheckout()` in `index.html`.

## AI Tools Disclosure
Google Gemini was used as an AI coding and brainstorming assistant to structure the frontend JavaScript, refine JSON schema prompting, add the Cloudflare Worker template, and streamline deployment. System design, testing, benchmarking, and integration are managed by the author.
