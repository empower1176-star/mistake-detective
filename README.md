# Mistake Detective

**Visual Multimodal AI Diagnostic Tutor for Handwritten Student Work**  
Built for **ConstructEd 2026** — *Understand and Diagnose* Track.

## Overview
Mistake Detective lets students snap or upload a photo of their handwritten or typed math and science solutions. Instead of simply handing over the final answer, it transcribes every step, highlights valid steps in **green**, flags the exact step where reasoning broke in **red**, explains what went wrong and what to do instead, and suggests targeted YouTube tutorial searches.

## Key Features
- **Multimodal Handwriting Recognition:** Accepts camera captures or image uploads of handwritten work directly in the browser.
- **Line-by-Line Green & Red Step Diffing:** Uses structured JSON schema output from the Gemini API to separate individual steps and render clear visual diagnostics.
- **Dual Reasoning Modes:**
  - **Standard Mode (`gemini-3.5-flash-lite`):** Fast 1–2 second diagnostics for Grades 1–9 everyday homework.
  - **Deep Reasoning Mode (`gemini-3.5-flash` + Independent Verification Prompt):** Solves problems independently from scratch first to verify intermediate ratios, percentage shifts, and unit conversions on Grade 10–12 and Olympiad problems.
- **Zero-Key Instant Demo Mode:** Built-in sample diagnosis so anyone can test the UI without entering an API key.
- **Privacy-First Architecture:** Single-file static web app (`index.html`) with no backend server; API keys remain strictly in local browser memory.

## How to Run Locally or Host
1. Open `index.html` directly in any modern browser (Chrome, Edge, Safari, Firefox), or host it on GitHub Pages.
2. Click **Try Instant Demo (No Key Needed)** to preview the diagnostic output immediately, or paste a free Google AI Studio API key (`AIza...`) and upload a photo of a handwritten solution.

## AI Tools Disclosure
Google Gemini was used as an AI coding and brainstorming assistant to structure the frontend JavaScript, refine JSON schema prompting, and troubleshoot GitHub Pages deployment. All system design, testing, model benchmarking, and integration were performed by the author.
